#!/usr/bin/env -S PYTHONDONTWRITEBYTECODE=1 python3

"""Authenticated, append-only, immutable session ingestion engine for OSPal Vault."""

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
import zlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import psycopg2.extras

from backend.viewer import cNonTurns, fEventIndexFields, fExtractCallsFromReply, fReplyText
from backend.db import (
  fConnectDB,
  fDecryptSecret,
  fEpochFromDateNative,
  fFoldSearchText,
  fFormatDateNative,
  fHashSHA256Hex,
  fNormalizeDateNative,
)


cSchemeE2EVault = "ospalvault-aes256gcm-v1"
cWindowReplayE2ESeconds = 900
cMaxBytesE2EDecompressed = 16777216
cMaxSessionsPerBatch = 50
cMaxEventsPerBatch = 500
cMaxCharsPayloadEvent = 2097152
cMaxCharsSearchEvent = cMaxCharsPayloadEvent
cModesAllowed = ("basic", "sysadmin", "hacker", "developer")
cPatternIdentifierSafe = re.compile(r"^[A-Za-z0-9_@.:-]{1,128}$")
cPatternKeyIdHex = re.compile(r"^[0-9a-f]{32}$")


def fB64UrlEncode(pBytes):
  """Encodes bytes as unpadded URL-safe Base64 ASCII."""
  try:
    return base64.urlsafe_b64encode(pBytes).rstrip(b"=").decode("ascii")
  except Exception:
    return ""
  finally:
    pass


def fB64UrlDecode(pText, pMaxChars=12582912):
  """Decodes unpadded URL-safe Base64 ASCII strictly within pMaxChars."""
  try:
    if not isinstance(pText, str) or not pText or len(pText) > pMaxChars:
      return None
    if not re.fullmatch(r"[A-Za-z0-9_-]+", pText):
      return None
    vPad = "=" * ((4 - (len(pText) % 4)) % 4)
    return base64.urlsafe_b64decode((pText + vPad).encode("ascii"))
  except Exception:
    return None
  finally:
    pass


def fComputeTokenKeyId(pRawToken):
  """Computes a non-reversible 128-bit HMAC key identifier from an ingestion token."""
  try:
    return hmac.new(
      str(pRawToken or "").encode("utf-8"),
      b"ospalvault-kid-v1",
      hashlib.sha256,
    ).hexdigest()[:32]
  except Exception:
    return ""
  finally:
    pass


def fDeriveKeysE2EVault(pRawToken, pSaltBytes):
  """Derives distinct 256-bit request and response AES-GCM keys via RFC 5869 HKDF-SHA256."""
  try:
    vPRK = hmac.new(pSaltBytes, str(pRawToken).encode("utf-8"), hashlib.sha256).digest()
    vReqKey = hmac.new(vPRK, b"ospalvault-e2e-req-aes256gcm-v1\x01", hashlib.sha256).digest()
    vRespKey = hmac.new(vPRK, b"ospalvault-e2e-resp-aes256gcm-v1\x01", hashlib.sha256).digest()
    return vReqKey, vRespKey
  finally:
    pass


def fSealBatchEnvelopeE2E(pRawToken, pdBatch, pTimestamp=""):
  """Encrypts an ingestion batch with AES-256-GCM + HKDF-SHA256 without sending the token on the wire."""
  vRawToken = str(pRawToken or "").strip()
  vKid = fComputeTokenKeyId(vRawToken)
  vTs = fNormalizeDateNative(pTimestamp, pFallbackNow=True)
  vSalt = secrets.token_bytes(16)
  vIV = secrets.token_bytes(12)
  vReqKey, vRespKey = fDeriveKeysE2EVault(vRawToken, vSalt)
  vPlain = json.dumps(pdBatch, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
  vComp = zlib.compress(vPlain, level=6)
  vAAD = ("ospalvault-e2e-req-v1|" + vKid + "|" + vTs).encode("utf-8")
  vCT = AESGCM(vReqKey).encrypt(vIV, vComp, vAAD)
  dEnvelope = {
    "e2e": cSchemeE2EVault,
    "kid": vKid,
    "ts": vTs,
    "salt": fB64UrlEncode(vSalt),
    "iv": fB64UrlEncode(vIV),
    "ct": fB64UrlEncode(vCT),
  }
  return dEnvelope, vRespKey, vKid, vTs


def fProcessEncryptedIngestBatch(pdEnvelope, pSourceIP):
  """Authenticates, decrypts, ingests, and encrypts the response for an E2E AES-256-GCM batch.

  Returns (vOk, vRejectReason, dPayloadOut, vStatusCode).
  """
  vConn = None
  vCursor = None
  try:
    if not isinstance(pdEnvelope, dict) or pdEnvelope.get("e2e") != cSchemeE2EVault:
      return False, "unsupported_e2e_scheme", {"error": "invalid_e2e", "message": "Unsupported E2E encryption scheme"}, 400

    vKid = str(pdEnvelope.get("kid") or "").strip().lower()
    if not cPatternKeyIdHex.fullmatch(vKid):
      return False, "invalid_e2e_kid", {"error": "invalid_ingest_token", "message": "Invalid E2E key identifier"}, 401

    vTsRaw = str(pdEnvelope.get("ts") or "").strip()
    vTsNorm = fNormalizeDateNative(vTsRaw, pFallbackNow=False)
    vEpochMsg = fEpochFromDateNative(vTsNorm) if vTsNorm else None
    if vEpochMsg is None or abs(time.time() - vEpochMsg) > cWindowReplayE2ESeconds:
      return False, "stale_e2e_timestamp", {"error": "stale_timestamp", "message": "Encrypted batch timestamp is outside the 15-minute replay window"}, 401

    vSalt = fB64UrlDecode(pdEnvelope.get("salt"), 64)
    vIV = fB64UrlDecode(pdEnvelope.get("iv"), 64)
    vCT = fB64UrlDecode(pdEnvelope.get("ct"), 12582912)
    if vSalt is None or len(vSalt) != 16 or vIV is None or len(vIV) != 12 or vCT is None or len(vCT) <= 16:
      return False, "malformed_e2e_fields", {"error": "bad_request", "message": "Malformed E2E salt, IV, or ciphertext"}, 400

    vConn = fConnectDB()
    vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    vCursor.execute("SELECT id, label, token_enc FROM ingest_tokens WHERE active = 1")
    ldTokens = vCursor.fetchall()

    vMatchedId = None
    vMatchedRaw = ""
    for dRow in ldTokens:
      vPlainTok = fDecryptSecret(str(dRow.get("token_enc") or ""), "ingest_token")
      if not vPlainTok:
        continue
      vCandKid = fComputeTokenKeyId(vPlainTok)
      if hmac.compare_digest(vCandKid, vKid):
        vMatchedId = int(dRow["id"])
        vMatchedRaw = vPlainTok

    if vMatchedId is None or not vMatchedRaw:
      vConn.rollback()
      return False, "invalid_e2e_kid", {"error": "invalid_ingest_token", "message": "Unknown or revoked ingestion key"}, 401

    vReqKey, vRespKey = fDeriveKeysE2EVault(vMatchedRaw, vSalt)
    vReqAAD = ("ospalvault-e2e-req-v1|" + vKid + "|" + vTsRaw).encode("utf-8")
    try:
      vCompressed = AESGCM(vReqKey).decrypt(vIV, vCT, vReqAAD)
    except InvalidTag:
      vConn.rollback()
      return False, "invalid_e2e_tag", {"error": "invalid_ingest_token", "message": "AES-256-GCM authentication failed"}, 401

    try:
      vDecomp = zlib.decompressobj()
      vPlainBytes = vDecomp.decompress(vCompressed, cMaxBytesE2EDecompressed + 1)
      vPlainBytes += vDecomp.flush(max(1, cMaxBytesE2EDecompressed + 1 - len(vPlainBytes)))
      if len(vPlainBytes) > cMaxBytesE2EDecompressed or vDecomp.unconsumed_tail:
        vConn.rollback()
        return False, "oversized_e2e_payload", {"error": "payload_too_large", "message": "Decompressed batch exceeds limit"}, 413
      dPlainBatch = json.loads(vPlainBytes.decode("utf-8"))
    except Exception:
      vConn.rollback()
      return False, "corrupt_e2e_payload", {"error": "bad_request", "message": "Invalid compressed JSON inside E2E batch"}, 400

    vNow = fFormatDateNative()
    vCursor.execute(
      "UPDATE ingest_tokens SET last_used_at = %s, last_source_ip = %s WHERE id = %s",
      (vNow, fCleanFieldText(pSourceIP, 128), vMatchedId),
    )
    vConn.commit()
    vCursor.close()
    vCursor = None
    vConn.close()
    vConn = None

    dIngestResult = fIngestBatch(dPlainBatch, pSourceIP)

    vRespIV = secrets.token_bytes(12)
    vRespTs = fFormatDateNative()
    vRespAAD = ("ospalvault-e2e-resp-v1|" + vKid + "|" + vTsRaw + "|" + vRespTs).encode("utf-8")
    vRespPlain = json.dumps(dIngestResult, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    vRespCT = AESGCM(vRespKey).encrypt(vRespIV, vRespPlain, vRespAAD)
    return True, "", {
      "e2e": cSchemeE2EVault,
      "ts": vRespTs,
      "iv": fB64UrlEncode(vRespIV),
      "ct": fB64UrlEncode(vRespCT),
    }, 200
  except ValueError as vValErr:
    return False, "invalid_batch_schema", {"error": "bad_request", "message": str(vValErr)}, 400
  except Exception:
    if vConn is not None:
      try:
        vConn.rollback()
      except Exception:
        pass
    raise
  finally:
    if vCursor is not None:
      try:
        vCursor.close()
      except Exception:
        pass
    if vConn is not None:
      vConn.close()


def fCleanFieldText(pValue, pMaxLen=256):
  """Strips control characters and bounds string metadata fields."""
  try:
    vRaw = str(pValue or "")
    vCleaned = "".join(vCh for vCh in vRaw if ord(vCh) >= 32 and ord(vCh) != 127)
    return vCleaned.strip()[:pMaxLen]
  except Exception:
    return ""
  finally:
    pass


def fRecordIngestRejection(pSourceIP, pReason, pUserAgent, pShouldLog=True):
  """Records a rejected ingestion attempt when pShouldLog is True (rate-limited by caller)."""
  if not pShouldLog:
    return
  vConn = None
  vCursor = None
  try:
    vConn = fConnectDB()
    vCursor = vConn.cursor()
    vCursor.execute(
      "INSERT INTO ingest_rejections (source_ip, reason, user_agent, created_at) "
      "VALUES (%s, %s, %s, %s)",
      (
        fCleanFieldText(pSourceIP, 128),
        fCleanFieldText(pReason, 128),
        fCleanFieldText(pUserAgent, 256),
        fFormatDateNative(),
      ),
    )
    vConn.commit()
  except Exception:
    if vConn is not None:
      try:
        vConn.rollback()
      except Exception:
        pass
  finally:
    if vCursor is not None:
      try:
        vCursor.close()
      except Exception:
        pass
    if vConn is not None:
      vConn.close()


def fAuthenticateIngestToken(pHeaders, pSourceIP):
  """Verifies the Bearer ingestion token in constant time and updates its last_used_at."""
  vRawToken = ""
  try:
    vAuthHeader = str(pHeaders.get("Authorization") or "").strip()
    if vAuthHeader.lower().startswith("bearer "):
      vRawToken = vAuthHeader[7:].strip()
    if not vRawToken:
      vRawToken = str(pHeaders.get("X-Ingest-Token") or "").strip()
    if not vRawToken or len(vRawToken) < 16 or len(vRawToken) > 256:
      return None

    vCandidateHash = fHashSHA256Hex(vRawToken)
    vConn = fConnectDB()
    vCursor = None
    try:
      vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
      vCursor.execute(
        "SELECT id, label, token_hash FROM ingest_tokens WHERE active = 1"
      )
      ldTokens = vCursor.fetchall()
      dMatched = None
      for dRow in ldTokens:
        if hmac.compare_digest(str(dRow.get("token_hash") or ""), vCandidateHash):
          dMatched = dict(dRow)
      if dMatched is None:
        return None
      vNow = fFormatDateNative()
      vCursor.execute(
        "UPDATE ingest_tokens SET last_used_at = %s, last_source_ip = %s WHERE id = %s",
        (vNow, fCleanFieldText(pSourceIP, 128), int(dMatched["id"])),
      )
      vConn.commit()
      return dMatched
    except Exception:
      vConn.rollback()
      return None
    finally:
      if vCursor is not None:
        try:
          vCursor.close()
        except Exception:
          pass
      vConn.close()
  except Exception:
    return None
  finally:
    pass


def fDeriveSessionTitle(pContent):
  """Derives a clean single-line title from the first user prompt."""
  try:
    vText = " ".join(str(pContent or "").split())
    if not vText or vText.startswith("/"):
      return ""
    if len(vText) <= 80:
      return vText
    vCut = vText[:80]
    vSpace = vCut.rfind(" ")
    if vSpace >= 40:
      vCut = vCut[:vSpace]
    return vCut.rstrip(" ,.;:-") + "…"
  except Exception:
    return ""
  finally:
    pass


def fExtractEventSearchText(pEventType, pdPayload):
  """Extracts accent-folded searchable text from any session or forensic audit event."""
  lParts = []
  try:
    lParts.append(str(pEventType or ""))
    if not isinstance(pdPayload, dict):
      lParts.append(str(pdPayload or ""))
      return fFoldSearchText(" ".join(lParts))[:cMaxCharsSearchEvent]

    for vKey in ("role", "kind", "tool", "action", "detail", "title", "command", "output", "error", "reason", "content", "preview", "mode", "provider", "model", "hostname", "os_user", "cwd"):
      vVal = pdPayload.get(vKey)
      if isinstance(vVal, str) and vVal:
        lParts.append(vVal)

    dArgs = pdPayload.get("arguments")
    if isinstance(dArgs, dict) and dArgs:
      lParts.append(json.dumps(dArgs, ensure_ascii=False))

    dReply = pdPayload.get("reply")
    if isinstance(dReply, dict):
      lParts.append(fReplyText(dReply))
      for dCall in fExtractCallsFromReply(dReply):
        lParts.extend([dCall["name"], json.dumps(dCall["arguments"], ensure_ascii=False)])

    dData = pdPayload.get("data")
    if isinstance(dData, dict) and dData:
      lParts.append(json.dumps(dData, ensure_ascii=False))

    dCtx = pdPayload.get("context")
    if isinstance(dCtx, dict) and dCtx:
      lParts.append(json.dumps(dCtx, ensure_ascii=False))

    return fFoldSearchText("\n".join(lParts)).replace("\x00", " ")[:cMaxCharsSearchEvent]
  except Exception:
    return ""
  finally:
    pass


def fAnnotateUndo(pCur, pSession, pSeq, pTs, pdPayload):
  dData = pdPayload.get("data") if isinstance(pdPayload.get("data"), dict) else {}
  try:
    vFrom = int(dData.get("from_seq") or 0)
  except (TypeError, ValueError, OverflowError):
    return
  if 0 < vFrom < pSeq:
    pCur.execute(
      "UPDATE ospal_session_events SET undone_by_seq = %s, undone_at = %s "
      "WHERE session_pk = %s AND seq >= %s AND seq < %s "
      "AND event_type NOT IN ('session_header', 'session_context', 'session_meta', 'audit_event') "
      "AND undone_by_seq IS NULL",
      (pSeq, pTs, pSession, vFrom, pSeq),
    )


def fReindexNextSession():
  """Rebuild only derived fields, committing one session at a time. Resume after restarts."""
  vConn = fConnectDB()
  try:
    with vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as vCur:
      vCur.execute("SELECT id FROM ospal_sessions WHERE viewer_version < 2 ORDER BY id LIMIT 1 FOR UPDATE")
      dSession = vCur.fetchone()
      if not dSession:
        return False
      vId = dSession["id"]
      vLast = 0
      vRevision = 0
      vActivity = None
      vReceived = None
      vCommands = vFailures = vMessages = 0
      while True:
        vCur.execute(
          "SELECT id, seq, event_type, event_ts, received_at, payload_json FROM ospal_session_events "
          "WHERE session_pk = %s AND seq > %s ORDER BY seq LIMIT 64", (vId, vLast),
        )
        ldRows = vCur.fetchall()
        if not ldRows:
          break
        lUpdates = []
        for dRow in ldRows:
          vLast = dRow["seq"]
          vRevision = max(vRevision, dRow["id"])
          vActivity = max(vActivity or "", dRow["event_ts"])
          vReceived = max(vReceived or "", dRow["received_at"])
          vType = dRow["event_type"]
          try:
            dPayload = json.loads(dRow["payload_json"])
            if not isinstance(dPayload, dict):
              raise ValueError("Invalid payload")
          except (ValueError, RecursionError):
            dPayload = {"content": dRow["payload_json"]}
          vKind, vOutcome, vCount, vFailed = fEventIndexFields(vType, dPayload)
          vCommands += vCount
          vFailures += vFailed
          if vKind == "user" or (vKind == "assistant" and (dPayload.get("kind") == "display" or (not dPayload.get("reply") and dPayload.get("content")))):
            vMessages += 1
          if vType == "audit_event" and dPayload.get("action") == "turn_undone":
            fAnnotateUndo(vCur, vId, vLast, dRow["event_ts"], dPayload)
          vSearch = fExtractEventSearchText(vType, dPayload)
          lUpdates.append((vSearch, vKind, vOutcome, vId, vLast))
        psycopg2.extras.execute_batch(
          vCur, "UPDATE ospal_session_events SET search_text = %s, display_kind = %s, outcome = %s "
          ", tool_name = CASE WHEN event_type = 'user_shell' AND tool_name = '' THEN 'user.shell' ELSE tool_name END "
          "WHERE session_pk = %s AND seq = %s", lUpdates, page_size=16,
        )
      vCur.execute(
        "UPDATE ospal_sessions SET commands_count = %s, failed_count = %s, messages_count = %s, "
        "last_activity_at = %s, last_received_at = %s, viewer_revision = %s, viewer_version = 2 WHERE id = %s",
        (vCommands, vFailures, vMessages, vActivity, vReceived, vRevision, vId),
      )
    vConn.commit()
    return True
  except Exception:
    vConn.rollback()
    raise
  finally:
    vConn.close()


def fIngestBatch(pdBody, pSourceIP):
  """Validates and appends an immutable batch of OSPal sessions and events into PostgreSQL."""
  if not isinstance(pdBody, dict):
    raise ValueError("Batch body must be a JSON object")

  dMachineIn = pdBody.get("machine")
  if not isinstance(dMachineIn, dict):
    raise ValueError("Missing 'machine' metadata object")

  vActivationId = fCleanFieldText(dMachineIn.get("activation_id"), 128)
  if not vActivationId or not cPatternIdentifierSafe.fullmatch(vActivationId):
    raise ValueError("Invalid or missing machine.activation_id")

  vMachineId = fCleanFieldText(dMachineIn.get("machine_id"), 128)
  vRuntimeId = fCleanFieldText(dMachineIn.get("runtime_id"), 128)
  vHostname = fCleanFieldText(dMachineIn.get("hostname"), 253) or "unknown-host"
  vOSUser = fCleanFieldText(dMachineIn.get("os_user"), 128) or "unknown"
  vOS = fCleanFieldText(dMachineIn.get("os"), 64)
  vOSVersion = fCleanFieldText(dMachineIn.get("os_version"), 64)
  vArch = fCleanFieldText(dMachineIn.get("arch"), 64)
  vOSPalVersion = fCleanFieldText(dMachineIn.get("ospal_version"), 64)
  vCleanIP = fCleanFieldText(pSourceIP, 128)

  ldSessionsIn = pdBody.get("sessions")
  if not isinstance(ldSessionsIn, list):
    raise ValueError("'sessions' must be a list")
  if len(ldSessionsIn) > cMaxSessionsPerBatch:
    raise ValueError(f"Batch exceeds maximum of {cMaxSessionsPerBatch} sessions")

  vTotalEventsCheck = 0
  for dSessCheck in ldSessionsIn:
    if not isinstance(dSessCheck, dict):
      raise ValueError("Each session entry must be an object")
    vEventsList = dSessCheck.get("events")
    if not isinstance(vEventsList, list):
      raise ValueError("Each session entry must contain an 'events' list")
    vTotalEventsCheck += len(vEventsList)
  if vTotalEventsCheck > cMaxEventsPerBatch:
    raise ValueError(f"Batch exceeds maximum of {cMaxEventsPerBatch} events")

  vNow = fFormatDateNative()
  vAcceptedEvents = 0
  dAcks = {}

  vConn = fConnectDB()
  vCursor = None
  try:
    vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)

    vCursor.execute(
      "SELECT os_users_json FROM machines WHERE activation_id = %s FOR UPDATE",
      (vActivationId,),
    )
    dMachineExisting = vCursor.fetchone()
    lUsersKnown = []
    if dMachineExisting:
      try:
        vParsedUsers = json.loads(dMachineExisting.get("os_users_json") or "[]")
        if isinstance(vParsedUsers, list):
          lUsersKnown = [str(vU) for vU in vParsedUsers if isinstance(vU, str) and vU]
      except Exception:
        lUsersKnown = []
    if vOSUser and vOSUser not in lUsersKnown:
      lUsersKnown.append(vOSUser)
      lUsersKnown = lUsersKnown[-32:]
    vUsersJSON = json.dumps(lUsersKnown, ensure_ascii=False)

    if dMachineExisting is None:
      vCursor.execute(
        "INSERT INTO machines (activation_id, machine_id, hostname, os, os_version, arch, "
        "ospal_version, last_os_user, os_users_json, last_source_ip, first_seen, last_seen, "
        "sessions_count, events_count) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 0, 0)",
        (
          vActivationId, vMachineId, vHostname, vOS, vOSVersion, vArch,
          vOSPalVersion, vOSUser, vUsersJSON, vCleanIP, vNow, vNow,
        ),
      )
    else:
      vCursor.execute(
        "UPDATE machines SET "
        "  machine_id = CASE WHEN %s <> '' THEN %s ELSE machine_id END,"
        "  hostname = CASE WHEN %s <> '' THEN %s ELSE hostname END,"
        "  os = CASE WHEN %s <> '' THEN %s ELSE os END,"
        "  os_version = CASE WHEN %s <> '' THEN %s ELSE os_version END,"
        "  arch = CASE WHEN %s <> '' THEN %s ELSE arch END,"
        "  ospal_version = CASE WHEN %s <> '' THEN %s ELSE ospal_version END,"
        "  last_os_user = CASE WHEN %s <> '' THEN %s ELSE last_os_user END,"
        "  os_users_json = %s,"
        "  last_source_ip = %s,"
        "  last_seen = %s "
        "WHERE activation_id = %s",
        (
          vMachineId, vMachineId,
          vHostname, vHostname,
          vOS, vOS,
          vOSVersion, vOSVersion,
          vArch, vArch,
          vOSPalVersion, vOSPalVersion,
          vOSUser, vOSUser,
          vUsersJSON,
          vCleanIP,
          vNow,
          vActivationId,
        ),
      )

    vNewSessionsCreated = 0
    for dSessIn in ldSessionsIn:
      vSessionId = fCleanFieldText(dSessIn.get("session_id"), 128)
      if not vSessionId or not cPatternIdentifierSafe.fullmatch(vSessionId):
        raise ValueError("Invalid session_id in batch")

      vSessionUID = vActivationId + "__" + vSessionId
      # The machine lock also serializes manual deletion. A retry must not recreate deleted events.
      ldEventsSorted = sorted(
        [dEv for dEv in dSessIn["events"] if isinstance(dEv, dict) and int(dEv.get("seq") or 0) > 0],
        key=lambda pEv: int(pEv["seq"]),
      )
      vAck = int(ldEventsSorted[-1]["seq"]) if ldEventsSorted else 0
      vCursor.execute(
        "SELECT first_seq, last_seq FROM deleted_session_ranges WHERE session_hash = %s ORDER BY first_seq",
        (fHashSHA256Hex(vSessionUID),),
      )
      ldRanges = vCursor.fetchall()
      if ldRanges:
        vRange = 0
        ldNew = []
        for dEv in ldEventsSorted:
          vSeq = int(dEv["seq"])
          while vRange < len(ldRanges) and ldRanges[vRange]["last_seq"] < vSeq:
            vRange += 1
          if vRange == len(ldRanges) or ldRanges[vRange]["first_seq"] > vSeq:
            ldNew.append(dEv)
        ldEventsSorted = ldNew
        if not ldEventsSorted:
          dAcks[vSessionId] = max(dAcks.get(vSessionId, 0), vAck)
          continue
      vStartedAt = fNormalizeDateNative(dSessIn.get("started_at") or vSessionId, pFallbackNow=True)
      vModeRaw = fCleanFieldText(dSessIn.get("mode"), 32).lower()
      vMode = vModeRaw if vModeRaw in cModesAllowed else "basic"
      vProvider = fCleanFieldText(dSessIn.get("provider"), 64)
      vModel = fCleanFieldText(dSessIn.get("model"), 128)
      vTitleIn = fCleanFieldText(dSessIn.get("title"), 128)
      vCwdIn = fCleanFieldText(dSessIn.get("cwd"), 512)
      vSessUser = fCleanFieldText(dSessIn.get("os_user"), 128) or vOSUser

      vCursor.execute(
        "SELECT id, title, last_seq, provider, model, mode, cwd FROM ospal_sessions "
        "WHERE activation_id = %s AND session_id = %s FOR UPDATE",
        (vActivationId, vSessionId),
      )
      dSessRow = vCursor.fetchone()
      if dSessRow is None:
        vSearchMeta = fFoldSearchText(
          " ".join([vSessionId, vActivationId, vHostname, vSessUser, vMode, vProvider, vModel, vTitleIn, vCwdIn])
        )
        vCursor.execute(
          "INSERT INTO ospal_sessions ("
          "  session_uid, activation_id, session_id, runtime_id, machine_id, hostname, os_user,"
          "  os, os_version, ospal_version, mode, provider, model, title, cwd, source_ip,"
          "  started_at, first_event_at, last_event_at, last_seq, search_meta, viewer_version"
          ") VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,0,%s,2) "
          "RETURNING id, title, last_seq",
          (
            vSessionUID, vActivationId, vSessionId, vRuntimeId, vMachineId, vHostname, vSessUser,
            vOS, vOSVersion, vOSPalVersion, vMode, vProvider, vModel, vTitleIn, vCwdIn, vCleanIP,
            vStartedAt, vNow, vNow, vSearchMeta,
          ),
        )
        dSessRow = vCursor.fetchone()
        vNewSessionsCreated += 1

      vSessionPK = int(dSessRow["id"])
      vCurrentTitle = str(dSessRow.get("title") or "")
      vMaxSeqSeen = int(dSessRow.get("last_seq") or 0)
      vDeltaMessages = 0
      vDeltaCommands = 0
      vDeltaFailures = 0
      vRevision = 0
      vDeltaDenied = 0
      vDeltaUndo = 0
      vUsedAnonymizer = 0
      vHeaderJSONUpdate = ""
      vLatestEventTs = ""
      vEarliestLate = None

      for dEvIn in ldEventsSorted:
        vSeq = int(dEvIn.get("seq") or 0)
        if vSeq <= 0:
          continue
        vEvTs = fNormalizeDateNative(dEvIn.get("ts"), pFallbackNow=True)
        vEvType = fCleanFieldText(dEvIn.get("event_type") or dEvIn.get("type"), 64) or "message"
        dPayload = dEvIn.get("payload")
        if not isinstance(dPayload, dict):
          dPayload = {"content": str(dPayload or "")}

        vPayloadStr = json.dumps(dPayload, ensure_ascii=False)
        if len(vPayloadStr) > cMaxCharsPayloadEvent:
          dPayload = {
            "truncated": True,
            "original_length": len(vPayloadStr),
            "preview": vPayloadStr[:cMaxCharsPayloadEvent - 512],
          }
          vPayloadStr = json.dumps(dPayload, ensure_ascii=False)

        vRole = fCleanFieldText(dPayload.get("role"), 32)
        vKind = fCleanFieldText(dPayload.get("kind"), 64)
        vToolName = fCleanFieldText(dPayload.get("tool"), 128) or ("user.shell" if vEvType == "user_shell" else "")
        vSearchText = fExtractEventSearchText(vEvType, dPayload)
        vDisplayKind, vOutcome, vCount, vFailed = fEventIndexFields(vEvType, dPayload)

        vCursor.execute(
          "INSERT INTO ospal_session_events ("
          "  session_pk, seq, event_ts, received_at, event_type, role, kind, tool_name,"
          "  payload_json, search_text, display_kind, outcome"
          ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
          "ON CONFLICT (session_pk, seq) DO NOTHING RETURNING id",
          (
            vSessionPK, vSeq, vEvTs, vNow, vEvType, vRole, vKind, vToolName,
            vPayloadStr, vSearchText, vDisplayKind, vOutcome,
          ),
        )
        dInserted = vCursor.fetchone()
        if vSeq > vMaxSeqSeen:
          vMaxSeqSeen = vSeq
        if dInserted is None:
          continue
        vRevision = max(vRevision, dInserted["id"])
        if vSeq < dSessRow["last_seq"]:
          vEarliestLate = min(vEarliestLate or vSeq, vSeq)
        vLatestEventTs = max(vLatestEventTs, vEvTs)
        vDeltaCommands += vCount
        vDeltaFailures += vFailed

        vAcceptedEvents += 1

        if vEvType == "session_header":
          vHeaderJSONUpdate = vPayloadStr
          if dPayload.get("provider"):
            vProvider = fCleanFieldText(dPayload.get("provider"), 64)
          if dPayload.get("model"):
            vModel = fCleanFieldText(dPayload.get("model"), 128)
          if dPayload.get("mode") in cModesAllowed:
            vMode = str(dPayload.get("mode"))
          if dPayload.get("cwd"):
            vCwdIn = fCleanFieldText(dPayload.get("cwd"), 512)

        elif vEvType == "session_meta":
          vMetaTitle = fCleanFieldText(dPayload.get("title"), 128)
          if vMetaTitle:
            vCurrentTitle = vMetaTitle

        elif vEvType == "message":
          if dPayload.get("anonymizer_active"):
            vUsedAnonymizer = 1
          if vRole == "User" and vKind not in cNonTurns:
            vDeltaMessages += 1
            if not vCurrentTitle:
              vDerived = fDeriveSessionTitle(dPayload.get("content") or "")
              if vDerived:
                vCurrentTitle = vDerived
          elif vRole == "Assistant" and (vKind == "display" or (not dPayload.get("reply") and dPayload.get("content"))):
            vDeltaMessages += 1

        elif vEvType == "tool_denied":
          vDeltaDenied += 1

        elif vEvType == "audit_event":
          vAction = str(dPayload.get("action") or "")
          if vAction == "anonymizer_on":
            vUsedAnonymizer = 1
          elif vAction == "provider_model_changed":
            dChangeData = dPayload.get("data") if isinstance(dPayload.get("data"), dict) else {}
            if dChangeData.get("provider"):
              vProvider = fCleanFieldText(dChangeData.get("provider"), 64)
            if dChangeData.get("model"):
              vModel = fCleanFieldText(dChangeData.get("model"), 128)
          elif vAction == "turn_undone":
            vDeltaUndo += 1
            fAnnotateUndo(vCursor, vSessionPK, vSeq, vEvTs, dPayload)

      if vEarliestLate is not None:
        # A delayed record may arrive after the undo that covers it.
        vCursor.execute(
          "SELECT seq, event_ts, payload_json FROM ospal_session_events "
          "WHERE session_pk = %s AND event_type = 'audit_event' AND seq > %s ORDER BY seq",
          (vSessionPK, vEarliestLate),
        )
        for dAudit in vCursor.fetchall():
          try:
            dOriginal = json.loads(dAudit["payload_json"])
          except (ValueError, RecursionError):
            continue
          if isinstance(dOriginal, dict) and dOriginal.get("action") == "turn_undone":
            fAnnotateUndo(vCursor, vSessionPK, dAudit["seq"], dAudit["event_ts"], dOriginal)

      if not vLatestEventTs:
        dAcks[vSessionId] = max(dAcks.get(vSessionId, 0), vAck, vMaxSeqSeen)
        continue
      vProvider = vProvider or dSessRow.get("provider") or ""
      vModel = vModel or dSessRow.get("model") or ""
      vCwdIn = vCwdIn or dSessRow.get("cwd") or ""
      vUpdatedSearchMeta = fFoldSearchText(
        " ".join([
          vSessionId, vActivationId, vHostname, vSessUser, vMode,
          vProvider, vModel, vCurrentTitle or vTitleIn, vCwdIn,
        ])
      )
      vCursor.execute(
        "UPDATE ospal_sessions SET "
        "  runtime_id = CASE WHEN %s <> '' THEN %s ELSE runtime_id END,"
        "  hostname = CASE WHEN %s <> '' THEN %s ELSE hostname END,"
        "  os_user = CASE WHEN %s <> '' THEN %s ELSE os_user END,"
        "  ospal_version = CASE WHEN %s <> '' THEN %s ELSE ospal_version END,"
        "  mode = CASE WHEN %s <> '' THEN %s ELSE mode END,"
        "  provider = CASE WHEN %s <> '' THEN %s ELSE provider END,"
        "  model = CASE WHEN %s <> '' THEN %s ELSE model END,"
        "  title = CASE WHEN %s <> '' THEN %s ELSE title END,"
        "  cwd = CASE WHEN %s <> '' THEN %s ELSE cwd END,"
        "  source_ip = %s,"
        "  last_event_at = CASE WHEN %s > last_event_at THEN %s ELSE last_event_at END,"
        "  last_activity_at = GREATEST(last_activity_at, %s::date_native),"
        "  last_received_at = GREATEST(last_received_at, %s::date_native),"
        "  failed_count = failed_count + %s,"
        "  viewer_revision = GREATEST(viewer_revision, %s),"
        "  last_seq = GREATEST(last_seq, %s),"
        "  messages_count = messages_count + %s,"
        "  commands_count = commands_count + %s,"
        "  denied_count = denied_count + %s,"
        "  undo_count = undo_count + %s,"
        "  anonymizer_used = GREATEST(anonymizer_used, %s),"
        "  header_json = CASE WHEN %s <> '' THEN %s ELSE header_json END,"
        "  search_meta = %s "
        "WHERE id = %s",
        (
          vRuntimeId, vRuntimeId,
          vHostname, vHostname,
          vSessUser, vSessUser,
          vOSPalVersion, vOSPalVersion,
          vMode, vMode,
          vProvider, vProvider,
          vModel, vModel,
          vCurrentTitle, vCurrentTitle,
          vCwdIn, vCwdIn,
          vCleanIP,
          vLatestEventTs, vLatestEventTs,
          vLatestEventTs, vNow, vDeltaFailures, vRevision,
          vMaxSeqSeen,
          vDeltaMessages,
          vDeltaCommands,
          vDeltaDenied,
          vDeltaUndo,
          vUsedAnonymizer,
          vHeaderJSONUpdate, vHeaderJSONUpdate,
          vUpdatedSearchMeta,
          vSessionPK,
        ),
      )
      dAcks[vSessionId] = max(dAcks.get(vSessionId, 0), vAck, vMaxSeqSeen)

    if vNewSessionsCreated > 0 or vAcceptedEvents > 0:
      vCursor.execute(
        "UPDATE machines SET sessions_count = sessions_count + %s, events_count = events_count + %s "
        "WHERE activation_id = %s",
        (vNewSessionsCreated, vAcceptedEvents, vActivationId),
      )

    vConn.commit()
    return {
      "status": "ok",
      "accepted_events": vAcceptedEvents,
      "acks": dAcks,
      "server_time": vNow,
    }
  except Exception:
    vConn.rollback()
    raise
  finally:
    if vCursor is not None:
      try:
        vCursor.close()
      except Exception:
        pass
    vConn.close()
