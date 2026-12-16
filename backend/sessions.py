#!/usr/bin/env -S PYTHONDONTWRITEBYTECODE=1 python3

"""Shared session filters and administrator-only removal of complete Vault sessions."""

import datetime
import hashlib
import hmac
import json
import re
import secrets
import time

import psycopg2.errors
import psycopg2.extras

from backend.db import fConnectDB, fFoldSearchText, fFormatDateDisplay, fFormatDateNative


cPreviewKey = secrets.token_bytes(32)
cPreviewSeconds = 300
cFilterKeys = frozenset(("q", "mode", "activation_id", "os_user", "flags", "date_from", "date_to",
                         "source_ip", "recent", "tool", "kind", "status"))


class SessionSelectionChanged(Exception):
  """The administrator must review the current set of sessions again."""


def fSearchTerms(pQuery):
  return list(dict.fromkeys(fFoldSearchText(pQuery).replace("\x00", " ").split()))[:8]


def fSessionConditions(pdQuery):
  """Use exactly the same predicates for browsing and a filtered deletion."""
  vSearchRaw = str(pdQuery.get("q", [""])[0] or "").strip()
  vMode = str(pdQuery.get("mode", [""])[0] or "").strip().lower()
  vActivationId = str(pdQuery.get("activation_id", [""])[0] or "").strip()
  vOSUser = str(pdQuery.get("os_user", [""])[0] or "").strip().lower()
  vFlag = str(pdQuery.get("flags", [""])[0] or "").strip().lower()
  vDateFrom = str(pdQuery.get("date_from", [""])[0] or "").strip()
  vDateTo = str(pdQuery.get("date_to", [""])[0] or "").strip()

  lConditions = []
  lParams = []

  if vMode in ("basic", "sysadmin", "developer", "hacker"):
    lConditions.append("s.mode = %s")
    lParams.append(vMode)
  if vActivationId:
    lConditions.append("s.activation_id = %s")
    lParams.append(vActivationId)
  if vOSUser:
    lConditions.append("LOWER(s.os_user) = %s")
    lParams.append(vOSUser)
  if vFlag == "undo":
    lConditions.append("s.undo_count > 0")
  elif vFlag == "denied":
    lConditions.append("s.denied_count > 0")
  elif vFlag == "anonymizer":
    lConditions.append("s.anonymizer_used > 0")

  if re.fullmatch(r"\d{4}-\d{2}-\d{2}", vDateFrom):
    lConditions.append("s.started_at >= %s")
    lParams.append(vDateFrom + "@00-00-00.000")
  if re.fullmatch(r"\d{4}-\d{2}-\d{2}", vDateTo):
    lConditions.append("s.started_at <= %s")
    lParams.append(vDateTo + "@23-59-59.999")

  vSource = str(pdQuery.get("source_ip", [""])[0] or "").strip()
  if vSource:
    lConditions.append("s.source_ip = %s")
    lParams.append(vSource)
  if pdQuery.get("recent", [""])[0] == "1":
    lConditions.append("s.last_activity_at BETWEEN %s AND %s")
    lParams.extend([fFormatDateNative(time.time() - 900), fFormatDateNative()])
  lEventConditions = []
  for vKey, vColumn in (("tool", "tool_name"), ("kind", "display_kind"), ("status", "outcome")):
    vValue = str(pdQuery.get(vKey, [""])[0] or "").strip()
    if vKey == "status" and vValue == "undone":
      lEventConditions.append("e.undone_by_seq IS NOT NULL")
    elif vKey == "tool" and vValue:
      lEventConditions.append("strpos(LOWER(e.tool_name), %s) > 0")
      lParams.append(vValue.lower())
    elif vValue:
      lEventConditions.append("e." + vColumn + " = %s")
      lParams.append(vValue)
  if lEventConditions:
    lConditions.append("EXISTS (SELECT 1 FROM ospal_session_events e WHERE e.session_pk = s.id AND " + " AND ".join(lEventConditions) + ")")

  lTerms = fSearchTerms(vSearchRaw)
  for vTerm in lTerms:
    vLike = "%" + vTerm.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    lConditions.append(
      "(s.search_meta LIKE %s ESCAPE '\\' OR EXISTS ("
      "  SELECT 1 FROM ospal_session_events AS e "
      "  WHERE e.session_pk = s.id AND e.search_text LIKE %s ESCAPE '\\'"
      "))"
    )
    lParams.extend([vLike, vLike])

  return ("WHERE " + " AND ".join(lConditions)) if lConditions else "", lParams


def fDeletionConditions(pdBody):
  """Fail closed for an empty selection, an unrecognized filter or implicit whole-vault scope."""
  vScope = pdBody.get("scope")
  if vScope == "selected" and set(pdBody) == {"scope", "session_uids"}:
    lUIDs = pdBody["session_uids"]
    if (not isinstance(lUIDs, list) or not lUIDs
        or any(not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9_@.:-]{1,128}__[A-Za-z0-9_@.:-]{1,128}", v) for v in lUIDs)
        or len(lUIDs) != len(set(lUIDs))):
      raise ValueError("Invalid session selection")
    return "WHERE s.session_uid = ANY(%s)", [lUIDs]
  if vScope == "all" and set(pdBody) == {"scope"}:
    return "", []
  if vScope != "filtered" or set(pdBody) != {"scope", "filters"}:
    raise ValueError("Invalid deletion scope")
  dFilters = pdBody["filters"]
  if not isinstance(dFilters, dict) or not dFilters or dFilters.keys() - cFilterKeys:
    raise ValueError("Provide at least one valid filter")
  if any(not isinstance(v, str) or not v.strip() or "\x00" in v for v in dFilters.values()):
    raise ValueError("Invalid filter value")
  for vKey, aOptions in (
    ("mode", ("basic", "developer", "sysadmin", "hacker")),
    ("flags", ("undo", "denied", "anonymizer")),
    ("recent", ("1",)),
    ("kind", ("user", "assistant", "reasoning", "tool", "tool_denied", "user_shell", "finding", "final_report",
              "compaction", "mode_transition", "system", "session_start", "session_context", "session_rename", "audit_event", "raw")),
    ("status", ("completed", "failed", "not_executed", "denied", "canceled", "unknown", "truncated", "undone", "pending")),
  ):
    if vKey in dFilters and dFilters[vKey] not in aOptions:
      raise ValueError("Invalid filter option")
  for vKey in ("date_from", "date_to"):
    if vKey in dFilters and datetime.date.fromisoformat(dFilters[vKey]).isoformat() != dFilters[vKey]:
      raise ValueError("Invalid date")
  if dFilters.get("date_from", "") > dFilters.get("date_to", "9999-12-31"):
    raise ValueError("Invalid date interval")
  if "q" in dFilters and not fSearchTerms(dFilters["q"]):
    raise ValueError("Invalid search terms")
  vWhere, lParams = fSessionConditions({vK: [vV] for vK, vV in dFilters.items()})
  if not vWhere:
    raise ValueError("Empty filter")
  return vWhere, lParams


def fRemoveSessionRows(pCur, plIds, pCutoff=None):
  """Serialize with ingestion in machine/session order, then remove events before their parents."""
  if not plIds:
    return 0, 0
  pCur.execute(
    "SELECT activation_id FROM machines WHERE activation_id IN "
    "(SELECT activation_id FROM ospal_sessions WHERE id = ANY(%s)) ORDER BY activation_id FOR UPDATE",
    (plIds,),
  )
  lMachines = [dRow["activation_id"] for dRow in pCur.fetchall()]
  pCur.execute(
    "SELECT id FROM ospal_sessions WHERE id = ANY(%s) " +
    ("AND last_event_at < %s " if pCutoff else "") + "ORDER BY id FOR UPDATE",
    (plIds, pCutoff) if pCutoff else (plIds,),
  )
  lLocked = [dRow["id"] for dRow in pCur.fetchall()]
  if not pCutoff and len(lLocked) != len(plIds):
    raise SessionSelectionChanged()
  if not lLocked:
    return 0, 0
  if not pCutoff:
    # Remember only actual runs of deleted sequence numbers. Gaps and later events remain ingestible.
    pCur.execute(
      "INSERT INTO deleted_session_ranges (session_hash, first_seq, last_seq) "
      "SELECT encode(sha256(convert_to(s.session_uid, 'UTF8')), 'hex'), MIN(r.seq), MAX(r.seq) "
      "FROM (SELECT session_pk, seq, seq - ROW_NUMBER() OVER (PARTITION BY session_pk ORDER BY seq) AS island "
      "      FROM ospal_session_events WHERE session_pk = ANY(%s)) r "
      "JOIN ospal_sessions s ON s.id = r.session_pk GROUP BY s.id, r.island",
      (lLocked,),
    )
  pCur.execute("DELETE FROM ospal_session_events WHERE session_pk = ANY(%s)", (lLocked,))
  vEvents = pCur.rowcount
  pCur.execute("DELETE FROM ospal_sessions WHERE id = ANY(%s)", (lLocked,))
  vSessions = pCur.rowcount
  pCur.execute(
    "UPDATE machines m SET "
    "sessions_count = (SELECT COUNT(*) FROM ospal_sessions s WHERE s.activation_id = m.activation_id), "
    "events_count = (SELECT COUNT(*) FROM ospal_sessions s JOIN ospal_session_events e ON e.session_pk = s.id "
    "                WHERE s.activation_id = m.activation_id) WHERE m.activation_id = ANY(%s)",
    (lMachines,),
  )
  return vSessions, vEvents


def fSessionDeletion(pdSession, pdBody, pSourceIP, pCommit):
  """Preview or atomically delete a reviewed snapshot, never reusing an expired or changed target."""
  if not pdSession["user"]["is_admin"]:
    raise PermissionError("Administrator required")
  dScope = dict(pdBody)
  vIssued = int(time.time())
  if pCommit:
    vToken = dScope.pop("confirmation", None)
    vCount = dScope.pop("count", None)
    if not isinstance(vToken, str) or not re.fullmatch(r"[0-9]{1,12}\.[0-9a-f]{64}", vToken) or type(vCount) is not int or vCount < 1:
      raise ValueError("A preview and confirmed count are required")
    vIssued = int(vToken.split(".")[0])
    if not 0 <= time.time() - vIssued <= cPreviewSeconds:
      raise SessionSelectionChanged()
  vWhere, lParams = fDeletionConditions(dScope)
  dUser = pdSession["user"]
  vConn = fConnectDB()
  try:
    with vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as vCur:
      vCur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
      if pCommit:
        vCur.execute("SELECT id FROM users WHERE id = %s AND active = 1 AND is_admin = 1 FOR SHARE", (dUser["id"],))
        if not vCur.fetchone():
          raise PermissionError("Administrator required")
      vCur.execute(
        "SELECT s.id, s.activation_id, s.viewer_revision, s.viewer_version, s.last_seq, s.last_activity_at "
        "FROM ospal_sessions s " + vWhere + " ORDER BY s.id", tuple(lParams),
      )
      ldRows = vCur.fetchall()
      lIds = [d["id"] for d in ldRows]
      if not lIds or (dScope["scope"] == "selected" and len(lIds) != len(dScope["session_uids"])):
        raise SessionSelectionChanged()
      vCur.execute("SELECT COUNT(*) AS events FROM ospal_session_events WHERE session_pk = ANY(%s)", (lIds,))
      vEvents = int(vCur.fetchone()["events"])
      vNow = time.time()
      vRecent = fFormatDateNative(vNow - 900)
      vCurrent = fFormatDateNative(vNow)
      dTotals = {
        "scope": dScope["scope"], "count": len(lIds), "events": vEvents,
        "machines": len({d["activation_id"] for d in ldRows}),
        "recent": sum(1 for d in ldRows if vRecent <= (d["last_activity_at"] or "") <= vCurrent),
      }
      # Bind the signature to this signed-in administrator and to immutable row identities and revisions.
      vMac = hmac.new(cPreviewKey, digestmod=hashlib.sha256)
      vMac.update(json.dumps([pdSession["session_id"], dUser["id"], vIssued, dScope, vEvents], sort_keys=True).encode())
      for dRow in ldRows:
        vMac.update(json.dumps([dRow["id"], dRow["viewer_revision"], dRow["viewer_version"], dRow["last_seq"]]).encode())
      vConfirmation = str(vIssued) + "." + vMac.hexdigest()
      if not pCommit:
        vCur.execute(
          "SELECT session_uid, title, hostname, os_user, last_activity_at FROM ospal_sessions "
          "WHERE id = ANY(%s) ORDER BY last_activity_at DESC NULLS LAST, id DESC LIMIT 10", (lIds,),
        )
        ldSample = [dict(dRow) for dRow in vCur.fetchall()]
        for dSample in ldSample:
          dSample["last_activity_at"] = fFormatDateDisplay(dSample["last_activity_at"])
        return {**dTotals, "confirmation": vConfirmation, "sample": ldSample}
      if vCount != len(lIds) or not hmac.compare_digest(vToken, vConfirmation) or time.time() - vIssued > cPreviewSeconds:
        raise SessionSelectionChanged()
      vDeleted, vRemoved = fRemoveSessionRows(vCur, lIds)
      if (vDeleted, vRemoved) != (len(lIds), vEvents):
        raise SessionSelectionChanged()
      vCur.execute(
        "INSERT INTO admin_audit (user_id, email, action, detail, source_ip, created_at) "
        "VALUES (%s, %s, 'delete_sessions', %s, %s, %s)",
        (dUser["id"], dUser["email"], json.dumps(dTotals), pSourceIP, fFormatDateNative()),
      )
    vConn.commit()
    return dTotals
  except (psycopg2.errors.SerializationFailure, psycopg2.errors.DeadlockDetected) as vError:
    vConn.rollback()
    raise SessionSelectionChanged() from vError
  except Exception:
    vConn.rollback()
    raise
  finally:
    vConn.close()
