#!/usr/bin/env -S PYTHONDONTWRITEBYTECODE=1 python3

"""PostgreSQL connection pool, native UTC dates, cryptography, and schema setup for OSPal Vault."""

import base64
import calendar
import datetime
import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import threading
import time
import unicodedata

import psycopg2
import psycopg2.extras
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


cVersion = "1.3.0"
cAppName = "OSPal Vault"
cLanguagesSupported = ("en-GB", "en-US", "es-AR", "es-ES")
cLanguageDefault = "en-US"

cRegexDateNative = r"^\d{4}-\d{2}-\d{2}@\d{2}-\d{2}-\d{2}\.\d{3}(?:[+-]\d{4})?$"
cPatternDateNative = re.compile(cRegexDateNative)

cLockInitDB = 842917305
cMaxConnectionsDB = 32
cTimeoutConnectionDBSeg = 8.0
cIdleCheckConnectionDBSeg = 30.0
cMaxAgeConnectionDBSeg = 1800.0

cIterationsHash = 600000
cMaxHashesConcurrent = 4
cTimeoutHashWaitSeg = 6.0
vSemaphoreHash = threading.Semaphore(cMaxHashesConcurrent)


class DatabaseBusy(RuntimeError):
  """Raised when no PostgreSQL connection becomes available within the configured timeout."""


class PasswordHashBusy(RuntimeError):
  """Raised when concurrent password hashing reaches its safety cap."""


def fFormatDateNative(pEpoch=None):
  """Formats an epoch timestamp (or current UTC time) into native storage format YYYY-MM-DD@HH-MM-SS.mmm."""
  try:
    vNow = float(time.time() if pEpoch is None else pEpoch)
    if vNow < 0:
      vNow = 0.0
    vWhole = int(vNow)
    vMillis = int(round((vNow - vWhole) * 1000.0))
    if vMillis >= 1000:
      vWhole += 1
      vMillis -= 1000
    vStruct = time.gmtime(vWhole)
    return time.strftime("%Y-%m-%d@%H-%M-%S", vStruct) + f".{vMillis:03d}"
  except Exception:
    vDt = datetime.datetime.now(datetime.timezone.utc)
    return vDt.strftime("%Y-%m-%d@%H-%M-%S.") + f"{int(vDt.microsecond / 1000):03d}"
  finally:
    pass


def fIsDateNativeValid(pValue):
  """Validates whether pValue matches the mandatory native date format."""
  try:
    if not isinstance(pValue, str):
      return False
    return bool(cPatternDateNative.fullmatch(pValue.strip()))
  except Exception:
    return False
  finally:
    pass


def fNormalizeDateNative(pValue, pFallbackNow=True):
  """Returns a valid native UTC date string from pValue, or current UTC when fallback is allowed."""
  try:
    vText = str(pValue or "").strip()
    if fIsDateNativeValid(vText):
      if len(vText) == 23:
        return vText
      vBase = vText[:23]
      vSign = 1 if vText[23] == "+" else -1
      vOffsetHours = int(vText[24:26])
      vOffsetMinutes = int(vText[26:28])
      vEpoch = fEpochFromDateNative(vBase)
      if vEpoch is not None:
        vAdjusted = vEpoch - vSign * (vOffsetHours * 3600 + vOffsetMinutes * 60)
        return fFormatDateNative(vAdjusted)
    if pFallbackNow:
      return fFormatDateNative()
    return ""
  except Exception:
    return fFormatDateNative() if pFallbackNow else ""
  finally:
    pass


def fFormatDateDisplay(pNativeOrEpoch):
  """Converts a stored native date (or epoch) to display format YYYY/MM/DD@HH:MM:SS.mmm."""
  try:
    if isinstance(pNativeOrEpoch, (int, float)):
      vNative = fFormatDateNative(pNativeOrEpoch)
    else:
      vNative = str(pNativeOrEpoch or "").strip()
    if not vNative:
      return ""
    if fIsDateNativeValid(vNative):
      vDatePart = vNative[:10].replace("-", "/")
      vTimePart = vNative[11:19].replace("-", ":")
      vMillisPart = vNative[19:23]
      vTail = vNative[23:]
      if len(vTail) == 5:
        vTail = vTail[:3] + ":" + vTail[3:]
      return vDatePart + "@" + vTimePart + vMillisPart + vTail
    return vNative
  except Exception:
    return str(pNativeOrEpoch or "")
  finally:
    pass


def fEpochFromDateNative(pValue):
  """Parses a native UTC date string into floating-point epoch seconds, or None if invalid."""
  try:
    vText = str(pValue or "").strip()
    if not fIsDateNativeValid(vText):
      return None
    vBase = vText[:19]
    vMillis = int(vText[20:23])
    vStruct = time.strptime(vBase, "%Y-%m-%d@%H-%M-%S")
    vEpoch = float(calendar.timegm(vStruct)) + (vMillis / 1000.0)
    if len(vText) == 28:
      vSign = 1 if vText[23] == "+" else -1
      vHours = int(vText[24:26])
      vMins = int(vText[26:28])
      vEpoch -= vSign * (vHours * 3600 + vMins * 60)
    return vEpoch
  except Exception:
    return None
  finally:
    pass


def fFoldSearchText(pText):
  """Normalizes text to accent-folded lowercase for case-insensitive and accent-insensitive search."""
  try:
    vDecomposed = unicodedata.normalize("NFKD", str(pText or "").lower())
    vFolded = "".join(vChar for vChar in vDecomposed if unicodedata.category(vChar) != "Mn")
    return " ".join(vFolded.split())
  except Exception:
    return str(pText or "").lower()
  finally:
    pass


# --------------------------------------------------------
# CRYPTOGRAPHY & PASSWORD HASHING
# --------------------------------------------------------

def fGetMasterKeyBytes():
  """Reads OSPALVAULT_MASTER_KEY (64 hex chars / 32 bytes) from environment."""
  vRaw = os.environ.get("OSPALVAULT_MASTER_KEY", "").strip()
  try:
    if re.fullmatch(r"[0-9a-fA-F]{64}", vRaw):
      return bytes.fromhex(vRaw)
    if vRaw:
      return hashlib.sha256(vRaw.encode("utf-8")).digest()
    return hashlib.sha256(b"ospalvault-dev-fallback-key").digest()
  except Exception:
    return hashlib.sha256(b"ospalvault-dev-fallback-key").digest()
  finally:
    pass


def fEncryptSecret(pPlaintext, pContext="default"):
  """Encrypts a secret string with AES-256-GCM under OSPALVAULT_MASTER_KEY as enc:v1:<b64>."""
  try:
    vPlain = str(pPlaintext or "").encode("utf-8")
    vKey = fGetMasterKeyBytes()
    vNonce = secrets.token_bytes(12)
    vCipher = AESGCM(vKey)
    vAAD = ("ospalvault:" + str(pContext)).encode("utf-8")
    vEncrypted = vCipher.encrypt(vNonce, vPlain, vAAD)
    vPacked = base64.urlsafe_b64encode(vNonce + vEncrypted).decode("ascii")
    return "enc:v1:" + vPacked
  except Exception as vError:
    raise RuntimeError("Failed to encrypt secret") from vError
  finally:
    pass


def fDecryptSecret(pValue, pContext="default"):
  """Decrypts an enc:v1:<b64> value encrypted by fEncryptSecret."""
  vText = str(pValue or "").strip()
  if not vText:
    return ""
  if not vText.startswith("enc:v1:"):
    return vText
  try:
    vRaw = base64.urlsafe_b64decode(vText[len("enc:v1:"):].encode("ascii"))
    if len(vRaw) < 28:
      return ""
    vNonce = vRaw[:12]
    vCiphertext = vRaw[12:]
    vCipher = AESGCM(fGetMasterKeyBytes())
    vAAD = ("ospalvault:" + str(pContext)).encode("utf-8")
    return vCipher.decrypt(vNonce, vCiphertext, vAAD).decode("utf-8")
  except Exception:
    return ""
  finally:
    pass


def fHashSHA256Hex(pText):
  """Returns the lowercase hexadecimal SHA-256 digest of a UTF-8 string."""
  try:
    return hashlib.sha256(str(pText or "").encode("utf-8")).hexdigest()
  except Exception:
    return ""
  finally:
    pass


def fHashPassword(pPassword, pSalt="", pIterations=cIterationsHash):
  """Computes PBKDF2-HMAC-SHA256 inside a bounded concurrency semaphore."""
  vAcquired = vSemaphoreHash.acquire(timeout=cTimeoutHashWaitSeg)
  if not vAcquired:
    raise PasswordHashBusy("Server is busy verifying credentials; retry shortly")
  try:
    vSaltHex = pSalt if pSalt else secrets.token_hex(16)
    vSaltBytes = bytes.fromhex(vSaltHex)
    vIterations = max(100000, int(pIterations or cIterationsHash))
    vDerived = hashlib.pbkdf2_hmac(
      "sha256",
      str(pPassword).encode("utf-8"),
      vSaltBytes,
      vIterations,
    )
    return vDerived.hex(), vSaltHex, vIterations
  except Exception:
    raise
  finally:
    vSemaphoreHash.release()


def fVerifyPassword(pPassword, pExpectedHash, pSalt, pIterations):
  """Constant-time verification of a user password against its PBKDF2 hash."""
  try:
    if not pPassword or not pExpectedHash or not pSalt:
      return False
    vComputed, _, _ = fHashPassword(pPassword, pSalt, pIterations)
    return hmac.compare_digest(vComputed, str(pExpectedHash))
  except PasswordHashBusy:
    raise
  except Exception:
    return False
  finally:
    pass


def fValidatePasswordPolicy(pPassword):
  """Enforces strong password rules: 8-128 chars, upper, lower, digit, and special character."""
  try:
    vPwd = str(pPassword or "")
    if len(vPwd) < 8 or len(vPwd) > 128:
      return False
    if not re.search(r"[a-z]", vPwd):
      return False
    if not re.search(r"[A-Z]", vPwd):
      return False
    if not re.search(r"[0-9]", vPwd):
      return False
    if not re.search(r"[^A-Za-z0-9]", vPwd):
      return False
    return True
  except Exception:
    return False
  finally:
    pass


# --------------------------------------------------------
# POSTGRESQL CONNECTION POOL
# --------------------------------------------------------

class PooledConnectionWrapper:
  """Wraps a psycopg2 connection so close() returns it cleanly to PoolConnectionsDB."""

  def __init__(self, pPool, pRawConn, pCreatedAt, pLastUsedAt):
    self.vPool = pPool
    self.vRawConn = pRawConn
    self.vCreatedAt = pCreatedAt
    self.vLastUsedAt = pLastUsedAt
    self.vClosed = False

  def cursor(self, *pArgs, **pKwargs):
    return self.vRawConn.cursor(*pArgs, **pKwargs)

  def commit(self):
    return self.vRawConn.commit()

  def rollback(self):
    return self.vRawConn.rollback()

  def close(self):
    try:
      if not self.vClosed:
        self.vClosed = True
        self.vPool.mRelease(self.vRawConn, self.vCreatedAt, time.monotonic())
    except Exception:
      pass
    finally:
      pass


class PoolConnectionsDB:
  """Bounded thread-safe PostgreSQL connection pool."""

  def __init__(self, pMaxConnections=cMaxConnectionsDB):
    self.vMaxConnections = pMaxConnections
    self.vQueue = queue.LifoQueue()
    self.vLock = threading.Lock()
    self.vTotalOpen = 0

  def mOpenNewRaw(self):
    vHost = os.environ.get("OSPALVAULT_DB_HOST", "127.0.0.1").strip() or "127.0.0.1"
    vPort = int(os.environ.get("OSPALVAULT_DB_PORT", "5432").strip() or "5432")
    vName = os.environ.get("OSPALVAULT_DB_NAME", "ospalvault").strip() or "ospalvault"
    vUser = os.environ.get("OSPALVAULT_DB_USER", "ospalvault").strip() or "ospalvault"
    vPassword = os.environ.get("OSPALVAULT_DB_PASSWORD", "")
    return psycopg2.connect(
      host=vHost,
      port=vPort,
      dbname=vName,
      user=vUser,
      password=vPassword,
      connect_timeout=5,
      application_name="ospalvault",
    )

  def mIsHealthy(self, pRawConn):
    vCursor = None
    try:
      if pRawConn is None or pRawConn.closed:
        return False
      vCursor = pRawConn.cursor()
      vCursor.execute("SELECT 1")
      vCursor.fetchone()
      pRawConn.rollback()
      return True
    except Exception:
      return False
    finally:
      if vCursor is not None:
        try:
          vCursor.close()
        except Exception:
          pass

  def mCloseRaw(self, pRawConn):
    try:
      if pRawConn is not None and not pRawConn.closed:
        pRawConn.close()
    except Exception:
      pass
    finally:
      with self.vLock:
        self.vTotalOpen = max(0, self.vTotalOpen - 1)

  def mAcquire(self):
    vDeadline = time.monotonic() + cTimeoutConnectionDBSeg
    while True:
      try:
        vRawConn, vCreatedAt, vLastUsedAt = self.vQueue.get_nowait()
        vNow = time.monotonic()
        if (vNow - vCreatedAt) > cMaxAgeConnectionDBSeg:
          self.mCloseRaw(vRawConn)
          continue
        if (vNow - vLastUsedAt) > cIdleCheckConnectionDBSeg:
          if not self.mIsHealthy(vRawConn):
            self.mCloseRaw(vRawConn)
            continue
        return PooledConnectionWrapper(self, vRawConn, vCreatedAt, vNow)
      except queue.Empty:
        pass

      vCanCreate = False
      with self.vLock:
        if self.vTotalOpen < self.vMaxConnections:
          self.vTotalOpen += 1
          vCanCreate = True

      if vCanCreate:
        try:
          vNewConn = self.mOpenNewRaw()
          vNow = time.monotonic()
          return PooledConnectionWrapper(self, vNewConn, vNow, vNow)
        except Exception:
          with self.vLock:
            self.vTotalOpen = max(0, self.vTotalOpen - 1)
          raise

      vRemaining = vDeadline - time.monotonic()
      if vRemaining <= 0:
        raise DatabaseBusy("Database connection pool exhausted")
      try:
        vRawConn, vCreatedAt, vLastUsedAt = self.vQueue.get(timeout=min(0.25, vRemaining))
        vNow = time.monotonic()
        if (vNow - vLastUsedAt) > cIdleCheckConnectionDBSeg and not self.mIsHealthy(vRawConn):
          self.mCloseRaw(vRawConn)
          continue
        return PooledConnectionWrapper(self, vRawConn, vCreatedAt, vNow)
      except queue.Empty:
        if time.monotonic() >= vDeadline:
          raise DatabaseBusy("Database connection pool exhausted")

  def mRelease(self, pRawConn, pCreatedAt, pLastUsedAt):
    try:
      if pRawConn is None or pRawConn.closed:
        with self.vLock:
          self.vTotalOpen = max(0, self.vTotalOpen - 1)
        return
      try:
        pRawConn.rollback()
      except Exception:
        self.mCloseRaw(pRawConn)
        return
      self.vQueue.put((pRawConn, pCreatedAt, pLastUsedAt))
    except Exception:
      self.mCloseRaw(pRawConn)
    finally:
      pass


vPoolDB = PoolConnectionsDB(cMaxConnectionsDB)


def fConnectDB():
  """Borrows one PostgreSQL connection from the global bounded pool."""
  return vPoolDB.mAcquire()


# --------------------------------------------------------
# SCHEMA INITIALIZATION
# --------------------------------------------------------

def fLoadInitialBootstrap():
  """Reads optional bootstrap JSON (0600) written by the installer before the first admin exists."""
  vPath = os.environ.get(
    "OSPALVAULT_INITIAL_CREDENTIALS",
    "/opt/ospalvault/config/initial-admin.json",
  ).strip()
  if not vPath or not os.path.isfile(vPath):
    return None
  try:
    vMode = os.stat(vPath).st_mode & 0o777
    if vMode != 0o600:
      raise RuntimeError(f"Initial credentials file {vPath} must have mode 0600")
    with open(vPath, "r", encoding="utf-8") as vFile:
      dData = json.load(vFile)
    if not isinstance(dData, dict):
      return None
    return dData
  except Exception:
    raise
  finally:
    pass


def fGenerateIngestTokenValue():
  """Generates a high-entropy ingestion token prefixed with ov_."""
  return "ov_" + secrets.token_urlsafe(36)


def fInitDB():
  """Initializes or converges the entire PostgreSQL schema inside a single advisory-locked transaction."""
  vConn = fConnectDB()
  vCursor = None
  try:
    vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    vCursor.execute("SELECT pg_advisory_xact_lock(%s)", (cLockInitDB,))

    vCursor.execute(
      "DO $$ BEGIN "
      "  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'date_native') THEN "
      "    CREATE DOMAIN date_native AS TEXT "
      "    CHECK (VALUE ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}@[0-9]{2}-[0-9]{2}-[0-9]{2}\\.[0-9]{3}([+-][0-9]{4})?$'); "
      "  END IF; "
      "END $$;"
    )

    vCursor.execute(
      "CREATE TABLE IF NOT EXISTS schema_version ("
      "  version     INTEGER     PRIMARY KEY,"
      "  applied_at  date_native NOT NULL"
      ")"
    )

    vCursor.execute(
      "CREATE TABLE IF NOT EXISTS users ("
      "  id                   SERIAL      PRIMARY KEY,"
      "  email                TEXT        NOT NULL UNIQUE,"
      "  name                 TEXT        NOT NULL DEFAULT '',"
      "  password_hash        TEXT        NOT NULL,"
      "  password_salt        TEXT        NOT NULL,"
      "  password_iterations  INTEGER     NOT NULL DEFAULT " + str(cIterationsHash) + ","
      "  is_admin             INTEGER     NOT NULL DEFAULT 0,"
      "  active               INTEGER     NOT NULL DEFAULT 1,"
      "  language             TEXT        NOT NULL DEFAULT 'en-US',"
      "  must_change_password INTEGER     NOT NULL DEFAULT 0,"
      "  created_at           date_native NOT NULL,"
      "  last_login           date_native"
      ")"
    )

    vCursor.execute(
      "CREATE TABLE IF NOT EXISTS web_sessions ("
      "  id             SERIAL      PRIMARY KEY,"
      "  user_id        INTEGER     NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
      "  token_hash     TEXT        NOT NULL UNIQUE,"
      "  csrf_token     TEXT        NOT NULL,"
      "  created_at     date_native NOT NULL,"
      "  expires_at     date_native NOT NULL,"
      "  last_activity  date_native NOT NULL,"
      "  source_ip      TEXT        NOT NULL DEFAULT '',"
      "  user_agent     TEXT        NOT NULL DEFAULT ''"
      ")"
    )
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_web_sessions_user ON web_sessions(user_id)")
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_web_sessions_expires ON web_sessions(expires_at)")

    vCursor.execute(
      "CREATE TABLE IF NOT EXISTS login_events ("
      "  id          BIGSERIAL   PRIMARY KEY,"
      "  user_id     INTEGER     REFERENCES users(id) ON DELETE SET NULL,"
      "  email       TEXT        NOT NULL DEFAULT '',"
      "  success     INTEGER     NOT NULL DEFAULT 0,"
      "  reason      TEXT        NOT NULL DEFAULT '',"
      "  source_ip   TEXT        NOT NULL DEFAULT '',"
      "  user_agent  TEXT        NOT NULL DEFAULT '',"
      "  created_at  date_native NOT NULL"
      ")"
    )
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_login_events_date ON login_events(created_at DESC)")
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_login_events_user ON login_events(user_id, created_at DESC)")

    vCursor.execute(
      "CREATE TABLE IF NOT EXISTS password_resets ("
      "  id          SERIAL      PRIMARY KEY,"
      "  user_id     INTEGER     NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
      "  token_hash  TEXT        NOT NULL UNIQUE,"
      "  source_ip   TEXT        NOT NULL DEFAULT '',"
      "  used        INTEGER     NOT NULL DEFAULT 0,"
      "  created_at  date_native NOT NULL,"
      "  expires_at  date_native NOT NULL,"
      "  used_at     date_native"
      ")"
    )

    vCursor.execute(
      "CREATE TABLE IF NOT EXISTS settings ("
      "  key         TEXT        PRIMARY KEY,"
      "  value       TEXT        NOT NULL,"
      "  updated_at  date_native NOT NULL"
      ")"
    )

    vCursor.execute(
      "CREATE TABLE IF NOT EXISTS ingest_tokens ("
      "  id              SERIAL      PRIMARY KEY,"
      "  label           TEXT        NOT NULL DEFAULT 'Primary Corp Token',"
      "  token_hash      TEXT        NOT NULL UNIQUE,"
      "  token_enc       TEXT        NOT NULL,"
      "  token_hint      TEXT        NOT NULL,"
      "  active          INTEGER     NOT NULL DEFAULT 1,"
      "  created_at      date_native NOT NULL,"
      "  last_used_at    date_native,"
      "  last_source_ip  TEXT        NOT NULL DEFAULT '',"
      "  revoked_at      date_native"
      ")"
    )
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_ingest_tokens_active ON ingest_tokens(active)")

    vCursor.execute(
      "CREATE TABLE IF NOT EXISTS ingest_rejections ("
      "  id          BIGSERIAL   PRIMARY KEY,"
      "  source_ip   TEXT        NOT NULL DEFAULT '',"
      "  reason      TEXT        NOT NULL DEFAULT '',"
      "  user_agent  TEXT        NOT NULL DEFAULT '',"
      "  created_at  date_native NOT NULL"
      ")"
    )
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_ingest_rejections_date ON ingest_rejections(created_at DESC)")

    vCursor.execute(
      "CREATE TABLE IF NOT EXISTS machines ("
      "  activation_id   TEXT        PRIMARY KEY,"
      "  machine_id      TEXT        NOT NULL DEFAULT '',"
      "  hostname        TEXT        NOT NULL DEFAULT '',"
      "  os              TEXT        NOT NULL DEFAULT '',"
      "  os_version      TEXT        NOT NULL DEFAULT '',"
      "  arch            TEXT        NOT NULL DEFAULT '',"
      "  ospal_version   TEXT        NOT NULL DEFAULT '',"
      "  last_os_user    TEXT        NOT NULL DEFAULT '',"
      "  os_users_json   TEXT        NOT NULL DEFAULT '[]',"
      "  last_source_ip  TEXT        NOT NULL DEFAULT '',"
      "  first_seen      date_native NOT NULL,"
      "  last_seen       date_native NOT NULL,"
      "  sessions_count  BIGINT      NOT NULL DEFAULT 0,"
      "  events_count    BIGINT      NOT NULL DEFAULT 0"
      ")"
    )
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_machines_last_seen ON machines(last_seen DESC)")
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_machines_hostname ON machines(LOWER(hostname))")

    vCursor.execute(
      "CREATE TABLE IF NOT EXISTS ospal_sessions ("
      "  id               BIGSERIAL   PRIMARY KEY,"
      "  session_uid      TEXT        NOT NULL UNIQUE,"
      "  activation_id    TEXT        NOT NULL REFERENCES machines(activation_id) ON DELETE RESTRICT,"
      "  session_id       TEXT        NOT NULL,"
      "  runtime_id       TEXT        NOT NULL DEFAULT '',"
      "  machine_id       TEXT        NOT NULL DEFAULT '',"
      "  hostname         TEXT        NOT NULL DEFAULT '',"
      "  os_user          TEXT        NOT NULL DEFAULT '',"
      "  os               TEXT        NOT NULL DEFAULT '',"
      "  os_version       TEXT        NOT NULL DEFAULT '',"
      "  ospal_version    TEXT        NOT NULL DEFAULT '',"
      "  mode             TEXT        NOT NULL DEFAULT 'basic',"
      "  provider         TEXT        NOT NULL DEFAULT '',"
      "  model            TEXT        NOT NULL DEFAULT '',"
      "  title            TEXT        NOT NULL DEFAULT '',"
      "  cwd              TEXT        NOT NULL DEFAULT '',"
      "  source_ip        TEXT        NOT NULL DEFAULT '',"
      "  started_at       date_native NOT NULL,"
      "  first_event_at   date_native NOT NULL,"
      "  last_event_at    date_native NOT NULL,"
      "  last_seq         BIGINT      NOT NULL DEFAULT 0,"
      "  messages_count   INTEGER     NOT NULL DEFAULT 0,"
      "  commands_count   INTEGER     NOT NULL DEFAULT 0,"
      "  denied_count     INTEGER     NOT NULL DEFAULT 0,"
      "  undo_count       INTEGER     NOT NULL DEFAULT 0,"
      "  anonymizer_used  INTEGER     NOT NULL DEFAULT 0,"
      "  header_json      TEXT        NOT NULL DEFAULT '{}',"
      "  search_meta      TEXT        NOT NULL DEFAULT '',"
      "  UNIQUE (activation_id, session_id)"
      ")"
    )
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_ospal_sessions_last_event ON ospal_sessions(last_event_at DESC)")
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_ospal_sessions_started ON ospal_sessions(started_at DESC)")
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_ospal_sessions_mode ON ospal_sessions(mode)")
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_ospal_sessions_machine ON ospal_sessions(activation_id, last_event_at DESC)")
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_ospal_sessions_os_user ON ospal_sessions(LOWER(os_user))")

    vCursor.execute(
      "CREATE TABLE IF NOT EXISTS ospal_session_events ("
      "  id              BIGSERIAL   PRIMARY KEY,"
      "  session_pk      BIGINT      NOT NULL REFERENCES ospal_sessions(id) ON DELETE RESTRICT,"
      "  seq             BIGINT      NOT NULL,"
      "  event_ts        date_native NOT NULL,"
      "  received_at     date_native NOT NULL,"
      "  event_type      TEXT        NOT NULL,"
      "  role            TEXT        NOT NULL DEFAULT '',"
      "  kind            TEXT        NOT NULL DEFAULT '',"
      "  tool_name       TEXT        NOT NULL DEFAULT '',"
      "  undone_by_seq   BIGINT,"
      "  undone_at       date_native,"
      "  payload_json    TEXT        NOT NULL,"
      "  search_text     TEXT        NOT NULL DEFAULT '',"
      "  UNIQUE (session_pk, seq)"
      ")"
    )
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_session_events_pk_seq ON ospal_session_events(session_pk, seq ASC)")
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_session_events_type ON ospal_session_events(event_type)")
    # Keep the original last_event_at for the existing retention policy.
    vCursor.execute(
      "ALTER TABLE ospal_sessions "
      "ADD COLUMN IF NOT EXISTS last_activity_at date_native, "
      "ADD COLUMN IF NOT EXISTS last_received_at date_native, "
      "ADD COLUMN IF NOT EXISTS failed_count INTEGER NOT NULL DEFAULT 0, "
      "ADD COLUMN IF NOT EXISTS viewer_revision BIGINT NOT NULL DEFAULT 0, "
      "ADD COLUMN IF NOT EXISTS viewer_version INTEGER NOT NULL DEFAULT 0"
    )
    vCursor.execute(
      "ALTER TABLE ospal_session_events "
      "ADD COLUMN IF NOT EXISTS display_kind TEXT NOT NULL DEFAULT '', "
      "ADD COLUMN IF NOT EXISTS outcome TEXT NOT NULL DEFAULT ''"
    )
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_session_activity ON ospal_sessions(last_activity_at DESC NULLS LAST, id DESC)")
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_session_backfill ON ospal_sessions(id) WHERE viewer_version < 2")

    # Idempotent delivery after an administrator removes a session. No payloads or search text.
    vCursor.execute(
      "CREATE TABLE IF NOT EXISTS deleted_session_ranges ("
      "  session_hash TEXT NOT NULL,"
      "  first_seq BIGINT NOT NULL,"
      "  last_seq BIGINT NOT NULL CHECK (last_seq >= first_seq),"
      "  PRIMARY KEY (session_hash, first_seq)"
      ")"
    )

    vCursor.execute(
      "CREATE TABLE IF NOT EXISTS admin_audit ("
      "  id          BIGSERIAL   PRIMARY KEY,"
      "  user_id     INTEGER     REFERENCES users(id) ON DELETE SET NULL,"
      "  email       TEXT        NOT NULL DEFAULT '',"
      "  action      TEXT        NOT NULL,"
      "  detail      TEXT        NOT NULL DEFAULT '',"
      "  source_ip   TEXT        NOT NULL DEFAULT '',"
      "  created_at  date_native NOT NULL"
      ")"
    )
    vCursor.execute("CREATE INDEX IF NOT EXISTS idx_admin_audit_date ON admin_audit(created_at DESC)")

    vNow = fFormatDateNative()
    dDefaultsSettings = {
      "session_minutes": "480",
      "allow_registration": "0",
      "retention_days": "0",
      "disk_warning_percent": "85",
      "smtp_enabled": "0",
      "smtp_host": "",
      "smtp_port": "587",
      "smtp_tls": "starttls",
      "smtp_user": "",
      "smtp_password_enc": "",
      "smtp_from": "",
    }
    for vKeySetting, vValSetting in dDefaultsSettings.items():
      vCursor.execute(
        "INSERT INTO settings (key, value, updated_at) VALUES (%s, %s, %s) ON CONFLICT (key) DO NOTHING",
        (vKeySetting, vValSetting, vNow),
      )

    vCursor.execute("SELECT COUNT(*) AS cnt FROM users WHERE is_admin = 1")
    vRowAdminCount = vCursor.fetchone()
    vAdminCount = int((vRowAdminCount or {}).get("cnt") or 0)

    dBootstrap = fLoadInitialBootstrap() if vAdminCount == 0 else None
    if vAdminCount == 0 and dBootstrap:
      vAdminEmail = str(dBootstrap.get("email") or "").strip().lower()
      vAdminPassword = str(dBootstrap.get("password") or "")
      vAdminName = str(dBootstrap.get("name") or "Administrator").strip() or "Administrator"
      if vAdminEmail and vAdminPassword:
        vHash, vSalt, vIters = fHashPassword(vAdminPassword)
        vCursor.execute(
          "INSERT INTO users (email, name, password_hash, password_salt, password_iterations, "
          "is_admin, active, language, must_change_password, created_at) "
          "VALUES (%s, %s, %s, %s, %s, 1, 1, 'en-US', 0, %s)",
          (vAdminEmail, vAdminName, vHash, vSalt, vIters, vNow),
        )

    vCursor.execute("SELECT COUNT(*) AS cnt FROM ingest_tokens WHERE active = 1")
    vRowTokenCount = vCursor.fetchone()
    vTokenCount = int((vRowTokenCount or {}).get("cnt") or 0)
    if vTokenCount == 0:
      vRawToken = ""
      if dBootstrap and dBootstrap.get("ingest_token"):
        vCandidate = str(dBootstrap.get("ingest_token")).strip()
        if len(vCandidate) >= 24:
          vRawToken = vCandidate
      if not vRawToken:
        vRawToken = fGenerateIngestTokenValue()
      vTokenHash = fHashSHA256Hex(vRawToken)
      vTokenEnc = fEncryptSecret(vRawToken, "ingest_token")
      vTokenHint = vRawToken[:7] + "..." + vRawToken[-6:]
      vCursor.execute(
        "INSERT INTO ingest_tokens (label, token_hash, token_enc, token_hint, active, created_at) "
        "VALUES (%s, %s, %s, %s, 1, %s)",
        ("Primary Corp Token", vTokenHash, vTokenEnc, vTokenHint, vNow),
      )

    vCursor.execute(
      "INSERT INTO schema_version (version, applied_at) VALUES (1, %s) ON CONFLICT (version) DO NOTHING",
      (vNow,),
    )
    vCursor.execute(
      "INSERT INTO schema_version (version, applied_at) VALUES (2, %s) ON CONFLICT (version) DO NOTHING",
      (vNow,),
    )
    vCursor.execute(
      "INSERT INTO schema_version (version, applied_at) VALUES (3, %s) ON CONFLICT (version) DO NOTHING",
      (vNow,),
    )
    vConn.commit()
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


def fGetSettingsDict(pConn=None):
  """Returns all settings from the settings table as a dictionary."""
  vOwnConn = pConn is None
  vConn = pConn if pConn is not None else fConnectDB()
  vCursor = None
  try:
    vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    vCursor.execute("SELECT key, value FROM settings")
    ldRows = vCursor.fetchall()
    dOut = {}
    for dRow in ldRows:
      dOut[str(dRow["key"])] = str(dRow["value"])
    return dOut
  except Exception:
    raise
  finally:
    if vCursor is not None:
      try:
        vCursor.close()
      except Exception:
        pass
    if vOwnConn:
      vConn.close()
