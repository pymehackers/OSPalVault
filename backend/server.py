#!/usr/bin/env -S PYTHONDONTWRITEBYTECODE=1 python3

"""Main HTTP (11080) and HTTPS (11443) server for OSPal Vault."""

import email.message
import hashlib
import hmac
import http.client
import http.cookies
import http.server
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import smtplib
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

import psycopg2.extras

vDirBackend = os.path.dirname(os.path.abspath(__file__))
vDirProjectRoot = os.path.dirname(vDirBackend)
if vDirProjectRoot not in sys.path:
  sys.path.insert(0, vDirProjectRoot)

from backend.db import (
  DatabaseBusy,
  PasswordHashBusy,
  cAppName,
  cLanguageDefault,
  cLanguagesSupported,
  cVersion,
  fConnectDB,
  fDecryptSecret,
  fEncryptSecret,
  fEpochFromDateNative,
  fFormatDateDisplay,
  fFormatDateNative,
  fGenerateIngestTokenValue,
  fGetSettingsDict,
  fHashPassword,
  fHashSHA256Hex,
  fInitDB,
  fValidatePasswordPolicy,
  fVerifyPassword,
)
from backend.ingest import (
  cSchemeE2EVault,
  fAuthenticateIngestToken,
  fCleanFieldText,
  fIngestBatch,
  fProcessEncryptedIngestBatch,
  fRecordIngestRejection,
  fReindexNextSession,
)
from backend.openapi import fBuildOpenAPISpec, fRenderSwaggerHTML
from backend.sessions import (
  SessionSelectionChanged,
  fRemoveSessionRows,
  fSearchTerms,
  fSessionConditions,
  fSessionDeletion,
)
from backend.viewer import (
  fBuildSessionView,
  fCompactTimeline,
  fExportSessionJSONL,
  fExportSessionMarkdown,
)


cPortHTTPDefault = 11080
cPortHTTPSDefault = 11443
cBindHostDefault = "127.0.0.1"

cCookieSessionName = "ospalvault_session"
cMaxSessionLifetimeSeg = 86400 * 7
cMaxBytesHeaders = 32768
cMaxBytesJSONStandard = 262144
cMaxBytesJSONIngest = 8388608
cMaxBytesACME = 512
cTimeoutSocketSeg = 20.0
cDeadlineHeadersSeg = 10.0

cMaxConnectionsHTTPS = 64
cMaxConnectionsHTTP = 32
cMaxConnectionsPerOrigin = 16

cProxyV2Signature = b"\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a"

sTabsAdmin = frozenset(("overview", "computers", "sessions", "ingestion", "users", "settings", "account"))
sTabsUser = frozenset(("overview", "computers", "sessions", "account"))
cPatternEmail = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# --------------------------------------------------------
# LOGGING & RUNTIME CONFIGURATION
# --------------------------------------------------------

def fLogInfo(pMessage):
  """Writes a timestamped UTC informational line to stdout."""
  try:
    sys.stdout.write("[" + fFormatDateNative() + "] INFO  " + str(pMessage) + "\n")
    sys.stdout.flush()
  except Exception:
    pass
  finally:
    pass


def fLogError(pMessage):
  """Writes a timestamped UTC error line to stderr."""
  try:
    sys.stderr.write("[" + fFormatDateNative() + "] ERROR " + str(pMessage) + "\n")
    sys.stderr.flush()
  except Exception:
    pass
  finally:
    pass


def fGetPathFrontend():
  """Resolves the frontend static assets folder."""
  vEnvPath = os.environ.get("OSPALVAULT_FRONTEND_DIR", "").strip()
  if vEnvPath and os.path.isdir(vEnvPath):
    return os.path.abspath(vEnvPath)
  return os.path.abspath(os.path.join(vDirProjectRoot, "frontend"))


def fGetPathACME():
  """Resolves the ACME HTTP-01 webroot directory."""
  return os.path.abspath(
    os.environ.get("OSPALVAULT_ACME_DIR", "/opt/ospalvault/acme").strip()
    or "/opt/ospalvault/acme"
  )


def fGetPathsCertificate():
  """Resolves the active TLS fullchain and private key paths."""
  vDirCerts = os.environ.get("OSPALVAULT_CERTS_DIR", "/opt/ospalvault/certificates").strip()
  vCertFile = os.environ.get("OSPALVAULT_TLS_CERT", "").strip() or os.path.join(vDirCerts, "fullchain.pem")
  vKeyFile = os.environ.get("OSPALVAULT_TLS_KEY", "").strip() or os.path.join(vDirCerts, "privkey.pem")
  return vCertFile, vKeyFile


def fParseTrustedProxies():
  """Parses OSPALVAULT_TRUSTED_PROXIES into a list of ip_network objects."""
  vRaw = os.environ.get("OSPALVAULT_TRUSTED_PROXIES", "127.0.0.1,::1").strip()
  lNetworks = []
  try:
    for vToken in vRaw.split(","):
      vItem = vToken.strip()
      if not vItem:
        continue
      try:
        if "/" in vItem:
          lNetworks.append(ipaddress.ip_network(vItem, strict=False))
        else:
          vAddr = ipaddress.ip_address(vItem)
          vPrefix = 32 if vAddr.version == 4 else 128
          lNetworks.append(ipaddress.ip_network(f"{vAddr}/{vPrefix}", strict=False))
      except ValueError:
        continue
    return lNetworks
  except Exception:
    return [ipaddress.ip_network("127.0.0.1/32"), ipaddress.ip_network("::1/128")]
  finally:
    pass


lTrustedProxyNetworks = fParseTrustedProxies()


def fIsIPTrustedProxy(pIPText):
  """Returns True when pIPText belongs to a configured trusted proxy."""
  try:
    vAddr = ipaddress.ip_address(str(pIPText or "").strip())
    if vAddr.version == 6 and vAddr.ipv4_mapped is not None:
      vAddr = vAddr.ipv4_mapped
    for vNet in lTrustedProxyNetworks:
      if vAddr in vNet:
        return True
    return False
  except Exception:
    return False
  finally:
    pass


def fNetworkRateLimitKey(pIPText):
  """Collapses an IP address to its rate-limit network (IPv4 /32 or IPv6 /64)."""
  try:
    vAddr = ipaddress.ip_address(str(pIPText or "").strip())
    if vAddr.version == 6 and vAddr.ipv4_mapped is not None:
      vAddr = vAddr.ipv4_mapped
    if vAddr.version == 4:
      return str(vAddr)
    vNet = ipaddress.IPv6Network((vAddr, 64), strict=False)
    return str(vNet)
  except Exception:
    return str(pIPText or "unknown")
  finally:
    pass


def fNetworkGuardOrigin(pIPText):
  """Collapses an IP address to its connection-guard origin (IPv4 /32 or IPv6 /48)."""
  try:
    vAddr = ipaddress.ip_address(str(pIPText or "").strip())
    if vAddr.version == 6 and vAddr.ipv4_mapped is not None:
      vAddr = vAddr.ipv4_mapped
    if vAddr.version == 4:
      return str(vAddr)
    vNet = ipaddress.IPv6Network((vAddr, 48), strict=False)
    return str(vNet)
  except Exception:
    return str(pIPText or "unknown")
  finally:
    pass


# --------------------------------------------------------
# IN-MEMORY RATE LIMITER
# --------------------------------------------------------

vLockRateLimit = threading.Lock()
dBucketsRateLimit = {}


def fRateLimitConsume(pKey, pMaxHits, pWindowSeg):
  """Returns True when pKey has exceeded pMaxHits inside pWindowSeg seconds."""
  vNow = time.monotonic()
  with vLockRateLimit:
    try:
      if len(dBucketsRateLimit) > 10000:
        lExpiredKeys = [
          vK for vK, lStamps in dBucketsRateLimit.items()
          if not lStamps or (vNow - lStamps[-1]) > 3600
        ]
        for vKeyDel in lExpiredKeys:
          dBucketsRateLimit.pop(vKeyDel, None)
      lHits = [vTs for vTs in dBucketsRateLimit.get(pKey, []) if (vNow - vTs) < pWindowSeg]
      if len(lHits) >= pMaxHits:
        dBucketsRateLimit[pKey] = lHits
        return True
      lHits.append(vNow)
      dBucketsRateLimit[pKey] = lHits
      return False
    except Exception:
      return False
    finally:
      pass


def fRateLimitExceeded(pKey, pMaxHits, pWindowSeg):
  """Checks whether pKey has already reached pMaxHits inside pWindowSeg without recording a hit."""
  vNow = time.monotonic()
  with vLockRateLimit:
    try:
      lHits = [vTs for vTs in dBucketsRateLimit.get(pKey, []) if (vNow - vTs) < pWindowSeg]
      return len(lHits) >= pMaxHits
    except Exception:
      return False
    finally:
      pass


# --------------------------------------------------------
# PORT RELEASE & TLS HOT RELOAD
# --------------------------------------------------------

def fReleaseOpenPortIfOwned(pHost, pPort):
  """Checks whether pHost:pPort is already open by an earlier process of the current user and closes it."""
  vProbe = None
  try:
    vProbe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    vProbe.settimeout(0.4)
    if vProbe.connect_ex((pHost, int(pPort))) != 0:
      return
  except Exception:
    return
  finally:
    if vProbe is not None:
      try:
        vProbe.close()
      except Exception:
        pass

  try:
    vResult = subprocess.run(
      ["ss", "-H", "-tlnp", f"sport = :{int(pPort)}"],
      capture_output=True,
      text=True,
      timeout=3,
      check=False,
    )
    vMyPid = os.getpid()
    for vMatch in re.finditer(r"pid=(\d+)", vResult.stdout or ""):
      vPid = int(vMatch.group(1))
      if vPid > 1 and vPid != vMyPid:
        try:
          os.kill(vPid, signal.SIGTERM)
          time.sleep(0.3)
        except OSError:
          pass
  except Exception:
    pass
  finally:
    pass


def fStatCertificatePair():
  """Returns a cheap tuple identifying the on-disk TLS certificate pair."""
  vCertPath, vKeyPath = fGetPathsCertificate()
  try:
    vStatCert = os.stat(vCertPath)
    vStatKey = os.stat(vKeyPath)
    return (
      vStatCert.st_mtime_ns, vStatCert.st_size, vStatCert.st_ino,
      vStatKey.st_mtime_ns, vStatKey.st_size, vStatKey.st_ino,
    )
  except OSError:
    return None
  finally:
    pass


def fBuildSSLContext():
  """Builds a hardened TLS 1.2+ server SSLContext with Forward-Secrecy AEAD ciphers."""
  vCertPath, vKeyPath = fGetPathsCertificate()
  try:
    vContext = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    vContext.minimum_version = ssl.TLSVersion.TLSv1_2
    vContext.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
    vContext.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20")
    vContext.load_cert_chain(certfile=vCertPath, keyfile=vKeyPath)
    return vContext
  except Exception as vError:
    fLogError(f"Could not load TLS certificate from {vCertPath}: {vError}")
    return None
  finally:
    pass


def fGetCertificateFingerprint():
  """Computes the SHA-256 hex and colon-formatted fingerprint of the active leaf certificate."""
  vCertPath, _ = fGetPathsCertificate()
  try:
    if not os.path.isfile(vCertPath):
      return {"sha256_hex": "", "sha256_colon": "", "cert_path": vCertPath}
    with open(vCertPath, "r", encoding="utf-8") as vFile:
      vPem = vFile.read()
    vMatch = re.search(
      r"-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+?)\s+-----END CERTIFICATE-----",
      vPem,
    )
    if not vMatch:
      return {"sha256_hex": "", "sha256_colon": "", "cert_path": vCertPath}
    vDer = ssl.PEM_cert_to_DER_cert(vMatch.group(0))
    vHex = hashlib.sha256(vDer).hexdigest().lower()
    vColon = ":".join(vHex.upper()[vIdx:vIdx + 2] for vIdx in range(0, len(vHex), 2))
    return {"sha256_hex": vHex, "sha256_colon": vColon, "cert_path": vCertPath}
  except Exception:
    return {"sha256_hex": "", "sha256_colon": "", "cert_path": vCertPath}
  finally:
    pass


# --------------------------------------------------------
# PROXY PROTOCOL v1 / v2 & BOUNDED CONNECTION GUARD
# --------------------------------------------------------

def fConsumeProxyProtocol(pSocket, pPeerAddress):
  """Reads an optional PROXY protocol v1 or v2 header when pPeerAddress is trusted.

  Returns (client_ip, client_port, proxy_ip). Never trusts a PROXY header from an untrusted peer.
  """
  vPeerIP = str(pPeerAddress[0])
  vPeerPort = int(pPeerAddress[1])
  if not fIsIPTrustedProxy(vPeerIP):
    return (vPeerIP, vPeerPort, vPeerIP)

  try:
    pSocket.settimeout(5.0)
    vPeek = pSocket.recv(16, socket.MSG_PEEK)
    if not vPeek:
      return (vPeerIP, vPeerPort, vPeerIP)

    if vPeek.startswith(b"PROXY "):
      vBuffer = b""
      while b"\r\n" not in vBuffer and len(vBuffer) < 108:
        vChunk = pSocket.recv(1, socket.MSG_PEEK)
        if not vChunk:
          break
        vLinePeek = pSocket.recv(min(108 - len(vBuffer), 108), socket.MSG_PEEK)
        vIdxEnd = vLinePeek.find(b"\r\n")
        if vIdxEnd != -1:
          vConsumed = pSocket.recv(vIdxEnd + 2)
          vBuffer += vConsumed
          break
        vBuffer += pSocket.recv(len(vLinePeek))
      vLine = vBuffer.decode("ascii", errors="replace").strip()
      aParts = vLine.split(" ")
      if len(aParts) >= 6 and aParts[1] in ("TCP4", "TCP6"):
        vSrcIP = str(ipaddress.ip_address(aParts[2]))
        vSrcPort = int(aParts[4])
        return (vSrcIP, vSrcPort, vPeerIP)
      return (vPeerIP, vPeerPort, vPeerIP)

    if len(vPeek) >= 12 and vPeek[:12] == cProxyV2Signature:
      vHeaderFixed = b""
      while len(vHeaderFixed) < 16:
        vPart = pSocket.recv(16 - len(vHeaderFixed))
        if not vPart:
          raise ConnectionError("Truncated PROXY v2 header")
        vHeaderFixed += vPart
      vVerCmd = vHeaderFixed[12]
      vFamProto = vHeaderFixed[13]
      vLenPayload = struct.unpack("!H", vHeaderFixed[14:16])[0]
      if vLenPayload > 2048:
        raise ConnectionError("Oversized PROXY v2 payload")
      vPayload = b""
      while len(vPayload) < vLenPayload:
        vPart = pSocket.recv(vLenPayload - len(vPayload))
        if not vPart:
          raise ConnectionError("Truncated PROXY v2 address block")
        vPayload += vPart
      if (vVerCmd & 0xF0) == 0x20 and (vVerCmd & 0x0F) == 0x01:
        if (vFamProto & 0xF0) == 0x10 and len(vPayload) >= 12:
          vSrcIP = str(ipaddress.IPv4Address(vPayload[0:4]))
          vSrcPort = struct.unpack("!H", vPayload[8:10])[0]
          return (vSrcIP, vSrcPort, vPeerIP)
        if (vFamProto & 0xF0) == 0x20 and len(vPayload) >= 36:
          vSrcIP = str(ipaddress.IPv6Address(vPayload[0:16]))
          vSrcPort = struct.unpack("!H", vPayload[32:34])[0]
          return (vSrcIP, vSrcPort, vPeerIP)
      return (vPeerIP, vPeerPort, vPeerIP)

    return (vPeerIP, vPeerPort, vPeerIP)
  except Exception:
    return (vPeerIP, vPeerPort, vPeerIP)
  finally:
    pass


class MixinGuardConnections:
  """Bounds total and per-origin open connections on an HTTP/HTTPS server."""

  vMaxConnectionsTotal = cMaxConnectionsHTTPS

  def mInitGuard(self, pMaxConnections):
    self.vMaxConnectionsTotal = pMaxConnections
    self.vLockGuard = threading.Lock()
    self.vActiveTotal = 0
    self.dActiveByOrigin = {}

  def mTryEnterGuard(self, pClientIP):
    vOrigin = fNetworkGuardOrigin(pClientIP)
    vTrusted = fIsIPTrustedProxy(pClientIP)
    with self.vLockGuard:
      if self.vActiveTotal >= self.vMaxConnectionsTotal:
        return False
      if not vTrusted and self.dActiveByOrigin.get(vOrigin, 0) >= cMaxConnectionsPerOrigin:
        return False
      self.vActiveTotal += 1
      if not vTrusted:
        self.dActiveByOrigin[vOrigin] = self.dActiveByOrigin.get(vOrigin, 0) + 1
      return True

  def mLeaveGuard(self, pClientIP):
    vOrigin = fNetworkGuardOrigin(pClientIP)
    vTrusted = fIsIPTrustedProxy(pClientIP)
    with self.vLockGuard:
      self.vActiveTotal = max(0, self.vActiveTotal - 1)
      if not vTrusted and vOrigin in self.dActiveByOrigin:
        vNext = self.dActiveByOrigin[vOrigin] - 1
        if vNext <= 0:
          self.dActiveByOrigin.pop(vOrigin, None)
        else:
          self.dActiveByOrigin[vOrigin] = vNext


class ServerHTTPPlain(MixinGuardConnections, socketserver.ThreadingMixIn, http.server.HTTPServer):
  """Loopback HTTP server on 11080 serving ACME HTTP-01 challenges and 308 HTTPS redirects."""

  daemon_threads = True
  allow_reuse_address = True

  def __init__(self, pServerAddress, pHandlerClass):
    super().__init__(pServerAddress, pHandlerClass)
    self.mInitGuard(cMaxConnectionsHTTP)

  def process_request_thread(self, pRequest, pClientAddress):
    vClientIP = str(pClientAddress[0])
    if not self.mTryEnterGuard(vClientIP):
      try:
        self.shutdown_request(pRequest)
      except Exception:
        pass
      return
    try:
      super().process_request_thread(pRequest, pClientAddress)
    finally:
      self.mLeaveGuard(vClientIP)


class ServerHTTPSProxy(MixinGuardConnections, socketserver.ThreadingMixIn, http.server.HTTPServer):
  """Loopback HTTPS server on 11443 supporting PROXY protocol v1/v2 and hot TLS reloading."""

  daemon_threads = True
  allow_reuse_address = True

  def __init__(self, pServerAddress, pHandlerClass):
    super().__init__(pServerAddress, pHandlerClass)
    self.mInitGuard(cMaxConnectionsHTTPS)
    self.vLockTLS = threading.Lock()
    self.vCertSignature = fStatCertificatePair()
    self.vSSLContext = fBuildSSLContext()
    if self.vSSLContext is None:
      raise RuntimeError("TLS certificate could not be initialized")

  def mGetCurrentSSLContext(self):
    vCurrentSig = fStatCertificatePair()
    with self.vLockTLS:
      if vCurrentSig is not None and vCurrentSig != self.vCertSignature:
        vReloaded = fBuildSSLContext()
        if vReloaded is not None:
          self.vSSLContext = vReloaded
          self.vCertSignature = vCurrentSig
          fLogInfo("Reloaded updated TLS certificate pair in place")
      return self.vSSLContext

  def process_request_thread(self, pRequest, pClientAddress):
    vRawSock = pRequest
    vClientTriple = fConsumeProxyProtocol(vRawSock, pClientAddress)
    vClientIP = str(vClientTriple[0])
    if not self.mTryEnterGuard(vClientIP):
      try:
        self.shutdown_request(vRawSock)
      except Exception:
        pass
      return
    vTLSSock = None
    try:
      vRawSock.settimeout(cDeadlineHeadersSeg)
      vCtx = self.mGetCurrentSSLContext()
      vTLSSock = vCtx.wrap_socket(vRawSock, server_side=True)
      vTLSSock.settimeout(cTimeoutSocketSeg)
      self.finish_request(vTLSSock, vClientTriple)
      self.shutdown_request(vTLSSock)
    except (ssl.SSLError, ConnectionError, TimeoutError, OSError):
      try:
        self.shutdown_request(vTLSSock if vTLSSock is not None else vRawSock)
      except Exception:
        pass
    except Exception as vError:
      fLogError(f"Unhandled HTTPS request error from {vClientIP}: {vError}")
      try:
        self.shutdown_request(vTLSSock if vTLSSock is not None else vRawSock)
      except Exception:
        pass
    finally:
      self.mLeaveGuard(vClientIP)


class ReaderHeadersBounded:
  """Bounds total bytes read while parsing HTTP request line and headers."""

  def __init__(self, pReader, pBudget):
    self.vReader = pReader
    self.vBudget = pBudget

  def readline(self, pLimit=-1):
    if self.vBudget <= 0:
      raise http.client.HTTPException("Request headers exceed maximum allowed size")
    vCap = self.vBudget if (pLimit is None or pLimit < 0 or pLimit > self.vBudget) else pLimit
    vLine = self.vReader.readline(vCap)
    self.vBudget -= len(vLine)
    return vLine


# --------------------------------------------------------
# WEB SESSION, AUTH & EMAIL HELPERS
# --------------------------------------------------------

def fSafeNextPath(pValue):
  """Ensures post-login redirect stays within this origin and outside /auth/."""
  vText = str(pValue or "").strip()
  if not vText.startswith("/") or vText.startswith("//") or vText.startswith("/\\") or vText.startswith("/auth/"):
    return ""
  return vText


def fReadSessionCookie(pHeaders):
  """Extracts the raw session token from the Cookie header."""
  try:
    vRawCookie = str(pHeaders.get("Cookie") or "")
    if not vRawCookie:
      return ""
    vJar = http.cookies.SimpleCookie()
    vJar.load(vRawCookie)
    if cCookieSessionName in vJar:
      vVal = str(vJar[cCookieSessionName].value or "").strip()
      if re.fullmatch(r"[A-Za-z0-9_-]{32,128}", vVal):
        return vVal
    return ""
  except Exception:
    return ""
  finally:
    pass


def fCreateWebSession(pUserId, pSourceIP, pUserAgent):
  """Creates an authenticated web session row and returns (raw_token, csrf_token, max_age_seconds)."""
  vConn = fConnectDB()
  vCursor = None
  try:
    vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    dSettings = fGetSettingsDict(vConn)
    vMinutes = max(15, min(10080, int(dSettings.get("session_minutes") or "480")))
    vMaxAge = vMinutes * 60
    vNowEpoch = time.time()
    vNow = fFormatDateNative(vNowEpoch)
    vExpires = fFormatDateNative(vNowEpoch + vMaxAge)
    vRawToken = secrets.token_urlsafe(36)
    vTokenHash = fHashSHA256Hex(vRawToken)
    vCsrf = secrets.token_urlsafe(24)

    vCursor.execute(
      "INSERT INTO web_sessions (user_id, token_hash, csrf_token, created_at, expires_at, "
      "last_activity, source_ip, user_agent) "
      "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
      (
        int(pUserId),
        vTokenHash,
        vCsrf,
        vNow,
        vExpires,
        vNow,
        fCleanFieldText(pSourceIP, 128),
        fCleanFieldText(pUserAgent, 256),
      ),
    )
    vCursor.execute("UPDATE users SET last_login = %s WHERE id = %s", (vNow, int(pUserId)))
    vConn.commit()
    return vRawToken, vCsrf, vMaxAge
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


def fValidateWebSession(pRawToken, pIsBackground=False):
  """Validates a web session token, enforcing maximum lifetime and sliding idle expiry."""
  if not pRawToken:
    return None
  vTokenHash = fHashSHA256Hex(pRawToken)
  vConn = fConnectDB()
  vCursor = None
  try:
    vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    vCursor.execute(
      "SELECT ws.id AS session_id, ws.user_id, ws.csrf_token, ws.created_at, ws.expires_at, "
      "u.email, u.name, u.is_admin, u.active, u.language, u.must_change_password "
      "FROM web_sessions AS ws "
      "JOIN users AS u ON u.id = ws.user_id "
      "WHERE ws.token_hash = %s",
      (vTokenHash,),
    )
    dRow = vCursor.fetchone()
    if not dRow:
      return None

    vNowEpoch = time.time()
    vNowNative = fFormatDateNative(vNowEpoch)
    vCreatedEpoch = fEpochFromDateNative(dRow["created_at"]) or 0.0
    vExpiresEpoch = fEpochFromDateNative(dRow["expires_at"]) or 0.0

    if not dRow["active"] or vNowEpoch >= vExpiresEpoch or (vNowEpoch - vCreatedEpoch) > cMaxSessionLifetimeSeg:
      vCursor.execute("DELETE FROM web_sessions WHERE id = %s", (int(dRow["session_id"]),))
      vConn.commit()
      return None

    if not pIsBackground:
      dSettings = fGetSettingsDict(vConn)
      vMinutes = max(15, min(10080, int(dSettings.get("session_minutes") or "480")))
      vNewExpiryEpoch = min(vCreatedEpoch + cMaxSessionLifetimeSeg, vNowEpoch + vMinutes * 60)
      vCursor.execute(
        "UPDATE web_sessions SET last_activity = %s, expires_at = %s WHERE id = %s",
        (vNowNative, fFormatDateNative(vNewExpiryEpoch), int(dRow["session_id"])),
      )
      vConn.commit()

    return {
      "session_id": int(dRow["session_id"]),
      "csrf_token": str(dRow["csrf_token"]),
      "user": {
        "id": int(dRow["user_id"]),
        "email": str(dRow["email"]),
        "name": str(dRow["name"]),
        "is_admin": bool(dRow["is_admin"]),
        "role": "admin" if bool(dRow["is_admin"]) else "user",
        "language": str(dRow["language"]) if str(dRow["language"]) in cLanguagesSupported else cLanguageDefault,
        "must_change_password": bool(dRow["must_change_password"]),
      },
    }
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


def fRecordLoginAttempt(pEmail, pSuccess, pReason, pSourceIP, pUserAgent, pUserId=None):
  """Records a sign-in attempt in login_events without raising exceptions."""
  vConn = None
  vCursor = None
  try:
    vConn = fConnectDB()
    vCursor = vConn.cursor()
    vCursor.execute(
      "INSERT INTO login_events (user_id, email, success, reason, source_ip, user_agent, created_at) "
      "VALUES (%s, %s, %s, %s, %s, %s, %s)",
      (
        int(pUserId) if pUserId is not None else None,
        fCleanFieldText(pEmail, 254),
        1 if pSuccess else 0,
        fCleanFieldText(pReason, 128),
        fCleanFieldText(pSourceIP, 128),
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


def fRecordAdminAction(pSession, pAction, pDetail, pSourceIP):
  """Records an administrative action in admin_audit."""
  vConn = None
  vCursor = None
  try:
    dUser = (pSession or {}).get("user") or {}
    vConn = fConnectDB()
    vCursor = vConn.cursor()
    vCursor.execute(
      "INSERT INTO admin_audit (user_id, email, action, detail, source_ip, created_at) "
      "VALUES (%s, %s, %s, %s, %s, %s)",
      (
        dUser.get("id"),
        fCleanFieldText(dUser.get("email"), 254),
        fCleanFieldText(pAction, 128),
        fCleanFieldText(pDetail, 1024),
        fCleanFieldText(pSourceIP, 128),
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


def fSendEmailAsync(pToEmail, pSubject, pBodyText):
  """Sends an outbound email on a daemon thread when SMTP is configured."""
  def fWorker():
    vServer = None
    try:
      dSettings = fGetSettingsDict()
      if dSettings.get("smtp_enabled") != "1" or not dSettings.get("smtp_host"):
        return
      vHost = dSettings.get("smtp_host", "").strip()
      vPort = int(dSettings.get("smtp_port") or "587")
      vTLSMode = dSettings.get("smtp_tls", "starttls").strip().lower()
      vUser = dSettings.get("smtp_user", "").strip()
      vPassword = fDecryptSecret(dSettings.get("smtp_password_enc", ""), "smtp_password")
      vFrom = dSettings.get("smtp_from", "").strip() or vUser or ("noreply@" + vHost)

      vMsg = email.message.EmailMessage()
      vMsg["From"] = vFrom
      vMsg["To"] = pToEmail
      vMsg["Subject"] = pSubject
      vMsg.set_content(pBodyText)

      if vTLSMode == "ssl":
        vCtx = ssl.create_default_context()
        vServer = smtplib.SMTP_SSL(vHost, vPort, timeout=15, context=vCtx)
      else:
        vServer = smtplib.SMTP(vHost, vPort, timeout=15)
        if vTLSMode == "starttls":
          vServer.starttls(context=ssl.create_default_context())
      if vUser and vPassword:
        vServer.login(vUser, vPassword)
      vServer.send_message(vMsg)
    except Exception as vErr:
      fLogError(f"SMTP send failed: {vErr}")
    finally:
      if vServer is not None:
        try:
          vServer.quit()
        except Exception:
          pass

  vThread = threading.Thread(target=fWorker, daemon=True)
  vThread.start()


# --------------------------------------------------------
# DATA QUERY HELPERS (OVERVIEW, COMPUTERS, SESSIONS, ADMIN)
# --------------------------------------------------------

cSessionColumns = (
  "session_uid, session_id, activation_id, machine_id, hostname, os_user, os, os_version, "
  "ospal_version, mode, provider, model, title, cwd, source_ip, started_at, "
  "last_activity_at, last_received_at, last_seq, messages_count, commands_count, failed_count, "
  "denied_count, undo_count, anonymizer_used, viewer_version"
)


def fSessionSummary(pdRow, pNow):
  dSummary = {vKey: pdRow.get(vKey) for vKey in cSessionColumns.split(", ")}
  vActivity = dSummary.pop("last_activity_at")
  dSummary["indexing"] = dSummary.pop("viewer_version") < 2
  dSummary["title"] = pdRow["title"] or pdRow["session_id"]
  dSummary["started_at"] = fFormatDateDisplay(pdRow["started_at"])
  dSummary["last_event_at"] = fFormatDateDisplay(vActivity)
  dSummary["last_received_at"] = fFormatDateDisplay(pdRow["last_received_at"])
  dSummary["anonymizer_used"] = bool(pdRow["anonymizer_used"])
  dSummary["is_live"] = bool(vActivity and fFormatDateNative(pNow - 900) <= vActivity <= fFormatDateNative(pNow))
  return dSummary


def fQuerySessionEvidence(pUID, pdQuery):
  """Fetch one stored payload, or locate individual terms without downloading large outputs."""
  vConn = fConnectDB()
  try:
    with vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as vCur:
      if "raw_seq" in pdQuery:
        vSeq = pdQuery["raw_seq"][0]
        if not re.fullmatch(r"[1-9][0-9]{0,18}", vSeq) or int(vSeq) > 9223372036854775807:
          return None
        vCur.execute(
          "SELECT e.seq, e.event_type, e.event_ts, e.received_at, e.undone_by_seq, e.undone_at, e.payload_json "
          "FROM ospal_session_events e JOIN ospal_sessions s ON s.id = e.session_pk "
          "WHERE s.session_uid = %s AND e.seq = %s", (pUID, int(vSeq)),
        )
        return vCur.fetchone()
      vCur.execute("SELECT id, search_meta FROM ospal_sessions WHERE session_uid = %s", (pUID,))
      dSess = vCur.fetchone()
      if not dSess:
        return None
      lTerms = fSearchTerms(pdQuery["match"][0])
      ldHits = []
      if lTerms:
        vCur.execute(
          "SELECT seq, ARRAY[" + ", ".join(["strpos(search_text, %s) > 0"] * len(lTerms)) + "] AS hits "
          "FROM ospal_session_events WHERE session_pk = %s ORDER BY seq", (*lTerms, dSess["id"]),
        )
        for dHit in vCur:
          if any(dHit["hits"]):
            ldHits.append({"seq": dHit["seq"], "terms": [v for v, vHit in zip(lTerms, dHit["hits"]) if vHit]})
      return {"terms": lTerms, "meta": [v for v in lTerms if v in dSess["search_meta"]], "matches": ldHits}
  finally:
    vConn.close()


def fBuildOverviewData(pIncludeAdminMetrics=False):
  """Computes fleet, session, and forensic counters for the dashboard overview."""
  vConn = fConnectDB()
  vCursor = None
  try:
    vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    vNowEpoch = time.time()
    v24hAgo = fFormatDateNative(vNowEpoch - 86400)
    v15mAgo = fFormatDateNative(vNowEpoch - 900)

    vCursor.execute(
      "SELECT "
      "  COUNT(*) AS total_sessions, BOOL_OR(viewer_version < 2) AS indexing,"
      "  COALESCE(SUM(CASE WHEN last_activity_at >= %s AND last_activity_at <= %s THEN 1 ELSE 0 END), 0) AS sessions_24h,"
      "  COALESCE(SUM(CASE WHEN last_activity_at >= %s AND last_activity_at <= %s THEN 1 ELSE 0 END), 0) AS sessions_live,"
      "  COALESCE(SUM(commands_count), 0) AS total_commands,"
      "  COALESCE(SUM(denied_count), 0) AS total_denied,"
      "  COALESCE(SUM(undo_count), 0) AS total_undos "
      "FROM ospal_sessions",
      (v24hAgo, fFormatDateNative(vNowEpoch), v15mAgo, fFormatDateNative(vNowEpoch)),
    )
    dTotals = dict(vCursor.fetchone() or {})

    vCursor.execute(
      "SELECT COUNT(*) AS total_machines, "
      "COALESCE(SUM(CASE WHEN last_seen >= %s THEN 1 ELSE 0 END), 0) AS active_machines_24h "
      "FROM machines",
      (v24hAgo,),
    )
    dMachinesCount = dict(vCursor.fetchone() or {})

    vCursor.execute("SELECT COUNT(*) AS total_events FROM ospal_session_events")
    dEventsCount = dict(vCursor.fetchone() or {})

    vCursor.execute(
      "SELECT mode, COUNT(*) AS count FROM ospal_sessions GROUP BY mode"
    )
    dByMode = {"basic": 0, "sysadmin": 0, "developer": 0, "hacker": 0}
    for dRowMode in vCursor.fetchall():
      vModeKey = str(dRowMode.get("mode") or "basic")
      dByMode[vModeKey] = int(dRowMode.get("count") or 0)

    vCursor.execute(
      "SELECT " + cSessionColumns + " FROM ospal_sessions ORDER BY last_activity_at DESC NULLS LAST, id DESC LIMIT 12"
    )
    ldRecentSessions = [fSessionSummary(dSess, vNowEpoch) for dSess in vCursor.fetchall()]

    dResponse = {
      "server_time": fFormatDateDisplay(vNowEpoch),
      "indexing": bool(dTotals.get("indexing")),
      "metrics": {
        "total_sessions": int(dTotals.get("total_sessions") or 0),
        "sessions_24h": int(dTotals.get("sessions_24h") or 0),
        "sessions_live": int(dTotals.get("sessions_live") or 0),
        "total_events": int(dEventsCount.get("total_events") or 0),
        "total_commands": int(dTotals.get("total_commands") or 0),
        "total_denied": int(dTotals.get("total_denied") or 0),
        "total_undos": int(dTotals.get("total_undos") or 0),
        "total_machines": int(dMachinesCount.get("total_machines") or 0),
        "active_machines_24h": int(dMachinesCount.get("active_machines_24h") or 0),
      },
      "by_mode": dByMode,
      "recent_sessions": ldRecentSessions,
    }

    if pIncludeAdminMetrics:
      vCursor.execute("SELECT pg_database_size(current_database()) AS db_bytes")
      vDbBytes = int((vCursor.fetchone() or {}).get("db_bytes") or 0)
      vCursor.execute(
        "SELECT COUNT(*) AS rejections_24h FROM ingest_rejections WHERE created_at >= %s",
        (v24hAgo,),
      )
      vRej24h = int((vCursor.fetchone() or {}).get("rejections_24h") or 0)
      vCursor.execute(
        "SELECT token_hint, last_used_at, last_source_ip FROM ingest_tokens WHERE active = 1 ORDER BY id DESC LIMIT 1"
      )
      dTokenRow = vCursor.fetchone()
      vDiskPath = "/opt/ospalvault" if os.path.isdir("/opt/ospalvault") else vDirProjectRoot
      vDiskUsage = shutil.disk_usage(vDiskPath)
      vDiskPct = round((vDiskUsage.used / vDiskUsage.total) * 100.0, 1) if vDiskUsage.total > 0 else 0.0
      dResponse["system"] = {
        "db_bytes": vDbBytes,
        "disk_total_bytes": vDiskUsage.total,
        "disk_used_bytes": vDiskUsage.used,
        "disk_free_bytes": vDiskUsage.free,
        "disk_used_percent": vDiskPct,
        "rejections_24h": vRej24h,
        "token_hint": str((dTokenRow or {}).get("token_hint") or ""),
        "token_last_used_at": fFormatDateDisplay((dTokenRow or {}).get("last_used_at") or ""),
        "token_last_ip": str((dTokenRow or {}).get("last_source_ip") or ""),
      }

    return dResponse
  except Exception:
    raise
  finally:
    if vCursor is not None:
      try:
        vCursor.close()
      except Exception:
        pass
    vConn.close()


def fQuerySessions(pdQuery):
  """Searches and filters recorded OSPal sessions with full-text AND matching."""
  vWhereSQL, lParams = fSessionConditions(pdQuery)
  try:
    vLimit = max(1, min(200, int(pdQuery.get("limit", ["50"])[0] or "50")))
  except ValueError:
    vLimit = 50
  try:
    vOffset = max(0, int(pdQuery.get("offset", ["0"])[0] or "0"))
  except ValueError:
    vOffset = 0

  vConn = fConnectDB()
  vCursor = None
  try:
    vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    vCursor.execute("SELECT COUNT(*) AS total FROM ospal_sessions AS s " + vWhereSQL, tuple(lParams))
    vTotal = int((vCursor.fetchone() or {}).get("total") or 0)

    vCursor.execute(
      "SELECT " + cSessionColumns + " FROM ospal_sessions AS s " + vWhereSQL +
      " ORDER BY s.last_activity_at DESC NULLS LAST, s.id DESC LIMIT %s OFFSET %s",
      tuple(lParams + [vLimit, vOffset]),
    )
    vNow = time.time()
    ldSessions = [fSessionSummary(dRow, vNow) for dRow in vCursor.fetchall()]
    vCursor.execute("SELECT EXISTS (SELECT 1 FROM ospal_sessions WHERE viewer_version < 2) AS indexing")
    vIndexing = vCursor.fetchone()["indexing"]
    return {
      "total": vTotal,
      "indexing": vIndexing,
      "limit": vLimit,
      "offset": vOffset,
      "sessions": ldSessions,
    }
  except Exception:
    raise
  finally:
    if vCursor is not None:
      try:
        vCursor.close()
      except Exception:
        pass
    vConn.close()


def fLoadSingleSessionWithEvents(pSessionUID, pdQuery=None):
  """Read a consistent snapshot. A delta replaces a suffix starting at a turn boundary."""
  dQuery = pdQuery or {}
  vConn = fConnectDB()
  try:
    with vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as vCursor:
      vCursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
      vCursor.execute(
        "SELECT id, viewer_revision, " + cSessionColumns + " FROM ospal_sessions WHERE session_uid = %s",
        (str(pSessionUID or "").strip(),),
      )
      dRow = vCursor.fetchone()
      if not dRow:
        return None, []
      dSession = dict(dRow)
      vId = dRow["id"]
      dSession["last_event_at"] = dRow["last_activity_at"]
      vCurrent = dRow["viewer_revision"]
      dSession["revision"] = str(vCurrent)
      vAfter = dQuery.get("after_seq", [""])[0]
      vPrevious = dQuery.get("revision", [""])[0]
      vStart = 0
      vStop = None
      if "entry" in dQuery:
        vKey = dQuery["entry"][0].split("-")[0]
        if not re.fullmatch(r"[1-9][0-9]{0,18}", vKey) or int(vKey) > 9223372036854775807:
          return None, []
        vStart = int(vKey)
        vCursor.execute(
          "SELECT MIN(seq) AS stop FROM ospal_session_events WHERE session_pk = %s AND seq > %s AND display_kind = 'user'",
          (vId, vStart),
        )
        vStop = vCursor.fetchone()["stop"]
      elif re.fullmatch(r"[0-9]{1,19}", vAfter) and 0 < int(vAfter) <= dSession["last_seq"]:
        vAfter = int(vAfter)
        if vPrevious == str(vCurrent) and vAfter == dSession["last_seq"]:
          dSession["replace_from"] = None
          return dSession, []
        if not vPrevious or (re.fullmatch(r"[0-9]{1,19}", vPrevious) and int(vPrevious) < vCurrent):
          vById = bool(vPrevious)
          vCursor.execute(
            "SELECT MIN(seq) AS first_seq FROM ospal_session_events WHERE session_pk = %s AND " +
            ("id > %s" if vById else "seq > %s"), (vId, int(vPrevious) if vById else vAfter),
          )
          vFirst = vCursor.fetchone()["first_seq"]
          if vFirst is None and vAfter == dSession["last_seq"]:
            dSession["replace_from"] = None
            return dSession, []
          if vFirst:
            vCursor.execute(
              "SELECT MIN(seq) AS first_undo FROM ospal_session_events WHERE session_pk = %s AND undone_by_seq >= %s",
              (vId, vFirst),
            )
            vStart = min(vFirst, vCursor.fetchone()["first_undo"] or vFirst)
        if vStart:
          # A deleted session can later receive new activity under the same public UID.
          vCursor.execute(
            "SELECT 1 FROM ospal_session_events WHERE session_pk = %s AND " + ("id = %s" if vPrevious else "seq = %s"),
            (vId, int(vPrevious) if vPrevious else vAfter),
          )
          if not vCursor.fetchone():
            vStart = 0
      if vStart:
        vCursor.execute(
          "SELECT MAX(seq) AS boundary FROM ospal_session_events WHERE session_pk = %s "
          "AND seq <= %s AND display_kind = 'user'", (vId, vStart),
        )
        vStart = vCursor.fetchone()["boundary"] or 0
      dSession["replace_from"] = vStart
      vCursor.execute(
        "SELECT seq, event_ts, received_at, event_type, role, kind, tool_name, "
        "undone_by_seq, undone_at, payload_json FROM ospal_session_events "
        "WHERE session_pk = %s AND seq >= %s " + ("AND seq < %s " if vStop else "") + "ORDER BY seq ASC",
        (vId, vStart, vStop) if vStop else (vId, vStart),
      )
      return dSession, [dict(dEv) for dEv in vCursor]
  finally:
    vConn.close()


def fQueryComputers():
  """Lists all computers registered in this OSPal Vault."""
  vConn = fConnectDB()
  vCursor = None
  try:
    vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    v15mAgo = fFormatDateNative(time.time() - 900)
    vCursor.execute(
      "SELECT activation_id, machine_id, hostname, os, os_version, arch, ospal_version, "
      "last_os_user, os_users_json, last_source_ip, first_seen, last_seen, "
      "sessions_count, events_count "
      "FROM machines ORDER BY last_seen DESC"
    )
    ldComputers = []
    for dRow in vCursor.fetchall():
      try:
        lUsers = json.loads(dRow.get("os_users_json") or "[]")
        if not isinstance(lUsers, list):
          lUsers = []
      except Exception:
        lUsers = []
      ldComputers.append({
        "activation_id": dRow["activation_id"],
        "machine_id": dRow["machine_id"],
        "hostname": dRow["hostname"],
        "os": dRow["os"],
        "os_version": dRow["os_version"],
        "arch": dRow["arch"],
        "ospal_version": dRow["ospal_version"],
        "last_os_user": dRow["last_os_user"],
        "os_users": lUsers,
        "last_source_ip": dRow["last_source_ip"],
        "first_seen": fFormatDateDisplay(dRow["first_seen"]),
        "last_seen": fFormatDateDisplay(dRow["last_seen"]),
        "sessions_count": int(dRow["sessions_count"] or 0),
        "events_count": int(dRow["events_count"] or 0),
        "is_online": str(dRow["last_seen"]) >= v15mAgo,
      })
    return {"computers": ldComputers}
  except Exception:
    raise
  finally:
    if vCursor is not None:
      try:
        vCursor.close()
      except Exception:
        pass
    vConn.close()


# --------------------------------------------------------
# HTTP REQUEST HANDLER
# --------------------------------------------------------

class OSPalVaultHTTPHandler(http.server.BaseHTTPRequestHandler):
  """Handles ACME HTTP-01 challenges, HTTPS redirection, static frontend SPA, and /api/ endpoints."""

  cContentSecurityPolicy = (
    "default-src 'self'; "
    "script-src 'self'; "
    "script-src-attr 'none'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
  )

  def setup(self):
    super().setup()
    self.connection.settimeout(cTimeoutSocketSeg)
    self._rfileSocket = self.rfile

  def handle_one_request(self):
    self._sessionCached = None
    self._sessionChecked = False
    self.rfile = ReaderHeadersBounded(self._rfileSocket, cMaxBytesHeaders)
    try:
      return super().handle_one_request()
    finally:
      self.rfile = self._rfileSocket

  def parse_request(self):
    try:
      return super().parse_request()
    finally:
      self.rfile = self._rfileSocket

  def log_request(self, pCode="-", pSize="-"):
    vSafePath = urllib.parse.urlsplit(getattr(self, "path", "/")).path or "/"
    fLogInfo(f'{self.mGetIPSource()} "{getattr(self, "command", "-")} {vSafePath}" {pCode}')

  def log_error(self, pFormat, *pArgs):
    try:
      fLogError(f"{self.mGetIPSource()} - " + (pFormat % pArgs))
    except Exception:
      pass

  def mIsProxyPeerTrusted(self):
    if len(self.client_address) >= 3:
      return fIsIPTrustedProxy(self.client_address[2])
    return fIsIPTrustedProxy(self.client_address[0])

  def mGetIPSource(self):
    """Returns the attributable client IP address without trusting unauthenticated headers."""
    vPeerIP = str(self.client_address[0])
    try:
      vPeerIP = str(ipaddress.ip_address(vPeerIP))
    except ValueError:
      return vPeerIP
    if len(self.client_address) >= 3 and not fIsIPTrustedProxy(vPeerIP):
      return vPeerIP
    if not self.mIsProxyPeerTrusted():
      return vPeerIP
    vXFF = str(self.headers.get("X-Forwarded-For") or "").strip()
    if vXFF and len(vXFF) <= 2048:
      try:
        lChain = [str(ipaddress.ip_address(vPart.strip())) for vPart in vXFF.split(",") if vPart.strip()]
        if lChain:
          lChain.append(vPeerIP)
          while len(lChain) > 1 and fIsIPTrustedProxy(lChain[-1]):
            lChain.pop()
          return lChain[-1]
      except ValueError:
        pass
    return vPeerIP

  def mIsHTTPS(self):
    if isinstance(self.connection, ssl.SSLSocket):
      return True
    if self.mIsProxyPeerTrusted():
      if str(self.headers.get("X-Forwarded-Proto") or "").lower() == "https":
        return True
    return False

  def mSendSecurityHeaders(self):
    self.send_header("X-Content-Type-Options", "nosniff")
    self.send_header("X-Frame-Options", "DENY")
    self.send_header("Referrer-Policy", "no-referrer")
    self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    self.send_header("Content-Security-Policy", self.cContentSecurityPolicy)
    self.send_header("Cross-Origin-Opener-Policy", "same-origin")
    if self.mIsHTTPS():
      self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

  def mSendBytes(self, pCode, pPayload, pContentType="text/html; charset=utf-8", pdExtraHeaders=None):
    vData = pPayload.encode("utf-8") if isinstance(pPayload, str) else bytes(pPayload)
    self.send_response(pCode)
    self.send_header("Content-Type", pContentType)
    self.send_header("Content-Length", str(len(vData)))
    self.mSendSecurityHeaders()
    if pdExtraHeaders:
      for vHeaderName, vHeaderValue in pdExtraHeaders.items():
        self.send_header(vHeaderName, vHeaderValue)
    self.end_headers()
    if getattr(self, "command", "GET") != "HEAD":
      self.wfile.write(vData)

  def mSendJSON(self, pCode, pdPayload, pdExtraHeaders=None):
    dHeaders = {"Cache-Control": "no-store"}
    if pdExtraHeaders:
      dHeaders.update(pdExtraHeaders)
    self.mSendBytes(
      pCode,
      json.dumps(pdPayload, ensure_ascii=False),
      "application/json; charset=utf-8",
      dHeaders,
    )

  def mRedirect(self, pLocation, pStatus=302):
    self.send_response(pStatus)
    self.send_header("Location", pLocation)
    self.send_header("Content-Length", "0")
    self.send_header("Cache-Control", "no-store")
    self.mSendSecurityHeaders()
    self.end_headers()

  def mReadJSONBody(self, pMaxBytes=cMaxBytesJSONStandard):
    """Reads and parses a bounded JSON request body."""
    vLenHeader = str(self.headers.get("Content-Length") or "").strip()
    if not vLenHeader.isdigit():
      raise ValueError("Missing or invalid Content-Length")
    vLength = int(vLenHeader)
    if vLength < 0 or vLength > pMaxBytes:
      raise OverflowError("Request body exceeds maximum size")
    vRaw = b""
    while len(vRaw) < vLength:
      vChunk = self.rfile.read(vLength - len(vRaw))
      if not vChunk:
        raise ValueError("Truncated request body")
      vRaw += vChunk
    if not vRaw:
      return {}
    dParsed = json.loads(vRaw.decode("utf-8"))
    if not isinstance(dParsed, dict):
      raise ValueError("JSON body must be an object")
    return dParsed

  def mGetWebSession(self):
    if self._sessionChecked:
      return self._sessionCached
    self._sessionChecked = True
    vToken = fReadSessionCookie(self.headers)
    vIsBg = str(self.headers.get("X-Background") or "") == "1"
    self._sessionCached = fValidateWebSession(vToken, pIsBackground=vIsBg)
    return self._sessionCached

  def mRequireSessionAPI(self, pRequireAdmin=False, pCheckCSRF=False):
    dSession = self.mGetWebSession()
    if not dSession:
      self.mSendJSON(401, {"error": "authentication_required", "message": "Authentication required"})
      return None
    if pCheckCSRF:
      vCsrfHeader = str(self.headers.get("X-CSRF-Token") or "").strip()
      if not vCsrfHeader or not hmac.compare_digest(vCsrfHeader, dSession["csrf_token"]):
        self.mSendJSON(403, {"error": "csrf_invalid", "message": "Invalid CSRF token"})
        return None
    if pRequireAdmin and not dSession["user"]["is_admin"]:
      self.mSendJSON(403, {"error": "admin_required", "message": "Administrator role required"})
      return None
    return dSession

  def mServeACMEChallenge(self, pPath):
    vPrefix = "/.well-known/acme-challenge/"
    if not pPath.startswith(vPrefix):
      return False
    vToken = pPath[len(vPrefix):]
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", vToken):
      self.mSendBytes(404, "Not found", "text/plain; charset=utf-8")
      return True
    vRootACME = os.path.realpath(os.path.join(fGetPathACME(), ".well-known", "acme-challenge"))
    vTarget = os.path.realpath(os.path.join(vRootACME, vToken))
    if not vTarget.startswith(vRootACME + os.sep) or not os.path.isfile(vTarget):
      self.mSendBytes(404, "Not found", "text/plain; charset=utf-8")
      return True
    try:
      with open(vTarget, "rb") as vFile:
        vBytes = vFile.read(cMaxBytesACME + 1)
      if len(vBytes) > cMaxBytesACME:
        self.mSendBytes(404, "Not found", "text/plain; charset=utf-8")
        return True
      self.mSendBytes(200, vBytes, "text/plain; charset=utf-8")
      return True
    except OSError:
      self.mSendBytes(404, "Not found", "text/plain; charset=utf-8")
      return True
    finally:
      pass

  def mEnsureHTTPSOrRedirect(self, pPath):
    if self.mServeACMEChallenge(pPath):
      return True
    if self.mIsHTTPS():
      return False
    vHostHeader = str(self.headers.get("Host") or "").strip()
    vHostname = vHostHeader.split(":")[0].strip() if vHostHeader else "localhost"
    vHostname = re.sub(r"[^A-Za-z0-9_.\[\]:-]", "", vHostname) or "localhost"
    vPublicPort = os.environ.get("OSPALVAULT_PUBLIC_HTTPS_PORT", "443").strip() or "443"
    vPortSuffix = "" if vPublicPort == "443" else (":" + vPublicPort)
    self.mRedirect("https://" + vHostname + vPortSuffix + self.path, pStatus=308)
    return True

  def mServeFrontendIndex(self):
    vIndexPath = os.path.join(fGetPathFrontend(), "index.html")
    try:
      with open(vIndexPath, "rb") as vFile:
        vData = vFile.read()
      self.mSendBytes(200, vData, "text/html; charset=utf-8", {"Cache-Control": "no-store"})
    except OSError:
      self.mSendBytes(500, "Frontend index.html is missing", "text/plain; charset=utf-8")
    finally:
      pass

  def mServeStaticFile(self, pPath):
    vDirFront = os.path.realpath(fGetPathFrontend())
    vRel = pPath.lstrip("/")
    if vRel == "favicon.ico":
      vCandidate = os.path.realpath(os.path.join(vDirFront, "assets", "img", "logo.svg"))
      if os.path.isfile(vCandidate):
        with open(vCandidate, "rb") as vFile:
          self.mSendBytes(200, vFile.read(), "image/svg+xml", {"Cache-Control": "public, max-age=3600"})
        return True
    vResolved = os.path.realpath(os.path.join(vDirFront, vRel))
    if not vResolved.startswith(vDirFront + os.sep) or not os.path.isfile(vResolved):
      return False

    dTypes = {
      ".css": "text/css; charset=utf-8",
      ".js": "application/javascript; charset=utf-8",
      ".json": "application/json; charset=utf-8",
      ".svg": "image/svg+xml",
      ".png": "image/png",
      ".ico": "image/x-icon",
      ".woff2": "font/woff2",
      ".html": "text/html; charset=utf-8",
    }
    vExt = os.path.splitext(vResolved)[1].lower()
    vMime = dTypes.get(vExt, "application/octet-stream")
    try:
      with open(vResolved, "rb") as vFile:
        vContent = vFile.read()
      self.mSendBytes(200, vContent, vMime, {"Cache-Control": "no-cache"})
      return True
    except OSError:
      return False
    finally:
      pass

  # --------------------------------------------------------
  # HTTP METHODS
  # --------------------------------------------------------

  def do_HEAD(self):
    self.do_GET()

  def do_GET(self):
    vSplit = urllib.parse.urlsplit(self.path)
    vPath = vSplit.path or "/"
    dQuery = urllib.parse.parse_qs(vSplit.query)

    try:
      if self.mEnsureHTTPSOrRedirect(vPath):
        return

      if vPath.startswith(("/assets/", "/locales/")) or vPath == "/favicon.ico":
        if self.mServeStaticFile(vPath):
          return
        self.mSendJSON(404, {"error": "not_found"})
        return

      if vPath.startswith("/api/"):
        self.mHandleGetAPI(vPath, dQuery)
        return

      if vPath in ("/auth/login", "/auth/register", "/auth/recover"):
        vTail = ("?" + vSplit.query) if vSplit.query else ""
        self.mRedirect(vPath + "/" + vTail, pStatus=301)
        return

      if vPath in ("/auth/login/", "/auth/register/", "/auth/recover/"):
        dSession = self.mGetWebSession()
        if dSession and vPath == "/auth/login/":
          vNext = fSafeNextPath(dQuery.get("next", [""])[0])
          vHome = "/admin/dashboard/overview/" if dSession["user"]["is_admin"] else "/user/dashboard/overview/"
          self.mRedirect(vNext or vHome, pStatus=302)
          return
        self.mServeFrontendIndex()
        return

      dSession = self.mGetWebSession()
      if vPath == "/":
        if not dSession:
          self.mRedirect("/auth/login/", pStatus=302)
          return
        vHome = "/admin/dashboard/overview/" if dSession["user"]["is_admin"] else "/user/dashboard/overview/"
        self.mRedirect(vHome, pStatus=302)
        return

      if vPath in ("/admin/dashboard", "/admin/dashboard/", "/user/dashboard", "/user/dashboard/"):
        if not dSession:
          vDesired = "/admin/dashboard/overview/" if vPath.startswith("/admin/") else "/user/dashboard/overview/"
          self.mRedirect("/auth/login/?next=" + urllib.parse.quote(vDesired, safe=""), pStatus=302)
          return
        vHome = "/admin/dashboard/overview/" if dSession["user"]["is_admin"] else "/user/dashboard/overview/"
        self.mRedirect(vHome, pStatus=302)
        return

      vMatchDash = re.fullmatch(r"/(admin|user)/dashboard/([a-z0-9_-]+)(/?)", vPath)
      if vMatchDash:
        vBoardReq = vMatchDash.group(1)
        vTabReq = vMatchDash.group(2)
        if vTabReq not in sTabsAdmin and vTabReq not in sTabsUser:
          self.mSendBytes(404, "Not found", "text/plain; charset=utf-8")
          return
        vSlash = vMatchDash.group(3)
        vTail = ("?" + vSplit.query) if vSplit.query else ""
        if not vSlash:
          self.mRedirect(f"/{vBoardReq}/dashboard/{vTabReq}/{vTail}", pStatus=301)
          return
        if not dSession:
          vFullTarget = vPath + vTail
          self.mRedirect("/auth/login/?next=" + urllib.parse.quote(vFullTarget, safe=""), pStatus=302)
          return
        vIsAdmin = dSession["user"]["is_admin"]
        if vIsAdmin and vBoardReq == "user":
          vTargetTab = vTabReq if vTabReq in sTabsAdmin else "overview"
          self.mRedirect(f"/admin/dashboard/{vTargetTab}/{vTail}", pStatus=302)
          return
        if (not vIsAdmin) and vBoardReq == "admin":
          vTargetTab = vTabReq if vTabReq in sTabsUser else "overview"
          self.mRedirect(f"/user/dashboard/{vTargetTab}/{vTail}", pStatus=302)
          return
        sAllowed = sTabsAdmin if vIsAdmin else sTabsUser
        if vTabReq not in sAllowed:
          vHome = "/admin/dashboard/overview/" if vIsAdmin else "/user/dashboard/overview/"
          self.mRedirect(vHome, pStatus=302)
          return
        self.mServeFrontendIndex()
        return

      self.mSendBytes(404, "Not found", "text/plain; charset=utf-8")
    except DatabaseBusy:
      self.mSendJSON(503, {"error": "database_busy", "message": "Database is temporarily busy"}, {"Retry-After": "3"})
    except Exception as vError:
      fLogError(f"GET {vPath} failed: {vError}")
      self.mSendJSON(500, {"error": "internal_error", "message": "Internal server error"})
    finally:
      pass

  def do_POST(self):
    self.mDispatchMutating("POST")

  def do_PUT(self):
    self.mDispatchMutating("PUT")

  def do_PATCH(self):
    self.mDispatchMutating("PATCH")

  def do_DELETE(self):
    self.mDispatchMutating("DELETE")

  def mDispatchMutating(self, pMethod):
    vSplit = urllib.parse.urlsplit(self.path)
    vPath = vSplit.path or "/"
    try:
      if self.mEnsureHTTPSOrRedirect(vPath):
        return
      if not vPath.startswith("/api/"):
        self.mSendJSON(405, {"error": "method_not_allowed"})
        return
      self.mHandleMutatingAPI(pMethod, vPath)
    except OverflowError:
      self.mSendJSON(413, {"error": "payload_too_large", "message": "Payload exceeds maximum allowed size"})
    except ValueError as vValErr:
      self.mSendJSON(400, {"error": "bad_request", "message": str(vValErr)})
    except PasswordHashBusy:
      self.mSendJSON(503, {"error": "server_busy", "message": "Authentication busy; retry shortly"}, {"Retry-After": "2"})
    except DatabaseBusy:
      self.mSendJSON(503, {"error": "database_busy", "message": "Database busy; retry shortly"}, {"Retry-After": "3"})
    except Exception as vError:
      fLogError(f"{pMethod} {vPath} failed: {vError}")
      self.mSendJSON(500, {"error": "internal_error", "message": "Internal server error"})
    finally:
      pass

  # --------------------------------------------------------
  # API ROUTING (GET)
  # --------------------------------------------------------

  def mHandleGetAPI(self, pPath, pdQuery):
    if pPath == "/api/auth/session":
      dSession = self.mGetWebSession()
      dSettings = fGetSettingsDict()
      vAllowReg = dSettings.get("allow_registration") == "1"
      vSmtpOn = dSettings.get("smtp_enabled") == "1" and bool(dSettings.get("smtp_host"))
      if not dSession:
        self.mSendJSON(200, {
          "authenticated": False,
          "allow_registration": vAllowReg,
          "smtp_enabled": vSmtpOn,
          "version": cVersion,
        })
        return
      self.mSendJSON(200, {
        "authenticated": True,
        "csrf": dSession["csrf_token"],
        "user": dSession["user"],
        "allow_registration": vAllowReg,
        "smtp_enabled": vSmtpOn,
        "version": cVersion,
      })
      return

    if pPath == "/api/ingest/ping":
      self.mHandleIngestPing()
      return

    if pPath in ("/api/doc", "/api/doc/"):
      dSession = self.mGetWebSession()
      if not dSession:
        self.mRedirect("/auth/login/?next=%2Fapi%2Fdoc%2F", pStatus=302)
        return
      if pPath == "/api/doc":
        self.mRedirect("/api/doc/", pStatus=301)
        return
      self.mSendBytes(200, fRenderSwaggerHTML(), "text/html; charset=utf-8", {"Cache-Control": "no-store"})
      return

    if pPath == "/api/doc/openapi.json":
      dSession = self.mRequireSessionAPI(pRequireAdmin=False)
      if not dSession:
        return
      self.mSendJSON(200, fBuildOpenAPISpec("/"))
      return

    if pPath == "/api/user/overview":
      dSession = self.mRequireSessionAPI(pRequireAdmin=False)
      if not dSession:
        return
      self.mSendJSON(200, fBuildOverviewData(pIncludeAdminMetrics=False))
      return

    if pPath == "/api/user/sessions":
      dSession = self.mRequireSessionAPI(pRequireAdmin=False)
      if not dSession:
        return
      self.mSendJSON(200, fQuerySessions(pdQuery))
      return

    vMatchExport = re.fullmatch(r"/api/user/sessions/([A-Za-z0-9_@.%:-]+)/export", pPath)
    if vMatchExport:
      dSession = self.mRequireSessionAPI(pRequireAdmin=False)
      if not dSession:
        return
      vSessionUID = urllib.parse.unquote(vMatchExport.group(1))
      vFmt = str(pdQuery.get("format", ["jsonl"])[0] or "jsonl").lower()
      dSessRow, ldEvents = fLoadSingleSessionWithEvents(vSessionUID)
      if not dSessRow:
        self.mSendJSON(404, {"error": "session_not_found", "message": "Session not found"})
        return
      vSafeFileBase = re.sub(r"[^A-Za-z0-9_@.-]", "_", vSessionUID)
      if vFmt == "md":
        vMd = fExportSessionMarkdown(dSessRow, ldEvents)
        self.mSendBytes(
          200,
          vMd,
          "text/markdown; charset=utf-8",
          {
            "Cache-Control": "no-store",
            "Content-Disposition": f'attachment; filename="{vSafeFileBase}.md"',
          },
        )
      else:
        vJsonl = fExportSessionJSONL(dSessRow, ldEvents)
        self.mSendBytes(
          200,
          vJsonl,
          "application/x-ndjson; charset=utf-8",
          {
            "Cache-Control": "no-store",
            "Content-Disposition": f'attachment; filename="{vSafeFileBase}.jsonl"',
          },
        )
      return

    vMatchDetail = re.fullmatch(r"/api/user/sessions/([A-Za-z0-9_@.%:-]+)", pPath)
    if vMatchDetail:
      dSession = self.mRequireSessionAPI(pRequireAdmin=False)
      if not dSession:
        return
      vSessionUID = urllib.parse.unquote(vMatchDetail.group(1))
      if "raw_seq" in pdQuery or "match" in pdQuery:
        dResult = fQuerySessionEvidence(vSessionUID, pdQuery)
        self.mSendJSON(200 if dResult is not None else 404, dResult if dResult is not None else {"error": "event_not_found"})
        return
      dSessRow, ldEvents = fLoadSingleSessionWithEvents(vSessionUID, pdQuery)
      if not dSessRow:
        self.mSendJSON(404, {"error": "session_not_found", "message": "Session not found"})
        return
      ldTimeline, ldIndex = fBuildSessionView(dSessRow, ldEvents)
      if "entry" in pdQuery:
        dEntry = next((d for d in ldTimeline if d["key"] == pdQuery["entry"][0]), None)
        self.mSendJSON(200 if dEntry else 404, {"entry": dEntry} if dEntry else {"error": "event_not_found"})
        return
      if pdQuery.get("compact", [""])[0] == "1":
        fCompactTimeline(ldTimeline)
      self.mSendJSON(200, {
        "session": fSessionSummary(dSessRow, time.time()), "revision": dSessRow["revision"],
        "replace_from": dSessRow["replace_from"], "timeline": ldTimeline, "events": ldIndex,
      })
      return

    if pPath == "/api/user/computers":
      dSession = self.mRequireSessionAPI(pRequireAdmin=False)
      if not dSession:
        return
      self.mSendJSON(200, fQueryComputers())
      return

    if pPath == "/api/admin/overview":
      dSession = self.mRequireSessionAPI(pRequireAdmin=True)
      if not dSession:
        return
      self.mSendJSON(200, fBuildOverviewData(pIncludeAdminMetrics=True))
      return

    if pPath == "/api/admin/ingestion":
      dSession = self.mRequireSessionAPI(pRequireAdmin=True)
      if not dSession:
        return
      self.mHandleAdminGetIngestion()
      return

    if pPath == "/api/admin/users":
      dSession = self.mRequireSessionAPI(pRequireAdmin=True)
      if not dSession:
        return
      self.mHandleAdminListUsers()
      return

    if pPath == "/api/admin/settings":
      dSession = self.mRequireSessionAPI(pRequireAdmin=True)
      if not dSession:
        return
      self.mHandleAdminGetSettings()
      return

    if pPath == "/api/admin/audit":
      dSession = self.mRequireSessionAPI(pRequireAdmin=True)
      if not dSession:
        return
      self.mHandleAdminGetAudit()
      return

    self.mSendJSON(404, {"error": "not_found", "message": "Endpoint not found"})

  # --------------------------------------------------------
  # API ROUTING (POST / PUT / PATCH / DELETE)
  # --------------------------------------------------------

  def mHandleMutatingAPI(self, pMethod, pPath):
    if pMethod == "POST" and pPath == "/api/ingest/ping":
      self.mHandleIngestPing()
      return

    if pMethod == "POST" and pPath == "/api/ingest/batch":
      self.mHandleIngestBatch()
      return

    if pMethod == "POST" and pPath == "/api/auth/login":
      self.mHandleAuthLogin()
      return

    if pMethod == "POST" and pPath == "/api/auth/logout":
      self.mHandleAuthLogout()
      return

    if pMethod == "POST" and pPath == "/api/auth/register":
      self.mHandleAuthRegister()
      return

    if pMethod == "POST" and pPath == "/api/auth/recover":
      self.mHandleAuthRecover()
      return

    if pMethod == "POST" and pPath == "/api/auth/reset":
      self.mHandleAuthReset()
      return

    if pMethod == "PATCH" and pPath == "/api/user/account":
      dSession = self.mRequireSessionAPI(pRequireAdmin=False, pCheckCSRF=True)
      if not dSession:
        return
      self.mHandleUserPatchAccount(dSession)
      return

    if (pMethod, pPath) in (
      ("POST", "/api/admin/sessions/deletion-preview"),
      ("DELETE", "/api/admin/sessions"),
    ):
      dSession = self.mRequireSessionAPI(pRequireAdmin=True, pCheckCSRF=True)
      if not dSession:
        return
      try:
        dResult = fSessionDeletion(dSession, self.mReadJSONBody(), self.mGetIPSource(), pMethod == "DELETE")
      except SessionSelectionChanged:
        self.mSendJSON(409, {"error": "selection_changed", "message": "Selection changed or preview expired"})
        return
      except PermissionError:
        self.mSendJSON(403, {"error": "admin_required"})
        return
      except ValueError:
        self.mSendJSON(400, {"error": "invalid_selection", "message": "Invalid session selection or confirmation"})
        return
      self.mSendJSON(200, dResult)
      return

    if pMethod == "POST" and pPath == "/api/admin/ingestion/reveal-token":
      dSession = self.mRequireSessionAPI(pRequireAdmin=True, pCheckCSRF=True)
      if not dSession:
        return
      self.mHandleAdminRevealToken(dSession)
      return

    if pMethod == "POST" and pPath == "/api/admin/ingestion/rotate-token":
      dSession = self.mRequireSessionAPI(pRequireAdmin=True, pCheckCSRF=True)
      if not dSession:
        return
      self.mHandleAdminRotateToken(dSession)
      return

    if pMethod == "POST" and pPath == "/api/admin/users":
      dSession = self.mRequireSessionAPI(pRequireAdmin=True, pCheckCSRF=True)
      if not dSession:
        return
      self.mHandleAdminCreateUser(dSession)
      return

    vMatchUserAdmin = re.fullmatch(r"/api/admin/users/(\d+)", pPath)
    if vMatchUserAdmin and pMethod in ("PATCH", "DELETE"):
      dSession = self.mRequireSessionAPI(pRequireAdmin=True, pCheckCSRF=True)
      if not dSession:
        return
      vTargetUserId = int(vMatchUserAdmin.group(1))
      if pMethod == "PATCH":
        self.mHandleAdminPatchUser(dSession, vTargetUserId)
      else:
        self.mHandleAdminDeleteUser(dSession, vTargetUserId)
      return

    if pMethod == "PUT" and pPath == "/api/admin/settings":
      dSession = self.mRequireSessionAPI(pRequireAdmin=True, pCheckCSRF=True)
      if not dSession:
        return
      self.mHandleAdminPutSettings(dSession)
      return

    self.mSendJSON(404, {"error": "not_found", "message": "Endpoint not found"})

  # --------------------------------------------------------
  # INGESTION HANDLERS
  # --------------------------------------------------------

  def mVerifyIngestRequest(self):
    vClientIP = self.mGetIPSource()
    vNetKey = "ingest-fail:" + fNetworkRateLimitKey(vClientIP)
    if fRateLimitExceeded(vNetKey + ":gate", 30, 60):
      self.mSendJSON(429, {"error": "rate_limited", "message": "Too many failed ingestion requests"})
      return None
    dToken = fAuthenticateIngestToken(self.headers, vClientIP)
    if dToken is None:
      fRateLimitConsume(vNetKey + ":gate", 30, 60)
      vExceededLog = fRateLimitConsume(vNetKey + ":log", 15, 60)
      fRecordIngestRejection(
        vClientIP,
        "invalid_token",
        self.headers.get("User-Agent", ""),
        pShouldLog=not vExceededLog,
      )
      self.mSendJSON(401, {"error": "invalid_ingest_token", "message": "Invalid or revoked ingestion token"})
      return None
    return dToken

  def mHandleIngestPing(self):
    dToken = self.mVerifyIngestRequest()
    if dToken is None:
      return
    self.mSendJSON(200, {
      "status": "ok",
      "service": cAppName,
      "version": cVersion,
      "e2e_scheme": cSchemeE2EVault,
      "server_time": fFormatDateNative(),
    })

  def mHandleIngestBatch(self):
    vClientIP = self.mGetIPSource()
    vNetKey = "ingest-fail:" + fNetworkRateLimitKey(vClientIP)
    if fRateLimitExceeded(vNetKey + ":gate", 30, 60):
      self.mSendJSON(429, {"error": "rate_limited", "message": "Too many failed ingestion requests"})
      return
    dBody = self.mReadJSONBody(pMaxBytes=cMaxBytesJSONIngest)
    if isinstance(dBody, dict) and "e2e" in dBody:
      vOk, vReason, dPayloadOut, vStatus = fProcessEncryptedIngestBatch(dBody, vClientIP)
      if not vOk:
        if vStatus == 401:
          fRateLimitConsume(vNetKey + ":gate", 30, 60)
        vExceededLog = fRateLimitConsume(vNetKey + ":log", 15, 60)
        fRecordIngestRejection(
          vClientIP,
          vReason or "e2e_rejected",
          self.headers.get("User-Agent", ""),
          pShouldLog=not vExceededLog,
        )
      self.mSendJSON(vStatus, dPayloadOut)
      return
    dToken = self.mVerifyIngestRequest()
    if dToken is None:
      return
    dResult = fIngestBatch(dBody, vClientIP)
    self.mSendJSON(200, dResult)

  # --------------------------------------------------------
  # AUTHENTICATION HANDLERS
  # --------------------------------------------------------

  def mHandleAuthLogin(self):
    vIP = self.mGetIPSource()
    vUA = str(self.headers.get("User-Agent") or "")
    vNetKey = "login:" + fNetworkRateLimitKey(vIP)
    if fRateLimitConsume(vNetKey, 15, 300):
      self.mSendJSON(429, {"error": "rate_limited", "message": "Too many sign-in attempts; wait a few minutes"})
      return

    dBody = self.mReadJSONBody()
    vEmail = str(dBody.get("email") or "").strip().lower()
    vPassword = str(dBody.get("password") or "")
    vNext = fSafeNextPath(dBody.get("next") or "")

    if not vEmail or not vPassword or len(vEmail) > 254 or len(vPassword) > 512:
      self.mSendJSON(400, {"error": "credentials_required", "message": "Email and password are required"})
      return

    vConn = fConnectDB()
    vCursor = None
    dUser = None
    try:
      vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
      vCursor.execute(
        "SELECT id, email, name, password_hash, password_salt, password_iterations, "
        "is_admin, active, language FROM users WHERE LOWER(email) = %s",
        (vEmail,),
      )
      dRow = vCursor.fetchone()
      if dRow:
        dUser = dict(dRow)
    finally:
      if vCursor is not None:
        try:
          vCursor.close()
        except Exception:
          pass
      vConn.close()

    if not dUser:
      fHashPassword("dummy-constant-time-mitigation")
      fRecordLoginAttempt(vEmail, False, "unknown_email", vIP, vUA, None)
      self.mSendJSON(401, {"error": "invalid_credentials", "message": "Incorrect email or password"})
      return

    if not dUser.get("active"):
      fRecordLoginAttempt(vEmail, False, "account_disabled", vIP, vUA, dUser["id"])
      self.mSendJSON(403, {"error": "account_disabled", "message": "This account is disabled"})
      return

    if not fVerifyPassword(vPassword, dUser["password_hash"], dUser["password_salt"], dUser["password_iterations"]):
      fRecordLoginAttempt(vEmail, False, "wrong_password", vIP, vUA, dUser["id"])
      self.mSendJSON(401, {"error": "invalid_credentials", "message": "Incorrect email or password"})
      return

    vRawToken, vCsrf, vMaxAge = fCreateWebSession(dUser["id"], vIP, vUA)
    fRecordLoginAttempt(vEmail, True, "ok", vIP, vUA, dUser["id"])
    vSecureAttr = "; Secure" if self.mIsHTTPS() else ""
    vCookieHeader = (
      f"{cCookieSessionName}={vRawToken}; HttpOnly; Path=/; Max-Age={vMaxAge}; SameSite=Lax{vSecureAttr}"
    )
    vDefaultHome = "/admin/dashboard/overview/" if bool(dUser["is_admin"]) else "/user/dashboard/overview/"
    self.mSendJSON(
      200,
      {
        "status": "ok",
        "csrf": vCsrf,
        "redirect": vNext or vDefaultHome,
        "is_admin": bool(dUser["is_admin"]),
      },
      {"Set-Cookie": vCookieHeader},
    )

  def mHandleAuthLogout(self):
    vToken = fReadSessionCookie(self.headers)
    if vToken:
      vConn = fConnectDB()
      vCursor = None
      try:
        vCursor = vConn.cursor()
        vCursor.execute("DELETE FROM web_sessions WHERE token_hash = %s", (fHashSHA256Hex(vToken),))
        vConn.commit()
      except Exception:
        vConn.rollback()
      finally:
        if vCursor is not None:
          try:
            vCursor.close()
          except Exception:
            pass
        vConn.close()
    vSecureAttr = "; Secure" if self.mIsHTTPS() else ""
    vClearCookie = f"{cCookieSessionName}=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax{vSecureAttr}"
    self.mSendJSON(200, {"status": "ok"}, {"Set-Cookie": vClearCookie})

  def mHandleAuthRegister(self):
    vIP = self.mGetIPSource()
    if fRateLimitConsume("register:" + fNetworkRateLimitKey(vIP), 8, 600):
      self.mSendJSON(429, {"error": "rate_limited", "message": "Too many registration attempts"})
      return
    dSettings = fGetSettingsDict()
    if dSettings.get("allow_registration") != "1":
      self.mSendJSON(403, {"error": "registration_disabled", "message": "Self-registration is disabled on this server"})
      return
    dBody = self.mReadJSONBody()
    vEmail = str(dBody.get("email") or "").strip().lower()
    vName = fCleanFieldText(dBody.get("name"), 128) or vEmail.split("@")[0]
    vPassword = str(dBody.get("password") or "")
    vLanguage = str(dBody.get("language") or cLanguageDefault).strip()
    if vLanguage not in cLanguagesSupported:
      vLanguage = cLanguageDefault

    if not cPatternEmail.fullmatch(vEmail) or len(vEmail) > 254:
      self.mSendJSON(400, {"error": "invalid_email", "message": "Enter a valid email address"})
      return
    if not fValidatePasswordPolicy(vPassword):
      self.mSendJSON(400, {"error": "weak_password", "message": "Password does not meet security policy"})
      return

    vHash, vSalt, vIters = fHashPassword(vPassword)
    vConn = fConnectDB()
    vCursor = None
    try:
      vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
      vCursor.execute("SELECT id FROM users WHERE LOWER(email) = %s", (vEmail,))
      if vCursor.fetchone():
        self.mSendJSON(409, {"error": "email_exists", "message": "An account with this email already exists"})
        return
      vCursor.execute(
        "INSERT INTO users (email, name, password_hash, password_salt, password_iterations, "
        "is_admin, active, language, must_change_password, created_at) "
        "VALUES (%s, %s, %s, %s, %s, 0, 1, %s, 0, %s) RETURNING id",
        (vEmail, vName, vHash, vSalt, vIters, vLanguage, fFormatDateNative()),
      )
      vConn.commit()
      self.mSendJSON(200, {"status": "ok"})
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

  def mHandleAuthRecover(self):
    vIP = self.mGetIPSource()
    if fRateLimitConsume("recover:" + fNetworkRateLimitKey(vIP), 6, 600):
      self.mSendJSON(429, {"error": "rate_limited", "message": "Too many recovery requests"})
      return
    dSettings = fGetSettingsDict()
    if dSettings.get("smtp_enabled") != "1" or not dSettings.get("smtp_host"):
      self.mSendJSON(400, {"error": "smtp_not_configured", "message": "SMTP recovery is not configured; contact an administrator"})
      return
    dBody = self.mReadJSONBody()
    vEmail = str(dBody.get("email") or "").strip().lower()
    if not cPatternEmail.fullmatch(vEmail):
      self.mSendJSON(200, {"status": "ok"})
      return

    vConn = fConnectDB()
    vCursor = None
    try:
      vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
      vCursor.execute("SELECT id, email, active FROM users WHERE LOWER(email) = %s", (vEmail,))
      dUser = vCursor.fetchone()
      if dUser and dUser["active"]:
        vRawToken = secrets.token_urlsafe(32)
        vTokenHash = fHashSHA256Hex(vRawToken)
        vNowEpoch = time.time()
        vCursor.execute(
          "INSERT INTO password_resets (user_id, token_hash, source_ip, used, created_at, expires_at) "
          "VALUES (%s, %s, %s, 0, %s, %s)",
          (
            int(dUser["id"]),
            vTokenHash,
            fCleanFieldText(vIP, 128),
            fFormatDateNative(vNowEpoch),
            fFormatDateNative(vNowEpoch + 1800),
          ),
        )
        vConn.commit()
        vHost = str(self.headers.get("Host") or "localhost")
        vLink = f"https://{vHost}/auth/recover/?token={urllib.parse.quote(vRawToken, safe='')}"
        fSendEmailAsync(
          dUser["email"],
          "OSPal Vault — Password recovery",
          f"Use the following link within 30 minutes to reset your OSPal Vault password:\n\n{vLink}\n",
        )
    except Exception:
      vConn.rollback()
    finally:
      if vCursor is not None:
        try:
          vCursor.close()
        except Exception:
          pass
      vConn.close()
    self.mSendJSON(200, {"status": "ok"})

  def mHandleAuthReset(self):
    vIP = self.mGetIPSource()
    if fRateLimitConsume("reset:" + fNetworkRateLimitKey(vIP), 10, 600):
      self.mSendJSON(429, {"error": "rate_limited", "message": "Too many attempts"})
      return
    dBody = self.mReadJSONBody()
    vRawToken = str(dBody.get("token") or "").strip()
    vNewPassword = str(dBody.get("password") or "")
    if not vRawToken or not fValidatePasswordPolicy(vNewPassword):
      self.mSendJSON(400, {"error": "invalid_reset", "message": "Invalid token or weak password"})
      return
    vHash, vSalt, vIters = fHashPassword(vNewPassword)
    vTokenHash = fHashSHA256Hex(vRawToken)
    vNow = fFormatDateNative()

    vConn = fConnectDB()
    vCursor = None
    try:
      vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
      vCursor.execute(
        "SELECT id, user_id, expires_at, used FROM password_resets WHERE token_hash = %s FOR UPDATE",
        (vTokenHash,),
      )
      dReset = vCursor.fetchone()
      if not dReset or dReset["used"] or str(dReset["expires_at"]) < vNow:
        vConn.rollback()
        self.mSendJSON(400, {"error": "token_expired", "message": "Recovery token is invalid or expired"})
        return
      vCursor.execute(
        "UPDATE password_resets SET used = 1, used_at = %s WHERE id = %s",
        (vNow, int(dReset["id"])),
      )
      vCursor.execute(
        "UPDATE users SET password_hash = %s, password_salt = %s, password_iterations = %s, "
        "must_change_password = 0 WHERE id = %s",
        (vHash, vSalt, vIters, int(dReset["user_id"])),
      )
      vCursor.execute("DELETE FROM web_sessions WHERE user_id = %s", (int(dReset["user_id"]),))
      vConn.commit()
      self.mSendJSON(200, {"status": "ok"})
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

  # --------------------------------------------------------
  # USER & ADMIN ACCOUNT / SETTINGS HANDLERS
  # --------------------------------------------------------

  def mHandleUserPatchAccount(self, pdSession):
    dBody = self.mReadJSONBody()
    vUserId = int(pdSession["user"]["id"])
    vName = dBody.get("name")
    vLanguage = dBody.get("language")
    vPwdCurrent = str(dBody.get("password_current") or "")
    vPwdNew = str(dBody.get("password_new") or "")

    vNewHash, vNewSalt, vNewIters = "", "", 0
    if vPwdNew:
      if not vPwdCurrent:
        self.mSendJSON(400, {"error": "current_password_required", "message": "Current password is required"})
        return
      if not fValidatePasswordPolicy(vPwdNew):
        self.mSendJSON(400, {"error": "weak_password", "message": "New password does not meet policy"})
        return

    vConn = fConnectDB()
    vCursor = None
    try:
      vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
      vCursor.execute(
        "SELECT password_hash, password_salt, password_iterations FROM users WHERE id = %s FOR UPDATE",
        (vUserId,),
      )
      dRow = vCursor.fetchone()
      if not dRow:
        self.mSendJSON(404, {"error": "user_not_found"})
        return
      if vPwdNew:
        if not fVerifyPassword(vPwdCurrent, dRow["password_hash"], dRow["password_salt"], dRow["password_iterations"]):
          vConn.rollback()
          self.mSendJSON(401, {"error": "wrong_current_password", "message": "Current password is incorrect"})
          return
        vNewHash, vNewSalt, vNewIters = fHashPassword(vPwdNew)
        vCursor.execute(
          "UPDATE users SET password_hash = %s, password_salt = %s, password_iterations = %s, "
          "must_change_password = 0 WHERE id = %s",
          (vNewHash, vNewSalt, vNewIters, vUserId),
        )
        vCursor.execute(
          "DELETE FROM web_sessions WHERE user_id = %s AND id <> %s",
          (vUserId, int(pdSession["session_id"])),
        )
      if isinstance(vName, str) and vName.strip():
        vCursor.execute("UPDATE users SET name = %s WHERE id = %s", (fCleanFieldText(vName, 128), vUserId))
      if isinstance(vLanguage, str) and vLanguage in cLanguagesSupported:
        vCursor.execute("UPDATE users SET language = %s WHERE id = %s", (vLanguage, vUserId))
      vConn.commit()
      self.mSendJSON(200, {"status": "ok"})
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

  def mHandleAdminGetIngestion(self):
    vConn = fConnectDB()
    vCursor = None
    try:
      vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
      vCursor.execute(
        "SELECT id, label, token_hint, active, created_at, last_used_at, last_source_ip "
        "FROM ingest_tokens WHERE active = 1 ORDER BY id DESC LIMIT 1"
      )
      dToken = vCursor.fetchone()
      vCursor.execute(
        "SELECT source_ip, reason, user_agent, created_at "
        "FROM ingest_rejections ORDER BY created_at DESC LIMIT 25"
      )
      ldRejections = [
        {
          "source_ip": dRej["source_ip"],
          "reason": dRej["reason"],
          "user_agent": dRej["user_agent"],
          "created_at": fFormatDateDisplay(dRej["created_at"]),
        }
        for dRej in vCursor.fetchall()
      ]
      dCertInfo = fGetCertificateFingerprint()
      vHostHeader = str(self.headers.get("Host") or "").split(":")[0].strip()
      self.mSendJSON(200, {
        "detected_host": vHostHeader,
        "public_port": int(os.environ.get("OSPALVAULT_PUBLIC_HTTPS_PORT", "443") or "443"),
        "tls": dCertInfo,
        "token": {
          "id": int(dToken["id"]) if dToken else 0,
          "label": str(dToken["label"]) if dToken else "",
          "token_hint": str(dToken["token_hint"]) if dToken else "",
          "created_at": fFormatDateDisplay(dToken["created_at"]) if dToken else "",
          "last_used_at": fFormatDateDisplay(dToken["last_used_at"]) if (dToken and dToken["last_used_at"]) else "",
          "last_source_ip": str(dToken["last_source_ip"]) if dToken else "",
        },
        "recent_rejections": ldRejections,
      })
    finally:
      if vCursor is not None:
        try:
          vCursor.close()
        except Exception:
          pass
      vConn.close()

  def mHandleAdminRevealToken(self, pdSession):
    vConn = fConnectDB()
    vCursor = None
    try:
      vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
      vCursor.execute(
        "SELECT id, token_enc, token_hint FROM ingest_tokens WHERE active = 1 ORDER BY id DESC LIMIT 1"
      )
      dRow = vCursor.fetchone()
      if not dRow:
        self.mSendJSON(404, {"error": "token_missing", "message": "No active ingestion token"})
        return
      vPlain = fDecryptSecret(dRow["token_enc"], "ingest_token")
      if not vPlain:
        self.mSendJSON(500, {"error": "token_decrypt_failed", "message": "Could not decrypt ingestion token; rotate it to generate a fresh one"})
        return
      fRecordAdminAction(pdSession, "reveal_ingest_token", f"Revealed token {dRow['token_hint']}", self.mGetIPSource())
      self.mSendJSON(200, {"ingest_token": vPlain})
    finally:
      if vCursor is not None:
        try:
          vCursor.close()
        except Exception:
          pass
      vConn.close()

  def mHandleAdminRotateToken(self, pdSession):
    vNow = fFormatDateNative()
    vNewRaw = fGenerateIngestTokenValue()
    vTokenHash = fHashSHA256Hex(vNewRaw)
    vTokenEnc = fEncryptSecret(vNewRaw, "ingest_token")
    vTokenHint = vNewRaw[:7] + "..." + vNewRaw[-6:]

    vConn = fConnectDB()
    vCursor = None
    try:
      vCursor = vConn.cursor()
      vCursor.execute("UPDATE ingest_tokens SET active = 0, revoked_at = %s WHERE active = 1", (vNow,))
      vCursor.execute(
        "INSERT INTO ingest_tokens (label, token_hash, token_enc, token_hint, active, created_at) "
        "VALUES (%s, %s, %s, %s, 1, %s)",
        ("Rotated Corp Token", vTokenHash, vTokenEnc, vTokenHint, vNow),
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

    fRecordAdminAction(pdSession, "rotate_ingest_token", f"Rotated ingestion token to {vTokenHint}", self.mGetIPSource())
    self.mSendJSON(200, {
      "status": "ok",
      "ingest_token": vNewRaw,
      "token_hint": vTokenHint,
      "created_at": fFormatDateDisplay(vNow),
    })

  def mHandleAdminListUsers(self):
    vConn = fConnectDB()
    vCursor = None
    try:
      vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
      vCursor.execute(
        "SELECT id, email, name, is_admin, active, language, created_at, last_login "
        "FROM users ORDER BY is_admin DESC, id ASC"
      )
      ldUsers = []
      for dRow in vCursor.fetchall():
        ldUsers.append({
          "id": int(dRow["id"]),
          "email": dRow["email"],
          "name": dRow["name"],
          "is_admin": bool(dRow["is_admin"]),
          "active": bool(dRow["active"]),
          "language": dRow["language"],
          "created_at": fFormatDateDisplay(dRow["created_at"]),
          "last_login": fFormatDateDisplay(dRow["last_login"]) if dRow["last_login"] else "",
        })
      self.mSendJSON(200, {"users": ldUsers})
    finally:
      if vCursor is not None:
        try:
          vCursor.close()
        except Exception:
          pass
      vConn.close()

  def mHandleAdminCreateUser(self, pdSession):
    dBody = self.mReadJSONBody()
    vEmail = str(dBody.get("email") or "").strip().lower()
    vName = fCleanFieldText(dBody.get("name"), 128) or vEmail.split("@")[0]
    vPassword = str(dBody.get("password") or "")
    vIsAdmin = 1 if bool(dBody.get("is_admin")) else 0

    if not cPatternEmail.fullmatch(vEmail) or len(vEmail) > 254:
      self.mSendJSON(400, {"error": "invalid_email", "message": "Invalid email address"})
      return
    if not fValidatePasswordPolicy(vPassword):
      self.mSendJSON(400, {"error": "weak_password", "message": "Password does not meet security policy"})
      return

    vHash, vSalt, vIters = fHashPassword(vPassword)
    vConn = fConnectDB()
    vCursor = None
    try:
      vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
      vCursor.execute("SELECT id FROM users WHERE LOWER(email) = %s", (vEmail,))
      if vCursor.fetchone():
        self.mSendJSON(409, {"error": "email_exists", "message": "Email already exists"})
        return
      vCursor.execute(
        "INSERT INTO users (email, name, password_hash, password_salt, password_iterations, "
        "is_admin, active, language, must_change_password, created_at) "
        "VALUES (%s, %s, %s, %s, %s, %s, 1, 'en-US', 0, %s) RETURNING id",
        (vEmail, vName, vHash, vSalt, vIters, vIsAdmin, fFormatDateNative()),
      )
      vNewId = int(vCursor.fetchone()["id"])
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

    fRecordAdminAction(pdSession, "create_user", f"Created user {vEmail} (admin={bool(vIsAdmin)})", self.mGetIPSource())
    self.mSendJSON(200, {"status": "ok", "id": vNewId})

  def mHandleAdminPatchUser(self, pdSession, pTargetUserId):
    dBody = self.mReadJSONBody()
    vNewPassword = str(dBody.get("password") or "")
    vNewHash, vNewSalt, vNewIters = "", "", 0
    if vNewPassword:
      if not fValidatePasswordPolicy(vNewPassword):
        self.mSendJSON(400, {"error": "weak_password", "message": "Password does not meet security policy"})
        return
      vNewHash, vNewSalt, vNewIters = fHashPassword(vNewPassword)

    vConn = fConnectDB()
    vCursor = None
    try:
      vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
      vCursor.execute("SELECT id, email, is_admin, active FROM users WHERE id = %s FOR UPDATE", (pTargetUserId,))
      dTarget = vCursor.fetchone()
      if not dTarget:
        self.mSendJSON(404, {"error": "user_not_found"})
        return

      vNextAdmin = int(bool(dBody["is_admin"])) if "is_admin" in dBody else int(dTarget["is_admin"])
      vNextActive = int(bool(dBody["active"])) if "active" in dBody else int(dTarget["active"])

      if dTarget["is_admin"] and (not vNextAdmin or not vNextActive):
        vCursor.execute(
          "SELECT COUNT(*) AS cnt FROM users WHERE is_admin = 1 AND active = 1 AND id <> %s",
          (pTargetUserId,),
        )
        if int((vCursor.fetchone() or {}).get("cnt") or 0) == 0:
          vConn.rollback()
          self.mSendJSON(400, {"error": "last_admin", "message": "Cannot disable or demote the last active administrator"})
          return

      vCursor.execute(
        "UPDATE users SET is_admin = %s, active = %s WHERE id = %s",
        (vNextAdmin, vNextActive, pTargetUserId),
      )
      if "name" in dBody and isinstance(dBody["name"], str) and dBody["name"].strip():
        vCursor.execute(
          "UPDATE users SET name = %s WHERE id = %s",
          (fCleanFieldText(dBody["name"], 128), pTargetUserId),
        )
      if vNewPassword:
        vCursor.execute(
          "UPDATE users SET password_hash = %s, password_salt = %s, password_iterations = %s WHERE id = %s",
          (vNewHash, vNewSalt, vNewIters, pTargetUserId),
        )
      if not vNextActive or vNewPassword:
        vCursor.execute("DELETE FROM web_sessions WHERE user_id = %s", (pTargetUserId,))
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

    fRecordAdminAction(
      pdSession,
      "update_user",
      f"Updated user #{pTargetUserId} ({dTarget['email']})",
      self.mGetIPSource(),
    )
    self.mSendJSON(200, {"status": "ok"})

  def mHandleAdminDeleteUser(self, pdSession, pTargetUserId):
    if pTargetUserId == int(pdSession["user"]["id"]):
      self.mSendJSON(400, {"error": "cannot_delete_self", "message": "You cannot delete your own active account"})
      return
    vConn = fConnectDB()
    vCursor = None
    try:
      vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
      vCursor.execute("SELECT id, email, is_admin, active FROM users WHERE id = %s FOR UPDATE", (pTargetUserId,))
      dTarget = vCursor.fetchone()
      if not dTarget:
        self.mSendJSON(404, {"error": "user_not_found"})
        return
      if dTarget["is_admin"] and dTarget["active"]:
        vCursor.execute(
          "SELECT COUNT(*) AS cnt FROM users WHERE is_admin = 1 AND active = 1 AND id <> %s",
          (pTargetUserId,),
        )
        if int((vCursor.fetchone() or {}).get("cnt") or 0) == 0:
          vConn.rollback()
          self.mSendJSON(400, {"error": "last_admin", "message": "Cannot delete the last active administrator"})
          return
      vCursor.execute("DELETE FROM users WHERE id = %s", (pTargetUserId,))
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

    fRecordAdminAction(pdSession, "delete_user", f"Deleted user {dTarget['email']}", self.mGetIPSource())
    self.mSendJSON(200, {"status": "ok"})

  def mHandleAdminGetSettings(self):
    dSettings = fGetSettingsDict()
    self.mSendJSON(200, {
      "session_minutes": int(dSettings.get("session_minutes") or "480"),
      "allow_registration": dSettings.get("allow_registration") == "1",
      "retention_days": int(dSettings.get("retention_days") or "0"),
      "disk_warning_percent": int(dSettings.get("disk_warning_percent") or "85"),
      "smtp_enabled": dSettings.get("smtp_enabled") == "1",
      "smtp_host": dSettings.get("smtp_host", ""),
      "smtp_port": int(dSettings.get("smtp_port") or "587"),
      "smtp_tls": dSettings.get("smtp_tls", "starttls"),
      "smtp_user": dSettings.get("smtp_user", ""),
      "smtp_has_password": bool(dSettings.get("smtp_password_enc")),
      "smtp_from": dSettings.get("smtp_from", ""),
    })

  def mHandleAdminPutSettings(self, pdSession):
    dBody = self.mReadJSONBody()
    vSessionMinutes = max(15, min(10080, int(dBody.get("session_minutes") or 480)))
    vAllowReg = "1" if bool(dBody.get("allow_registration")) else "0"
    vRetentionDays = max(0, min(36500, int(dBody.get("retention_days") or 0)))
    vDiskWarn = max(50, min(99, int(dBody.get("disk_warning_percent") or 85)))
    vSmtpEnabled = "1" if bool(dBody.get("smtp_enabled")) else "0"
    vSmtpHost = fCleanFieldText(dBody.get("smtp_host"), 253)
    vSmtpPort = max(1, min(65535, int(dBody.get("smtp_port") or 587)))
    vSmtpTLS = str(dBody.get("smtp_tls") or "starttls").strip().lower()
    if vSmtpTLS not in ("starttls", "ssl", "none"):
      vSmtpTLS = "starttls"
    vSmtpUser = fCleanFieldText(dBody.get("smtp_user"), 254)
    vSmtpFrom = fCleanFieldText(dBody.get("smtp_from"), 254)

    dUpdates = {
      "session_minutes": str(vSessionMinutes),
      "allow_registration": vAllowReg,
      "retention_days": str(vRetentionDays),
      "disk_warning_percent": str(vDiskWarn),
      "smtp_enabled": vSmtpEnabled,
      "smtp_host": vSmtpHost,
      "smtp_port": str(vSmtpPort),
      "smtp_tls": vSmtpTLS,
      "smtp_user": vSmtpUser,
      "smtp_from": vSmtpFrom,
    }
    if "smtp_password" in dBody and str(dBody.get("smtp_password") or "") != "":
      dUpdates["smtp_password_enc"] = fEncryptSecret(str(dBody["smtp_password"]), "smtp_password")

    vNow = fFormatDateNative()
    vConn = fConnectDB()
    vCursor = None
    try:
      vCursor = vConn.cursor()
      for vKey, vVal in dUpdates.items():
        vCursor.execute(
          "INSERT INTO settings (key, value, updated_at) VALUES (%s, %s, %s) "
          "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
          (vKey, vVal, vNow),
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

    fRecordAdminAction(pdSession, "update_settings", f"Updated settings (retention_days={vRetentionDays})", self.mGetIPSource())
    self.mSendJSON(200, {"status": "ok"})

  def mHandleAdminGetAudit(self):
    vConn = fConnectDB()
    vCursor = None
    try:
      vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
      vCursor.execute(
        "SELECT email, action, detail, source_ip, created_at FROM admin_audit ORDER BY created_at DESC LIMIT 100"
      )
      ldActions = [
        {
          "email": dRow["email"],
          "action": dRow["action"],
          "detail": dRow["detail"],
          "source_ip": dRow["source_ip"],
          "created_at": fFormatDateDisplay(dRow["created_at"]),
        }
        for dRow in vCursor.fetchall()
      ]
      vCursor.execute(
        "SELECT email, success, reason, source_ip, user_agent, created_at FROM login_events ORDER BY created_at DESC LIMIT 100"
      )
      ldLogins = [
        {
          "email": dRow["email"],
          "success": bool(dRow["success"]),
          "reason": dRow["reason"],
          "source_ip": dRow["source_ip"],
          "user_agent": dRow["user_agent"],
          "created_at": fFormatDateDisplay(dRow["created_at"]),
        }
        for dRow in vCursor.fetchall()
      ]
      self.mSendJSON(200, {"admin_actions": ldActions, "login_events": ldLogins})
    finally:
      if vCursor is not None:
        try:
          vCursor.close()
        except Exception:
          pass
      vConn.close()


# --------------------------------------------------------
# BACKGROUND HOUSEKEEPING & ENTRYPOINT
# --------------------------------------------------------

def fRunHousekeepingOnce():
  """Cleans expired web sessions, expired reset tokens, and applies optional admin retention."""
  vConn = None
  vCursor = None
  try:
    vNowEpoch = time.time()
    vNow = fFormatDateNative(vNowEpoch)
    v90dAgo = fFormatDateNative(vNowEpoch - 90 * 86400)
    vConn = fConnectDB()
    vCursor = vConn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    vCursor.execute("DELETE FROM web_sessions WHERE expires_at < %s", (vNow,))
    vCursor.execute("DELETE FROM password_resets WHERE expires_at < %s", (vNow,))
    vCursor.execute("DELETE FROM ingest_rejections WHERE created_at < %s", (v90dAgo,))

    dSettings = fGetSettingsDict(vConn)
    vRetentionDays = int(dSettings.get("retention_days") or "0")
    if vRetentionDays > 0:
      vCutoff = fFormatDateNative(vNowEpoch - vRetentionDays * 86400)
      vCursor.execute(
        "SELECT id FROM ospal_sessions WHERE last_event_at < %s ORDER BY last_event_at ASC LIMIT 100",
        (vCutoff,),
      )
      lOldIds = [int(dRow["id"]) for dRow in vCursor.fetchall()]
      if lOldIds:
        fRemoveSessionRows(vCursor, lOldIds, pCutoff=vCutoff)
    vConn.commit()
  except Exception as vErr:
    if vConn is not None:
      try:
        vConn.rollback()
      except Exception:
        pass
    fLogError(f"Housekeeping error: {vErr}")
  finally:
    if vCursor is not None:
      try:
        vCursor.close()
      except Exception:
        pass
    if vConn is not None:
      vConn.close()


def fBackfillViewer():
  """Let the service start while existing installations rebuild their derived indexes."""
  while True:
    try:
      if not fReindexNextSession():
        return
    except Exception as vError:
      fLogError("Viewer indexing will retry: " + type(vError).__name__)
      time.sleep(30)


def fLoopHousekeeping():
  """Periodic background maintenance loop."""
  while True:
    time.sleep(300)
    fRunHousekeepingOnce()


def fMain():
  """Validates configuration, initializes PostgreSQL, and serves HTTP (11080) and HTTPS (11443)."""
  vBindHost = os.environ.get("OSPALVAULT_BIND_HOST", cBindHostDefault).strip() or cBindHostDefault
  vPortHTTP = int(os.environ.get("OSPALVAULT_HTTP_PORT", str(cPortHTTPDefault)).strip() or str(cPortHTTPDefault))
  vPortHTTPS = int(os.environ.get("OSPALVAULT_HTTPS_PORT", str(cPortHTTPSDefault)).strip() or str(cPortHTTPSDefault))

  fLogInfo(f"Starting {cAppName} v{cVersion}")
  fInitDB()
  fLogInfo("PostgreSQL schema verified and ready")

  fReleaseOpenPortIfOwned(vBindHost, vPortHTTP)
  fReleaseOpenPortIfOwned(vBindHost, vPortHTTPS)

  vServerHTTP = ServerHTTPPlain((vBindHost, vPortHTTP), OSPalVaultHTTPHandler)
  vServerHTTPS = ServerHTTPSProxy((vBindHost, vPortHTTPS), OSPalVaultHTTPHandler)

  vStopEvent = threading.Event()

  def fHandleSignal(pSignum, pFrame):
    fLogInfo(f"Received signal {pSignum}; shutting down {cAppName}")
    vStopEvent.set()
    threading.Thread(target=vServerHTTP.shutdown, daemon=True).start()
    threading.Thread(target=vServerHTTPS.shutdown, daemon=True).start()

  signal.signal(signal.SIGTERM, fHandleSignal)
  signal.signal(signal.SIGINT, fHandleSignal)

  threading.Thread(target=fBackfillViewer, daemon=True).start()
  vThreadHousekeeping = threading.Thread(target=fLoopHousekeeping, daemon=True)
  vThreadHousekeeping.start()

  vThreadHTTP = threading.Thread(target=vServerHTTP.serve_forever, daemon=True)
  vThreadHTTPS = threading.Thread(target=vServerHTTPS.serve_forever, daemon=True)
  vThreadHTTP.start()
  vThreadHTTPS.start()

  fLogInfo(f"Listening HTTP (ACME + redirect) on {vBindHost}:{vPortHTTP}")
  fLogInfo(f"Listening HTTPS (PROXY + TLS) on {vBindHost}:{vPortHTTPS}")

  try:
    while not vStopEvent.is_set():
      vStopEvent.wait(1.0)
  except KeyboardInterrupt:
    vStopEvent.set()
  finally:
    try:
      vServerHTTP.server_close()
    except Exception:
      pass
    try:
      vServerHTTPS.server_close()
    except Exception:
      pass
    fLogInfo(f"{cAppName} stopped cleanly")


if __name__ == "__main__":
  fMain()
