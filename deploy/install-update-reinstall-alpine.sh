#!/bin/bash

set -euo pipefail

umask 022

cColorRed='\033[1;31m'
cColorGreen='\033[1;32m'
cColorYellow='\033[1;33m'
cColorBlue='\033[1;34m'
cColorReset='\033[0m'

cAppName="OSPal Vault"
cRepoOwner="pymehackers"
cRepoName="OSPalVault"
cBranchDefault="main"

cUserService="ospalvault"
cDBName="ospalvault"
cDBUser="ospalvault"
cDBTablespace="ospalvault"

cPathBase="/opt/ospalvault"
cPathWebapp="/opt/ospalvault/webapp"
cPathConfig="/opt/ospalvault/config"
cPathCerts="/opt/ospalvault/certificates"
cPathDB="/opt/ospalvault/db"
cPathACME="/opt/ospalvault/acme"
cPathLogs="/opt/ospalvault/logs"
cPathEnv="/opt/ospalvault/config/webapp.env"
cPathBootstrap="/opt/ospalvault/config/initial-admin.json"

cPathLogInstall="/root/webapp-install.log"
cPathCredentials="/root/webapp-credentials.txt"
cPathOpenRC="/etc/init.d/ospalvault"
cPathHAProxy="/etc/haproxy/haproxy.cfg"

cPortHTTP="11080"
cPortHTTPS="11443"

vAction="install"
vAssumeYes=""
vDomain=""
vAdminEmail=""
vTrustedProxyExternal=""
vSourceDirArg=""
vRefBranch="$cBranchDefault"
vTempWorkDir=""

fCleanup() {
  local vExitCode=$?
  if [ -n "$vTempWorkDir" ] && [ -d "$vTempWorkDir" ]; then
    rm -rf "$vTempWorkDir"
  fi
  if [ -f "$cPathBootstrap" ]; then
    rm -f "$cPathBootstrap"
  fi
  if [ -f "$cPathLogInstall" ]; then
    chmod 600 "$cPathLogInstall"
  fi
  if [ -f "$cPathCredentials" ]; then
    chmod 600 "$cPathCredentials"
  fi
  return $vExitCode
}

trap fCleanup EXIT

fLogInfo() {
  local pMsg="$1"
  printf '  %b[INFO]%b %s\n' "$cColorBlue" "$cColorReset" "$pMsg"
}

fLogStep() {
  local pMsg="$1"
  printf '  %b[OK]%b   %s\n' "$cColorGreen" "$cColorReset" "$pMsg"
}

fLogWarn() {
  local pMsg="$1"
  printf '  %b[WARN]%b %s\n' "$cColorYellow" "$cColorReset" "$pMsg"
}

fLogErr() {
  local pMsg="$1"
  printf '  %b[ERR]%b  %s\n' "$cColorRed" "$cColorReset" "$pMsg" >&2
}

fDateNativeUTC() {
  local vSec
  local vMs
  vSec="$(date -u '+%Y-%m-%d@%H-%M-%S')"
  vMs="$(date -u '+%3N' 2>/dev/null || printf '000')"
  if ! printf '%s' "$vMs" | grep -Eq '^[0-9]{3}$'; then
    vMs="000"
  fi
  printf '%s.%s' "$vSec" "$vMs"
}

fHasTTY() {
  ( : < /dev/tty ) >/dev/null 2>&1
}

fConfirm() {
  local pPrompt="$1"
  local vReply=""
  if [ -n "$vAssumeYes" ]; then
    return 0
  fi
  if ! fHasTTY; then
    return 0
  fi
  printf '  %s [y/N]: ' "$pPrompt"
  if ! read -r vReply < /dev/tty; then
    return 1
  fi
  case "$vReply" in
    y|Y|yes|YES|s|S|si|SI)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

fHasOpenRC() {
  command -v rc-service >/dev/null 2>&1 && [ -f /run/openrc/softlevel ]
}

fAsPostgres() {
  ( cd /tmp && runuser -u postgres -- "$@" )
}

fPrepareInstallLog() {
  if [ "$(id -u)" -ne 0 ]; then
    fLogErr "This installer must be run directly as the root user."
    return 1
  fi
  if [ -L "$cPathLogInstall" ]; then
    fLogErr "${cPathLogInstall} must not be a symbolic link."
    return 1
  fi
  ( umask 077 && touch "$cPathLogInstall" )
  chown root:root "$cPathLogInstall"
  chmod 600 "$cPathLogInstall"
  exec > >(tee -a "$cPathLogInstall") 2>&1
  printf '\n================================================================\n'
  printf '  %s Alpine Installer - %s\n' "$cAppName" "$(fDateNativeUTC)"
  printf '================================================================\n'
}

fParseArgs() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --install)
        vAction="install"
        shift
        ;;
      --update)
        vAction="update"
        shift
        ;;
      --reinstall)
        vAction="reinstall"
        shift
        ;;
      --uninstall)
        vAction="uninstall"
        shift
        ;;
      --yes|-y)
        vAssumeYes="1"
        shift
        ;;
      --domain)
        vDomain="${2:-}"
        shift 2
        ;;
      --admin-email)
        vAdminEmail="${2:-}"
        shift 2
        ;;
      --trusted-proxy)
        vTrustedProxyExternal="${2:-}"
        shift 2
        ;;
      --source-dir)
        vSourceDirArg="${2:-}"
        shift 2
        ;;
      --ref)
        vRefBranch="${2:-main}"
        shift 2
        ;;
      *)
        fLogErr "Unknown argument: $1"
        return 1
        ;;
    esac
  done
}

fGenerateStrongPassword() {
  python3 -c "import secrets, string; a=string.ascii_lowercase; b=string.ascii_uppercase; c=string.digits; d='!@#%^&*-_=+'; p=[secrets.choice(a),secrets.choice(b),secrets.choice(c),secrets.choice(d)]+[secrets.choice(a+b+c+d) for _ in range(20)]; secrets.SystemRandom().shuffle(p); print(''.join(p))"
}

fGenerateHexKey32() {
  python3 -c "import secrets; print(secrets.token_hex(32))"
}

fGenerateIngestToken() {
  python3 -c "import secrets; print('ov_' + secrets.token_urlsafe(36))"
}

fReadEnvVar() {
  local pFile="$1"
  local pKey="$2"
  if [ ! -f "$pFile" ]; then
    printf ''
    return 0
  fi
  local vLine
  vLine="$(grep -E "^${pKey}=" "$pFile" | tail -n 1 || true)"
  vLine="${vLine#${pKey}=}"
  vLine="${vLine%\"}"
  vLine="${vLine#\"}"
  printf '%s' "$vLine"
}

fReadCredField() {
  local pLabel="$1"
  if [ ! -f "$cPathCredentials" ]; then
    printf ''
    return 0
  fi
  local vLine
  vLine="$(grep -F "${pLabel}:" "$cPathCredentials" | tail -n 1 || true)"
  if [ -z "$vLine" ]; then
    printf ''
    return 0
  fi
  printf '%s' "$vLine" | sed "s/^.*${pLabel}:[[:space:]]*//"
}

fInstallPackagesAlpine() {
  fLogInfo "Installing required Alpine packages..."
  apk update >/dev/null
  apk add --no-cache \
    bash \
    ca-certificates \
    curl \
    tar \
    openssl \
    iproute2 \
    procps-ng \
    util-linux \
    shadow \
    python3 \
    py3-psycopg2 \
    py3-cryptography \
    postgresql \
    postgresql-contrib \
    haproxy \
    openrc
  fLogStep "System packages verified."
}

fResolveSourceTree() {
  vTempWorkDir="$(mktemp -d /tmp/ospalvault-src.XXXXXXXX)"
  chmod 700 "$vTempWorkDir"
  mkdir -p "${vTempWorkDir}/src"

  if [ -n "$vSourceDirArg" ] && [ -f "${vSourceDirArg}/backend/server.py" ] && [ -f "${vSourceDirArg}/frontend/index.html" ]; then
    fLogInfo "Using explicit local source tree: ${vSourceDirArg}"
    cp -a "${vSourceDirArg}/." "${vTempWorkDir}/src/"
    return 0
  fi

  local vScriptDir=""
  if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
    vScriptDir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." 2>/dev/null && pwd || true)"
  fi
  if [ -n "$vScriptDir" ] && [ -f "${vScriptDir}/backend/server.py" ] && [ -f "${vScriptDir}/frontend/index.html" ]; then
    fLogInfo "Using local checkout at ${vScriptDir}"
    cp -a "${vScriptDir}/backend" "${vTempWorkDir}/src/"
    cp -a "${vScriptDir}/frontend" "${vTempWorkDir}/src/"
    cp -a "${vScriptDir}/deploy" "${vTempWorkDir}/src/"
    return 0
  fi

  fLogInfo "Resolving latest uncached commit from GitHub (${cRepoOwner}/${cRepoName}@${vRefBranch})..."
  local vApiUrl="https://api.github.com/repos/${cRepoOwner}/${cRepoName}/commits/${vRefBranch}"
  local vCommitSha=""
  local vJsonResp=""
  vJsonResp="$(curl -fsSL -H 'Accept: application/vnd.github+json' -H 'Cache-Control: no-cache' "$vApiUrl" 2>/dev/null || true)"
  if [ -n "$vJsonResp" ]; then
    vCommitSha="$(printf '%s' "$vJsonResp" | python3 -c "import sys, json; d=json.load(sys.stdin); print(d.get('sha',''))" 2>/dev/null || true)"
  fi

  local vTarUrl=""
  if [ -n "$vCommitSha" ]; then
    fLogInfo "Downloading commit ${vCommitSha}..."
    vTarUrl="https://codeload.github.com/${cRepoOwner}/${cRepoName}/tar.gz/${vCommitSha}"
  else
    fLogWarn "GitHub commit API unavailable; downloading branch archive directly..."
    vTarUrl="https://codeload.github.com/${cRepoOwner}/${cRepoName}/tar.gz/refs/heads/${vRefBranch}"
  fi

  curl -fsSL -H 'Cache-Control: no-cache' "$vTarUrl" -o "${vTempWorkDir}/repo.tar.gz"
  mkdir -p "${vTempWorkDir}/extracted" "${vTempWorkDir}/src"
  tar -xzf "${vTempWorkDir}/repo.tar.gz" -C "${vTempWorkDir}/extracted" --strip-components=1
  if [ ! -f "${vTempWorkDir}/extracted/backend/server.py" ]; then
    fLogErr "Downloaded archive does not contain backend/server.py."
    return 1
  fi
  cp -a "${vTempWorkDir}/extracted/." "${vTempWorkDir}/src/"
  fLogStep "Source tree downloaded and verified."
}

fStopAppService() {
  if fHasOpenRC && [ -x "$cPathOpenRC" ]; then
    rc-service ospalvault stop >/dev/null 2>&1 || true
  fi
  local vPids=""
  vPids="$(pgrep -f '/opt/ospalvault/webapp/backend/server.py' || true)"
  if [ -n "$vPids" ]; then
    kill $vPids >/dev/null 2>&1 || true
    sleep 1
  fi
}

fResolvePgDataAlpine() {
  if [ -f /etc/conf.d/postgresql ]; then
    local vConfigured=""
    vConfigured="$(grep -E '^PGDATA=' /etc/conf.d/postgresql | tail -n 1 | cut -d'=' -f2- | tr -d '"' || true)"
    if [ -n "$vConfigured" ]; then
      printf '%s' "$vConfigured"
      return 0
    fi
  fi
  local vMajor=""
  vMajor="$(postgres -V 2>/dev/null | sed -E 's/^.* ([0-9]+)\..*$/\1/' || printf '17')"
  printf '/var/lib/postgresql/%s/data' "$vMajor"
}

fStartPostgresAlpine() {
  local vPgData
  vPgData="$(fResolvePgDataAlpine)"
  mkdir -p "$(dirname "$vPgData")" /run/postgresql
  chown -R postgres:postgres /var/lib/postgresql /run/postgresql
  chmod 700 "$(dirname "$vPgData")" 2>/dev/null || true

  if [ ! -f "${vPgData}/PG_VERSION" ]; then
    mkdir -p "$vPgData"
    chown postgres:postgres "$vPgData"
    chmod 700 "$vPgData"
    fAsPostgres initdb -D "$vPgData" --encoding=UTF8 --locale=C --auth-local=peer --auth-host=scram-sha-256 >/dev/null
  fi

  local vHba="${vPgData}/pg_hba.conf"
  if [ -f "$vHba" ]; then
    sed -i -E 's/^(local[[:space:]]+all[[:space:]]+all[[:space:]]+)trust/\1peer/' "$vHba"
    sed -i -E 's/^(host[[:space:]]+all[[:space:]]+all[[:space:]]+127\.0\.0\.1\/32[[:space:]]+)trust/\1scram-sha-256/' "$vHba"
    sed -i -E 's/^(host[[:space:]]+all[[:space:]]+all[[:space:]]+::1\/128[[:space:]]+)trust/\1scram-sha-256/' "$vHba"
  fi

  if fHasOpenRC; then
    rc-update add postgresql default >/dev/null 2>&1 || true
    rc-service postgresql start >/dev/null 2>&1 || true
  fi
  if ! fAsPostgres pg_isready -q 2>/dev/null; then
    fAsPostgres pg_ctl -D "$vPgData" -l "${vPgData}/logfile" -w start >/dev/null
  fi
  fAsPostgres psql -tAq -c 'SELECT pg_reload_conf();' >/dev/null
  fLogStep "PostgreSQL cluster running on Alpine."
}

fEnsureUserAndDirs() {
  if ! id -u "$cUserService" >/dev/null 2>&1; then
    useradd --system --home-dir "$cPathBase" --create-home --shell /sbin/nologin "$cUserService"
  fi
  mkdir -p "$cPathBase" "$cPathWebapp" "$cPathConfig" "$cPathCerts" "$cPathDB" "$cPathACME/.well-known/acme-challenge" "$cPathLogs"
  chown "${cUserService}:${cUserService}" "$cPathBase" "$cPathWebapp" "$cPathCerts" "$cPathACME" "$cPathACME/.well-known" "$cPathACME/.well-known/acme-challenge" "$cPathLogs"
  chmod 755 "$cPathBase"
  chmod 750 "$cPathWebapp" "$cPathCerts" "$cPathLogs"
  chmod 755 "$cPathACME" "$cPathACME/.well-known" "$cPathACME/.well-known/acme-challenge"
  chown root:"${cUserService}" "$cPathConfig"
  chmod 750 "$cPathConfig"
  chown postgres:postgres "$cPathDB"
  chmod 700 "$cPathDB"
  fLogStep "System account and directory hierarchy under ${cPathBase} configured."
}

fSetupDatabasePostgres() {
  local pDbPass="$1"
  local vEscapedPass
  vEscapedPass="$(printf '%s' "$pDbPass" | sed "s/'/''/g")"

  local vRoleExists
  vRoleExists="$(fAsPostgres psql -tAq -c "SELECT 1 FROM pg_roles WHERE rolname='${cDBUser}';" | tr -d '[:space:]')"
  if [ "$vRoleExists" != "1" ]; then
    fAsPostgres psql -v ON_ERROR_STOP=1 -q -c "CREATE ROLE ${cDBUser} WITH LOGIN PASSWORD '${vEscapedPass}';"
  else
    fAsPostgres psql -v ON_ERROR_STOP=1 -q -c "ALTER ROLE ${cDBUser} WITH LOGIN PASSWORD '${vEscapedPass}';"
  fi

  local vTsExists
  vTsExists="$(fAsPostgres psql -tAq -c "SELECT 1 FROM pg_tablespace WHERE spcname='${cDBTablespace}';" | tr -d '[:space:]')"
  if [ "$vTsExists" != "1" ]; then
    fAsPostgres psql -v ON_ERROR_STOP=1 -q -c "CREATE TABLESPACE ${cDBTablespace} OWNER ${cDBUser} LOCATION '${cPathDB}';"
  fi

  local vDbExists
  vDbExists="$(fAsPostgres psql -tAq -c "SELECT 1 FROM pg_database WHERE datname='${cDBName}';" | tr -d '[:space:]')"
  if [ "$vDbExists" != "1" ]; then
    fAsPostgres psql -v ON_ERROR_STOP=1 -q -c "CREATE DATABASE ${cDBName} OWNER ${cDBUser} TABLESPACE ${cDBTablespace} ENCODING 'UTF8';"
  fi
  fAsPostgres psql -v ON_ERROR_STOP=1 -q -c "REVOKE CONNECT ON DATABASE ${cDBName} FROM PUBLIC; GRANT ALL PRIVILEGES ON DATABASE ${cDBName} TO ${cDBUser};"
  fLogStep "PostgreSQL role, tablespace (${cPathDB}), and database (${cDBName}) ready."
}

fDetectPrimaryIP() {
  local vIp=""
  vIp="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.*src \([0-9.]*\).*/\1/p' | head -n 1 || true)"
  if [ -z "$vIp" ]; then
    vIp="$(ip -4 -o addr show scope global 2>/dev/null | sed -E 's/.*inet ([0-9.]+)\/.*/\1/' | head -n 1 || true)"
  fi
  if [ -z "$vIp" ]; then
    vIp="127.0.0.1"
  fi
  printf '%s' "$vIp"
}

fEnsureCertificateTLS() {
  local vCertFile="${cPathCerts}/fullchain.pem"
  local vKeyFile="${cPathCerts}/privkey.pem"
  if [ -s "$vCertFile" ] && [ -s "$vKeyFile" ]; then
    chown "${cUserService}:${cUserService}" "$vCertFile" "$vKeyFile"
    chmod 640 "$vCertFile"
    chmod 600 "$vKeyFile"
    fLogStep "Existing TLS certificate in ${cPathCerts} preserved."
    return 0
  fi

  local vPrimaryIP
  vPrimaryIP="$(fDetectPrimaryIP)"
  local vCN="${vDomain:-$(hostname -f 2>/dev/null || hostname || printf 'ospalvault.local')}"
  local vSan="DNS:${vCN},DNS:localhost,IP:127.0.0.1"
  if printf '%s' "$vPrimaryIP" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then
    if [ "$vPrimaryIP" != "127.0.0.1" ]; then
      vSan="${vSan},IP:${vPrimaryIP}"
    fi
  fi

  fLogInfo "Generating self-signed TLS certificate for ${vCN} (${vSan})..."
  openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -days 3650 \
    -keyout "$vKeyFile" \
    -out "$vCertFile" \
    -subj "/CN=${vCN}/O=PYMEHackers OSPal Vault" \
    -addext "subjectAltName=${vSan}" >/dev/null 2>&1

  chown "${cUserService}:${cUserService}" "$vCertFile" "$vKeyFile"
  chmod 640 "$vCertFile"
  chmod 600 "$vKeyFile"
  fLogStep "Self-signed TLS certificate generated in ${cPathCerts}."
}

fDeployApplicationFiles() {
  local pSrcRoot="$1"
  PYTHONDONTWRITEBYTECODE=1 python3 -c "import ast, glob; [ast.parse(open(f, encoding='utf-8').read(), f) for f in glob.glob('${pSrcRoot}/backend/*.py')]"

  local vStage="${cPathBase}/webapp.stage.$$"
  rm -rf "$vStage"
  mkdir -p "$vStage"
  cp -a "${pSrcRoot}/backend" "$vStage/"
  cp -a "${pSrcRoot}/frontend" "$vStage/"
  chmod 755 "${vStage}/backend/server.py"
  chown -R "${cUserService}:${cUserService}" "$vStage"

  rm -rf "${cPathWebapp}.prev"
  if [ -d "$cPathWebapp" ]; then
    mv "$cPathWebapp" "${cPathWebapp}.prev"
  fi
  mv "$vStage" "$cPathWebapp"
  rm -rf "${cPathWebapp}.prev"
  fLogStep "Application files deployed to ${cPathWebapp}."
}

fWriteEnvironmentAndBootstrap() {
  local pDbPass="$1"
  local pMasterKey="$2"
  local pAdminEmail="$3"
  local pAdminPass="$4"
  local pIngestToken="$5"

  local vTrustedList="127.0.0.1,::1"
  if [ -n "$vTrustedProxyExternal" ]; then
    vTrustedList="${vTrustedList},${vTrustedProxyExternal}"
  fi

  ( umask 077 && printf '%s\n' \
    "OSPALVAULT_BIND_HOST=\"127.0.0.1\"" \
    "OSPALVAULT_HTTP_PORT=\"${cPortHTTP}\"" \
    "OSPALVAULT_HTTPS_PORT=\"${cPortHTTPS}\"" \
    "OSPALVAULT_PUBLIC_HTTPS_PORT=\"443\"" \
    "OSPALVAULT_DB_HOST=\"127.0.0.1\"" \
    "OSPALVAULT_DB_PORT=\"5432\"" \
    "OSPALVAULT_DB_NAME=\"${cDBName}\"" \
    "OSPALVAULT_DB_USER=\"${cDBUser}\"" \
    "OSPALVAULT_DB_PASSWORD=\"${pDbPass}\"" \
    "OSPALVAULT_MASTER_KEY=\"${pMasterKey}\"" \
    "OSPALVAULT_CERTS_DIR=\"${cPathCerts}\"" \
    "OSPALVAULT_ACME_DIR=\"${cPathACME}\"" \
    "OSPALVAULT_FRONTEND_DIR=\"${cPathWebapp}/frontend\"" \
    "OSPALVAULT_INITIAL_CREDENTIALS=\"${cPathBootstrap}\"" \
    "OSPALVAULT_TRUSTED_PROXIES=\"${vTrustedList}\"" \
    > "$cPathEnv" )
  chown root:"${cUserService}" "$cPathEnv"
  chmod 640 "$cPathEnv"

  if [ -n "$pAdminPass" ] && [ -n "$pIngestToken" ]; then
    python3 -c '
import json, os, sys
path, email, pwd, tok = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
  json.dump({"email": email, "password": pwd, "name": "Administrator", "ingest_token": tok}, f)
' "$cPathBootstrap" "$pAdminEmail" "$pAdminPass" "$pIngestToken"
    chown "${cUserService}:${cUserService}" "$cPathBootstrap"
    chmod 600 "$cPathBootstrap"
  fi
}

fConfigureHAProxyAlpine() {
  local pTemplate="$1"
  mkdir -p /etc/haproxy /var/lib/haproxy /run/haproxy
  local vProxyRule="# Direct TLS clients allowed; add external proxy IP with --trusted-proxy if needed"
  if [ -n "$vTrustedProxyExternal" ]; then
    vProxyRule="tcp-request connection expect-proxy layer4 if { src ${vTrustedProxyExternal} }"
  fi

  local vTmpCfg="/etc/haproxy/haproxy.cfg.new.$$"
  sed "s|__EXPECT_PROXY_RULE__|${vProxyRule}|g" "$pTemplate" > "$vTmpCfg"
  chmod 644 "$vTmpCfg"
  haproxy -c -f "$vTmpCfg" >/dev/null
  mv "$vTmpCfg" "$cPathHAProxy"

  if fHasOpenRC; then
    rc-update add haproxy default >/dev/null 2>&1 || true
    rc-service haproxy restart >/dev/null 2>&1 || /usr/sbin/haproxy -Ws -f "$cPathHAProxy" -p /run/haproxy.pid -D
  else
    local vOldHa=""
    vOldHa="$(pgrep -x haproxy || true)"
    if [ -n "$vOldHa" ]; then
      kill $vOldHa >/dev/null 2>&1 || true
      sleep 1
    fi
    /usr/sbin/haproxy -Ws -f "$cPathHAProxy" -p /run/haproxy.pid -D
  fi
  fLogStep "Local HAProxy configured on ports 80 -> 11080 and 443 -> 11443."
}

fStartAppServiceAlpine() {
  local pOpenRCTemplate="$1"
  cp "$pOpenRCTemplate" "$cPathOpenRC"
  chmod 755 "$cPathOpenRC"

  if fHasOpenRC; then
    rc-update add ospalvault default >/dev/null 2>&1 || true
    rc-service ospalvault restart
  else
    fStopAppService
    runuser -u "$cUserService" -- /bin/bash -c "set -a && . '${cPathEnv}' && set +a && exec /usr/bin/python3 -B '${cPathWebapp}/backend/server.py' >>'${cPathLogs}/webapp.log' 2>>'${cPathLogs}/error.log'" &
  fi

  local vTries=0
  local vReady=""
  while [ "$vTries" -lt 25 ]; do
    if ss -H -tln "sport = :${cPortHTTPS}" 2>/dev/null | grep -q "${cPortHTTPS}"; then
      vReady="1"
      break
    fi
    sleep 0.5
    vTries=$((vTries + 1))
  done

  rm -f "$cPathBootstrap"
  if [ -z "$vReady" ]; then
    fLogErr "OSPal Vault did not bind to port ${cPortHTTPS} in time."
    return 1
  fi
  fLogStep "OSPal Vault service is active on 127.0.0.1:${cPortHTTP} and 127.0.0.1:${cPortHTTPS}."
}

fReadActiveTokenFromDB() {
  local pMasterKey="$1"
  local pDbPass="$2"
  OSPALVAULT_MASTER_KEY="$pMasterKey" \
  OSPALVAULT_DB_HOST="127.0.0.1" \
  OSPALVAULT_DB_PORT="5432" \
  OSPALVAULT_DB_NAME="$cDBName" \
  OSPALVAULT_DB_USER="$cDBUser" \
  OSPALVAULT_DB_PASSWORD="$pDbPass" \
  PYTHONDONTWRITEBYTECODE=1 python3 -c "
import sys
sys.path.insert(0, '${cPathWebapp}')
from backend.db import fConnectDB, fDecryptSecret
c = fConnectDB()
cur = c.cursor()
cur.execute('SELECT token_enc FROM ingest_tokens WHERE active = 1 ORDER BY id DESC LIMIT 1')
row = cur.fetchone()
c.close()
print(fDecryptSecret(row[0], 'ingest_token') if row else '')
" 2>/dev/null || true
}

fGetCertFingerprintHex() {
  python3 -c "
import hashlib, re, ssl
pem = open('${cPathCerts}/fullchain.pem', encoding='utf-8').read()
m = re.search(r'-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+?)\s+-----END CERTIFICATE-----', pem)
print(hashlib.sha256(ssl.PEM_cert_to_DER_cert(m.group(0))).hexdigest().lower() if m else '')
" 2>/dev/null || true
}

fWriteCredentialsFile() {
  local pHost="$1"
  local pAdminEmail="$2"
  local pAdminPass="$3"
  local pDbPass="$4"
  local pMasterKey="$5"
  local pIngestToken="$6"
  local pTlsSha256="$7"

  ( umask 077 && printf '%s\n' \
    "================================================================" \
    "  OSPal Vault Credentials & Connection Details" \
    "  Generated (UTC): $(fDateNativeUTC)" \
    "================================================================" \
    "" \
    "[Web Administration]" \
    "  URL:                 https://${pHost}/" \
    "  Admin Email:         ${pAdminEmail}" \
    "  Admin Password:      ${pAdminPass}" \
    "" \
    "[OSPal Corp Connection (paste in ospal.pymehackers.com -> Vault)]" \
    "  Server IP / FQDN:    ${pHost}" \
    "  HTTPS Port:          443" \
    "  Ingestion Token:     ${pIngestToken}" \
    "  TLS SHA-256 Pin:     ${pTlsSha256}" \
    "" \
    "[System & PostgreSQL]" \
    "  Linux Service User:  ${cUserService} (no login shell)" \
    "  PostgreSQL Host:     127.0.0.1:5432" \
    "  PostgreSQL Database: ${cDBName}" \
    "  PostgreSQL User:     ${cDBUser}" \
    "  PostgreSQL Password: ${pDbPass}" \
    "  Tablespace Path:     ${cPathDB}" \
    "  Vault Master Key:    ${pMasterKey}" \
    > "$cPathCredentials" )
  chown root:root "$cPathCredentials"
  chmod 600 "$cPathCredentials"
  fLogStep "Credentials written to ${cPathCredentials} (mode 600)."
}

fDropDatabaseAndStorage() {
  fStopAppService
  fStartPostgresAlpine
  fAsPostgres psql -q -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='${cDBName}' AND pid <> pg_backend_pid();" >/dev/null 2>&1 || true
  fAsPostgres psql -v ON_ERROR_STOP=1 -q -c "DROP DATABASE IF EXISTS ${cDBName};"
  fAsPostgres psql -v ON_ERROR_STOP=1 -q -c "DROP TABLESPACE IF EXISTS ${cDBTablespace};"
  fAsPostgres psql -v ON_ERROR_STOP=1 -q -c "DROP ROLE IF EXISTS ${cDBUser};"
  rm -rf "$cPathBase" "$cPathCredentials"
}

fRunUninstall() {
  if ! fConfirm "Uninstall ${cAppName} and permanently delete all stored session logs?"; then
    fLogWarn "Uninstall canceled."
    return 0
  fi
  fStopAppService
  if fHasOpenRC; then
    rc-update del ospalvault default >/dev/null 2>&1 || true
  fi
  rm -f "$cPathOpenRC"
  if command -v psql >/dev/null 2>&1; then
    fStartPostgresAlpine || true
    fAsPostgres psql -q -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='${cDBName}' AND pid <> pg_backend_pid();" >/dev/null 2>&1 || true
    fAsPostgres psql -q -c "DROP DATABASE IF EXISTS ${cDBName};" >/dev/null 2>&1 || true
    fAsPostgres psql -q -c "DROP TABLESPACE IF EXISTS ${cDBTablespace};" >/dev/null 2>&1 || true
    fAsPostgres psql -q -c "DROP ROLE IF EXISTS ${cDBUser};" >/dev/null 2>&1 || true
  fi
  rm -rf "$cPathBase" "$cPathCredentials"
  if id -u "$cUserService" >/dev/null 2>&1; then
    userdel "$cUserService" >/dev/null 2>&1 || true
  fi
  fLogStep "${cAppName} uninstalled."
}

fMain() {
  fPrepareInstallLog
  fParseArgs "$@"

  if [ "$vAction" = "uninstall" ]; then
    fRunUninstall
    return 0
  fi

  if [ "$vAction" = "update" ] && [ ! -d "$cPathWebapp" ]; then
    fLogErr "${cAppName} is not installed yet. Run with --install first."
    return 1
  fi

  if [ "$vAction" = "reinstall" ]; then
    if ! fConfirm "Reinstall ${cAppName} from scratch and erase the current database?"; then
      fLogWarn "Reinstall canceled."
      return 0
    fi
  fi

  fInstallPackagesAlpine
  fResolveSourceTree

  if [ "$vAction" = "reinstall" ]; then
    fDropDatabaseAndStorage
  fi

  local vDbPass=""
  local vMasterKey=""
  local vResolvedAdminEmail=""
  local vAdminPass=""
  local vIngestToken=""

  if [ -f "$cPathEnv" ]; then
    vDbPass="$(fReadEnvVar "$cPathEnv" "OSPALVAULT_DB_PASSWORD")"
    vMasterKey="$(fReadEnvVar "$cPathEnv" "OSPALVAULT_MASTER_KEY")"
    if [ -z "$vTrustedProxyExternal" ]; then
      local vSavedProxies
      vSavedProxies="$(fReadEnvVar "$cPathEnv" "OSPALVAULT_TRUSTED_PROXIES")"
      vSavedProxies="$(printf '%s' "$vSavedProxies" | sed 's/^127\.0\.0\.1,::1,\?//')"
      vTrustedProxyExternal="$vSavedProxies"
    fi
  fi

  if [ -z "$vDbPass" ]; then
    vDbPass="$(fGenerateStrongPassword)"
  fi
  if [ -z "$vMasterKey" ]; then
    vMasterKey="$(fGenerateHexKey32)"
  fi

  local vDisplayHost="${vDomain:-$(fDetectPrimaryIP)}"
  vResolvedAdminEmail="${vAdminEmail:-$([ -f "$cPathEnv" ] && [ "$vAction" != "reinstall" ] && fReadCredField "Admin Email" || true)}"
  if [ -z "$vResolvedAdminEmail" ]; then
    if [ -n "$vDomain" ]; then
      vResolvedAdminEmail="admin@${vDomain}"
    else
      vResolvedAdminEmail="admin@ospalvault.local"
    fi
  fi

  local vPrevAdminPass
  vPrevAdminPass="$(fReadCredField "Admin Password")"
  if [ ! -f "$cPathEnv" ] || [ -z "$vPrevAdminPass" ] || [ "$vAction" = "reinstall" ]; then
    vAdminPass="$(fGenerateStrongPassword)"
    vIngestToken="$(fGenerateIngestToken)"
  else
    vAdminPass="$vPrevAdminPass"
    vIngestToken=""
  fi

  fStopAppService
  fEnsureUserAndDirs
  fStartPostgresAlpine
  fSetupDatabasePostgres "$vDbPass"
  fEnsureCertificateTLS
  fDeployApplicationFiles "${vTempWorkDir}/src"
  fWriteEnvironmentAndBootstrap "$vDbPass" "$vMasterKey" "$vResolvedAdminEmail" "$vAdminPass" "$vIngestToken"
  fStartAppServiceAlpine "${vTempWorkDir}/src/deploy/ospalvault.openrc"
  fConfigureHAProxyAlpine "${vTempWorkDir}/src/deploy/haproxy.cfg"

  local vActiveToken
  vActiveToken="$(fReadActiveTokenFromDB "$vMasterKey" "$vDbPass")"
  if [ -z "$vActiveToken" ]; then
    vActiveToken="${vIngestToken:-$(fReadCredField "Ingestion Token")}"
  fi
  local vTlsPin
  vTlsPin="$(fGetCertFingerprintHex)"

  fWriteCredentialsFile "$vDisplayHost" "$vResolvedAdminEmail" "$vAdminPass" "$vDbPass" "$vMasterKey" "$vActiveToken" "$vTlsPin"

  printf '\n  %b============================================================%b\n' "$cColorGreen" "$cColorReset"
  printf '  %b%s is running at: https://%s/%b\n' "$cColorGreen" "$cAppName" "$vDisplayHost" "$cColorReset"
  printf '  %bCredentials & Ingestion Token: %s%b\n' "$cColorGreen" "$cPathCredentials" "$cColorReset"
  printf '  %bInstall Log:                   %s%b\n' "$cColorGreen" "$cPathLogInstall" "$cColorReset"
  printf '  %b============================================================%b\n\n' "$cColorGreen" "$cColorReset"
  return 0
}

if ! fMain "$@"; then
  printf '  [ERR] %s Alpine installation failed. Inspect %s\n' "$cAppName" "$cPathLogInstall" >&2
  exit 1
fi
