# OSPal Vault User and Administrator Manual

This MANUAL is also available in:\
[en-GB](MANUAL.en-GB.md), en-US, [es-AR](MANUAL.es-AR.md), [es-ES](MANUAL.es-ES.md)

## 1. Overview

**OSPal Vault** is an on-premises or private-cloud forensic session audit appliance for organizations holding an active **OSPal Corp** subscription at [ospal.pymehackers.com](https://ospal.pymehackers.com/).

When linked to your Corp account:

- Every OSPal installation authorized under your Corp subscription continues recording local sessions in `~/.ospal/sessions/` **and** streams every action in real time over HTTPS to your OSPal Vault server.
- Employees using OSPal cannot turn off delivery, exclude commands, or erase previously recorded events: even if an employee runs `/undo` in their terminal or deletes `~/.ospal/sessions/` on their workstation, OSPal Vault retains every prior event intact and flags the `/undo` operation on the forensic timeline.
- Rejected or blocked tool calls, direct `! <command>` user shell invocations, executed scripts and their outputs, Developer file diffs, Hacker security findings, and final reports are all preserved.
- Only the owner of the **OSPal Corp** account at `ospal.pymehackers.com` can enable or pause OSPal Vault delivery (useful during scheduled maintenance windows on the OSPal Vault server so employee OSPal binaries do not wait on network timeouts).

---

## 2. Server Requirements

- **Supported operating systems**: Debian 12/13 (or derivatives) and Alpine Linux 3.20+.
- **Privileges**: Installation, updates, and maintenance run directly as `root` (`sudo` is neither required nor used).
- **Network ports**:
  - Public ports **`80/tcp`** (HTTP redirect to HTTPS + optional Let's Encrypt HTTP-01 challenge) and **`443/tcp`** (HTTPS web interface and `/api/ingest/*` endpoint), published by the local HAProxy instance.
  - Internal loopback ports **`127.0.0.1:11080`** and **`127.0.0.1:11443`**, bound exclusively by the Python 3.13+ backend service (`ospalvault`).
  - Internal PostgreSQL port **`127.0.0.1:5432`**, storing its dedicated tablespace in `/opt/ospalvault/db/`.

---

## 3. Installation, Update, Reinstall, and Removal

### 3.1 First-time installation

Log in as `root` on your Debian or Alpine server and run:

**Debian**:

```bash
curl -fsSL -H 'Accept: application/vnd.github.raw+json' https://api.github.com/repos/pymehackers/OSPalVault/contents/deploy/install-update-reinstall-debian.sh | bash -s -- --install
```

**Alpine Linux**:

```bash
apk add bash curl && curl -fsSL -H 'Accept: application/vnd.github.raw+json' https://api.github.com/repos/pymehackers/OSPalVault/contents/deploy/install-update-reinstall-alpine.sh | bash -s -- --install
```

Optional installer flags (append after `--install`, `--update`, or `--reinstall`):

- `--domain vault.company.com`: sets the canonical certificate CN/SAN and initial administrator domain.
- `--admin-email security@company.com`: customizes the initial administrator email address.
- `--trusted-proxy 10.8.11.1`: authorizes an upstream load balancer IP that sends a PROXY protocol header to port `443`.
- `--yes`: runs non-interactively without confirmation prompts.

### 3.2 Mandatory installation files in `/root/`

Every execution produces two `0600` root-only files:

1. `/root/webapp-install.log`: complete timestamped execution trace.
2. `/root/webapp-credentials.txt`: initial web administrator email and password, PostgreSQL credentials, the **Ingestion Bearer Token** (`ov_...`), and the **TLS SHA-256 certificate fingerprint**.

### 3.3 Updating an existing server

Updates preserve all recorded sessions, accounts, settings, TLS certificates, and tokens:

```bash
# Debian
curl -fsSL -H 'Accept: application/vnd.github.raw+json' https://api.github.com/repos/pymehackers/OSPalVault/contents/deploy/install-update-reinstall-debian.sh | bash -s -- --update

# Alpine Linux
curl -fsSL -H 'Accept: application/vnd.github.raw+json' https://api.github.com/repos/pymehackers/OSPalVault/contents/deploy/install-update-reinstall-alpine.sh | bash -s -- --update
```

On the first update to 1.1.0, the service adds the viewer fields and rebuilds indexes and counters for existing sessions in the background. The dashboard warns that results are provisional while this runs. Interrupted work resumes at startup. Stored payloads and the retention policy are preserved.

Version 1.2.0 installs schema 3 during a normal update. Updating does not trigger a manual deletion. Auditor permissions and the existing automatic retention policy remain in effect.

### 3.4 Reinstalling from scratch or uninstalling

- `--reinstall`: wipes the database and `/opt/ospalvault/` and creates a clean installation with fresh credentials.
- `--uninstall`: removes the service, database, tablespace, system account, and `/opt/ospalvault/`.

---

## 4. Connecting OSPal Vault to `ospal.pymehackers.com`

1. Sign in to your OSPal Vault web console at `https://<your-server-ip-or-fqdn>/` using the administrator credentials in `/root/webapp-credentials.txt` (or read the values directly from `/root/webapp-credentials.txt`).
2. Open **Ingestion** (`/admin/dashboard/ingestion/`) in the left sidebar. You will see three ready-to-copy values:
   - **Server IP or FQDN** (and HTTPS port, `443` by default).
   - **Ingestion Bearer Token** (`ov_...`).
   - **TLS Certificate SHA-256 Fingerprint** (64 hexadecimal characters; **required** for IP addresses and self-signed certificates, and optional only when your OSPal Vault uses a public CA certificate such as Let's Encrypt on an FQDN).
3. Sign in to [ospal.pymehackers.com](https://ospal.pymehackers.com/auth/login/) with the account that owns your active **OSPal Corp** subscription.
4. Open the **Vault** tab (`/user/dashboard/vault/`):
   - Turn **Enable OSPal Vault session delivery** ON.
   - Enter your OSPal Vault IP or FQDN (and port if different from `443`), paste the **Ingestion Bearer Token**, and paste the **TLS SHA-256 Fingerprint** (mandatory for IP/LAN self-signed servers so OSPal strictly pins your server certificate with zero Trust-On-First-Use).
   - Press **Save**.
5. From that moment on, `ospal.pymehackers.com` delivers those settings inside Ed25519-signed leases and heartbeats to every OSPal binary authorized under your Corp license. No configuration is needed on employee machines. Every session batch is protected against Man-in-the-Middle attacks by **two independent cryptographic layers**: hardened TLS 1.2/1.3 with Forward-Secrecy ciphers (certificate-pinned via SHA-256 or CA+SAN verified, ignoring workstation proxy/CA environment variables) **plus** bidirectional `ospalvault-aes256gcm-v1` end-to-end payload encryption (`AES-256-GCM` + `HKDF-SHA256`) that never sends session plaintext or the raw ingestion token in cleartext.
6. **Scheduled maintenance switch**: if your OSPal Vault server is going to be offline for maintenance, toggle **Enable OSPal Vault session delivery** OFF in `ospal.pymehackers.com`. Running OSPal instances stop attempting remote delivery within the next heartbeat/lease cycle (preventing connection timeouts) and continue saving sessions locally until you switch it back ON.

---

## 5. Operating the Web Interface

The interface adapts from desktop (`> 1024px`) down to mobile phones (`320px`–`430px`), offers dark and light themes in the top bar, and provides a compact flag + language selector (`en-GB`, `en-US`, `es-AR`, `es-ES`) at the top right. All dates are displayed in UTC as `YYYY/MM/DD@HH:MM:SS.mmm`.

### 5.1 Administrator Dashboard (`/admin/dashboard/`)

- **Overview** (`/admin/dashboard/overview/`): total recorded sessions, active computers in the last 24 hours, total retained events, forensic signal counter (`/undo` actions + denied tool calls), breakdown by OSPal mode (`basic`, `sysadmin`, `developer`, `hacker`), PostgreSQL/disk health, and latest sessions.
- **Computers** (`/admin/dashboard/computers/`): inventory of every OSPal installation that has reported to the vault, showing hostname, `activation_id`, observed OS users, operating system, OSPal version, source IP, and a shortcut to list all sessions from that machine.
- **Sessions** (`/admin/dashboard/sessions/`). Open a title in the current tab or a new tab. **Back** restores the filters, page, and selected row in the same tab. Narrow screens show one card per session.
  - Changing any dropdown immediately applies all current filters, including text and dates, and returns to the first page. If you only change text or dates, select **Search**.
  - **Search** accepts up to eight distinct words and ignores letter case and accents. All words must occur in the session, possibly in separate events or in session details. Searching for an IP in content is independent of filtering by the last source IP.
  - **More filters** includes inclusive UTC start dates, OS user, source IP, tool, type, status, and recent activity. Tool, type, and status must match the same record. The computer selector shows names, users, and activation IDs. In **Overview**, modes, denials, and `/undo` counts link to matching sessions. One session may contain several denials.
  - **Turns** groups each request with its actions and responses. Collapse individual turns or the whole conversation. Context changes and independent direct commands retain their place. Sequence links open the underlying events.
  - **Message bars.** The left bar follows the default TUI Advanced palette (`green-terminal`). Gray identifies employee messages, dark blue OSPal replies, steel blue reasoning, black commands, brown scripts and magenta skills. Searching and undoing a turn preserve these colors. Vault does not receive each terminal’s custom palette.
  - **Events** lists each stored record. Expand one for receipt time and stored content. **View in context** returns to the associated action. Copy a sequence link to open it with an authorized account. Sequence numbers can jump when a session resumes.
  - **Status.** Proposals and starts awaiting a result are distinct from completed actions. Run counts include direct commands and confirmed tool executions with a result, including failures and cancellations. Denials and unconfirmed attempts are separate. A denial and its technical response can produce two records for one attempt. The file count covers distinct paths reported by completed `dev.edit` actions.
  - **Details.** Inspect duration, exit code, target, script, line changes, and error streams when recorded. Findings show severity and reports show their paths. Each message shows its Markdown source, including spaces and line breaks. Model reasoning and OSPal replies use the same monospaced font and size. On smaller screens, all monospaced text scales together. Expand **Rendered message** below the box to see the formatted version. For JSON events, **Original text** shows the stored text. **Load full content** retrieves long fields. A truncation warning means only a preview was stored at ingestion. An unreadable record does not hide subsequent events.
  - **Search within this session** locates individual words. **Previous** and **Next** jump to matching entries. **Matches only** hides other entries. Matches in session details appear separately. Type, status, and tool filters work together.
  - **Undo and redo.** The client undo marker links to the `/undo` action, which lists affected sequences when the range is known. A `/redo` action remains in sequence. These markers describe the client history and do not establish that an external effect was reversed.
  - **Recent activity** means an event occurred in the past 15 minutes. Receipt may be later. **Auto-refresh** polls for changes every four seconds while visible. Reading at the end follows new events. Reading earlier entries shows a notification. A temporary network error leaves the last snapshot visible with a warning.
  - **Export full session** downloads all stored records as JSONL or a readable Markdown reconstruction, regardless of display filters.
  - **Deleting sessions (administrators only).** Deletion removes complete sessions and all their events from Vault, even if the viewer currently shows only a few matches.
    - **One session.** Choose **Delete** in the list or **Delete session** in the session details.
    - **Several sessions.** Check individual rows or use **Select this page**. Selections persist across pages. Changing the filters or submitting the search again resets the selection. Choose **Delete selected**.
    - **A group.** Apply filters such as computer, OS user, mode, or start date. With no boxes checked, choose **Delete filtered group**. This includes all matching pages. Use **Clear selection** to return to group deletion after selecting individual rows.
    - **All sessions.** With no filters, select the entire page. If more pages exist, a separate button offers to include all of them. With only one page, **Delete selected** covers the entire page.
    - **Confirmation.** Review session, event, and computer counts, the recent activity warning, and a sample of up to ten sessions. For multiple sessions, type the displayed session count. You can cancel before choosing **Permanently delete**. Confirmation expires after five minutes. If the targets or their events change between preview and confirmation, review the selection again.
    - **After deletion.** Vault has no recycle bin or undo for deletion. Backups and local files remain intact. Retries of deleted events are ignored. New events for the same session may make it appear again with those events. The computer stays in the inventory with updated counters. **Settings** shows deletions among the latest 100 administrative actions, including the account, UTC time, IP, and counts.
- **Ingestion** (`/admin/dashboard/ingestion/`): view, copy, or rotate the Ingestion Bearer Token, copy the TLS SHA-256 fingerprint, inspect rejected ingestion attempts, and open the authenticated Swagger API documentation (`/api/doc/`).
- **Users** (`/admin/dashboard/users/`): create **Auditor** accounts (read-only access to Overview, Computers, Sessions, and exports) or additional **Administrator** accounts, switch roles, disable accounts, or delete users (the last active administrator is protected).
- **Settings** (`/admin/dashboard/settings/`): configure web session idle timeout, optional automatic retention in days (`0` disables automatic deletion), disk warning threshold, optional self-registration at `/auth/register/`, outgoing SMTP for `/auth/recover/`, and review the web sign-in history.
- **Account** (`/admin/dashboard/account/`): update display name, change password, and open `/api/doc/`.

### 5.2 Auditor Dashboard (`/user/dashboard/`)

Non-administrator accounts work in `/user/dashboard/` (`overview/`, `computers/`, `sessions/`, `account/`). Auditors can search, inspect, follow live sessions, and export forensic JSONL/Markdown reports, without permission to delete data, rotate ingestion tokens, or modify server settings.

The **Computers** inventory opens directly at `/user/dashboard/computers/`.

### 5.3 Authenticated API Documentation (`/api/doc/`)

Every `/api/*` endpoint is documented in an interactive Swagger-style explorer at `/api/doc/` (backed by `/api/doc/openapi.json`). By security policy, `/api/doc/` is accessible only to signed-in users.
