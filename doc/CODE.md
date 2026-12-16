# OSPal Vault Technical Codebase Reference

This CODE is also available in:\
[en-GB](CODE.en-GB.md), en-US, [es-AR](CODE.es-AR.md), [es-ES](CODE.es-ES.md)

Surgical technical reference for developers and AI language models. Use the index and anchor headings to jump directly to the section you need without reading the entire repository.

## Index

1. [Architecture and Design Decisions](#1-architecture-and-design-decisions)
2. [Module Map](#2-module-map)
3. [Key Symbol Index](#3-key-symbol-index)
4. [Main Call Paths](#4-main-call-paths)
5. [Routes and Entry Points Map](#5-routes-and-entry-points-map)
6. [Impact Analysis](#6-impact-analysis)
7. [Extension Points](#7-extension-points)

---

## 1. Architecture and Design Decisions

OSPal Vault is a standalone Python 3.13+ HTTPS web application backed by PostgreSQL and fronted by a local HAProxy instance. It uses implicit namespace packages (zero `__init__.py` files), strict two-space indentation, and Hungarian-style lowercase type prefixes (`v`, `c`, `a`, `l`, `d`, `ld`, `s`, `f`, `m`, `p`).

Key architectural invariants:

- **Case 2 network topology (`80`/`443` HAProxy → `11080`/`11443` loopback)**: The Python server binds exclusively to `127.0.0.1:11080` (ACME HTTP-01 challenges and `308` permanent redirects to HTTPS) and `127.0.0.1:11443` (TLS 1.2+ with PROXY protocol v1/v2 parsing and hot certificate reload). Local HAProxy publishes `*:80` and `*:443` without terminating TLS, forwarding the real client address via `send-proxy`.
- **PostgreSQL isolation and native UTC dates**: The service runs as system user `ospalvault` (`/opt/ospalvault/`), connects to database `ospalvault` as role `ospalvault` whose dedicated tablespace lives in `/opt/ospalvault/db/`. Every persisted date uses the `date_native` PostgreSQL domain (`YYYY-MM-DD@HH-MM-SS.mmm` in UTC), while every human-facing date renders as `YYYY/MM/DD@HH:MM:SS.mmm`.
- **Append-only ingestion from OSPal**: Sessions are keyed by `(activation_id, session_id)` (`session_uid = <activation_id>__<session_id>`) so two corporate machines starting OSPal in the same millisecond never collide. Events inside a session carry a strictly increasing client forensic sequence `seq` (`UNIQUE(session_pk, seq)` with `ON CONFLICT DO NOTHING`). Nothing sent by OSPal can overwrite or delete an earlier row: an employee `/undo` arrives as a new `audit_event` (`action: "turn_undone"`), marking prior rows with `undone_by_seq` and `undone_at` for visual highlighting while preserving their full `payload_json` and `search_text`.
- **Dual-representation ingestion token & two-layer anti-MITM encryption**: `ingest_tokens` stores `token_hash` (SHA-256 verified in constant time via `hmac.compare_digest`) alongside `token_enc` (`enc:v1:...` AES-256-GCM under `OSPALVAULT_MASTER_KEY`). In addition to hardened TLS 1.2/1.3 with Forward-Secrecy AEAD ciphers (and strict SHA-256 certificate pinning or PKI CA+SAN verification with zero TOFU on OSPal clients), `POST /api/ingest/batch` processes bidirectional `ospalvault-aes256gcm-v1` envelopes (`fProcessEncryptedIngestBatch`): OSPal identifies the token via an opaque 128-bit `HMAC-SHA256` `kid`, derives per-batch request and response keys via `HKDF-SHA256`, and encrypts compressed session payloads with `AES-256-GCM` so neither session text nor the raw token is ever exposed in cleartext—even across TLS-terminating proxies.
- **Uncached GitHub deployment without `sudo`**: Both Debian and Alpine installers run directly as `root`, query the GitHub commits API (`Cache-Control: no-cache`) to resolve the exact commit SHA (bypassing the 5-minute CDN cache on `raw.githubusercontent.com`), avoid `EOF`/heredocs and `awk`, and write `/root/webapp-install.log` (`0600`) and `/root/webapp-credentials.txt` (`0600`).

**Viewer data in 1.1.0.** Schema version 2 adds derived fields through fInitDB. The original last_event_at remains the retention cutoff input. API last_event_at uses last_activity_at, the latest event time. last_received_at tracks receipt separately. A background worker locks one old session per transaction, reads batches of 64 records, rebuilds search text, outcomes, counts and missing undo annotations, then sets viewer_version to 2. A restart resumes unfinished sessions. Stored payloads are preserved.

**Administrator deletion in 1.2.0.** Schema 3 adds `deleted_session_ranges` to preserve idempotent delivery after manual deletion. The table stores the SHA-256 digest of the session UID and the first and last numbers of each contiguous range of deleted events. Ingestion acknowledges retries without recreating those events. It still accepts numbers in gaps and new events. The employee cannot erase or edit the ledger. Only a Vault administrator can request removal of complete sessions through the dashboard or authenticated API. Automatic retention remains independent.

---

## 2. Module Map

| Module | Path | Responsibility | Depends on | Used by |
|---|---|---|---|---|
| Database & Crypto | `backend/db.py` | Native UTC dates, AES-256-GCM secret encryption, bounded PBKDF2 password hashing, PostgreSQL connection pool, advisory-locked `fInitDB` schema setup | `psycopg2`, `cryptography` | `backend/ingest.py`, `backend/viewer.py`, `backend/openapi.py`, `backend/server.py` |
| Forensic Ingestion | `backend/ingest.py` | Constant-time Bearer token verification, accent-folded search indexing, atomic append-only batch persistence and `/undo` annotation | `backend/db.py`, `backend/viewer.py` | `backend/server.py` |
| Timeline & Exports | `backend/viewer.py` | Typed forensic timeline reconstruction (`fBuildSessionTimeline`) and `.jsonl` / `.md` audit report exporters | `backend/db.py` | `backend/ingest.py`, `backend/server.py` |
| OpenAPI & Swagger | `backend/openapi.py` | Canonical OpenAPI 3.0.3 specification (`en-US`) and self-contained CSP-safe Swagger UI HTML | `backend/db.py` | `backend/server.py` |
| Session operations | `backend/sessions.py` | Shared filters, deletion snapshots, transactional removal and machine totals | db.py, psycopg2 | server.py |
| HTTP/HTTPS Server | `backend/server.py` | Entrypoint, port cleanup, PROXY v1/v2 reader, hot TLS reload, connection guard, rate limiter, web auth, REST API, SPA static serving | `backend/db.py`, `backend/ingest.py`, `backend/viewer.py`, `backend/openapi.py`, `backend/sessions.py` | `ospalvault.service`, `ospalvault.openrc` |
| Browser Core | `frontend/assets/common.js` | i18n loader (`en-GB`, `en-US`, `es-AR`, `es-ES`), inline SVG country flags, TopBar controls, CSRF-aware API client, accessible modals, toasts | `frontend/locales/*.json`, `frontend/assets/img/icons.svg` | `frontend/assets/views.js`, `frontend/assets/app.js` |
| Dashboard views | `frontend/assets/views.js` | Summary shortcuts, computers, ingestion, users, settings and account | common.js, sessions.js | app.js |
| Administrator selection | `frontend/assets/session-delete.js` | Page selection, filtered groups, preview and confirmation | common.js, sessions.css | sessions.js, session-viewer.js |
| Session explorer | `frontend/assets/sessions.js` | Shared responsive results, combinable filters and browser history | common.js, session-viewer.js, session-delete.js | views.js |
| Session viewer | `frontend/assets/session-viewer.js` | Turns with TUI Advanced bars, original events, incremental refresh and matches | common.js, session-format.js, session-delete.js, app.css, sessions.css | sessions.js |
| Monospaced typography | `frontend/assets/app.css` | Shared font and size for code, reasoning, Markdown source and technical data | CSS variables | Dashboards, `sessions.css`, `api-doc.css` |
| Audit formatting | `frontend/assets/session-format.js` | Visible Markdown source, expandable rendered messages, diffs, status and highlighting | common.js, sessions.css | session-viewer.js |
| SPA Shell & Router | `frontend/assets/app.js` | `/auth/*`, `/admin/dashboard/<tab>/` and `/user/dashboard/<tab>/` routing, reference 270px sidebar, mobile drawer focus trap and `inert` handling | `frontend/assets/common.js`, `frontend/assets/views.js` | `frontend/index.html` |
| Debian Installer | `deploy/install-update-reinstall-debian.sh` | Idempotent `--install`, `--update`, `--reinstall`, `--uninstall` on Debian (systemd and container fallback) | `deploy/haproxy.cfg`, `deploy/ospalvault.service` | Root operator / GitHub `curl \| bash` |
| Alpine Installer | `deploy/install-update-reinstall-alpine.sh` | Idempotent `--install`, `--update`, `--reinstall`, `--uninstall` on Alpine Linux (OpenRC and container fallback) | `deploy/haproxy.cfg`, `deploy/ospalvault.openrc` | Root operator / GitHub `curl \| bash` |

---

## 3. Key Symbol Index

| Symbol | File:Line | Purpose |
|---|---|---|
| `fFormatDateNative` | `backend/db.py:52` | Formats UTC epoch timestamps as `YYYY-MM-DD@HH-MM-SS.mmm` for DB, logs, and exports |
| `fFormatDateDisplay` | `backend/db.py:108` | Converts stored native UTC dates to `YYYY/MM/DD@HH:MM:SS.mmm` for human display |
| `fEncryptSecret` / `fDecryptSecret` | `backend/db.py:185` | AES-256-GCM `enc:v1:` encryption/decryption bound to context under `OSPALVAULT_MASTER_KEY` |
| `fHashPassword` / `fVerifyPassword` | `backend/db.py:234` | Semaphore-bounded PBKDF2-HMAC-SHA256 (`600000` iterations) password hashing and verification |
| `PoolConnectionsDB` | `backend/db.py:326` | Thread-safe bounded PostgreSQL pool with idle health checks and automatic rollback on release |
| `fInitDB` | `backend/db.py:485` | Advisory-locked transactional schema convergence, `date_native` domain, initial admin and ingestion token bootstrap · Viewer schema 2 and deletion schema 3 |
| `fProcessEncryptedIngestBatch` | `backend/ingest.py:115` | Verifies replay window, resolves `HMAC` `kid`, decrypts `ospalvault-aes256gcm-v1` batches (`HKDF-SHA256` + `AES-256-GCM`), and seals the reply |
| `fAuthenticateIngestToken` | `backend/ingest.py:273` | Constant-time Bearer token validation against active SHA-256 hashes and usage timestamp update |
| `fExtractEventSearchText` | `backend/ingest.py:342` | Extracts accent-folded searchable text from messages, reasoning, tool calls, scripts, outputs, and audit events |
| `fIngestBatch` | `backend/ingest.py:461` | Transactional append-only persistence of machine metadata, sessions, events, and non-destructive `/undo` markers. Skips retries of sequences deleted by an administrator. |
| `fExtractCallsFromReply` | `backend/viewer.py:122` | Read native reply.items and legacy call shapes. |
| `fClassifyEvent` | `backend/viewer.py:198` | Classify individual records and outcomes for storage and display. |
| `fBuildSessionView` | `backend/viewer.py:273` | Associate proposals, starts, outcomes and display messages while keeping a one-to-one event index. |
| `fReindexNextSession` | `backend/ingest.py:397` | Rebuild derived fields of one historical session per transaction. |
| `fLoadSingleSessionWithEvents` | `backend/server.py:1062` | Load a consistent full snapshot or a replacement suffix starting at a turn boundary. |
| `fQuerySessionEvidence` | `backend/server.py:878` | Read a single stored record or locate terms by sequence and session metadata. |
| `fQueryComputers` | `backend/server.py:1142` | Return the inventory under `computers` for both dashboards. |
| `fRenderComputers` | `frontend/assets/views.js:143` | Load the inventory and open sessions for a selected activation. |
| `ldTabs` | `frontend/assets/app.js:14` | Both dashboard menus start with Overview, Computers (`nav.computers`) and Sessions. |
| `fRenderSessions` | `frontend/assets/sessions.js:97` | Build filters, apply dropdown changes, and restore the selected page and session on return. |
| `fOnFilterChange` | `frontend/assets/sessions.js:157` | A `select` change triggers `requestSubmit()`. The form resets the offset to zero and `fSearch` ignores stale responses. |
| `fRenderSingleSessionViewer` | `frontend/assets/session-viewer.js:17` | Switch between turns and events, follow activity and navigate search matches. |
| `--mono-size` | `frontend/assets/app.css:9` | The shared rule at line 1154 uses Ubuntu Mono with system fallbacks, a line height of 1.55 and a font size of 1.45rem. At 640px and below, the variable changes to 1.2rem. |
| `fEntryBody` | `frontend/assets/session-format.js:128` | Show literal text in `.audit-markdown-source` and place the output of `fMarkdown` in a closed disclosure labeled `audit.renderedMessage`. |
| `fEntryNode` / `--tl-bar` | `frontend/assets/session-viewer.js:269` / `frontend/assets/app.css:933` | Entry kind, tool, subtype and action map to the TUI Advanced `green-terminal` bars defined by `dColorsBarDefault` and `Theme.mColor`. Search and `/undo` preserve the type bar. |
| `fTurn` | `frontend/assets/session-viewer.js:388` | Use the first 100 characters of the employee’s Markdown source for the collapsed turn preview. |
| `fBuildSessionTimeline` | `backend/viewer.py:469` | Reconstructs typed forensic timeline entries (pairing pending/resolved tool runs and highlighting `/undo` turns) |
| `fExportSessionJSONL` / `fExportSessionMarkdown` | `backend/viewer.py:492` / `backend/viewer.py:522` | Generates downloadable raw forensic JSONL and structured Markdown audit reports |
| `fBuildOpenAPISpec` / `fRenderSwaggerHTML` | `backend/openapi.py:8` | Builds OpenAPI 3.0.3 JSON and renders the authenticated Swagger explorer at `/api/doc/` |
| `fReleaseOpenPortIfOwned` | `backend/server.py:282` | Closes any stale owned process occupying ports `11080` or `11443` prior to binding |
| `fGetCertificateFingerprint` | `backend/server.py:355` | Computes the 64-char SHA-256 hex digest of the active TLS certificate for `ospal.pymehackers.com` |
| `fConsumeProxyProtocol` | `backend/server.py:383` | Parses PROXY protocol v1 and v2 preambles exclusively from trusted proxy peers |
| `ServerHTTPSProxy` | `backend/server.py:517` | Threaded HTTPS server on `11443` combining connection guards, PROXY protocol, and hot TLS reloading |
| `fCreateWebSession` / `fValidateWebSession` | `backend/server.py:623` | Manages `HttpOnly` session cookies, CSRF tokens, sliding idle expiry, and maximum lifetime |
| `fBuildOverviewData` | `backend/server.py:912` | Aggregates fleet, mode, forensic, PostgreSQL size, and disk metrics |
| `fSessionConditions` | `backend/sessions.py:33` | Build the same SQL predicates for the list and the entire filtered group. |
| `fSessionDeletion` | `backend/sessions.py:190` | Sign or verify the reviewed selection and record the deletion in admin_audit. |
| `fRemoveSessionRows` | `backend/sessions.py:146` | Lock machines and sessions, remove child rows first and refresh counters. |
| `fCreateSelection` | `frontend/assets/session-delete.js:126` | Track checked UIDs across pages of the same search. |
| `fCreateController` | `frontend/assets/session-delete.js:8` | Preview scope, request explicit confirmation and refresh the view. |
| `fQuerySessions` | `backend/server.py:1016` | Combines accent-insensitive terms, UTC start dates, mode, machine, user, IP, flags and event filters. |
| `OSPalVaultHTTPHandler` | `backend/server.py:1196` | Enforces CSP/HSTS, ACME HTTP-01, `308` HTTPS redirect, SPA routing, CSRF checks, and `/api/*` dispatch |
| `fMain` | `backend/server.py:2719` | Initializes DB, binds `11080` and `11443`, starts housekeeping thread, and handles graceful shutdown |
| `fResolveSourceTree` | `deploy/install-update-reinstall-debian.sh:267` | Uses local checkout or resolves uncached GitHub commit SHA and downloads the exact commit tarball |
| `fSetupDatabasePostgres` | `deploy/install-update-reinstall-debian.sh:365` | Converges role `ospalvault`, tablespace `/opt/ospalvault/db`, and isolated database `ospalvault` |

---

## 4. Main Call Paths

1. **Forensic Batch Ingestion (`OSPal Corp binary → OSPal Vault`)**:
   - `HAProxy (:443, tcp send-proxy)` → `ServerHTTPSProxy.process_request_thread` (`backend/server.py:543`) → `fConsumeProxyProtocol` (`backend/server.py:383`) → TLS 1.2+ PFS handshake (`mGetCurrentSSLContext`) → `OSPalVaultHTTPHandler.do_POST` → `mHandleIngestBatch` (`backend/server.py:1900`) → `fProcessEncryptedIngestBatch` (`backend/ingest.py:115`) → `fIngestBatch` (`backend/ingest.py:461`) → upserts `machines`, `ospal_sessions`, inserts `ospal_session_events` (`ON CONFLICT DO NOTHING`), applies `turn_undone` annotations without deleting rows → returns `200` mutually encrypted `ospalvault-aes256gcm-v1` acknowledgment envelope.
2. **Full-Text Forensic Search and Session Replay**:
   - Browser `sessions.js:fRenderSessions` → `GET /api/user/sessions?q=...` → `OSPalVaultHTTPHandler.mHandleGetAPI` → `mRequireSessionAPI` (`fValidateWebSession`) → `fQuerySessions` (`backend/server.py:1016`) → returns matching sessions.
   - Open `?uid=<session_uid>&view=turns` or `&view=events&seq=<n>` → `GET /api/user/sessions/<session_uid>?compact=1` → `fLoadSingleSessionWithEvents` → `fBuildSessionView` → `fCompactTimeline` → `session-viewer.js`. The two views share references through `sources`. Filters and free text stay in browser history state.
   - Automatic refresh sends `X-Background: 1`, `after_seq` and `revision`. An unchanged snapshot returns `replace_from=null`. Otherwise the client replaces entries from this inclusive sequence, using zero for a full refresh. The insertion revision catches late events. Undo may move the boundary back. A stable key keeps unchanged panels mounted. If a deleted UID reappears, the server checks the previous revision against the current session before sending a suffix. The viewer drops obsolete cached events on a full replacement.
   - Use `raw_seq` for one stored payload, `entry` for a full card, and `match` for independent term hits. The full-session JSONL export reads stored events directly. Markdown uses the reconstructed timeline.
3. **Authentication & Protected Route Bounce**:
   - Unauthenticated `GET /admin/dashboard/sessions/` → `OSPalVaultHTTPHandler.do_GET` (`backend/server.py:1524`) → `302 /auth/login/?next=%2Fadmin%2Fdashboard%2Fsessions%2F` → `POST /api/auth/login` → `mHandleAuthLogin` (`backend/server.py:1931`) → `fVerifyPassword` → `fCreateWebSession` → browser redirects back to `/admin/dashboard/sessions/`.
4. **Administrator session deletion**
   - `fCreateController` → `POST /api/admin/sessions/deletion-preview` → `fSessionDeletion`. The scope is `selected` with nonempty `session_uids`, `filtered` with applied list filters excluding pagination, or explicit `all`. The preview returns counts and a sample. Its HMAC binds the administrator, web session, scope, event count, ordered primary keys and revisions. It expires after five minutes or a service restart.
   - `DELETE /api/admin/sessions` requires the same target, `count` and `confirmation`. Both requests require an administrator cookie and CSRF header. A changed selection returns 409. In a repeatable-read transaction the server locks machines before sessions, records deleted ranges, deletes events before their parent sessions, updates machine counts and appends a `delete_sessions` summary to `admin_audit`. A conflict rolls back the transaction. Settings shows the administrator, UTC time, IP, scope and totals from recent actions.

5. **Computer inventory**
   - `/admin/dashboard/computers/` or `/user/dashboard/computers/` → `app.js:fRoute` → `views.js:fRenderComputers` → `GET /api/user/computers` → `fQueryComputers`. The session filter consumes the same `computers` list. Inventory routes have no aliases. Unknown dashboard tabs return 404.

---

## 5. Routes and Entry Points Map

| Route / Command | Handler | File |
|---|---|---|
| `GET /.well-known/acme-challenge/<token>` | `OSPalVaultHTTPHandler.mServeACMEChallenge` | `backend/server.py:1367` |
| `GET /` | `OSPalVaultHTTPHandler.do_GET` (role redirect) | `backend/server.py:1495` |
| `GET /auth/{login,register,recover}/` | `OSPalVaultHTTPHandler.do_GET` + `app.js:fRoute` | `backend/server.py:1484`, `frontend/assets/app.js:504` |
| `GET /admin/dashboard/{overview,computers,sessions,ingestion,users,settings,account}/` | `OSPalVaultHTTPHandler.do_GET` + `views.js` | `backend/server.py:1512`, `frontend/assets/views.js` |
| `GET /user/dashboard/{overview,computers,sessions,account}/` | `OSPalVaultHTTPHandler.do_GET` + `views.js` | `backend/server.py:1512`, `frontend/assets/views.js` |
| `GET /api/doc/` & `GET /api/doc/openapi.json` | `mHandleGetAPI` → `fRenderSwaggerHTML` / `fBuildOpenAPISpec` | `backend/server.py:1622`, `backend/openapi.py:8` |
| `GET /api/auth/session` | `OSPalVaultHTTPHandler.mHandleGetAPI` | `backend/server.py:1595` |
| `POST /api/auth/{login,logout,register,recover,reset}` | `mHandleAuthLogin` .. `mHandleAuthReset` | `backend/server.py:1931` |
| `GET\|POST /api/ingest/ping` | `OSPalVaultHTTPHandler.mHandleIngestPing` | `backend/server.py:1888` |
| `POST /api/ingest/batch` | `OSPalVaultHTTPHandler.mHandleIngestBatch` | `backend/server.py:1900` |
| `GET /api/user/{overview,sessions}` | `fBuildOverviewData`, `fQuerySessions` | `backend/server.py:1640` |
| `GET /api/user/computers` | `mHandleGetAPI` → `fQueryComputers` | `backend/server.py:1717` |
| `GET /api/user/sessions/<uid>` & `/export` | `fQuerySessionEvidence`, `fLoadSingleSessionWithEvents` + `backend/viewer.py` | `backend/server.py:1654` |
| `GET /api/user/sessions/<uid>?raw_seq=<n>` / `?match=<q>` | `fQuerySessionEvidence` | `backend/server.py:878` |
| `GET /api/user/sessions/<uid>?entry=<key>` / `?compact=1&after_seq=<n>&revision=<id>` | `fLoadSingleSessionWithEvents` → `fBuildSessionView` | `backend/server.py:1062` |
| `PATCH /api/user/account` | `OSPalVaultHTTPHandler.mHandleUserPatchAccount` | `backend/server.py:2187` |
| `POST /api/admin/sessions/deletion-preview` | `mHandleMutatingAPI` → `fSessionDeletion` | `backend/server.py:1802` |
| `DELETE /api/admin/sessions` | `mHandleMutatingAPI` → `fSessionDeletion` → `fRemoveSessionRows` | `backend/server.py:1803` |
| `GET /api/admin/{overview,ingestion,users,settings,audit}` | `OSPalVaultHTTPHandler.mHandleGetAPI` | `backend/server.py:1724` |
| `POST /api/admin/ingestion/{reveal-token,rotate-token}` | `mHandleAdminRevealToken`, `mHandleAdminRotateToken` | `backend/server.py:2295` |
| `POST\|PATCH\|DELETE /api/admin/users[/<id>]` | `mHandleAdminCreateUser`, `mHandleAdminPatchUser`, `mHandleAdminDeleteUser` | `backend/server.py:2388` |
| `PUT /api/admin/settings` | `OSPalVaultHTTPHandler.mHandleAdminPutSettings` | `backend/server.py:2556` |
| `deploy/install-update-reinstall-{debian,alpine}.sh` | `fMain` (`--install`, `--update`, `--reinstall`, `--uninstall`) | `deploy/install-update-reinstall-debian.sh:676` |

---

## 6. Impact Analysis

- **`ospal_session_events` schema & `/api/ingest/batch` payload (`backend/db.py`, `backend/ingest.py`)**: Shared contract with the OSPal Corp client emitter in `saas-ospal`. Any field rename or sequence rule change affects live ingestion from deployed OSPal binaries, `fBuildSessionTimeline` (`backend/viewer.py`), and `backend/openapi.py`. Maintain backward compatibility on incoming event keys.
- **`OSPALVAULT_MASTER_KEY` (`webapp.env` & `backend/db.py:170`)**: Encrypts `ingest_tokens.token_enc` and `settings.smtp_password_enc`. Replacing `OSPALVAULT_MASTER_KEY` invalidates decryption of those stored values (though `token_hash` continues authenticating active OSPal clients until rotated). Installers preserve `OSPALVAULT_MASTER_KEY` across `--install` and `--update`.
- **Trusted proxies & HAProxy (`deploy/haproxy.cfg`, `backend/server.py:383`)**: `11443` expects PROXY protocol from `127.0.0.1` (local HAProxy). Changing `send-proxy` in `deploy/haproxy.cfg` without updating `fConsumeProxyProtocol` or `OSPALVAULT_TRUSTED_PROXIES` alters client IP attribution and rate-limiting buckets.
- **Locale catalogs (`frontend/locales/*.json`)**: All four catalogs (`en-GB`, `en-US`, `es-AR`, `es-ES`) must maintain identical key trees. Adding a UI label requires updating all four JSON files.

---

## 7. Extension Points

- **Adding a new forensic event type from OSPal**:
  1. Handle counter updates and search text extraction in `fExtractEventSearchText` and `fIngestBatch` (`backend/ingest.py`).
  2. Map the new `event_type` to a typed timeline item in `fClassifyEvent`, `fBuildSessionView` and `fExportSessionMarkdown` (`backend/viewer.py`).
  3. Render the card style in `fEntryBody` (`frontend/assets/session-format.js`) and add its `timeline.kind_<name>` translation key to all four `frontend/locales/*.json` files.
- **Adding a new `/api/` endpoint**:
  1. Route the path in `mHandleGetAPI` or `mHandleMutatingAPI` (`backend/server.py`), enforcing `mRequireSessionAPI(pRequireAdmin=..., pCheckCSRF=...)`.
  2. Document the endpoint in `fBuildOpenAPISpec` (`backend/openapi.py`) so `/api/doc/` stays complete.
- **Adding a new dashboard tab**:
  1. Add the tab slug to `sTabsAdmin` (and `sTabsUser` if available to auditors) in `backend/server.py:101`.
  2. Register the tab entry in `ldTabs` (`frontend/assets/app.js:14`), implement its renderer in `frontend/assets/views.js`, and add `nav.<tab>` to all four `frontend/locales/*.json` files.
