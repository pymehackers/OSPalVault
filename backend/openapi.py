#!/usr/bin/env -S PYTHONDONTWRITEBYTECODE=1 python3

"""OpenAPI 3.0.3 specification and self-contained authenticated Swagger UI for /api/doc/."""

from backend.db import cAppName, cVersion


def fBuildOpenAPISpec(pBaseURL=""):
  """Builds the complete canonical OpenAPI 3.0.3 contract documenting every /api/ endpoint."""
  lServers = [{"url": pBaseURL or "/", "description": "OSPal Vault HTTPS Server"}]
  dSpec = {
    "openapi": "3.0.3",
    "info": {
      "title": cAppName + " API",
      "version": cVersion,
      "description": (
        "Complete REST API for OSPal Vault: immutable forensic session ingestion from "
        "OSPal Corp installations, full-text session audit and replay, fleet machine inventory, "
        "and administrative governance."
      ),
    },
    "servers": lServers,
    "components": {
      "securitySchemes": {
        "SessionCookie": {
          "type": "apiKey",
          "in": "cookie",
          "name": "ospalvault_session",
          "description": "Authenticated web session cookie (paired with X-CSRF-Token on state-changing methods).",
        },
        "IngestBearer": {
          "type": "http",
          "scheme": "bearer",
          "description": "High-entropy ingestion token configured in ospal.pymehackers.com for Corp licenses.",
        },
      },
    },
    "tags": [
      {"name": "Auth", "description": "Authentication, web sessions, registration, and password recovery."},
      {"name": "Ingestion", "description": "Append-only forensic ingestion endpoints used by OSPal Corp binaries."},
      {"name": "User / Auditor", "description": "Read-only audit dashboard, full-text search, timeline viewer, exports, and account settings."},
      {"name": "Administration", "description": "Ingestion token management, user administration, session deletion, retention, and audit history."},
      {"name": "Documentation", "description": "Authenticated Swagger API specification."},
    ],
    "paths": {
      "/api/auth/session": {
        "get": {
          "tags": ["Auth"],
          "summary": "Inspect current web session",
          "responses": {"200": {"description": "Current authentication status, user profile, and CSRF token."}},
        },
      },
      "/api/auth/login": {
        "post": {
          "tags": ["Auth"],
          "summary": "Sign in with email and password",
          "requestBody": {
            "required": True,
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "required": ["email", "password"],
                  "properties": {
                    "email": {"type": "string", "example": "admin@example.com"},
                    "password": {"type": "string", "example": "StrongPass!123"},
                    "next": {"type": "string", "example": "/admin/dashboard/overview/"},
                  },
                },
              },
            },
          },
          "responses": {
            "200": {"description": "Authenticated; sets HttpOnly Secure session cookie."},
            "401": {"description": "Invalid credentials."},
            "429": {"description": "Rate limit exceeded."},
          },
        },
      },
      "/api/auth/logout": {
        "post": {
          "tags": ["Auth"],
          "summary": "Close current web session",
          "security": [{"SessionCookie": []}],
          "responses": {"200": {"description": "Session terminated."}},
        },
      },
      "/api/auth/register": {
        "post": {
          "tags": ["Auth"],
          "summary": "Register an auditor account (when allow_registration is enabled by administrator)",
          "requestBody": {
            "required": True,
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "required": ["email", "password", "name"],
                  "properties": {
                    "name": {"type": "string"},
                    "email": {"type": "string"},
                    "password": {"type": "string"},
                  },
                },
              },
            },
          },
          "responses": {
            "200": {"description": "Auditor account created."},
            "403": {"description": "Self-registration is disabled on this server."},
          },
        },
      },
      "/api/auth/recover": {
        "post": {
          "tags": ["Auth"],
          "summary": "Request a password recovery link via configured SMTP",
          "requestBody": {
            "required": True,
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "required": ["email"],
                  "properties": {"email": {"type": "string"}},
                },
              },
            },
          },
          "responses": {"200": {"description": "Recovery request processed."}},
        },
      },
      "/api/auth/reset": {
        "post": {
          "tags": ["Auth"],
          "summary": "Complete password recovery using a reset token",
          "requestBody": {
            "required": True,
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "required": ["token", "password"],
                  "properties": {
                    "token": {"type": "string"},
                    "password": {"type": "string"},
                  },
                },
              },
            },
          },
          "responses": {"200": {"description": "Password updated."}},
        },
      },
      "/api/ingest/ping": {
        "post": {
          "tags": ["Ingestion"],
          "summary": "Verify connectivity and Bearer ingestion token validity",
          "security": [{"IngestBearer": []}],
          "responses": {
            "200": {"description": "Token valid and OSPal Vault ready."},
            "401": {"description": "Invalid or revoked ingestion token."},
          },
        },
      },
      "/api/ingest/batch": {
        "post": {
          "tags": ["Ingestion"],
          "summary": "Append immutable OSPal session headers, messages, tool runs, and forensic audit events",
          "description": (
            "Accepts the OSPal Corp end-to-end encrypted envelope (`e2e: \"ospalvault-aes256gcm-v1\"`, "
            "authenticated and encrypted with AES-256-GCM + HKDF-SHA256 derived from the ingestion token "
            "without transmitting the Bearer token in cleartext, returning a mutually encrypted acknowledgment "
            "envelope), or a Bearer-authenticated JSON batch over TLS 1.2+ for manual API testing."
          ),
          "security": [{}, {"IngestBearer": []}],
          "requestBody": {
            "required": True,
            "content": {
              "application/json": {
                "schema": {
                  "oneOf": [
                    {
                      "type": "object",
                      "required": ["e2e", "kid", "ts", "salt", "iv", "ct"],
                      "properties": {
                        "e2e": {"type": "string", "example": "ospalvault-aes256gcm-v1"},
                        "kid": {"type": "string", "description": "32-hex HMAC-SHA256 key identifier"},
                        "ts": {"type": "string", "example": "2026-12-14@14-05-00.000"},
                        "salt": {"type": "string", "description": "16-byte random HKDF salt (base64url)"},
                        "iv": {"type": "string", "description": "12-byte random AES-GCM nonce (base64url)"},
                        "ct": {"type": "string", "description": "AES-256-GCM ciphertext + tag over zlib-compressed batch (base64url)"},
                      },
                    },
                    {
                      "type": "object",
                      "required": ["machine", "sessions"],
                      "properties": {
                        "machine": {
                          "type": "object",
                          "required": ["activation_id"],
                          "properties": {
                            "activation_id": {"type": "string"},
                            "runtime_id": {"type": "string"},
                            "machine_id": {"type": "string"},
                            "hostname": {"type": "string"},
                            "os_user": {"type": "string"},
                            "os": {"type": "string"},
                            "os_version": {"type": "string"},
                            "arch": {"type": "string"},
                            "ospal_version": {"type": "string"},
                          },
                        },
                        "sessions": {
                          "type": "array",
                          "items": {
                            "type": "object",
                            "required": ["session_id", "events"],
                            "properties": {
                              "session_id": {"type": "string"},
                              "started_at": {"type": "string"},
                              "mode": {"type": "string"},
                              "provider": {"type": "string"},
                              "model": {"type": "string"},
                              "events": {"type": "array", "items": {"type": "object"}},
                            },
                          },
                        },
                      },
                    },
                  ],
                },
              },
            },
          },
          "responses": {
            "200": {"description": "Events persisted idempotently; returns a mutually AES-256-GCM encrypted envelope (for E2E requests) or acknowledged sequence numbers per session."},
            "400": {"description": "Malformed batch or E2E envelope."},
            "401": {"description": "Invalid ingestion token, stale E2E timestamp, or failed AES-256-GCM authentication tag."},
          },
        },
      },
      "/api/user/overview": {
        "get": {
          "tags": ["User / Auditor"],
          "summary": "Summary counters, mode breakdown, recent sessions, and active machines",
          "security": [{"SessionCookie": []}],
          "responses": {"200": {"description": "Overview metrics."}},
        },
      },
      "/api/user/sessions": {
        "get": {
          "tags": ["User / Auditor"],
          "summary": "Search and filter recorded OSPal sessions across the entire corporate fleet",
          "security": [{"SessionCookie": []}],
          "parameters": [
            {"name": "q", "in": "query", "schema": {"type": "string"}, "description": "Up to eight distinct case- and accent-insensitive terms. All must match in session metadata or stored event indexes, possibly across events."},
            {"name": "mode", "in": "query", "schema": {"type": "string"}, "description": "Filter by mode: basic, sysadmin, developer, hacker."},
            {"name": "activation_id", "in": "query", "schema": {"type": "string"}, "description": "Filter by machine activation_id."},
            {"name": "os_user", "in": "query", "schema": {"type": "string"}, "description": "Filter by OS username."},
            {"name": "flags", "in": "query", "schema": {"type": "string"}, "description": "Filter forensic flags: undo, denied, anonymizer."},
            {"name": "source_ip", "in": "query", "schema": {"type": "string"}, "description": "Last recorded source IP, exact match."},
            {"name": "recent", "in": "query", "schema": {"type": "string", "enum": ["1"]}, "description": "Last event occurred in the past 15 minutes (UTC)."},
            {"name": "tool", "in": "query", "schema": {"type": "string"}, "description": "Case-insensitive tool name fragment. Tool, kind and status must match the same record."},
            {"name": "kind", "in": "query", "schema": {"type": "string", "enum": ["user", "assistant", "reasoning", "tool", "tool_denied", "user_shell", "finding", "final_report", "compaction", "mode_transition", "system", "session_start", "session_context", "session_rename", "audit_event", "raw"]}, "description": "Recorded event category."},
            {"name": "status", "in": "query", "schema": {"type": "string", "enum": ["completed", "failed", "not_executed", "denied", "canceled", "unknown", "truncated", "undone", "pending"]}, "description": "Recorded outcome or client undo annotation. Pending selects start records, including those later resolved."},
            {"name": "date_from", "in": "query", "schema": {"type": "string"}, "description": "UTC start date prefix (YYYY-MM-DD)."},
            {"name": "date_to", "in": "query", "schema": {"type": "string"}, "description": "Last allowed session start date (inclusive YYYY-MM-DD, UTC)."},
            {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 50}},
            {"name": "offset", "in": "query", "schema": {"type": "integer", "default": 0}},
          ],
          "responses": {"200": {"description": "Paginated sessions, total, limit, offset and indexing flag. Counts and matches are provisional while indexing. last_event_at uses event time, last_received_at uses server receipt time."}},
        },
      },
      "/api/user/sessions/{session_uid}": {
        "get": {
          "tags": ["User / Auditor"],
          "summary": "Retrieve full immutable forensic timeline for a single session",
          "security": [{"SessionCookie": []}],
          "parameters": [
            {"name": "session_uid", "in": "path", "required": True, "schema": {"type": "string"}},
            {"name": "after_seq", "in": "query", "schema": {"type": "integer", "minimum": 0}, "description": "Send the preceding session.last_seq for a replacement suffix, together with revision for out-of-order delivery."},
            {"name": "revision", "in": "query", "schema": {"type": "string"}, "description": "Opaque revision returned by the previous snapshot."},
            {"name": "compact", "in": "query", "schema": {"type": "string", "enum": ["1"]}, "description": "Preview long fields. Each deferred array names the fields available in full using entry."},
            {"name": "entry", "in": "query", "schema": {"type": "string"}, "description": "Fetch one expanded timeline entry by its key."},
            {"name": "raw_seq", "in": "query", "schema": {"type": "integer", "minimum": 1}, "description": "Fetch original payload_json, native timestamps and undo metadata of one stored event."},
            {"name": "match", "in": "query", "schema": {"type": "string"}, "description": "Locate each term independently. Returns terms, matching metadata terms and matching sequences with their terms."},
            {"name": "X-Background", "in": "header", "schema": {"type": "string", "enum": ["1"]}, "description": "Automatic refresh without extending idle expiry."},
          ],
          "responses": {
            "200": {"description": "By default returns session, timeline (key, turn, sources and state), events (one per stored sequence), revision and replace_from. Keep earlier sequences and replace from this inclusive boundary. Zero replaces everything, null means unchanged. raw_seq, match or entry select alternative single-purpose responses, in that order."},
            "404": {"description": "Session, event or timeline entry not found."},
          },
        },
      },
      "/api/user/sessions/{session_uid}/export": {
        "get": {
          "tags": ["User / Auditor"],
          "summary": "Download a session audit record in JSONL or Markdown format",
          "security": [{"SessionCookie": []}],
          "parameters": [
            {"name": "session_uid", "in": "path", "required": True, "schema": {"type": "string"}},
            {"name": "format", "in": "query", "schema": {"type": "string", "enum": ["jsonl", "md"], "default": "jsonl"}},
          ],
          "responses": {"200": {"description": "Downloadable forensic file."}},
        },
      },
      "/api/user/computers": {
        "get": {
          "tags": ["User / Auditor"],
          "summary": "List computers that have reported to this OSPal Vault",
          "security": [{"SessionCookie": []}],
          "responses": {
            "200": {
              "description": "Computer inventory with OS users, versions and session totals.",
              "content": {"application/json": {"schema": {
                "type": "object", "required": ["computers"],
                "properties": {"computers": {"type": "array", "items": {"type": "object"}}},
              }}},
            },
            "401": {"description": "Authentication required."},
          },
        },
      },
      "/api/user/account": {
        "patch": {
          "tags": ["User / Auditor"],
          "summary": "Update own display name, preferred interface language, or password",
          "security": [{"SessionCookie": []}],
          "requestBody": {
            "required": True,
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "name": {"type": "string"},
                    "language": {"type": "string", "enum": ["en-GB", "en-US", "es-AR", "es-ES"]},
                    "password_current": {"type": "string"},
                    "password_new": {"type": "string"},
                  },
                },
              },
            },
          },
          "responses": {"200": {"description": "Account updated."}},
        },
      },
      "/api/admin/overview": {
        "get": {
          "tags": ["Administration"],
          "summary": "Administrative overview including disk usage, database size, and recent ingestion rejections",
          "security": [{"SessionCookie": []}],
          "responses": {"200": {"description": "Extended administrative overview."}},
        },
      },
      "/api/admin/sessions/deletion-preview": {
        "post": fSessionRemovalOperation(False),
      },
      "/api/admin/sessions": {
        "delete": fSessionRemovalOperation(True),
      },
      "/api/admin/ingestion": {
        "get": {
          "tags": ["Administration"],
          "summary": "Retrieve active ingestion token details, TLS certificate SHA-256 fingerprint, and recent rejections",
          "security": [{"SessionCookie": []}],
          "responses": {"200": {"description": "Ingestion connection details ready for ospal.pymehackers.com."}},
        },
      },
      "/api/admin/ingestion/reveal-token": {
        "post": {
          "tags": ["Administration"],
          "summary": "Reveal the active plaintext ingestion token to copy into ospal.pymehackers.com",
          "security": [{"SessionCookie": []}],
          "responses": {"200": {"description": "Decrypted ingestion token (audited in admin_audit)."}},
        },
      },
      "/api/admin/ingestion/rotate-token": {
        "post": {
          "tags": ["Administration"],
          "summary": "Generate a new active ingestion token and revoke the previous one",
          "security": [{"SessionCookie": []}],
          "responses": {"200": {"description": "New ingestion token generated."}},
        },
      },
      "/api/admin/users": {
        "get": {
          "tags": ["Administration"],
          "summary": "List all administrator and auditor accounts",
          "security": [{"SessionCookie": []}],
          "responses": {"200": {"description": "List of user accounts."}},
        },
        "post": {
          "tags": ["Administration"],
          "summary": "Create a new administrator or auditor user account",
          "security": [{"SessionCookie": []}],
          "requestBody": {
            "required": True,
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "required": ["email", "password", "name"],
                  "properties": {
                    "email": {"type": "string"},
                    "name": {"type": "string"},
                    "password": {"type": "string"},
                    "is_admin": {"type": "boolean"},
                  },
                },
              },
            },
          },
          "responses": {"200": {"description": "User created."}},
        },
      },
      "/api/admin/users/{user_id}": {
        "patch": {
          "tags": ["Administration"],
          "summary": "Enable/disable user, change role, or reset password",
          "security": [{"SessionCookie": []}],
          "parameters": [{"name": "user_id", "in": "path", "required": True, "schema": {"type": "integer"}}],
          "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": {"type": "object"}}},
          },
          "responses": {"200": {"description": "User updated."}},
        },
        "delete": {
          "tags": ["Administration"],
          "summary": "Delete a user account (cannot delete the last active administrator)",
          "security": [{"SessionCookie": []}],
          "parameters": [{"name": "user_id", "in": "path", "required": True, "schema": {"type": "integer"}}],
          "responses": {"200": {"description": "User deleted."}},
        },
      },
      "/api/admin/settings": {
        "get": {
          "tags": ["Administration"],
          "summary": "Read server settings (session duration, registration, automatic retention, disk alert, SMTP)",
          "security": [{"SessionCookie": []}],
          "responses": {"200": {"description": "Current settings."}},
        },
        "put": {
          "tags": ["Administration"],
          "summary": "Update server settings",
          "security": [{"SessionCookie": []}],
          "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": {"type": "object"}}},
          },
          "responses": {"200": {"description": "Settings saved."}},
        },
      },
      "/api/admin/audit": {
        "get": {
          "tags": ["Administration"],
          "summary": "Read administrative audit trail and sign-in history",
          "security": [{"SessionCookie": []}],
          "responses": {"200": {"description": "Latest 100 admin actions and login events. For delete_sessions, detail is a JSON string containing scope, count, events, machines and recent."}},
        },
      },
      "/api/doc/openapi.json": {
        "get": {
          "tags": ["Documentation"],
          "summary": "Canonical OpenAPI 3.0.3 JSON document (authenticated users only)",
          "security": [{"SessionCookie": []}],
          "responses": {"200": {"description": "OpenAPI JSON."}},
        },
      },
    },
  }
  return dSpec


def fSessionRemovalOperation(pCommit):
  dFields = {
    "scope": {"type": "string", "enum": ["selected", "filtered", "all"], "example": "selected"},
    "session_uids": {"type": "array", "items": {"type": "string"}, "uniqueItems": True, "minItems": 1,
                     "description": "Only for selected. Use one UID for an individual session."},
    "filters": {"type": "object", "minProperties": 1, "additionalProperties": {"type": "string"},
                "description": "Only for filtered. Same keys as GET /api/user/sessions, excluding limit and offset. All pages are included."},
  }
  lRequired = ["scope"]
  dExample = {"scope": "selected", "session_uids": ["example__session"]}
  if pCommit:
    dFields["count"] = {"type": "integer", "minimum": 1}
    dFields["confirmation"] = {"type": "string", "description": "Token returned by the preview, valid for five minutes in the same web session."}
    lRequired.extend(["count", "confirmation"])
    dExample.update({"count": 1, "confirmation": "replace-with-preview-token"})
  return {
    "tags": ["Administration"],
    "summary": "Permanently delete reviewed sessions and their events" if pCommit else "Preview session deletion without changing data",
    "description": (
      "Admin only. Use selected with session_uids, filtered with filters, or all without either field. "
      "Send the identical scope, count and confirmation to DELETE /api/admin/sessions. "
      "Any change to the matching sessions or their events invalidates the preview."
    ),
    "security": [{"SessionCookie": []}],
    "parameters": [{"name": "X-CSRF-Token", "in": "header", "required": True, "schema": {"type": "string"}}],
    "requestBody": {"required": True, "content": {"application/json": {
      "schema": {"type": "object", "required": lRequired, "additionalProperties": False, "properties": dFields},
      "example": dExample,
    }}},
    "responses": {
      "200": {"description": "Scope and counts (count, events, machines, recent)." if pCommit else
              "Scope, counts (count, events, machines, recent), confirmation token and up to ten most recent session summaries."},
      "400": {"description": "Invalid or empty scope, filters or confirmation."},
      "401": {"description": "Authentication required."},
      "403": {"description": "Administrator privileges and a valid CSRF token are required."},
      "409": {"description": "Selection lost, changed, empty, expired or concurrently modified. Nothing was deleted."},
      "413": {"description": "Selection exceeds the 256 KiB request body limit."},
    },
  }


def fRenderSwaggerHTML():
  """Returns a self-contained Swagger-style interactive API explorer respecting strict CSP."""
  return """<!DOCTYPE html>
<html lang="en-US" data-theme="dark">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>API Documentation · OSPal Vault</title>
  <link rel="icon" href="/assets/img/logo.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/assets/app.css">
  <link rel="stylesheet" href="/assets/api-doc.css">
</head>
<body>
  <div class="apidoc-wrap">
    <header class="apidoc-header">
      <div class="apidoc-title-block">
        <a href="/" class="brand">
          <img src="/assets/img/logo.svg" alt="">
          <span class="brand-text">
            <span class="brand-name">PYMEHackers</span>
            <span class="brand-product">OSPal Vault</span>
          </span>
        </a>
        <div>
          <h1 id="apidoc-title">OSPal Vault API</h1>
          <p class="muted small" id="apidoc-desc">Loading OpenAPI 3.0.3 specification…</p>
        </div>
      </div>
      <div class="apidoc-actions">
        <a class="button button-secondary" href="/api/doc/openapi.json" target="_blank" rel="noopener">openapi.json</a>
        <a class="button button-primary" href="/">Back to Dashboard</a>
      </div>
    </header>
    <main id="apidoc-root" class="apidoc-main"></main>
  </div>
  <script src="/assets/api-doc.js"></script>
</body>
</html>
"""
