"use strict";

window.OSPalVaultViews = (function fCreateViews() {
  const L = window.OSPalVault;
  const fEl = L.fEl;
  const fT = L.fT;

  const S = window.OSPalVaultSessions;

  // --------------------------------------------------------
  // OVERVIEW VIEW (/admin/dashboard/overview/ & /user/dashboard/overview/)
  // --------------------------------------------------------

  function fRenderOverview(pContainer, pdCtx) {
    let vDisposed = false;
    const vLoading = fEl("p", { class: "muted" }, fT("common.loading"));
    pContainer.appendChild(vLoading);

    async function fLoad() {
      try {
        const vEndpoint = pdCtx.fIsAdmin() ? "/api/admin/overview" : "/api/user/overview";
        const dData = await L.fApi("GET", vEndpoint);
        if (vDisposed) {
          return;
        }
        L.fClear(pContainer);
        const dM = dData.metrics || {};
        const vSessions = pdCtx.fBase() + "sessions/";
        if (dData.indexing) pContainer.appendChild(S.fIndexNotice());
        function fShortcut(pUrl, pText) {
          return fEl("a", { href: vSessions + pUrl, class: "session-shortcut" }, pText);
        }

        const vGrid = fEl("div", { class: "stat-grid" }, [
          fEl("div", { class: "stat-card" }, [
            fEl("span", { class: "stat-label" }, fT("overview.total_sessions")),
            fShortcut("", String(dM.total_sessions || 0)),
            fEl("span", { class: "stat-sub" }, fT("overview.sessions_24h", { count: dM.sessions_24h || 0 })),
            fShortcut("?recent=1", fT("audit.recentCount", { count: dM.sessions_live || 0 })),
          ]),
          fEl("div", { class: "stat-card" }, [
            fEl("span", { class: "stat-label" }, fT("overview.active_machines")),
            fEl("span", { class: "stat-value" }, String(dM.total_machines || 0)),
            fEl("span", { class: "stat-sub" }, fT("overview.machines_24h", { count: dM.active_machines_24h || 0 })),
          ]),
          fEl("div", { class: "stat-card" }, [
            fEl("span", { class: "stat-label" }, fT("overview.total_events")),
            fEl("span", { class: "stat-value" }, String(dM.total_events || 0)),
            fEl("span", { class: "stat-sub" }, fT("overview.commands_executed", { count: dM.total_commands || 0 })),
          ]),
          fEl("div", { class: "stat-card" }, [
            fEl("span", { class: "stat-label" }, fT("overview.forensic_signals")),
            fEl("span", { class: "stat-value" }, String((dM.total_undos || 0) + (dM.total_denied || 0))),
            fEl("div", { class: "button-row" }, [
              fShortcut("?flags=undo", "/undo (" + (dM.total_undos || 0) + ")"),
              fShortcut("?flags=denied", fT("audit.status_denied") + " (" + (dM.total_denied || 0) + ")"),
            ]),
          ]),
        ]);
        pContainer.appendChild(vGrid);

        const dByMode = dData.by_mode || {};
        pContainer.appendChild(fEl("div", { class: "card" }, [
          fEl("div", { class: "card-header" }, [
            fEl("h2", null, fT("overview.modes_title")),
            fEl("span", { class: "muted small mono" }, "UTC: " + (dData.server_time || "")),
          ]),
          fEl("div", { class: "button-row" }, [
            ...Object.keys(dByMode).map(pMode => fEl("a", {
              href: vSessions + "?mode=" + encodeURIComponent(pMode),
              class: "session-mode-link",
            }, [S.fModeBadge(pMode, dByMode[pMode])])),
          ]),
        ]));

        if (pdCtx.fIsAdmin() && dData.system) {
          const dSys = dData.system;
          pContainer.appendChild(fEl("div", { class: "card" }, [
            fEl("div", { class: "card-header" }, [
              fEl("h2", null, fT("overview.system_health")),
              fEl("a", {
                class: "button button-secondary button-sm",
                href: pdCtx.fBase() + "ingestion/",
                onclick: function fGoIngest(pEv) {
                  pEv.preventDefault();
                  pdCtx.fNavigate(pdCtx.fBase() + "ingestion/");
                },
              }, fT("nav.ingestion")),
            ]),
            fEl("div", { class: "session-meta-grid" }, [
              fEl("div", { class: "meta-item" }, [
                fEl("span", { class: "meta-key" }, fT("overview.db_size")),
                fEl("span", { class: "meta-val mono" }, L.fFormatBytes(dSys.db_bytes)),
              ]),
              fEl("div", { class: "meta-item" }, [
                fEl("span", { class: "meta-key" }, fT("overview.disk_usage")),
                fEl("span", { class: "meta-val mono" }, dSys.disk_used_percent + "% (" + L.fFormatBytes(dSys.disk_free_bytes) + " free)"),
              ]),
              fEl("div", { class: "meta-item" }, [
                fEl("span", { class: "meta-key" }, fT("overview.active_token")),
                fEl("span", { class: "meta-val mono" }, dSys.token_hint || "—"),
              ]),
              fEl("div", { class: "meta-item" }, [
                fEl("span", { class: "meta-key" }, fT("overview.rejections_24h")),
                fEl("span", { class: "meta-val mono" }, String(dSys.rejections_24h || 0)),
              ]),
            ]),
          ]));
        }

        const ldRecent = dData.recent_sessions || [];
        pContainer.appendChild(fEl("div", { class: "card" }, [
          fEl("div", { class: "card-header" }, [
            fEl("h2", null, fT("overview.recent_sessions")),
            fEl("a", {
              class: "button button-primary button-sm",
              href: pdCtx.fBase() + "sessions/",
              onclick: function fAllSess(pEv) {
                pEv.preventDefault();
                pdCtx.fNavigate(pdCtx.fBase() + "sessions/");
              },
            }, fT("overview.explore_all")),
          ]),
          S.fSessionTable(ldRecent, pdCtx),
        ]));
        S.fRestorePosition(pContainer);
      } catch (vErr) {
        if (!vDisposed) {
          L.fClear(pContainer);
          pContainer.appendChild(fEl("div", { class: "form-error" }, L.fErrorText(vErr)));
        }
      }
    }

    fLoad();
    return function fCleanupOverview() { vDisposed = true; };
  }

  // --------------------------------------------------------
  // COMPUTER INVENTORY VIEW
  // --------------------------------------------------------

  function fRenderComputers(pContainer, pdCtx) {
    let vDisposed = false;
    pContainer.appendChild(fEl("p", { class: "muted" }, fT("common.loading")));

    (async function fLoadComputers() {
      try {
        const dData = await L.fApi("GET", "/api/user/computers");
        if (vDisposed) {
          return;
        }
        L.fClear(pContainer);
        const ldComputers = dData.computers || [];
        const vTbody = fEl("tbody");
        if (!ldComputers.length) {
          vTbody.appendChild(fEl("tr", null, [
            fEl("td", { colspan: "7", class: "muted" }, fT("computers.empty")),
          ]));
        } else {
          for (const dComputer of ldComputers) {
            vTbody.appendChild(fEl("tr", null, [
              fEl("td", null, [
                fEl("strong", null, dComputer.hostname || "—"),
                fEl("div", { class: "muted small mono" }, dComputer.activation_id),
              ]),
              fEl("td", null, [
                dComputer.is_online
                  ? fEl("span", { class: "badge badge-success" }, fT("computers.active_recent"))
                  : fEl("span", { class: "badge badge-neutral" }, fT("computers.idle")),
              ]),
              fEl("td", { class: "mono small" }, (dComputer.os_users || []).join(", ") || dComputer.last_os_user || "—"),
              fEl("td", { class: "mono small" }, (dComputer.os || "—") + " " + (dComputer.os_version || "") + " (" + (dComputer.arch || "?") + ")"),
              fEl("td", { class: "mono small" }, "v" + (dComputer.ospal_version || "?") + " · " + (dComputer.last_source_ip || "")),
              fEl("td", { class: "mono small" }, [
                fEl("div", null, dComputer.last_seen),
                fEl("div", { class: "muted" }, dComputer.sessions_count + " sess · " + dComputer.events_count + " ev"),
              ]),
              fEl("td", null, [
                fEl("button", {
                  type: "button",
                  class: "button button-secondary button-sm",
                  onclick: function fViewComputerSessions() {
                    pdCtx.fNavigate(pdCtx.fBase() + "sessions/?activation_id=" + encodeURIComponent(dComputer.activation_id));
                  },
                }, fT("computers.view_sessions")),
              ]),
            ]));
          }
        }

        pContainer.appendChild(fEl("div", { class: "card" }, [
          fEl("div", { class: "card-header" }, [
            fEl("h2", null, fT("computers.title_count", { count: ldComputers.length })),
          ]),
          fEl("div", { class: "table-wrap" }, [
            fEl("table", { class: "table" }, [
              fEl("thead", null, [
                fEl("tr", null, [
                  fEl("th", null, fT("computers.col_hostname")),
                  fEl("th", null, fT("computers.col_state")),
                  fEl("th", null, fT("computers.col_users")),
                  fEl("th", null, fT("computers.col_os")),
                  fEl("th", null, fT("computers.col_version_ip")),
                  fEl("th", null, fT("computers.col_last_seen")),
                  fEl("th", null, fT("common.actions")),
                ]),
              ]),
              vTbody,
            ]),
          ]),
        ]));
      } catch (vErr) {
        if (!vDisposed) {
          L.fClear(pContainer);
          pContainer.appendChild(fEl("div", { class: "form-error" }, L.fErrorText(vErr)));
        }
      }
    })();

    return function fCleanupComputers() { vDisposed = true; };
  }

  // --------------------------------------------------------
  // ADMIN: INGESTION & CONNECTION TO OSPAL.PYMEHACKERS.COM
  // --------------------------------------------------------

  function fRenderIngestion(pContainer) {
    let vDisposed = false;
    pContainer.appendChild(fEl("p", { class: "muted" }, fT("common.loading")));

    async function fLoadIngestion() {
      try {
        const dData = await L.fApi("GET", "/api/admin/ingestion");
        if (vDisposed) {
          return;
        }
        L.fClear(pContainer);

        let vRevealedToken = "";
        const vTokenText = fEl("span", { class: "token-value" }, (dData.token && dData.token.token_hint) || "—");

        const vBtnReveal = fEl("button", {
          type: "button",
          class: "button button-secondary button-sm",
          onclick: async function fReveal() {
            try {
              const dRev = await L.fApi("POST", "/api/admin/ingestion/reveal-token", {});
              vRevealedToken = dRev.ingest_token || "";
              vTokenText.textContent = vRevealedToken;
            } catch (vErr) {
              L.fToast(L.fErrorText(vErr), true);
            }
          },
        }, [L.fIcon("eye"), fEl("span", null, fT("ingestion.reveal"))]);

        const vBtnCopyToken = fEl("button", {
          type: "button",
          class: "button button-primary button-sm",
          onclick: async function fCopyTok() {
            try {
              if (!vRevealedToken) {
                const dRev = await L.fApi("POST", "/api/admin/ingestion/reveal-token", {});
                vRevealedToken = dRev.ingest_token || "";
                vTokenText.textContent = vRevealedToken;
              }
              await L.fCopyText(vRevealedToken);
            } catch (vErr) {
              L.fToast(L.fErrorText(vErr), true);
            }
          },
        }, [L.fIcon("copy"), fEl("span", null, fT("common.copy"))]);

        const vBtnRotate = fEl("button", {
          type: "button",
          class: "button button-danger button-sm",
          onclick: async function fRotate() {
            const vOk = await L.fModalDialog({
              title: fT("ingestion.rotate_confirm_title"),
              body: fEl("p", null, fT("ingestion.rotate_confirm_text")),
              danger: true,
              confirmText: fT("ingestion.rotate"),
            });
            if (!vOk) {
              return;
            }
            try {
              const dRot = await L.fApi("POST", "/api/admin/ingestion/rotate-token", {});
              vRevealedToken = dRot.ingest_token || "";
              vTokenText.textContent = vRevealedToken;
              L.fToast(fT("ingestion.rotated_ok"), false);
            } catch (vErr) {
              L.fToast(L.fErrorText(vErr), true);
            }
          },
        }, [L.fIcon("reset"), fEl("span", null, fT("ingestion.rotate"))]);

        const vTlsHex = (dData.tls && dData.tls.sha256_hex) || "";
        pContainer.appendChild(fEl("div", { class: "card" }, [
          fEl("h2", null, fT("ingestion.setup_title")),
          fEl("p", { class: "muted" }, fT("ingestion.setup_help")),
          fEl("div", { class: "field" }, [
            fEl("span", { class: "field-label" }, fT("ingestion.host_label")),
            fEl("div", { class: "token-box" }, [
              fEl("span", { class: "token-value" }, (dData.detected_host || window.location.hostname) + (dData.public_port && dData.public_port !== 443 ? (":" + dData.public_port) : "")),
              fEl("button", {
                type: "button",
                class: "button button-secondary button-sm",
                onclick: function fCopyHost() {
                  L.fCopyText(dData.detected_host || window.location.hostname);
                },
              }, [L.fIcon("copy"), fEl("span", null, fT("common.copy"))]),
            ]),
          ]),
          fEl("div", { class: "field" }, [
            fEl("span", { class: "field-label" }, fT("ingestion.token_label")),
            fEl("div", { class: "token-box" }, [
              vTokenText,
              fEl("div", { class: "button-row" }, [vBtnReveal, vBtnCopyToken, vBtnRotate]),
            ]),
            fEl("span", { class: "field-help" }, fT("ingestion.token_last_used", {
              at: (dData.token && dData.token.last_used_at) || "—",
              ip: (dData.token && dData.token.last_source_ip) || "—",
            })),
          ]),
          fEl("div", { class: "field" }, [
            fEl("span", { class: "field-label" }, fT("ingestion.tls_pin_label")),
            fEl("div", { class: "token-box" }, [
              fEl("span", { class: "token-value" }, vTlsHex || "—"),
              fEl("button", {
                type: "button",
                class: "button button-secondary button-sm",
                onclick: function fCopyPin() { L.fCopyText(vTlsHex); },
              }, [L.fIcon("copy"), fEl("span", null, fT("common.copy"))]),
            ]),
            fEl("span", { class: "field-help" }, fT("ingestion.tls_pin_help")),
          ]),
          fEl("div", { class: "button-row" }, [
            fEl("a", { class: "button button-secondary button-sm", href: "/api/doc/" }, [
              L.fIcon("docs"),
              fEl("span", null, fT("ingestion.open_swagger")),
            ]),
          ]),
        ]));

        const ldRej = dData.recent_rejections || [];
        const vRejBody = fEl("tbody");
        if (!ldRej.length) {
          vRejBody.appendChild(fEl("tr", null, [
            fEl("td", { colspan: "4", class: "muted" }, fT("ingestion.no_rejections")),
          ]));
        } else {
          for (const dR of ldRej) {
            vRejBody.appendChild(fEl("tr", null, [
              fEl("td", { class: "mono small" }, dR.created_at),
              fEl("td", { class: "mono small" }, dR.source_ip),
              fEl("td", null, [fEl("span", { class: "badge badge-error" }, dR.reason)]),
              fEl("td", { class: "muted small mono" }, dR.user_agent || "—"),
            ]));
          }
        }

        pContainer.appendChild(fEl("div", { class: "card" }, [
          fEl("h2", null, fT("ingestion.rejections_title")),
          fEl("div", { class: "table-wrap" }, [
            fEl("table", { class: "table" }, [
              fEl("thead", null, [
                fEl("tr", null, [
                  fEl("th", null, fT("common.date_utc")),
                  fEl("th", null, "IP"),
                  fEl("th", null, fT("common.reason")),
                  fEl("th", null, "User-Agent"),
                ]),
              ]),
              vRejBody,
            ]),
          ]),
        ]));
      } catch (vErr) {
        if (!vDisposed) {
          L.fClear(pContainer);
          pContainer.appendChild(fEl("div", { class: "form-error" }, L.fErrorText(vErr)));
        }
      }
    }

    fLoadIngestion();
    return function fCleanupIngest() { vDisposed = true; };
  }

  // --------------------------------------------------------
  // ADMIN: USERS MANAGEMENT VIEW
  // --------------------------------------------------------

  function fRenderUsers(pContainer, pdCtx) {
    let vDisposed = false;

    async function fLoadUsers() {
      pContainer.innerHTML = "";
      pContainer.appendChild(fEl("p", { class: "muted" }, fT("common.loading")));
      try {
        const dData = await L.fApi("GET", "/api/admin/users");
        if (vDisposed) {
          return;
        }
        L.fClear(pContainer);

        const vErrCreate = fEl("div", { class: "form-error", hidden: true });
        const vInName = fEl("input", { class: "input", type: "text", required: true, maxlength: "128" });
        const vInEmail = fEl("input", { class: "input", type: "email", required: true, maxlength: "254" });
        const vInPwd = fEl("input", { class: "input", type: "password", required: true, minlength: "8", maxlength: "128" });
        const vInAdmin = fEl("input", { type: "checkbox" });

        const vCreateForm = fEl("form", {
          class: "card",
          onsubmit: async function fCreateUser(pEv) {
            pEv.preventDefault();
            vErrCreate.hidden = true;
            try {
              await L.fApi("POST", "/api/admin/users", {
                name: vInName.value.trim(),
                email: vInEmail.value.trim(),
                password: vInPwd.value,
                is_admin: vInAdmin.checked,
              });
              L.fToast(fT("users.created_ok"), false);
              fLoadUsers();
            } catch (vErr) {
              vErrCreate.hidden = false;
              vErrCreate.textContent = L.fErrorText(vErr);
            }
          },
        }, [
          fEl("h2", null, fT("users.create_title")),
          vErrCreate,
          fEl("div", { class: "form-grid" }, [
            fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, fT("users.col_name")), vInName]),
            fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, fT("common.email")), vInEmail]),
            fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, fT("common.password")), vInPwd]),
          ]),
          fEl("label", { class: "checkbox-line" }, [vInAdmin, fEl("span", null, fT("users.grant_admin"))]),
          fEl("p", { class: "field-help" }, fT("account.password_policy")),
          fEl("div", { class: "button-row" }, [
            fEl("button", { type: "submit", class: "button button-primary" }, fT("users.create_btn")),
          ]),
        ]);
        pContainer.appendChild(vCreateForm);

        const vTbody = fEl("tbody");
        for (const dUser of (dData.users || [])) {
          const vIsSelf = pdCtx.dSession && pdCtx.dSession.user && pdCtx.dSession.user.id === dUser.id;
          vTbody.appendChild(fEl("tr", null, [
            fEl("td", null, [
              fEl("strong", null, dUser.name || "—"),
              fEl("div", { class: "muted small mono" }, dUser.email),
            ]),
            fEl("td", null, [
              dUser.is_admin
                ? fEl("span", { class: "badge badge-accent" }, fT("users.role_admin"))
                : fEl("span", { class: "badge badge-info" }, fT("users.role_auditor")),
            ]),
            fEl("td", null, [
              dUser.active
                ? fEl("span", { class: "badge badge-success" }, fT("users.state_active"))
                : fEl("span", { class: "badge badge-error" }, fT("users.state_disabled")),
            ]),
            fEl("td", { class: "mono small" }, dUser.last_login || "—"),
            fEl("td", null, [
              fEl("div", { class: "button-row" }, [
                fEl("button", {
                  type: "button",
                  class: "button button-secondary button-sm",
                  onclick: async function fToggleRole() {
                    const vOk = await L.fModalDialog({
                      title: fT("users.change_role_title"),
                      body: fEl("p", null, dUser.email),
                    });
                    if (!vOk) return;
                    try {
                      await L.fApi("PATCH", "/api/admin/users/" + dUser.id, { is_admin: !dUser.is_admin });
                      fLoadUsers();
                    } catch (vErr) {
                      L.fToast(L.fErrorText(vErr), true);
                    }
                  },
                }, fT("users.toggle_role")),
                fEl("button", {
                  type: "button",
                  class: "button button-secondary button-sm",
                  onclick: async function fToggleActive() {
                    try {
                      await L.fApi("PATCH", "/api/admin/users/" + dUser.id, { active: !dUser.active });
                      fLoadUsers();
                    } catch (vErr) {
                      L.fToast(L.fErrorText(vErr), true);
                    }
                  },
                }, dUser.active ? fT("users.disable") : fT("users.enable")),
                !vIsSelf ? fEl("button", {
                  type: "button",
                  class: "button button-danger button-sm",
                  onclick: async function fDeleteUser() {
                    const vOk = await L.fModalDialog({
                      title: fT("users.delete_title"),
                      body: fEl("p", null, dUser.email),
                      danger: true,
                      confirmText: fT("common.delete"),
                    });
                    if (!vOk) return;
                    try {
                      await L.fApi("DELETE", "/api/admin/users/" + dUser.id);
                      fLoadUsers();
                    } catch (vErr) {
                      L.fToast(L.fErrorText(vErr), true);
                    }
                  },
                }, fT("common.delete")) : null,
              ]),
            ]),
          ]));
        }

        pContainer.appendChild(fEl("div", { class: "card" }, [
          fEl("h2", null, fT("users.list_title")),
          fEl("div", { class: "table-wrap" }, [
            fEl("table", { class: "table" }, [
              fEl("thead", null, [
                fEl("tr", null, [
                  fEl("th", null, fT("users.col_name")),
                  fEl("th", null, fT("users.col_role")),
                  fEl("th", null, fT("computers.col_state")),
                  fEl("th", null, fT("users.col_last_login")),
                  fEl("th", null, fT("common.actions")),
                ]),
              ]),
              vTbody,
            ]),
          ]),
        ]));
      } catch (vErr) {
        if (!vDisposed) {
          L.fClear(pContainer);
          pContainer.appendChild(fEl("div", { class: "form-error" }, L.fErrorText(vErr)));
        }
      }
    }

    fLoadUsers();
    return function fCleanupUsers() { vDisposed = true; };
  }

  // --------------------------------------------------------
  // ADMIN: SETTINGS & AUDIT VIEW
  // --------------------------------------------------------

  function fRenderSettings(pContainer) {
    let vDisposed = false;
    pContainer.appendChild(fEl("p", { class: "muted" }, fT("common.loading")));

    (async function fLoadSettings() {
      try {
        const [dSettings, dAudit] = await Promise.all([
          L.fApi("GET", "/api/admin/settings"),
          L.fApi("GET", "/api/admin/audit"),
        ]);
        if (vDisposed) {
          return;
        }
        L.fClear(pContainer);

        const vInSessionMins = fEl("input", { class: "input", type: "number", min: "15", max: "10080", value: String(dSettings.session_minutes || 480) });
        const vInRetention = fEl("input", { class: "input", type: "number", min: "0", max: "36500", value: String(dSettings.retention_days || 0) });
        const vInDiskWarn = fEl("input", { class: "input", type: "number", min: "50", max: "99", value: String(dSettings.disk_warning_percent || 85) });
        const vInAllowReg = fEl("input", { type: "checkbox", checked: Boolean(dSettings.allow_registration) });
        const vInSmtpOn = fEl("input", { type: "checkbox", checked: Boolean(dSettings.smtp_enabled) });
        const vInSmtpHost = fEl("input", { class: "input", type: "text", value: dSettings.smtp_host || "" });
        const vInSmtpPort = fEl("input", { class: "input", type: "number", value: String(dSettings.smtp_port || 587) });
        const vInSmtpTls = fEl("select", { class: "select" }, [
          fEl("option", { value: "starttls" }, "STARTTLS"),
          fEl("option", { value: "ssl" }, "Implicit TLS (SSL)"),
          fEl("option", { value: "none" }, "None"),
        ]);
        vInSmtpTls.value = dSettings.smtp_tls || "starttls";
        const vInSmtpUser = fEl("input", { class: "input", type: "text", value: dSettings.smtp_user || "" });
        const vInSmtpPwd = fEl("input", { class: "input", type: "password", placeholder: dSettings.smtp_has_password ? "••••••••" : "" });
        const vInSmtpFrom = fEl("input", { class: "input", type: "email", value: dSettings.smtp_from || "" });

        pContainer.appendChild(fEl("form", {
          class: "card",
          onsubmit: async function fSaveSettings(pEv) {
            pEv.preventDefault();
            try {
              await L.fApi("PUT", "/api/admin/settings", {
                session_minutes: Number(vInSessionMins.value || 480),
                retention_days: Number(vInRetention.value || 0),
                disk_warning_percent: Number(vInDiskWarn.value || 85),
                allow_registration: vInAllowReg.checked,
                smtp_enabled: vInSmtpOn.checked,
                smtp_host: vInSmtpHost.value.trim(),
                smtp_port: Number(vInSmtpPort.value || 587),
                smtp_tls: vInSmtpTls.value,
                smtp_user: vInSmtpUser.value.trim(),
                smtp_password: vInSmtpPwd.value,
                smtp_from: vInSmtpFrom.value.trim(),
              });
              vInSmtpPwd.value = "";
              L.fToast(fT("settings.saved_ok"), false);
            } catch (vErr) {
              L.fToast(L.fErrorText(vErr), true);
            }
          },
        }, [
          fEl("h2", null, fT("settings.general_title")),
          fEl("div", { class: "form-grid" }, [
            fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, fT("settings.session_minutes")), vInSessionMins]),
            fEl("label", { class: "field" }, [
              fEl("span", { class: "field-label" }, fT("settings.retention_days")),
              vInRetention,
              fEl("span", { class: "field-help" }, fT("settings.retention_help")),
            ]),
            fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, fT("settings.disk_warning")), vInDiskWarn]),
          ]),
          fEl("label", { class: "checkbox-line" }, [vInAllowReg, fEl("span", null, fT("settings.allow_registration"))]),
          fEl("hr", { class: "nav-separator" }),
          fEl("h3", null, fT("settings.smtp_title")),
          fEl("label", { class: "checkbox-line" }, [vInSmtpOn, fEl("span", null, fT("settings.smtp_enable"))]),
          fEl("div", { class: "form-grid" }, [
            fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, "SMTP Host"), vInSmtpHost]),
            fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, "SMTP Port"), vInSmtpPort]),
            fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, "SMTP TLS"), vInSmtpTls]),
            fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, "SMTP User"), vInSmtpUser]),
            fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, "SMTP Password"), vInSmtpPwd]),
            fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, "From Email"), vInSmtpFrom]),
          ]),
          fEl("div", { class: "button-row" }, [
            fEl("button", { type: "submit", class: "button button-primary" }, fT("common.save")),
          ]),
        ]));

        const vDeletedBody = fEl("tbody");
        for (const dAction of (dAudit.admin_actions || []).filter(pItem => pItem.action === "delete_sessions")) {
          let dDetail;
          try { dDetail = JSON.parse(dAction.detail); } catch { continue; }
          if (!dDetail || !["selected", "filtered", "all"].includes(dDetail.scope)) continue;
          vDeletedBody.appendChild(fEl("tr", null, [
            fEl("td", { class: "mono" }, dAction.created_at),
            fEl("td", { class: "mono" }, dAction.email),
            fEl("td", null, [
              fEl("strong", null, fT("deletion.scope_" + dDetail.scope)),
              fEl("p", null, fT("deletion.totals", dDetail)),
            ]),
            fEl("td", { class: "mono" }, dAction.source_ip),
          ]));
        }
        if (vDeletedBody.childElementCount) {
          pContainer.appendChild(fEl("div", { class: "card" }, [
            fEl("h2", null, fT("deletion.history")),
            fEl("div", { class: "table-wrap" }, [
              fEl("table", { class: "table" }, [
                fEl("thead", null, [fEl("tr", null, [
                  fEl("th", null, fT("common.date_utc")),
                  fEl("th", null, fT("common.email")),
                  fEl("th", null, fT("nav.sessions")),
                  fEl("th", null, "IP"),
                ])]),
                vDeletedBody,
              ]),
            ]),
          ]));
        }

        const vLoginBody = fEl("tbody");
        for (const dLog of (dAudit.login_events || []).slice(0, 30)) {
          vLoginBody.appendChild(fEl("tr", null, [
            fEl("td", { class: "mono small" }, dLog.created_at),
            fEl("td", { class: "mono small" }, dLog.email || "—"),
            fEl("td", null, [
              dLog.success
                ? fEl("span", { class: "badge badge-success" }, "OK")
                : fEl("span", { class: "badge badge-error" }, dLog.reason || "failed"),
            ]),
            fEl("td", { class: "mono small" }, dLog.source_ip || "—"),
          ]));
        }

        pContainer.appendChild(fEl("div", { class: "card" }, [
          fEl("h2", null, fT("settings.login_history")),
          fEl("div", { class: "table-wrap" }, [
            fEl("table", { class: "table" }, [
              fEl("thead", null, [
                fEl("tr", null, [
                  fEl("th", null, fT("common.date_utc")),
                  fEl("th", null, fT("common.email")),
                  fEl("th", null, fT("computers.col_state")),
                  fEl("th", null, "IP"),
                ]),
              ]),
              vLoginBody,
            ]),
          ]),
        ]));
      } catch (vErr) {
        if (!vDisposed) {
          L.fClear(pContainer);
          pContainer.appendChild(fEl("div", { class: "form-error" }, L.fErrorText(vErr)));
        }
      }
    })();

    return function fCleanupSettings() { vDisposed = true; };
  }

  // --------------------------------------------------------
  // ACCOUNT VIEW (/admin/dashboard/account/ & /user/dashboard/account/)
  // --------------------------------------------------------

  function fRenderAccount(pContainer, pdCtx) {
    const dUser = (pdCtx.dSession && pdCtx.dSession.user) || {};
    const vErrBox = fEl("div", { class: "form-error", hidden: true });
    const vOkBox = fEl("div", { class: "form-success", hidden: true });
    const vInName = fEl("input", { class: "input", type: "text", value: dUser.name || "", maxlength: "128" });
    const vInEmail = fEl("input", { class: "input", type: "email", value: dUser.email || "", disabled: true });
    const vInCurr = fEl("input", { class: "input", type: "password", maxlength: "256" });
    const vInNew = fEl("input", { class: "input", type: "password", maxlength: "128" });

    pContainer.appendChild(fEl("form", {
      class: "card",
      onsubmit: async function fSaveAcc(pEv) {
        pEv.preventDefault();
        vErrBox.hidden = true;
        vOkBox.hidden = true;
        try {
          await L.fApi("PATCH", "/api/user/account", {
            name: vInName.value.trim(),
            password_current: vInCurr.value,
            password_new: vInNew.value,
          });
          dUser.name = vInName.value.trim();
          vInCurr.value = "";
          vInNew.value = "";
          vOkBox.hidden = false;
          vOkBox.textContent = fT("account.updated_ok");
        } catch (vErr) {
          vErrBox.hidden = false;
          vErrBox.textContent = L.fErrorText(vErr);
        }
      },
    }, [
      fEl("h2", null, fT("account.title")),
      vErrBox,
      vOkBox,
      fEl("div", { class: "form-grid" }, [
        fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, fT("users.col_name")), vInName]),
        fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, fT("common.email")), vInEmail]),
        fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, fT("account.current_password")), vInCurr]),
        fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, fT("account.new_password")), vInNew]),
      ]),
      fEl("p", { class: "field-help" }, fT("account.password_policy")),
      fEl("div", { class: "button-row" }, [
        fEl("button", { type: "submit", class: "button button-primary" }, fT("common.save")),
        fEl("a", { class: "button button-secondary", href: "/api/doc/" }, [
          L.fIcon("docs"),
          fEl("span", null, fT("ingestion.open_swagger")),
        ]),
      ]),
    ]));
    return null;
  }

  return {
    overview: fRenderOverview,
    computers: fRenderComputers,
    sessions: S.fRenderSessions,
    ingestion: fRenderIngestion,
    users: fRenderUsers,
    settings: fRenderSettings,
    account: fRenderAccount,
  };
})();
