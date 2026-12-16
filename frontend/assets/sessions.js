"use strict";

window.OSPalVaultSessions = (function fCreateSessions() {
  const L = window.OSPalVault;
  const fEl = L.fEl;
  const fT = L.fT;
  const aModes = ["basic", "developer", "hacker", "sysadmin"];
  const aKinds = ["user", "assistant", "reasoning", "tool", "tool_denied", "user_shell", "finding", "final_report",
    "compaction", "mode_transition", "system", "session_start", "session_context", "session_rename", "audit_event", "raw"];
  const aStates = ["completed", "failed", "denied", "not_executed", "canceled", "unknown", "truncated", "undone"];

  function fModeBadge(pMode, pCount) {
    const dClass = { basic: "neutral", developer: "accent", hacker: "purple", sysadmin: "info" };
    return fEl("span", { class: "badge badge-" + (dClass[pMode] || "neutral") },
      pMode + (pCount === undefined ? "" : " · " + pCount));
  }

  function fIndexNotice() {
    return fEl("p", { class: "audit-notice", role: "status" }, fT("audit.indexing"));
  }

  function fSessionBadges(pdSession) {
    const lBadges = [];
    if (pdSession.is_live) lBadges.push(fEl("span", { class: "badge badge-success" }, fT("sessions.live_badge")));
    if (pdSession.undo_count) lBadges.push(fEl("span", { class: "badge badge-warning" }, "/undo · " + pdSession.undo_count));
    if (pdSession.anonymizer_used) lBadges.push(fEl("span", { class: "badge badge-purple" }, fT("sessions.anonymizer_badge")));
    return lBadges;
  }

  function fRestorePosition(pContainer) {
    const dState = window.history.state || {};
    if (!dState.row) return;
    window.requestAnimationFrame(() => {
      if (!pContainer.isConnected) return;
      const vLink = Array.from(pContainer.querySelectorAll("[data-session]")).find(pNode => pNode.dataset.session === dState.row);
      if (vLink) vLink.focus({ preventScroll: true });
      window.scrollTo(0, dState.scroll || 0);
    });
  }

  function fSessionTable(pldRows, pdCtx, pdSelection = null) {
    if (!pldRows.length) return fEl("p", { class: "muted" }, fT("sessions.empty"));
    const aTitles = ["sessions.col_title", "sessions.col_machine_user", "sessions.col_last_activity", "sessions.col_counters"];
    const vBody = fEl("tbody");
    for (const dRow of pldRows) {
      const vTarget = pdCtx.fBase() + "sessions/?uid=" + encodeURIComponent(dRow.session_uid);
      const vLink = fEl("a", {
        class: "session-title", href: vTarget, "data-session": dRow.session_uid,
        onclick: function fOpen(pEv) {
          if (pEv.button !== 0 || pEv.ctrlKey || pEv.metaKey || pEv.shiftKey || pEv.altKey) return;
          pEv.preventDefault();
          const dState = { ...window.history.state, scroll: window.scrollY, row: dRow.session_uid };
          window.history.replaceState(dState, "");
          pdCtx.fNavigate(vTarget, false, { fromList: true, query: dState.filters?.q || "" });
        },
      }, dRow.title || dRow.session_id);
      const vDate = dRow.last_event_at || "—";
      const vOpen = function fOpenRow(pEv) {
        if (pEv.target.closest("a, button, label, input") || window.getSelection()?.toString()) return;
        vLink.click();
      };
      vBody.appendChild(fEl("tr", { class: "clickable-row", onclick: vOpen }, [
        fEl("td", null, [
          pdSelection ? fEl("div", { class: "session-pick" }, [pdSelection.fCheckbox(dRow), vLink]) : vLink,
          fEl("div", { class: "session-tags" }, [fModeBadge(dRow.mode), ...fSessionBadges(dRow)]),
        ]),
        fEl("td", null, [
          fEl("strong", null, dRow.hostname || "—"),
          fEl("div", { class: "muted mono small" }, dRow.os_user || "—"),
        ]),
        fEl("td", { class: "session-date mono" }, [
          fEl("span", { class: "session-mobile-label" }, fT(aTitles[2])),
          fEl("span", null, vDate.slice(0, 10)), fEl("wbr"), fEl("span", null, vDate.slice(10)),
        ]),
        fEl("td", null, [
          fEl("div", { class: "small" }, fT("audit.activity", { messages: dRow.messages_count, runs: dRow.commands_count })),
          fEl("div", { class: "session-tags" }, [
            dRow.failed_count ? fEl("span", { class: "badge badge-error" }, fT("audit.status_failed") + " · " + dRow.failed_count) : null,
            dRow.denied_count ? fEl("span", { class: "badge badge-warning" }, fT("audit.status_denied") + " · " + dRow.denied_count) : null,
          ]),
          pdSelection ? pdSelection.fDeleteButton(dRow) : null,
        ]),
      ]));
    }
    return fEl("div", { class: "table-wrap session-results" }, [
      fEl("table", { class: "table" }, [
        fEl("thead", null, [fEl("tr", null, aTitles.map(pTitle => fEl("th", { scope: "col" }, fT(pTitle))))]),
        vBody,
      ]),
    ]);
  }

  function fOptions(pEmpty, paValues, pLabel) {
    return [fEl("option", { value: "" }, pEmpty), ...paValues.map(pV => fEl("option", { value: pV }, pLabel(pV)))];
  }

  function fRenderSessions(pContainer, pdCtx) {
    const vParams = new URLSearchParams(location.search);
    if (vParams.get("uid")) return window.OSPalVaultViewer.fRenderSingleSessionViewer(pContainer, pdCtx, vParams.get("uid"));
    const dInitial = window.history.state?.filters || Object.fromEntries(vParams);
    const cLimit = 40;
    let vOffset = Math.max(0, parseInt(dInitial.offset, 10) || 0);
    let vRequest = 0;
    let vDisposed = false;
    const dFields = {};
    const dSelection = window.OSPalVaultDeletion.fCreateSelection(pdCtx, () => fSearch());
    const vResults = fEl("div", { class: "card", "aria-live": "polite" });
    function fField(pKey, pLabel, pControl) {
      dFields[pKey] = pControl;
      if (dInitial[pKey]) pControl.value = dInitial[pKey];
      return fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, fT(pLabel)), pControl]);
    }
    const vComputer = fEl("select", { class: "select" }, [
      fEl("option", { value: "" }, fT("audit.allComputers")),
      dInitial.activation_id ? fEl("option", { value: dInitial.activation_id }, dInitial.activation_id) : null,
    ]);
    const vAdvanced = fEl("details", { class: "session-advanced", open: ["source_ip", "date_from", "date_to", "kind", "tool", "status", "os_user", "recent"].some(pK => dInitial[pK]) }, [
      fEl("summary", null, fT("audit.moreFilters")),
      fEl("div", { class: "filters-bar" }, [
        fField("date_from", "audit.startFrom", fEl("input", { type: "date", class: "input" })),
        fField("date_to", "audit.startTo", fEl("input", { type: "date", class: "input" })),
        fField("os_user", "sessions.user_filter", fEl("input", { type: "text", class: "input" })),
        fField("source_ip", "audit.source", fEl("input", { type: "text", class: "input mono" })),
        fField("tool", "audit.tool", fEl("input", { type: "text", class: "input mono", placeholder: "shell.exec" })),
        fField("kind", "sessions.event_type_label", fEl("select", { class: "select" },
          fOptions(fT("sessions.filter_all_events"), aKinds, pV => fT("timeline.kind_" + pV)))),
        fField("status", "audit.status", fEl("select", { class: "select" },
          fOptions(fT("audit.allStates"), aStates, pV => fT("audit.status_" + pV)))),
        fField("recent", "sessions.col_last_activity", fEl("select", { class: "select" },
          fOptions(fT("audit.anyTime"), ["1"], () => fT("sessions.live_badge")))),
      ]),
    ]);
    const vForm = fEl("form", { class: "card session-filter-form", onsubmit: pEv => {
      pEv.preventDefault();
      dSelection?.fClear();
      vOffset = 0;
      fSearch();
    } }, [
      fEl("div", { class: "session-query-grid" }, [
        fField("q", "sessions.search_label", fEl("input", { type: "search", class: "input", maxlength: "512", placeholder: fT("sessions.search_placeholder") })),
        fField("mode", "sessions.col_mode", fEl("select", { class: "select" }, fOptions(fT("sessions.all_modes"), aModes, pV => pV))),
        fField("activation_id", "sessions.machine_filter", vComputer),
        fField("flags", "sessions.forensic_filter", fEl("select", { class: "select" },
          fOptions(fT("sessions.flags_all"), ["undo", "denied", "anonymizer"], pV => fT("sessions.flags_" + pV)))),
      ]),
      vAdvanced,
      fEl("div", { class: "button-row" }, [
        fEl("button", { type: "submit", class: "button button-primary" }, [L.fIcon("search"), fEl("span", null, fT("common.search"))]),
        fEl("button", { type: "button", class: "button button-secondary", onclick: () => {
          for (const vInput of Object.values(dFields)) vInput.value = "";
          dSelection?.fClear();
          vOffset = 0;
          fSearch();
        } }, fT("common.clear_filters")),
      ]),
    ]);
    vForm.addEventListener("change", function fOnFilterChange(pEv) {
      if (pEv.target instanceof HTMLSelectElement) vForm.requestSubmit();
    });
    pContainer.append(vForm, vResults);

    async function fSearch(pRestore = false) {
      const vId = ++vRequest;
      const vQs = new URLSearchParams();
      for (const [vKey, vInput] of Object.entries(dFields)) {
        const vText = vInput.value.trim();
        if (vText) vQs.set(vKey, vText);
      }
      if (vQs.get("date_to") && vQs.get("date_from") > vQs.get("date_to")) {
        L.fClear(vResults).appendChild(fEl("p", { class: "form-error" }, fT("audit.dateError")));
        return;
      }
      const dFilters = Object.fromEntries(vQs);
      vQs.set("limit", String(cLimit));
      vQs.set("offset", String(vOffset));
      const dState = pRestore ? { ...window.history.state } : {};
      dState.filters = Object.fromEntries(vQs);
      window.history.replaceState(dState, "", location.pathname);
      L.fClear(vResults).appendChild(fEl("p", { class: "muted" }, fT("common.loading")));
      try {
        const dData = await L.fApi("GET", "/api/user/sessions?" + vQs);
        if (vDisposed || vId !== vRequest) return;
        const vTotal = dData.total;
        if (vOffset && vOffset >= vTotal) {
          vOffset = Math.max(0, Math.floor((vTotal - 1) / cLimit) * cLimit);
          return fSearch();
        }
        function fPage(pDelta, pLabel, pDisabled) {
          return fEl("button", { type: "button", class: "button button-secondary button-sm", disabled: pDisabled, onclick: () => {
            vOffset += pDelta;
            fSearch();
          } }, fT(pLabel));
        }
        L.fClear(vResults);
        if (dData.indexing) vResults.appendChild(fIndexNotice());
        const dPage = dSelection && dData.sessions.length ? dSelection.fPage(dData.sessions, vTotal, dFilters, dFields) : null;
        vResults.appendChild(
          fEl("div", { class: "card-header" }, [
            fEl("h2", null, fT("sessions.results_count", { count: vTotal })),
            fEl("div", { class: "button-row" }, [
              fPage(-cLimit, "common.previous", vOffset <= 0),
              fEl("span", { class: "small muted" }, (vTotal ? vOffset + 1 : 0) + "–" + (vOffset + dData.sessions.length) + " / " + vTotal),
              fPage(cLimit, "common.next", vOffset + cLimit >= vTotal),
            ]),
          ]),
        );
        if (dPage) vResults.appendChild(dPage.vBar);
        vResults.appendChild(fSessionTable(dData.sessions, pdCtx, dPage));
        if (pRestore) fRestorePosition(pContainer);
      } catch (vErr) {
        if (!vDisposed && vId === vRequest) L.fClear(vResults).appendChild(fEl("p", { class: "form-error" }, L.fErrorText(vErr)));
      }
    }

    L.fApi("GET", "/api/user/computers").then(pData => {
      if (vDisposed) return;
      const vValue = vComputer.value;
      const ldComputers = pData.computers || [];
      ldComputers.sort((pA, pB) => pA.hostname.localeCompare(pB.hostname));
      const dComputers = new Map(ldComputers.map(pM => [pM.activation_id,
        [pM.hostname, (pM.os_users || []).join(", "), pM.activation_id].filter(Boolean).join(" · ")]));
      if (vValue && !dComputers.has(vValue)) dComputers.set(vValue, vValue);
      vComputer.replaceChildren(...fOptions(fT("audit.allComputers"), Array.from(dComputers.keys()), pV => dComputers.get(pV)));
      vComputer.value = vValue;
    }).catch(() => {
      if (vDisposed) return;
      const vInput = fEl("input", { class: "input mono", placeholder: "activation_id", value: vComputer.value });
      vComputer.replaceWith(vInput);
      dFields.activation_id = vInput;
    });
    fSearch(true);
    return () => {
      vDisposed = true;
      dSelection?.fDispose();
    };
  }

  return { fRenderSessions, fSessionTable, fModeBadge, fSessionBadges, fIndexNotice, fRestorePosition, fOptions, aKinds, aStates };
})();
