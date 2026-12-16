"use strict";

window.OSPalVaultViewer = (function fCreateViewer() {
  const L = window.OSPalVault;
  const F = window.OSPalVaultFormat;
  const fT = L.fT;
  const fEl = L.fEl;

  function fButton(pText, pAction, pClass = "button button-secondary button-sm") {
    return fEl("button", { type: "button", class: pClass, onclick: pAction }, pText);
  }

  function fLabel(pText, pControl) {
    return fEl("label", { class: "field" }, [fEl("span", { class: "field-label" }, fT(pText)), pControl]);
  }

  function fRenderSingleSessionViewer(pContainer, pdCtx, pSessionUID) {
    const S = window.OSPalVaultSessions;
    const cEndpoint = "/api/user/sessions/" + encodeURIComponent(pSessionUID);
    const cBase = pdCtx.fBase() + "sessions/?uid=" + encodeURIComponent(pSessionUID);
    const vParams = new URLSearchParams(location.search);
    const dInitial = window.history.state || {};
    const dOpen = new Map();
    const dExpanded = new Map();
    const dRaw = new Map();
    const dNodes = new Map();
    const dGroups = new Map();
    const dReferences = new Map();
    let dSession = null;
    let vRevision = "";
    let ldTimeline = [];
    let ldEvents = [];
    let vMode = vParams.get("view") === "events" ? "events" : "turns";
    let vSelected = Number(vParams.get("seq")) || 0;
    let vDisposed = false;
    let vLive = false;
    let vLoading = false;
    let vTimer;
    let vSearchTimer;
    let vSearchId = 0;
    let vLastQuery = "";
    let vNew = 0;
    let vFindIndex = -1;
    let aHits = [];
    let aTerms = [];
    let aMeta = [];
    let dHits = new Map();
    let vHeaderSignature = "";

    function fBackToSessions() {
      if (dInitial.fromList) window.history.back();
      else pdCtx.fNavigate(pdCtx.fBase() + "sessions/", true);
    }

    const dDeletion = window.OSPalVaultDeletion.fCreateController(pdCtx, pDeleted => {
      if (pDeleted) fBackToSessions();
      else fFetch(false);
    });

    const vHeading = fEl("h2");
    const vBadges = fEl("div", { class: "session-tags" });
    const vIdentity = fEl("div", { class: "audit-identity" });
    const vSummary = fEl("div", { class: "session-tags" });
    const vMetaBody = fEl("div");
    const vMeta = F.fFold(fT("audit.sessionData"), vMetaBody, false, "session");
    const vLiveBtn = fButton(fT("sessions.live_follow_off"), fToggleLive);
    vLiveBtn.setAttribute("aria-pressed", "false");
    const vBanner = fEl("div", { role: "alert", class: "audit-notice", hidden: true });
    const vIndexing = S.fIndexNotice();
    vIndexing.hidden = true;
    const vList = fEl("section", { class: "timeline-list", "aria-label": fT("nav.sessions") });
    const vTurnTab = fButton("", () => fSwitch("turns"));
    const vEventTab = fButton("", () => fSwitch("events"));
    const vFoldAll = fButton(fT("audit.collapse"), () => fAll(false));
    const vOpenAll = fButton(fT("audit.expand"), () => fAll(true));
    const vNews = fButton("", () => {
      vNew = 0;
      vNews.hidden = true;
      window.scrollTo(0, document.documentElement.scrollHeight);
    }, "button button-primary button-sm audit-news");
    vNews.hidden = true;
    const vSearch = fEl("input", {
      type: "search", class: "input", maxlength: "512", value: dInitial.query || "",
      placeholder: fT("sessions.search_inside"),
      oninput: () => {
        ++vSearchId;
        clearTimeout(vSearchTimer);
        vSearchTimer = setTimeout(() => fSearch(false, true), 220);
      },
      onkeydown: pEv => {
        if (pEv.key === "Enter") {
          pEv.preventDefault();
          clearTimeout(vSearchTimer);
          if (vSearch.value.trim() !== vLastQuery) fSearch(true);
          else fFind(pEv.shiftKey ? -1 : 1);
        }
      },
    });
    const vKind = fEl("select", { class: "select", onchange: fFilter });
    const vStatus = fEl("select", { class: "select", onchange: fFilter });
    const vTool = fEl("select", { class: "select", onchange: fFilter });
    const vOnly = fEl("input", { type: "checkbox", onchange: fFilter });
    const vCount = fEl("span", { class: "small muted", role: "status" });
    const vPrev = fButton(fT("common.previous"), () => fFind(-1));
    const vNext = fButton(fT("common.next"), () => fFind(1));
    const vFindBar = fEl("div", { class: "button-row", hidden: true }, [
      vCount, vPrev, vNext,
      fEl("label", { class: "checkbox-line small" }, [vOnly, fEl("span", null, fT("audit.onlyHits"))]),
    ]);
    const vMetaHit = fEl("div", { class: "audit-notice", hidden: true });
    const vToolbar = fEl("div", { class: "card audit-controls" }, [
      fEl("div", { class: "card-header" }, [
        fEl("div", { class: "audit-tabs", role: "group", "aria-label": fT("audit.view") }, [vTurnTab, vEventTab]),
        fEl("div", { class: "button-row" }, [vFoldAll, vOpenAll, vLiveBtn]),
      ]),
      fEl("div", { class: "audit-filters" }, [
        fLabel("sessions.search_inside_label", vSearch), fLabel("sessions.event_type_label", vKind),
        fLabel("audit.status", vStatus), fLabel("audit.tool", vTool),
      ]),
      vMetaHit,
    ]);
    const vHeader = fEl("div", { class: "card audit-header" }, [
      fEl("div", { class: "card-header" }, [
        fEl("div", { class: "button-row" }, [
          fButton([L.fIcon("arrow-left"), fEl("span", null, fT("common.back"))], fBackToSessions), vBadges,
        ]),
        fEl("div", { class: "button-row" }, [
          fEl("span", { class: "small muted" }, fT("audit.exportFull")),
          ...["jsonl", "md"].map(pType => fEl("a", {
            class: "button button-secondary button-sm", href: cEndpoint + "/export?format=" + pType,
          }, [L.fIcon("download"), fEl("span", null, pType === "md" ? "Markdown" : "JSONL")])),
          dDeletion ? fButton(fT("deletion.single"), () => dDeletion.fSingle(pSessionUID), "button button-danger button-sm") : null,
        ]),
      ]),
      vHeading, vIdentity, vSummary, vMeta,
    ]);
    const vLoadingNote = fEl("p", { class: "muted", role: "status" }, fT("common.loading"));
    vHeader.hidden = vToolbar.hidden = true;
    const vNotices = fEl("div", { class: "audit-notices" }, [vBanner, vFindBar, vNews]);
    pContainer.append(vLoadingNote, vHeader, vIndexing, vToolbar, vNotices, vList);

    function fRemember() {
      const vUrl = cBase + "&view=" + vMode + (vSelected ? "&seq=" + vSelected : "");
      window.history.replaceState({ ...dInitial, query: vSearch.value }, "", vUrl);
    }

    function fUpdateHeader() {
      const d = dSession;
      const vSignature = JSON.stringify(d) + "|" + vRevision + "|" + aMeta.join(" ");
      if (vHeaderSignature === vSignature) return;
      vHeaderSignature = vSignature;
      vIndexing.hidden = !d.indexing;
      vHeading.textContent = d.title;
      vBadges.replaceChildren(S.fModeBadge(d.mode), ...S.fSessionBadges(d));
      vIdentity.replaceChildren(
        fEl("strong", { class: "mono" }, [d.os_user, d.hostname].filter(Boolean).join("@")),
        fEl("span", { class: "small muted" }, fT("sessions.col_last_activity") + " · " + (d.last_event_at || "—")),
      );
      const sFiles = new Set(ldTimeline.filter(pE => pE.tool === "dev.edit" && pE.status === "completed" && pE.meta?.path).map(pE => pE.meta.path));
      vSummary.replaceChildren(
        F.fBadge(fT("audit.runs", { count: d.commands_count }), "info"),
        F.fBadge(fT("audit.files", { count: sFiles.size })),
        F.fBadge(fT("audit.failures", { count: d.failed_count }), d.failed_count ? "error" : "neutral"),
        F.fBadge(fT("audit.denials", { count: d.denied_count }), d.denied_count ? "warning" : "neutral"),
      );
      const dInfo = {
        session_id: d.session_id, activation_id: d.activation_id, source_ip: d.source_ip,
        hostname: d.hostname, os_user: d.os_user, os: [d.os, d.os_version].join(" "), ospal_version: d.ospal_version,
        cwd: d.cwd, provider: d.provider, model: d.model, mode: d.mode, started_at: d.started_at,
        last_event_at: d.last_event_at, last_received_at: d.last_received_at,
      };
      vMetaBody.replaceChildren(F.fFacts(dInfo));
      for (const dChange of ldTimeline.filter(pE => pE.action === "provider_model_changed")) {
        vMetaBody.appendChild(fSeqLink(dChange.seq, "turns", "#" + dChange.seq + " · " + dChange.ts + " · " +
          [dChange.data.provider, dChange.data.model].filter(Boolean).join(" / ")));
      }
      F.fHighlight(vMetaBody, aMeta);
      vMetaHit.hidden = !aMeta.length;
      vMetaHit.textContent = fT("audit.metaMatch", { terms: aMeta.join(", ") });
      if (aMeta.length) vMeta.open = true;
    }

    function fSeqLink(pSeq, pMode = "events", pTitle = "#" + pSeq) {
      return fEl("a", {
        href: cBase + "&view=" + pMode + "&seq=" + pSeq,
        class: "audit-seq", "aria-label": pTitle + " · " + fT("audit." + pMode),
        onclick: pEv => {
          if (pEv.ctrlKey || pEv.metaKey || pEv.shiftKey || pEv.altKey || pEv.button !== 0) return;
          pEv.preventDefault();
          fJump(pSeq, pMode);
        },
      }, pTitle);
    }

    function fUndoLinks(pdRow) {
      const lLinks = [];
      if (pdRow.undone_by_seq) {
        lLinks.push(fSeqLink(pdRow.undone_by_seq, "events", fT("timeline.undone_notice", {
          seq: pdRow.undone_by_seq, at: pdRow.undone_at || "",
        })));
      }
      if (pdRow.action === "turn_undone") {
        const aAffected = ldEvents.filter(pE => pE.undone_by_seq === pdRow.seq);
        if (aAffected.length) {
          lLinks.push(F.fFold(fT("audit.affected", { count: aAffected.length }),
            fEl("div", { class: "button-row" }, aAffected.map(pE => fSeqLink(pE.seq)))));
        } else {
          lLinks.push(fEl("span", { class: "small muted" }, fT("audit.unlinkedUndo")));
        }
      }
      return lLinks;
    }

    async function fRaw(pSeq, pBox) {
      if (pBox.dataset.loaded || vDisposed) return;
      pBox.dataset.loaded = "1";
      pBox.textContent = fT("common.loading");
      try {
        if (!dRaw.has(pSeq)) dRaw.set(pSeq, L.fApi("GET", cEndpoint + "?raw_seq=" + pSeq));
        const dEvent = await dRaw.get(pSeq);
        if (vDisposed) return;
        let vText = dEvent.payload_json;
        try { vText = JSON.stringify(JSON.parse(vText), null, 2); } catch { /* Keep the stored text. */ }
        pBox.replaceChildren(F.fCode(vText));
        if (vText !== dEvent.payload_json) pBox.appendChild(F.fFold(fT("audit.literal"), F.fCode(dEvent.payload_json)));
        if (dHits.has(pSeq)) F.fHighlight(pBox, aTerms);
        if (dRaw.size > 24) dRaw.delete(dRaw.keys().next().value);
      } catch (vErr) {
        dRaw.delete(pSeq);
        delete pBox.dataset.loaded;
        pBox.replaceChildren(fEl("p", { class: "form-error" }, L.fErrorText(vErr)), fButton(fT("audit.retry"), () => fRaw(pSeq, pBox)));
      }
    }

    function fEventNode(pdEvent) {
      const vBox = fEl("div", { class: "audit-raw" });
      const vTitle = fEl("summary", null, [
        fEl("span", { class: "audit-event-head" }, [
          fEl("span", { class: "tl-seq" }, "#" + pdEvent.seq),
          fEl("strong", null, F.fDescription(pdEvent)),
          pdEvent.tool ? F.fBadge(pdEvent.tool, "info") : null,
          pdEvent.status === "pending" ? F.fBadge(fT("audit.started"), "info") : F.fStatus(pdEvent),
          pdEvent.undone ? F.fBadge(fT("audit.status_undone"), "warning") : null,
          fEl("span", { class: "tl-ts" }, pdEvent.ts),
        ]),
      ]);
      const vNode = fEl("details", { class: "audit-event", "data-seq": pdEvent.seq }, [
        vTitle,
        fEl("div", { class: "audit-event-data" }, [
          fEl("div", { class: "button-row" }, [
            fSeqLink(pdEvent.seq), fSeqLink(pdEvent.seq, "turns", fT("audit.inTurn")),
            ...fUndoLinks(pdEvent),
          ]),
          ...F.fWarnings(pdEvent),
          fEl("p", { class: "mono small muted" }, [pdEvent.event_type, pdEvent.role, pdEvent.subkind, pdEvent.action].filter(Boolean).join(" · ")),
          fEl("p", { class: "small muted" }, fT("audit.field_last_received_at") + " · " + pdEvent.received_at),
          vBox,
        ]),
      ]);
      vNode.addEventListener("toggle", () => {
        if (!vNode.isConnected) return;
        dOpen.set("e" + pdEvent.seq, vNode.open);
        if (vNode.open) fRaw(pdEvent.seq, vBox);
      });
      if (dOpen.get("e" + pdEvent.seq)) vNode.open = true;
      return vNode;
    }

    function fEntryNode(pdEntry) {
      const aHead = [
        F.fBadge(F.fDescription(pdEntry)), F.fStatus(pdEntry),
        pdEntry.anonymizer_active ? F.fBadge(fT("sessions.anonymizer_badge"), "purple") : null,
      ];
      if (pdEntry.duration_ms != null) {
        aHead.push(F.fBadge(new Intl.NumberFormat(L.fGetLanguage(), { maximumFractionDigits: 3 }).format(pdEntry.duration_ms / 1000) + " s"));
      }
      const vArticle = fEl("article", {
        class: "tl-item tl-" + pdEntry.kind + (pdEntry.is_error ? " tl-tool-error" : "") + (pdEntry.undone ? " tl-undone" : ""),
        "data-tool": pdEntry.tool,
        "data-subkind": pdEntry.subkind,
        "data-action": pdEntry.action,
        "data-seq": pdEntry.seq, tabindex: "-1",
      }, [
        fEl("div", { class: "tl-head" }, [
          fEl("div", { class: "tl-head-left" }, aHead),
          fEl("div", { class: "tl-head-left" }, [
            ...pdEntry.sources.map(pSeq => fSeqLink(pSeq)),
            fEl("span", { class: "tl-ts" }, pdEntry.ts),
          ]),
        ]),
        ...fUndoLinks(pdEntry), F.fEntryBody(pdEntry),
      ]);
      if (pdEntry.deferred) {
        vArticle.appendChild(fButton(fT("audit.fullContent"), () => fExpand(pdEntry), "button button-secondary button-sm audit-more"));
      }
      if (pdEntry.sources.some(pSeq => dHits.has(pSeq))) F.fHighlight(vArticle.querySelector(".audit-body"), aTerms);
      return vArticle;
    }

    async function fExpand(pdEntry) {
      const vKey = pdEntry.key;
      const vExpected = vRevision;
      try {
        const dData = await L.fApi("GET", cEndpoint + "?entry=" + encodeURIComponent(vKey));
        if (vDisposed || !dData.entry || (vExpected !== vRevision && !ldTimeline.includes(pdEntry))) return;
        dExpanded.set(vKey, dData.entry);
        fRender();
      } catch (vErr) {
        if (!vDisposed) L.fToast(L.fErrorText(vErr), true);
      }
    }

    function fOptions(pControl, paChoices, pLabel, pAll) {
      const vOld = pControl.value;
      const vSignature = JSON.stringify(paChoices);
      if (pControl.dataset.values === vSignature) return;
      pControl.dataset.values = vSignature;
      const dCounts = new Map(paChoices);
      pControl.replaceChildren(...S.fOptions(fT(pAll), Array.from(dCounts.keys()), pV => pLabel(pV) + " (" + dCounts.get(pV) + ")"));
      if (dCounts.has(vOld)) pControl.value = vOld;
    }

    function fFilters(pldRows) {
      const dKinds = new Map(), dStates = new Map(), dTools = new Map();
      function fAdd(pMap, pKey) {
        if (pKey) pMap.set(pKey, (pMap.get(pKey) || 0) + 1);
      }
      for (const dRow of pldRows) {
        fAdd(dKinds, dRow.kind);
        fAdd(dStates, dRow.status);
        fAdd(dTools, dRow.tool);
        if (dRow.undone) fAdd(dStates, "undone");
      }
      fOptions(vKind, Array.from(dKinds), pK => fT("timeline.kind_" + pK, null, pK), "sessions.filter_all_events");
      fOptions(vStatus, Array.from(dStates), pK => fT("audit.status_" + pK), "audit.allStates");
      fOptions(vTool, Array.from(dTools).sort((pA, pB) => pA[0].localeCompare(pB[0])), pK => pK, "audit.allTools");
    }

    function fPass(pdRow) {
      if (vKind.value && pdRow.kind !== vKind.value) return false;
      if (vTool.value && pdRow.tool !== vTool.value) return false;
      if (vStatus.value === "undone" ? !pdRow.undone : vStatus.value && pdRow.status !== vStatus.value) return false;
      return !vOnly.checked || !aTerms.length || (pdRow.sources || [pdRow.seq]).some(pSeq => dHits.has(pSeq));
    }

    // Leave unchanged subtrees connected, including keyboard focus and the user's open output panels.
    function fReconcile(pHost, paWanted) {
      let vCurrent = pHost.firstChild;
      for (const vNode of paWanted) {
        if (vNode !== vCurrent) pHost.insertBefore(vNode, vCurrent);
        vCurrent = vNode.nextSibling;
      }
      while (vCurrent) {
        const vNextNode = vCurrent.nextSibling;
        vCurrent.remove();
        vCurrent = vNextNode;
      }
    }

    function fRow(pdRow, pIsEvent) {
      const vKey = pIsEvent ? "e" + pdRow.seq : "t" + pdRow.key;
      const aSources = pdRow.sources || [pdRow.seq];
      const vHit = aSources.some(pV => dHits.has(pV));
      const vSignature = JSON.stringify([vHit ? aTerms : [], pdRow.action === "turn_undone" ? vRevision : ""]);
      let dOld = dNodes.get(vKey);
      if (dOld?.signature !== vSignature || (dOld.row !== pdRow && JSON.stringify(dOld.row) !== JSON.stringify(pdRow))) {
        const vNode = pIsEvent ? fEventNode(pdRow) : fEntryNode(pdRow);
        if (dOld) {
          const dFolds = new Map(Array.from(dOld.node.querySelectorAll("[data-fold]"), pFold => [pFold.dataset.fold, pFold.open]));
          for (const vFold of vNode.querySelectorAll("[data-fold]")) {
            if (dFolds.has(vFold.dataset.fold)) vFold.open = dFolds.get(vFold.dataset.fold);
          }
          if (pIsEvent) vNode.open = dOld.node.open;
        }
        dOld = { signature: vSignature, node: vNode, row: pdRow };
        dNodes.set(vKey, dOld);
      }
      dOld.row = pdRow;
      const vNode = dOld.node;
      vNode.classList.toggle("audit-match", vHit);
      vNode.classList.toggle("audit-selected", vSelected > 0 && aSources.includes(vSelected));
      for (const vSeq of aSources) {
        if (!dReferences.has(vSeq) || vNode.querySelector("mark")) dReferences.set(vSeq, vNode);
      }
      return vNode;
    }

    function fTurn(pSeq, pNumber, paChildren) {
      let vGroup = dGroups.get(pSeq);
      if (!vGroup) {
        vGroup = fEl("details", { class: "audit-turn", open: true }, [
          fEl("summary", null, [fEl("strong"), fEl("span", { class: "muted small" })]),
          fEl("div", { class: "audit-turn-body" }),
        ]);
        dGroups.set(pSeq, vGroup);
      }
      const vTitle = fT("audit.turn", { n: pNumber }) + " · #" + pSeq;
      if (vGroup.firstChild.firstChild.textContent !== vTitle) vGroup.firstChild.firstChild.textContent = vTitle;
      const vPrompt = paChildren.find(pNode => pNode.classList.contains("tl-user"));
      const vPreview = vPrompt?.querySelector(".audit-markdown-source")?.textContent.slice(0, 100) || "";
      if (vGroup.firstChild.lastChild.textContent !== vPreview) vGroup.firstChild.lastChild.textContent = vPreview;
      fReconcile(vGroup.lastChild, paChildren);
      return vGroup;
    }

    function fRender() {
      if (!dSession || vDisposed) return;
      const vActive = document.activeElement;
      const vFocusSeq = Number(vActive?.closest("[data-seq]")?.dataset.seq);
      const vFocusFold = vActive?.closest("[data-fold]")?.dataset.fold;
      const vIsEvent = vMode === "events";
      const ldRows = vIsEvent ? ldEvents : ldTimeline;
      const aTurns = new Set(ldTimeline.map(pE => pE.turn).filter(Boolean));
      vTurnTab.textContent = fT("audit.turns") + " · " + aTurns.size;
      vEventTab.textContent = fT("audit.events") + " · " + ldEvents.length;
      vTurnTab.setAttribute("aria-pressed", String(!vIsEvent));
      vEventTab.setAttribute("aria-pressed", String(vIsEvent));
      vOpenAll.hidden = vFoldAll.hidden = vIsEvent || !aTurns.size;
      fUpdateHeader();
      fFilters(ldRows);
      dReferences.clear();
      const lSections = [];
      let vCurrent = 0, vNumber = 0;
      let lChildren = [];
      function fFlush() {
        if (vCurrent && lChildren.length) lSections.push(fTurn(vCurrent, vNumber, lChildren));
        lChildren = [];
      }
      for (const dRow of ldRows) {
        if (!vIsEvent && vCurrent !== dRow.turn) {
          fFlush();
          vCurrent = dRow.turn;
          if (vCurrent) vNumber += 1;
        }
        if (!fPass(dRow)) continue;
        const vNode = fRow(!vIsEvent && dExpanded.get(dRow.key) || dRow, vIsEvent);
        if (vCurrent) lChildren.push(vNode);
        else lSections.push(vNode);
      }
      fFlush();
      if (!lSections.length) lSections.push(fEl("p", { class: "card muted" }, fT("sessions.no_events_match")));
      fReconcile(vList, lSections);
      if (vFocusSeq && !vActive.isConnected) {
        const vTarget = dReferences.get(vFocusSeq);
        const vFold = vFocusFold && Array.from(vTarget?.querySelectorAll("[data-fold]") || []).find(pNode => pNode.dataset.fold === vFocusFold);
        (vFold?.firstChild || (vIsEvent ? vTarget?.firstChild : vTarget))?.focus({ preventScroll: true });
      }
      const sSeen = new Set();
      aHits = [];
      for (const dEvent of ldEvents) {
        const vNode = dReferences.get(dEvent.seq);
        if (vNode && dHits.has(dEvent.seq) && !sSeen.has(vNode)) {
          aHits.push(dEvent.seq);
          sSeen.add(vNode);
        }
      }
      vFindIndex = aHits.indexOf(vSelected);
      vFindBar.hidden = !aTerms.length;
      vPrev.disabled = vNext.disabled = !aHits.length;
      vCount.textContent = fT("audit.matches", { index: Math.max(0, vFindIndex + 1), total: aHits.length });
    }

    function fAll(pValue) {
      for (const vGroup of vList.querySelectorAll(".audit-turn")) vGroup.open = pValue;
    }

    function fFilter() {
      vSelected = 0;
      fRemember();
      fRender();
    }

    function fFocus(pSeq, pMoveFocus) {
      const vNode = dReferences.get(pSeq);
      if (!vNode) return;
      const vTurn = vNode.closest(".audit-turn");
      if (vTurn) vTurn.open = true;
      if (vMode === "events") vNode.open = true;
      const vMark = vNode.querySelector("mark");
      for (let vAncestor = vMark?.parentElement; vAncestor && vAncestor !== vList; vAncestor = vAncestor.parentElement) {
        if (vAncestor.localName === "details") vAncestor.open = true;
      }
      if (pMoveFocus) (vMode === "events" ? vNode.firstChild : vNode).focus({ preventScroll: true });
      (vMark || vNode).scrollIntoView({ block: "center" });
    }

    function fJump(pSeq, pMode, pFocus = true) {
      vSelected = pSeq;
      vMode = pMode;
      fRender();
      if (!dReferences.has(pSeq)) {
        vKind.value = vStatus.value = vTool.value = "";
        vOnly.checked = false;
        fRender();
      }
      fRemember();
      if (pSeq && !dReferences.has(pSeq)) {
        L.fToast(fT("audit.missingEvent"), true);
        return;
      }
      fFocus(pSeq, pFocus);
    }

    function fSwitch(pMode) {
      if (pMode === vMode) return;
      const vAnchor = Array.from(vList.querySelectorAll("[data-seq]")).find(pNode => pNode.getBoundingClientRect().bottom > 0);
      const vSeq = vSelected || Number(vAnchor?.dataset.seq) || 0;
      if (vSelected || (vSeq && vList.getBoundingClientRect().top < 0)) return fJump(vSeq, pMode);
      vMode = pMode;
      fRemember();
      fRender();
    }

    async function fFind(pDelta) {
      if (!aHits.length) return;
      const vId = vSearchId;
      const vIndex = vFindIndex < 0 && pDelta < 0 ? 0 : vFindIndex;
      const vSeq = aHits[(vIndex + pDelta + aHits.length) % aHits.length];
      vSelected = vSeq;
      fRemember();
      fRender();
      const dEntry = ldTimeline.find(pE => pE.sources.includes(vSeq) && pE.deferred && !dExpanded.has(pE.key));
      if (vMode === "turns" && dEntry) await fExpand(dEntry);
      if (vDisposed || vId !== vSearchId || vSelected !== vSeq) return;
      const vNode = dReferences.get(vSeq);
      if (!vNode) return;
      if (vMode === "events") {
        vNode.open = true;
        await fRaw(vSeq, vNode.querySelector(".audit-raw"));
      } else if (!vNode.querySelector("mark") && !vNode.querySelector(".audit-evidence")) {
        const vBox = fEl("div", { class: "audit-evidence" });
        vNode.appendChild(F.fFold(fT("audit.evidence") + " #" + vSeq, vBox, true));
        await fRaw(vSeq, vBox);
      }
      if (vId === vSearchId && vSelected === vSeq && !vDisposed) fFocus(vSeq, false);
    }

    async function fSearch(pNavigate, pTyping = false) {
      const vId = ++vSearchId;
      const vText = vSearch.value.trim();
      try {
        const dData = vText ? await L.fApi("GET", cEndpoint + "?match=" + encodeURIComponent(vText), undefined,
          pNavigate || pTyping ? {} : { "X-Background": "1" }) : { matches: [], terms: [], meta: [] };
        if (vDisposed || vId !== vSearchId) return;
        dHits = new Map(dData.matches.map(pHit => [pHit.seq, pHit.terms]));
        aTerms = dData.terms;
        aMeta = dData.meta;
        if (!aTerms.length) vOnly.checked = false;
        vLastQuery = vText;
        if (pNavigate || pTyping) vSelected = 0;
        fRemember();
        fRender();
        if (pNavigate && aHits.length) await fFind(1);
      } catch (vErr) {
        if (!vDisposed && vId === vSearchId) L.fToast(L.fErrorText(vErr), true);
      }
    }

    function fSchedule() {
      clearTimeout(vTimer);
      if (vLive && !vDisposed && !document.hidden) vTimer = setTimeout(() => fFetch(true), 4000);
    }

    function fToggleLive() {
      vLive = !vLive;
      vLiveBtn.setAttribute("aria-pressed", String(vLive));
      vLiveBtn.textContent = fT(vLive ? "sessions.live_follow_on" : "sessions.live_follow_off");
      if (vLive) fFetch(true);
      else clearTimeout(vTimer);
    }

    function fVisibility() {
      clearTimeout(vTimer);
      if (!document.hidden && vLive) fFetch(true);
    }

    function fMerge(pdResponse) {
      const vStart = pdResponse.replace_from;
      if (vStart === null) return;
      if (vStart === 0 && ldEvents.length) {
        const sRetained = new Set(pdResponse.events.map(pEvent => pEvent.seq));
        if (ldEvents.some(pEvent => !sRetained.has(pEvent.seq))) {
          dRaw.clear();
          dExpanded.clear();
          dOpen.clear();
          dGroups.clear();
          dNodes.clear();
          dHits.clear();
          vSelected = vNew = 0;
          vNews.hidden = true;
          fRemember();
        }
      }
      const dNext = new Map(pdResponse.timeline.map(pE => [pE.key, pE]));
      for (const dEntry of ldTimeline) {
        if (dEntry.seq < vStart) continue;
        const dNew = dNext.get(dEntry.key);
        if (!dNew) dNodes.delete("t" + dEntry.key);
        if (dExpanded.has(dEntry.key) && JSON.stringify(dEntry) !== JSON.stringify(dNew)) dExpanded.delete(dEntry.key);
      }
      ldTimeline = ldTimeline.filter(pE => pE.seq < vStart).concat(pdResponse.timeline);
      ldEvents = ldEvents.filter(pE => pE.seq < vStart).concat(pdResponse.events);
    }

    async function fFetch(pRefresh) {
      if (vDisposed || vLoading || (pRefresh && document.hidden)) return;
      if (pRefresh && dDeletion?.fIsOpen()) {
        fSchedule();
        return;
      }
      vLoading = true;
      clearTimeout(vTimer);
      const vQuery = new URLSearchParams({ compact: "1" });
      if (pRefresh && dSession) {
        vQuery.set("after_seq", String(dSession.last_seq));
        vQuery.set("revision", vRevision);
      }
      try {
        const dResponse = await L.fApi("GET", cEndpoint + "?" + vQuery, undefined, pRefresh ? { "X-Background": "1" } : {});
        if (vDisposed) return;
        if (!dResponse.session || !Array.isArray(dResponse.timeline) || !Array.isArray(dResponse.events)) throw new Error(fT("errors.generic"));
        const vAtEnd = document.documentElement.scrollHeight - window.scrollY - window.innerHeight < 60;
        const vBefore = ldEvents.length;
        const vChanged = dResponse.replace_from !== null || dSession?.indexing !== dResponse.session.indexing;
        const vAnchor = pRefresh && vChanged && !vAtEnd ?
          Array.from(vList.querySelectorAll("[data-seq]")).find(pNode => pNode.getBoundingClientRect().bottom > 0) : null;
        const vTop = vAnchor?.getBoundingClientRect().top;
        dSession = dResponse.session;
        vRevision = dResponse.revision;
        fMerge(dResponse);
        vHeader.hidden = vToolbar.hidden = false;
        vLoadingNote.hidden = vBanner.hidden = true;
        if (vChanged || !pRefresh) {
          fRender();
          if (vSearch.value.trim()) await fSearch(!pRefresh && !vSelected);
          if (vDisposed) return;
          if (!pRefresh && vSelected) fJump(vSelected, vMode, false);
          if (pRefresh && vAnchor) {
            const vCurrent = dReferences.get(Number(vAnchor.dataset.seq));
            if (vCurrent) window.scrollBy(0, vCurrent.getBoundingClientRect().top - vTop);
          }
          if (pRefresh && ldEvents.length > vBefore) {
            if (vAtEnd && vLive && !aTerms.length && !vKind.value && !vStatus.value && !vTool.value) {
              window.scrollTo(0, document.documentElement.scrollHeight);
            } else {
              vNew += ldEvents.length - vBefore;
              vNews.textContent = fT("audit.newEvents", { count: vNew });
              vNews.hidden = false;
            }
          }
        } else fUpdateHeader();
      } catch (vErr) {
        if (!vDisposed) {
          if (vErr.vCode === "session_not_found") {
            vLive = false;
            L.fToast(L.fErrorText(vErr), true);
            fBackToSessions();
            return;
          }
          vLoadingNote.hidden = true;
          vBanner.hidden = false;
          vBanner.replaceChildren(fEl("span", null, (dSession ? fT("audit.stale") + " " : "") + L.fErrorText(vErr)),
            fButton(fT("audit.retry"), () => fFetch(false)));
        }
      } finally {
        vLoading = false;
        fSchedule();
      }
    }

    document.addEventListener("visibilitychange", fVisibility);
    fFetch(false);
    return function fCleanupSingle() {
      vDisposed = true;
      dDeletion?.fDispose();
      ++vSearchId;
      clearTimeout(vTimer);
      clearTimeout(vSearchTimer);
      document.removeEventListener("visibilitychange", fVisibility);
    };
  }
  return { fRenderSingleSessionViewer };
})();
