"use strict";

window.OSPalVaultFormat = (function fCreateSessionFormat() {
  const L = window.OSPalVault;
  const fEl = L.fEl;
  const fT = L.fT;

  function fCode(pValue) {
    return fEl("pre", { class: "code-box" }, typeof pValue === "string" ? pValue : JSON.stringify(pValue, null, 2));
  }

  function fFold(pName, pChild, pOpen = false, pKey = pName) {
    return fEl("details", { class: "tl-fold", open: pOpen, "data-fold": pKey }, [fEl("summary", null, pName), pChild]);
  }

  // Parse only a bounded set of Markdown constructs. Text never becomes HTML, an image or a URL.
  function fInline(pNode, pText) {
    const vPattern = /(\x60[^\x60\n]+\x60|\*\*[^*\n]+\*\*|__[^_\n]+__|\*[^*\n]+\*)/g;
    let vLast = 0;
    for (const vMatch of pText.matchAll(vPattern)) {
      const vText = vMatch[0];
      const vCode = vText.charCodeAt(0) === 96;
      const vSize = !vCode && vText[0] === vText[1] ? 2 : 1;
      pNode.append(pText.slice(vLast, vMatch.index), fEl(vCode ? "code" : (vSize === 2 ? "strong" : "em"), null, vText.slice(vSize, -vSize)));
      vLast = vMatch.index + vText.length;
    }
    pNode.append(pText.slice(vLast));
    return pNode;
  }

  function fMarkdown(pValue) {
    const vDoc = fEl("div", { class: "audit-markdown" });
    const lLines = String(pValue || "").split(/\r?\n/);
    const fCells = pLine => pLine.trim().replace(/^\||\|$/g, "").split("|").map(pCell => pCell.trim());
    let vIndex = 0;
    while (vIndex < lLines.length) {
      const vLine = lLines[vIndex++];
      if (!vLine.trim()) continue;
      const vFence = vLine.match(/^\s*(\x60{3,}|~{3,})/);
      if (vFence) {
        const lCode = [];
        while (vIndex < lLines.length && !lLines[vIndex].trimStart().startsWith(vFence[1])) lCode.push(lLines[vIndex++]);
        vIndex += 1;
        vDoc.appendChild(fCode(lCode.join("\n")));
        continue;
      }
      const vHeading = vLine.match(/^(#{1,6})\s+(.+)/);
      if (vHeading) {
        vDoc.appendChild(fInline(fEl(vHeading[1].length < 3 ? "h3" : "h4"), vHeading[2]));
        continue;
      }
      if (vLine.includes("|") && lLines[vIndex]?.includes("|") && fCells(lLines[vIndex]).every(pCell => /^:?-{3,}:?$/.test(pCell))) {
        vIndex += 1;
        const fRow = (pText, pTag) => fEl("tr", null, fCells(pText).map(pCell => fInline(fEl(pTag), pCell)));
        const vBody = fEl("tbody");
        while (vIndex < lLines.length && lLines[vIndex].includes("|")) vBody.appendChild(fRow(lLines[vIndex++], "td"));
        vDoc.appendChild(fEl("div", { class: "table-wrap" }, [fEl("table", { class: "table" }, [
          fEl("thead", null, [fRow(vLine, "th")]), vBody,
        ])]));
        continue;
      }
      const vBullet = vLine.match(/^\s*([-*+]|\d+\.)\s+(.+)/);
      if (vBullet) {
        const vTag = vBullet[1].endsWith(".") ? "ol" : "ul";
        let vList = vDoc.lastElementChild;
        if (vList?.localName !== vTag) vList = vDoc.appendChild(fEl(vTag));
        vList.appendChild(fInline(fEl("li"), vBullet[2]));
        continue;
      }
      vDoc.appendChild(fInline(fEl(vLine.startsWith("> ") ? "blockquote" : "p"), vLine.replace(/^> /, "")));
    }
    return vDoc;
  }

  function fDiff(pText) {
    const vDiff = fEl("pre", { class: "code-box audit-diff" });
    const lLines = pText.split("\n");
    for (const vLine of lLines) {
      let vTone = "";
      if (/^(--- |\+\+\+ |@@|diff )/.test(vLine)) vTone = "diff-header";
      else if (vLine.startsWith("+")) vTone = "diff-added";
      else if (vLine.startsWith("-")) vTone = "diff-removed";
      vDiff.appendChild(fEl("span", { class: vTone }, vLine || " "));
    }
    return vDiff;
  }

  function fBadge(pValue, pTone = "neutral") {
    return fEl("span", { class: "badge badge-" + pTone }, String(pValue));
  }

  function fStatus(pdRow) {
    const dColors = { completed: "success", failed: "error", canceled: "warning", denied: "error",
      unknown: "warning", pending: "warning", proposed: "info", truncated: "warning" };
    return pdRow.status ? fBadge(fT("audit.status_" + pdRow.status), dColors[pdRow.status] || "neutral") : null;
  }

  function fFacts(pdValues) {
    const vList = fEl("dl", { class: "audit-facts" });
    for (const [vKey, vValue] of Object.entries(pdValues || {})) {
      if (vValue === null || vValue === undefined || vValue === "") continue;
      const vLabel = fT("audit.field_" + vKey, null, vKey);
      vList.appendChild(fEl("div", null, [
        fEl("dt", null, vLabel),
        fEl("dd", null, typeof vValue === "object" ? JSON.stringify(vValue, null, 2) : String(vValue)),
      ]));
    }
    return vList;
  }

  function fWarnings(pdItem) {
    const lNodes = [];
    if (pdItem.parse_error) lNodes.push(fEl("p", { class: "audit-notice" }, fT("audit.parseError")));
    if (pdItem.truncated) lNodes.push(fEl("p", { class: "audit-notice" }, fT("audit.truncated", { count: pdItem.original_length })));
    return lNodes;
  }

  function fDescription(pdItem) {
    if (pdItem.action) return fT("audit.action_" + pdItem.action, null, pdItem.action);
    if (pdItem.calls?.length) return fT("audit.requested") + " · " + pdItem.calls.join(", ");
    if (pdItem.kind === "assistant" && pdItem.recorded) return fT("audit.recorded");
    if (pdItem.kind === "assistant" && pdItem.subkind === "display") return fT("audit.displayed");
    if (pdItem.kind === "mode_transition" && ["plan_enter", "plan_leave"].includes(pdItem.subkind)) return fT("audit." + pdItem.subkind);
    if (pdItem.kind === "system" && pdItem.subkind === "corrective") return fT("audit.corrective");
    return fT("timeline.kind_" + pdItem.kind, null, pdItem.event_type || pdItem.kind);
  }

  function fEntryBody(pdItem) {
    const vKind = pdItem.kind;
    const vBody = fEl("div", { class: "audit-body" }, fWarnings(pdItem));
    const dMeta = pdItem.meta || {};
    const vText = pdItem.content || "";
    if (vKind === "tool" || vKind === "tool_denied" || vKind === "user_shell") {
      const vCommand = vKind === "user_shell" ? "! " + pdItem.command : (pdItem.summary || pdItem.tool);
      vBody.appendChild(fEl("div", { class: "audit-command mono" }, vCommand));
      const lFacts = [];
      if (pdItem.tool && vCommand !== pdItem.tool) lFacts.push(fBadge(pdItem.tool, "info"));
      if (pdItem.executed === false && pdItem.status !== "not_executed") lFacts.push(fBadge(fT("audit.noRun")));
      if (pdItem.executed === null && !pdItem.pending) lFacts.push(fBadge(fT("audit.unconfirmed"), "warning"));
      if (Number.isInteger(pdItem.returncode) && pdItem.executed !== false) {
        lFacts.push(fBadge(fT("audit.exit", { code: pdItem.returncode }), pdItem.is_error ? "error" : "neutral"));
      }
      if (dMeta.lines_added != null) lFacts.push(fBadge("+" + dMeta.lines_added, "success"));
      if (dMeta.lines_removed != null) lFacts.push(fBadge("−" + dMeta.lines_removed, "error"));
      if (lFacts.length) vBody.appendChild(fEl("div", { class: "button-row" }, lFacts));
      if (pdItem.reason) vBody.appendChild(fEl("p", null, fT("timeline.denied_reason", { reason: pdItem.reason })));
      if (pdItem.script_content) vBody.appendChild(fFold(fT("timeline.script_source") + " · " + (pdItem.script_type || ""), fCode(pdItem.script_content)));
      if (pdItem.diff) vBody.appendChild(fFold(fT("audit.changes") + (dMeta.path ? " · " + dMeta.path : ""), fDiff(pdItem.diff), true, "changes"));
      if (dMeta.diagnostics?.length) vBody.appendChild(fFold(fT("audit.diagnostics"), fCode(dMeta.diagnostics), true));
      for (const vKey of ["stdout", "stderr", "output", "error"]) {
        const vStream = pdItem[vKey];
        if (!vStream) continue;
        if (vKey === "output" && (pdItem.combined_streams || vStream === pdItem.stdout || vStream === pdItem.stderr || vStream === pdItem.diff)) continue;
        if (vKey === "output" && dMeta.diagnostics?.length && pdItem.diff && vStream.startsWith(pdItem.diff + "\n\nSyntax diagnostics:")) continue;
        vBody.appendChild(fFold(fT("audit." + vKey), fCode(vStream), vKey === "error" || pdItem.is_error, vKey));
      }
      if (Object.keys(pdItem.arguments || {}).length) vBody.appendChild(fFold(fT("audit.arguments"), fCode(pdItem.arguments)));
      if (Object.keys(dMeta).length) vBody.appendChild(fFold(fT("audit.metadata"), fFacts(dMeta)));
    } else if (vKind === "reasoning") {
      vBody.appendChild(fFold(fT("timeline.kind_reasoning"), fCode(vText), false, "reasoning"));
    } else if (vKind === "audit_event") {
      if (pdItem.detail) vBody.appendChild(fEl("p", null, pdItem.detail));
      if (Object.keys(pdItem.data || {}).length) vBody.appendChild(fFacts(pdItem.data));
    } else if (vKind === "session_start" || vKind === "session_context") {
      vBody.appendChild(fFacts({ mode: pdItem.mode, provider: pdItem.provider, model: pdItem.model, cwd: pdItem.cwd, ospal_version: pdItem.ospal_version }));
      if (Object.keys(pdItem.context || {}).length) vBody.appendChild(fFold(fT("timeline.kind_session_context"), fFacts(pdItem.context)));
    } else if (vKind === "session_rename") {
      vBody.appendChild(fEl("p", null, fT("timeline.renamed_to", { title: pdItem.title })));
    } else if (vKind === "raw") {
      vBody.appendChild(fFold(pdItem.event_type || fT("timeline.kind_raw"), fCode(vText)));
    } else {
      if (pdItem.title || pdItem.severity) {
        const dTones = { critical: "error", high: "warning", medium: "purple", low: "info", info: "neutral" };
        vBody.appendChild(fEl("div", { class: "button-row" }, [
          fEl("strong", null, pdItem.title || ""),
          pdItem.severity ? fBadge(pdItem.severity, dTones[pdItem.severity.toLowerCase()] || "neutral") : null,
        ]));
      }
      if (pdItem.report_path) vBody.appendChild(fEl("p", { class: "mono" }, pdItem.report_path));
      if (vText) {
        vBody.appendChild(fEl("pre", { class: "audit-markdown-source mono", "aria-label": fT("audit.markdownSource") }, vText));
        vBody.appendChild(fFold(fT("audit.renderedMessage"), fMarkdown(vText), false, "rendered"));
      }
    }
    if (pdItem.started_ts || pdItem.completed_ts) {
      vBody.appendChild(fEl("p", { class: "small mono muted" }, [
        pdItem.started_ts ? fT("audit.start") + " " + pdItem.started_ts : "",
        pdItem.completed_ts ? fT("audit.end") + " " + pdItem.completed_ts : "",
      ].filter(Boolean).join(" · ") + " UTC"));
    }
    return vBody;
  }

  function fFoldText(pText) {
    return pText.toLowerCase().normalize("NFKD").replace(/\p{Mn}/gu, "");
  }

  function fHighlight(pRoot, paTerms) {
    if (!paTerms.length) return;
    const vWalker = document.createTreeWalker(pRoot, NodeFilter.SHOW_TEXT);
    const lNodes = [];
    while (vWalker.nextNode()) {
      if (!vWalker.currentNode.parentElement.closest("mark, button, [data-fold='rendered'] > summary")) lNodes.push(vWalker.currentNode);
    }
    for (const vNode of lNodes) {
      const vText = vNode.data;
      const vFolded = fFoldText(vText);
      const lRanges = [];
      for (const vTerm of paTerms) {
        if (!vTerm) continue;
        let vIndex = vFolded.indexOf(vTerm);
        while (vIndex !== -1 && lRanges.length < 500) {
          lRanges.push([vIndex, vIndex + vTerm.length]);
          vIndex = vFolded.indexOf(vTerm, vIndex + vTerm.length);
        }
      }
      if (!lRanges.length) continue;
      const aOffsets = [];
      if (vFolded.length !== vText.length) {
        let vPos = 0;
        for (const vChar of vText) {
          for (let vI = 0; vI < fFoldText(vChar).length; vI += 1) aOffsets.push(vPos);
          vPos += vChar.length;
        }
        aOffsets.push(vText.length);
      }
      let vLast = 0;
      const vFrag = document.createDocumentFragment();
      for (const [vA, vB] of lRanges.sort((pA, pB) => pA[0] - pB[0] || pB[1] - pA[1])) {
        const vFrom = aOffsets[vA] ?? vA;
        const vTo = aOffsets[vB] ?? vB;
        if (vFrom < vLast) continue;
        vFrag.append(vText.slice(vLast, vFrom), fEl("mark", null, vText.slice(vFrom, vTo)));
        vLast = vTo;
      }
      vFrag.append(vText.slice(vLast));
      vNode.replaceWith(vFrag);
    }
  }

  return { fCode, fFold, fEntryBody, fHighlight, fBadge, fStatus, fWarnings, fDescription, fFacts };
})();
