"use strict";

window.OSPalVault = (function fCreateOSPalVaultCore() {
  const aLanguages = ["en-GB", "en-US", "es-AR", "es-ES"];
  const cDefaultLanguage = "en-US";
  const cSvgNS = "http://www.w3.org/2000/svg";

  let dMessages = {};
  let dFallback = {};
  let vLanguage = cDefaultLanguage;
  let vCsrfToken = "";
  const lLanguageListeners = [];

  function fById(pId) {
    return document.getElementById(pId);
  }

  function fClear(pElement) {
    while (pElement && pElement.firstChild) {
      pElement.removeChild(pElement.firstChild);
    }
    return pElement;
  }

  function fLookupKey(pdCatalog, pKey) {
    let vCursor = pdCatalog;
    for (const vSegment of String(pKey || "").split(".")) {
      if (!vCursor || typeof vCursor !== "object" || !(vSegment in vCursor)) {
        return null;
      }
      vCursor = vCursor[vSegment];
    }
    return typeof vCursor === "string" ? vCursor : null;
  }

  function fT(pKey, pdVars, pFallbackText) {
    let vText = fLookupKey(dMessages, pKey);
    if (vText === null) {
      vText = fLookupKey(dFallback, pKey);
    }
    if (vText === null) {
      vText = typeof pFallbackText === "string" ? pFallbackText : pKey;
    }
    if (pdVars && typeof pdVars === "object") {
      for (const [vVarName, vVarVal] of Object.entries(pdVars)) {
        vText = vText.split("{" + vVarName + "}").join(String(vVarVal));
      }
    }
    return vText;
  }

  async function fFetchCatalog(pLang) {
    const vResp = await fetch("/locales/" + pLang + ".json", { credentials: "same-origin", cache: "no-cache" });
    if (!vResp.ok) {
      throw new Error("Failed to load locale " + pLang);
    }
    return vResp.json();
  }

  async function fLoadLanguage(pLang) {
    const vTarget = aLanguages.includes(pLang) ? pLang : cDefaultLanguage;
    try {
      if (!Object.keys(dFallback).length) {
        dFallback = await fFetchCatalog(cDefaultLanguage);
      }
      dMessages = vTarget === cDefaultLanguage ? dFallback : await fFetchCatalog(vTarget);
      vLanguage = vTarget;
    } catch (vError) {
      dMessages = dFallback;
      vLanguage = cDefaultLanguage;
    }
    document.documentElement.setAttribute("lang", vLanguage);
    fApplyTranslations(document);
    fRefreshLanguageDropdowns();
    for (const fListener of lLanguageListeners) {
      try {
        fListener(vLanguage);
      } catch (vListenerErr) {
        // Listener failure must not break remaining listeners
      }
    }
  }

  function fApplyTranslations(pRoot) {
    const vScope = pRoot || document;
    for (const vNode of vScope.querySelectorAll("[data-i18n]")) {
      vNode.textContent = fT(vNode.getAttribute("data-i18n"));
    }
    for (const vNode of vScope.querySelectorAll("[data-i18n-placeholder]")) {
      vNode.setAttribute("placeholder", fT(vNode.getAttribute("data-i18n-placeholder")));
    }
    for (const vNode of vScope.querySelectorAll("[data-i18n-title]")) {
      const vTranslated = fT(vNode.getAttribute("data-i18n-title"));
      vNode.setAttribute("title", vTranslated);
      vNode.setAttribute("aria-label", vTranslated);
    }
  }

  function fGetLanguage() {
    return vLanguage;
  }

  function fStoredLanguage() {
    try {
      return window.localStorage.getItem("ospalvault.language");
    } catch (vErr) {
      return null;
    }
  }

  async function fSetLanguage(pLang, pPersistAccount) {
    const vNormalized = aLanguages.includes(pLang) ? pLang : cDefaultLanguage;
    try {
      window.localStorage.setItem("ospalvault.language", vNormalized);
    } catch (vErr) {
      // Storage unavailable
    }
    await fLoadLanguage(vNormalized);
    if (pPersistAccount && vCsrfToken) {
      try {
        await fApi("PATCH", "/api/user/account", { language: vNormalized });
      } catch (vApiErr) {
        // Non-fatal
      }
    }
  }

  function fOnLanguageChange(pCallback) {
    lLanguageListeners.push(pCallback);
  }

  function fEl(pTag, pdAttrs, pChildren) {
    const vElement = document.createElement(pTag);
    if (pdAttrs && typeof pdAttrs === "object") {
      for (const [vKey, vVal] of Object.entries(pdAttrs)) {
        if (vVal === null || vVal === undefined || vVal === false) {
          continue;
        }
        if (vKey === "class") {
          vElement.className = String(vVal);
        } else if (vKey === "i18n") {
          vElement.setAttribute("data-i18n", String(vVal));
          vElement.textContent = fT(String(vVal));
        } else if (vKey === "hidden") {
          vElement.hidden = Boolean(vVal);
        } else if (vKey === "disabled") {
          vElement.disabled = Boolean(vVal);
        } else if (vKey === "checked") {
          vElement.checked = Boolean(vVal);
        } else if (vKey === "value") {
          vElement.value = String(vVal);
        } else if (typeof vVal === "function" && vKey.startsWith("on")) {
          vElement.addEventListener(vKey.slice(2).toLowerCase(), vVal);
        } else {
          vElement.setAttribute(vKey, vVal === true ? "" : String(vVal));
        }
      }
    }
    if (Array.isArray(pChildren)) {
      for (const vChild of pChildren) {
        if (vChild !== null && vChild !== undefined && vChild !== false) {
          vElement.appendChild(typeof vChild === "string" ? document.createTextNode(vChild) : vChild);
        }
      }
    } else if (pChildren !== null && pChildren !== undefined && pChildren !== false) {
      vElement.appendChild(typeof pChildren === "string" ? document.createTextNode(String(pChildren)) : pChildren);
    }
    return vElement;
  }

  function fIcon(pName, pExtraClass) {
    const vSpritePath = document.body.getAttribute("data-icons") || "/assets/img/icons.svg";
    const vSvg = document.createElementNS(cSvgNS, "svg");
    vSvg.setAttribute("class", "icon" + (pExtraClass ? " " + pExtraClass : ""));
    vSvg.setAttribute("aria-hidden", "true");
    const vUse = document.createElementNS(cSvgNS, "use");
    vUse.setAttribute("href", vSpritePath + "#i-" + pName);
    vSvg.appendChild(vUse);
    return vSvg;
  }

  function fCreateFlagSVG(pLangCode) {
    const vSvg = document.createElementNS(cSvgNS, "svg");
    vSvg.setAttribute("viewBox", "0 0 24 16");
    vSvg.setAttribute("class", "flag-svg");
    vSvg.setAttribute("aria-hidden", "true");

    function fSvgNode(pTag, pdAttrs) {
      const vN = document.createElementNS(cSvgNS, pTag);
      for (const [vK, vV] of Object.entries(pdAttrs)) {
        vN.setAttribute(vK, String(vV));
      }
      return vN;
    }

    if (pLangCode === "en-GB") {
      vSvg.appendChild(fSvgNode("rect", { width: 24, height: 16, fill: "#012169" }));
      vSvg.appendChild(fSvgNode("path", { d: "M0,0 L24,16 M24,0 L0,16", stroke: "#ffffff", "stroke-width": 3.2 }));
      vSvg.appendChild(fSvgNode("path", { d: "M0,0 L24,16 M24,0 L0,16", stroke: "#C8102E", "stroke-width": 1.6 }));
      vSvg.appendChild(fSvgNode("path", { d: "M12,0 V16 M0,8 H24", stroke: "#ffffff", "stroke-width": 5.2 }));
      vSvg.appendChild(fSvgNode("path", { d: "M12,0 V16 M0,8 H24", stroke: "#C8102E", "stroke-width": 3 }));
    } else if (pLangCode === "en-US") {
      vSvg.appendChild(fSvgNode("rect", { width: 24, height: 16, fill: "#B22234" }));
      for (let vRow = 1; vRow < 7; vRow += 1) {
        vSvg.appendChild(fSvgNode("rect", { x: 0, y: (vRow * 2.28).toFixed(2), width: 24, height: 1.14, fill: "#ffffff" }));
      }
      vSvg.appendChild(fSvgNode("rect", { x: 0, y: 0, width: 10.5, height: 8.8, fill: "#3C3B6E" }));
      vSvg.appendChild(fSvgNode("circle", { cx: 3, cy: 2.6, r: 0.7, fill: "#ffffff" }));
      vSvg.appendChild(fSvgNode("circle", { cx: 7.2, cy: 2.6, r: 0.7, fill: "#ffffff" }));
      vSvg.appendChild(fSvgNode("circle", { cx: 5.1, cy: 4.5, r: 0.7, fill: "#ffffff" }));
      vSvg.appendChild(fSvgNode("circle", { cx: 3, cy: 6.4, r: 0.7, fill: "#ffffff" }));
      vSvg.appendChild(fSvgNode("circle", { cx: 7.2, cy: 6.4, r: 0.7, fill: "#ffffff" }));
    } else if (pLangCode === "es-AR") {
      vSvg.appendChild(fSvgNode("rect", { width: 24, height: 16, fill: "#74ACDF" }));
      vSvg.appendChild(fSvgNode("rect", { x: 0, y: 5.33, width: 24, height: 5.34, fill: "#ffffff" }));
      vSvg.appendChild(fSvgNode("circle", { cx: 12, cy: 8, r: 1.8, fill: "#F6B40E" }));
    } else {
      vSvg.appendChild(fSvgNode("rect", { width: 24, height: 16, fill: "#AA151B" }));
      vSvg.appendChild(fSvgNode("rect", { x: 0, y: 4, width: 24, height: 8, fill: "#F1BF00" }));
      vSvg.appendChild(fSvgNode("rect", { x: 5, y: 6.2, width: 2.4, height: 3.6, rx: 0.5, fill: "#AA151B" }));
    }
    return vSvg;
  }

  function fInitTheme() {
    const vAttr = document.documentElement.getAttribute("data-theme");
    if (vAttr !== "light" && vAttr !== "dark") {
      document.documentElement.setAttribute("data-theme", "dark");
    }
  }

  function fToggleTheme() {
    const vCurrent = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
    const vNext = vCurrent === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", vNext);
    try {
      window.localStorage.setItem("ospalvault.theme", vNext);
    } catch (vErr) {
      // Storage unavailable
    }
  }

  function fCreateThemeToggle() {
    const vBtn = fEl("button", {
      type: "button",
      class: "icon-button theme-toggle",
      "data-i18n-title": "common.toggle_theme",
      title: fT("common.toggle_theme", null, "Switch theme"),
      "aria-label": fT("common.toggle_theme", null, "Switch theme"),
      onclick: fToggleTheme,
    }, [
      fIcon("sun", "theme-icon-dark"),
      fIcon("moon", "theme-icon-light"),
    ]);
    return vBtn;
  }

  function fCreateLanguageDropdown(pPersistAccount) {
    const vWrapper = fEl("div", { class: "lang-dropdown" });
    const vBtn = fEl("button", {
      type: "button",
      class: "lang-dropdown-btn",
      "aria-haspopup": "listbox",
      "aria-expanded": "false",
      "data-i18n-title": "common.language",
      title: fT("common.language", null, "Language"),
      "aria-label": fT("common.language", null, "Language"),
    });
    const vMenu = fEl("ul", { class: "lang-dropdown-menu", role: "listbox", hidden: true });

    function fRenderTrigger() {
      fClear(vBtn);
      vBtn.appendChild(fCreateFlagSVG(vLanguage));
      vBtn.appendChild(fEl("span", { class: "lang-code-text" }, vLanguage));
      vBtn.appendChild(fIcon("chevron", "lang-arrow"));
      for (const vOptBtn of vMenu.querySelectorAll(".lang-option-btn")) {
        const vCode = vOptBtn.getAttribute("data-lang");
        vOptBtn.classList.toggle("selected", vCode === vLanguage);
        vOptBtn.setAttribute("aria-selected", vCode === vLanguage ? "true" : "false");
      }
    }

    function fCloseMenu() {
      vMenu.hidden = true;
      vBtn.setAttribute("aria-expanded", "false");
    }

    for (const vCode of aLanguages) {
      const vOptBtn = fEl("button", {
        type: "button",
        class: "lang-option-btn" + (vCode === vLanguage ? " selected" : ""),
        role: "option",
        "data-lang": vCode,
        "aria-selected": vCode === vLanguage ? "true" : "false",
        onclick: async function fPickLang() {
          fCloseMenu();
          await fSetLanguage(vCode, Boolean(pPersistAccount));
        },
      }, [
        fCreateFlagSVG(vCode),
        fEl("span", null, vCode),
      ]);
      vMenu.appendChild(fEl("li", { role: "none" }, [vOptBtn]));
    }

    vBtn.addEventListener("click", function fToggleLang(pEv) {
      pEv.stopPropagation();
      const vOpening = vMenu.hidden;
      for (const vOther of document.querySelectorAll(".lang-dropdown-menu")) {
        vOther.hidden = true;
      }
      vMenu.hidden = !vOpening;
      vBtn.setAttribute("aria-expanded", vOpening ? "true" : "false");
    });

    vWrapper.addEventListener("keydown", function fKeyLang(pEv) {
      if (pEv.key === "Escape" && !vMenu.hidden) {
        pEv.stopPropagation();
        fCloseMenu();
        vBtn.focus();
      }
    });

    vWrapper._fRefresh = fRenderTrigger;
    fRenderTrigger();
    vWrapper.appendChild(vBtn);
    vWrapper.appendChild(vMenu);
    return vWrapper;
  }

  document.addEventListener("click", function fDocCloseDropdowns() {
    for (const vMenu of document.querySelectorAll(".lang-dropdown-menu")) {
      vMenu.hidden = true;
    }
    for (const vBtn of document.querySelectorAll(".lang-dropdown-btn")) {
      vBtn.setAttribute("aria-expanded", "false");
    }
  });

  function fRefreshLanguageDropdowns() {
    for (const vNode of document.querySelectorAll(".lang-dropdown")) {
      if (typeof vNode._fRefresh === "function") {
        vNode._fRefresh();
      }
    }
  }

  function fSetCsrf(pToken) {
    vCsrfToken = pToken || "";
  }

  class ApiError extends Error {
    constructor(pCode, pStatus, pdPayload) {
      super(pCode);
      this.vCode = pCode;
      this.vStatus = pStatus;
      this.dData = pdPayload || {};
    }
  }

  async function fApi(pMethod, pPath, pdBody, pdExtraHeaders) {
    const dHeaders = { "Accept": "application/json" };
    if (pMethod !== "GET" && vCsrfToken) {
      dHeaders["X-CSRF-Token"] = vCsrfToken;
    }
    if (pdExtraHeaders) {
      Object.assign(dHeaders, pdExtraHeaders);
    }
    const dOptions = { method: pMethod, credentials: "same-origin", headers: dHeaders };
    if (pdBody !== undefined) {
      dHeaders["Content-Type"] = "application/json";
      dOptions.body = JSON.stringify(pdBody);
    }
    let vResp;
    try {
      vResp = await fetch(pPath, dOptions);
    } catch (vNetErr) {
      throw new ApiError("network_error", 0, {});
    }
    let dPayload = {};
    const vContentType = vResp.headers.get("content-type") || "";
    if (vContentType.includes("application/json")) {
      try {
        dPayload = await vResp.json();
      } catch (vParseErr) {
        dPayload = {};
      }
    }
    if (vResp.status === 401 && !pPath.startsWith("/api/auth/") && dPayload.error === "authentication_required") {
      window.location.assign("/auth/login/?next=" + encodeURIComponent(window.location.pathname + window.location.search));
      throw new ApiError("authentication_required", 401, dPayload);
    }
    if (!vResp.ok) {
      throw new ApiError(dPayload.error || ("http_" + vResp.status), vResp.status, dPayload);
    }
    return dPayload;
  }

  function fErrorText(pErr) {
    if (!pErr) {
      return "";
    }
    const vCode = pErr.vCode || "";
    if (vCode) {
      const vTranslated = fLookupKey(dMessages, "errors." + vCode) || fLookupKey(dFallback, "errors." + vCode);
      if (vTranslated) {
        return vTranslated;
      }
    }
    if (pErr.dData && pErr.dData.message) {
      return String(pErr.dData.message);
    }
    return String(pErr.message || fT("errors.generic", null, "Operation failed"));
  }

  function fToast(pText, pIsError) {
    const vStack = fById("toast-stack");
    if (!vStack) {
      return;
    }
    const vItem = fEl("div", { class: "toast" + (pIsError ? " toast-error" : "") }, String(pText || ""));
    vStack.appendChild(vItem);
    window.setTimeout(function fRemoveToast() {
      if (vItem.parentNode) {
        vItem.parentNode.removeChild(vItem);
      }
    }, 3800);
  }

  function fCopyText(pText) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(String(pText || "")).then(function fCopied() {
        fToast(fT("common.copied", null, "Copied to clipboard"), false);
      }).catch(function fCopyFail() {
        fToast(fT("errors.copy_failed", null, "Could not copy automatically"), true);
      });
    }
    const vArea = fEl("textarea", { class: "sr-only" });
    vArea.value = String(pText || "");
    document.body.appendChild(vArea);
    vArea.select();
    try {
      document.execCommand("copy");
      fToast(fT("common.copied", null, "Copied to clipboard"), false);
    } catch (vErr) {
      fToast(fT("errors.copy_failed", null, "Could not copy automatically"), true);
    } finally {
      document.body.removeChild(vArea);
    }
    return Promise.resolve();
  }

  function fFormatBytes(pBytes) {
    const vNum = Number(pBytes || 0);
    if (vNum < 1024) {
      return vNum + " B";
    }
    const aUnits = ["KiB", "MiB", "GiB", "TiB"];
    let vVal = vNum / 1024;
    let vIdx = 0;
    while (vVal >= 1024 && vIdx < aUnits.length - 1) {
      vVal /= 1024;
      vIdx += 1;
    }
    return vVal.toFixed(1) + " " + aUnits[vIdx];
  }

  function fModalDialog(pdConfig) {
    return new Promise(function fPromiseModal(pResolve) {
      const vPreviousFocus = document.activeElement;
      document.body.classList.add("modal-open");

      const vBackdrop = fEl("div", { class: "modal-backdrop", role: "dialog", "aria-modal": "true" });
      const vTitleNode = fEl("h2", null, pdConfig.title || "");
      const vBodyWrap = fEl("div", null, Array.isArray(pdConfig.body) ? pdConfig.body : [pdConfig.body]);

      function fClose(pResult) {
        document.removeEventListener("keydown", fOnKeyDown);
        document.body.classList.remove("modal-open");
        if (vBackdrop.parentNode) {
          vBackdrop.parentNode.removeChild(vBackdrop);
        }
        if (vPreviousFocus && typeof vPreviousFocus.focus === "function") {
          vPreviousFocus.focus();
        }
        pResolve(pResult);
      }

      const vBtnCancel = fEl("button", {
        type: "button",
        class: "button button-secondary",
        onclick: function fCancel() { fClose(false); },
      }, pdConfig.cancelText || fT("common.cancel", null, "Cancel"));

      const vBtnConfirm = fEl("button", {
        type: "button",
        class: "button " + (pdConfig.danger ? "button-danger" : "button-primary"),
        onclick: async function fConfirm() {
          if (typeof pdConfig.onConfirm === "function") {
            const vAllowClose = await pdConfig.onConfirm();
            if (vAllowClose === false) {
              return;
            }
          }
          fClose(true);
        },
      }, pdConfig.confirmText || fT("common.confirm", null, "Confirm"));

      const vCard = fEl("div", { class: "modal-card" }, [
        vTitleNode,
        vBodyWrap,
        fEl("div", { class: "modal-actions" }, pdConfig.hideCancel ? [vBtnConfirm] : [vBtnCancel, vBtnConfirm]),
      ]);
      vBackdrop.appendChild(vCard);

      vBackdrop.addEventListener("click", function fBackdropClick(pEv) {
        if (pEv.target === vBackdrop) {
          fClose(false);
        }
      });

      function fOnKeyDown(pEv) {
        if (pEv.key === "Escape") {
          pEv.preventDefault();
          fClose(false);
        }
      }
      document.addEventListener("keydown", fOnKeyDown);
      document.body.appendChild(vBackdrop);
      (pdConfig.hideCancel ? vBtnConfirm : vBtnCancel).focus();
    });
  }

  return {
    aLanguages: aLanguages,
    cDefaultLanguage: cDefaultLanguage,
    fById: fById,
    fClear: fClear,
    fT: fT,
    fLoadLanguage: fLoadLanguage,
    fApplyTranslations: fApplyTranslations,
    fGetLanguage: fGetLanguage,
    fStoredLanguage: fStoredLanguage,
    fSetLanguage: fSetLanguage,
    fOnLanguageChange: fOnLanguageChange,
    fEl: fEl,
    fIcon: fIcon,
    fInitTheme: fInitTheme,
    fCreateThemeToggle: fCreateThemeToggle,
    fCreateLanguageDropdown: fCreateLanguageDropdown,
    fSetCsrf: fSetCsrf,
    fApi: fApi,
    fErrorText: fErrorText,
    fToast: fToast,
    fCopyText: fCopyText,
    fFormatBytes: fFormatBytes,
    fModalDialog: fModalDialog,
  };
})();
