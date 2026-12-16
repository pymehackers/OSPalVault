"use strict";

(function fStartApplication() {
  const L = window.OSPalVault;
  const fEl = L.fEl;
  const fT = L.fT;

  const dState = {
    dSession: null,
    fCleanupView: null,
    vShellInitialized: false,
  };

  const ldTabs = [
    { name: "overview", icon: "dashboard", key: "nav.overview", group: "audit" },
    { name: "computers", icon: "computers", key: "nav.computers", group: "audit" },
    { name: "sessions", icon: "sessions", key: "nav.sessions", group: "audit" },
    { name: "ingestion", icon: "key", key: "nav.ingestion", group: "admin", adminOnly: true },
    { name: "users", icon: "users", key: "nav.users", group: "admin", adminOnly: true },
    { name: "settings", icon: "settings", key: "nav.settings", group: "admin", adminOnly: true },
    { name: "account", icon: "user", key: "nav.account", group: "account" },
  ];

  const cDashboardRegex = /^\/(admin|user)\/dashboard\/([a-z0-9_-]+)\/$/;
  const vMediaMobile = window.matchMedia("(max-width: 1024px)");

  function fIsAdmin() {
    return Boolean(dState.dSession && dState.dSession.user && dState.dSession.user.is_admin);
  }

  function fBoard() {
    return fIsAdmin() ? "admin" : "user";
  }

  function fBase() {
    return "/" + fBoard() + "/dashboard/";
  }

  function fHome() {
    return fBase() + "overview/";
  }

  function fSafeNext(pPath) {
    const vText = String(pPath || "").trim();
    if (!vText.startsWith("/") || vText.startsWith("//") || vText.startsWith("/\\") || vText.startsWith("/auth/")) {
      return "";
    }
    return vText;
  }

  // --------------------------------------------------------
  // MOBILE SIDEBAR ACCESSIBILITY (Escape, focus trap, inert, resize)
  // --------------------------------------------------------

  function fSyncSidebarAccessibility() {
    const vSidebar = L.fById("sidebar");
    const vMain = L.fById("main-region");
    const vMenuBtn = L.fById("menu-toggle");
    if (!vSidebar || !vMain || !vMenuBtn) {
      return;
    }
    const vIsMobile = vMediaMobile.matches;
    const vIsOpen = document.body.classList.contains("sidebar-open");

    if (!vIsMobile) {
      document.body.classList.remove("sidebar-open");
      vSidebar.inert = false;
      vMain.inert = false;
      vMenuBtn.setAttribute("aria-expanded", "false");
      return;
    }

    vMenuBtn.setAttribute("aria-expanded", vIsOpen ? "true" : "false");
    vSidebar.inert = !vIsOpen;
    vMain.inert = vIsOpen;
  }

  function fOpenMobileSidebar() {
    if (!vMediaMobile.matches) {
      return;
    }
    document.body.classList.add("sidebar-open");
    fSyncSidebarAccessibility();
    const vFirstLink = document.querySelector("#sidebar a, #sidebar button");
    if (vFirstLink && typeof vFirstLink.focus === "function") {
      vFirstLink.focus();
    }
  }

  function fCloseMobileSidebar(pReturnFocus) {
    const vWasOpen = document.body.classList.contains("sidebar-open");
    document.body.classList.remove("sidebar-open");
    fSyncSidebarAccessibility();
    if (vWasOpen && pReturnFocus) {
      const vMenuBtn = L.fById("menu-toggle");
      if (vMenuBtn && typeof vMenuBtn.focus === "function") {
        vMenuBtn.focus();
      }
    }
  }

  document.addEventListener("keydown", function fSidebarKeyHandler(pEv) {
    if (!document.body.classList.contains("sidebar-open") || !vMediaMobile.matches) {
      return;
    }
    if (pEv.key === "Escape") {
      pEv.preventDefault();
      fCloseMobileSidebar(true);
      return;
    }
    if (pEv.key === "Tab") {
      const vSidebar = L.fById("sidebar");
      const aFocusables = Array.from(vSidebar.querySelectorAll("a[href], button:not(:disabled)"));
      if (!aFocusables.length) {
        return;
      }
      const vFirst = aFocusables[0];
      const vLast = aFocusables[aFocusables.length - 1];
      if (pEv.shiftKey && document.activeElement === vFirst) {
        pEv.preventDefault();
        vLast.focus();
      } else if (!pEv.shiftKey && document.activeElement === vLast) {
        pEv.preventDefault();
        vFirst.focus();
      }
    }
  });

  vMediaMobile.addEventListener("change", fSyncSidebarAccessibility);

  // --------------------------------------------------------
  // NAVIGATION & SHELL BUILDING
  // --------------------------------------------------------

  function fNavigate(pUrl, pReplace, pdHistory) {
    if (pReplace) {
      window.history.replaceState(pdHistory || null, "", pUrl);
    } else {
      window.history.pushState(pdHistory || null, "", pUrl);
    }
    fRoute();
  }

  function fBuildSidebarNav() {
    const vNav = L.fClear(L.fById("nav"));
    let vPrevGroup = "";
    for (const dTab of ldTabs) {
      if (dTab.adminOnly && !fIsAdmin()) {
        continue;
      }
      if (vPrevGroup && dTab.group !== vPrevGroup) {
        vNav.appendChild(fEl("hr", { class: "nav-separator" }));
      }
      vPrevGroup = dTab.group;
      const vPath = fBase() + dTab.name + "/";
      const vLink = fEl("a", {
        class: "nav-item",
        href: vPath,
        "data-view": dTab.name,
      }, [
        L.fIcon(dTab.icon),
        fEl("span", { class: "nav-label", i18n: dTab.key }),
      ]);
      vLink.addEventListener("click", function fOnNavClick(pEv) {
        if (pEv.ctrlKey || pEv.metaKey || pEv.shiftKey || pEv.button !== 0) {
          return;
        }
        pEv.preventDefault();
        fCloseMobileSidebar(false);
        fNavigate(vPath);
      });
      vNav.appendChild(vLink);
    }
    for (const vBrandLink of document.querySelectorAll(".app .brand")) {
      vBrandLink.setAttribute("href", fHome());
    }
  }

  function fInitShellOnce() {
    if (dState.vShellInitialized) {
      return;
    }
    dState.vShellInitialized = true;

    const vMenuToggle = L.fById("menu-toggle");
    L.fClear(vMenuToggle);
    vMenuToggle.appendChild(L.fIcon("menu"));
    vMenuToggle.addEventListener("click", function fOnToggleMenu() {
      if (document.body.classList.contains("sidebar-open")) {
        fCloseMobileSidebar(true);
      } else {
        fOpenMobileSidebar();
      }
    });

    L.fById("sidebar-scrim").addEventListener("click", function fOnScrimClick() {
      fCloseMobileSidebar(true);
    });

    // TopBar order required by Global-WebApp-TopBar.md:
    // 1. Theme toggle immediately before the language dropdown
    // 2. Compact flag + language code dropdown on the far right
    const vTopActions = L.fClear(L.fById("topbar-actions"));
    vTopActions.appendChild(L.fCreateThemeToggle());
    vTopActions.appendChild(L.fCreateLanguageDropdown(true));

    const vLogoutBtn = L.fClear(L.fById("logout-button"));
    vLogoutBtn.appendChild(L.fIcon("logout"));
    vLogoutBtn.appendChild(fEl("span", { i18n: "common.logout" }));
    vLogoutBtn.addEventListener("click", async function fOnLogout() {
      try {
        await L.fApi("POST", "/api/auth/logout", {});
      } catch (vErr) {
        // Proceed to login even if session already expired
      }
      dState.dSession = { authenticated: false };
      window.location.assign("/auth/login/");
    });

    fSyncSidebarAccessibility();
  }

  // --------------------------------------------------------
  // AUTHENTICATION PAGES (/auth/login/, /auth/register/, /auth/recover/)
  // --------------------------------------------------------

  function fBuildAuthLogo() {
    return fEl("div", { class: "brand auth-logo" }, [
      fEl("img", { src: document.body.getAttribute("data-logo") || "/assets/img/logo.svg", alt: "" }),
      fEl("span", { class: "brand-text" }, [
        fEl("span", { class: "brand-name" }, "PYMEHackers"),
        fEl("span", { class: "brand-product" }, "OSPal Vault"),
      ]),
    ]);
  }

  function fBuildAuthPrefsBar() {
    return fEl("div", { class: "auth-preferences" }, [
      L.fCreateThemeToggle(),
      L.fCreateLanguageDropdown(false),
    ]);
  }

  function fRenderLoginPage() {
    const vRoot = L.fClear(L.fById("auth-content"));
    document.title = fT("login.title") + " · PYMEHackers OSPal Vault";
    const vNext = fSafeNext(new URLSearchParams(window.location.search).get("next"));

    const vErr = fEl("div", { class: "form-error", role: "alert", hidden: true });
    const vInEmail = fEl("input", { class: "input", type: "email", autocomplete: "username", required: true, maxlength: "254" });
    const vInPwd = fEl("input", { class: "input", type: "password", autocomplete: "current-password", required: true, maxlength: "256" });
    const vBtnSubmit = fEl("button", { type: "submit", class: "button button-primary button-block", i18n: "login.submit" });

    const lLinks = [
      fEl("a", {
        href: "/auth/recover/",
        onclick: function fGoRec(pEv) { pEv.preventDefault(); fNavigate("/auth/recover/"); },
        i18n: "login.forgot_link",
      }),
    ];
    if (dState.dSession && dState.dSession.allow_registration) {
      lLinks.push(fEl("a", {
        href: "/auth/register/",
        onclick: function fGoReg(pEv) { pEv.preventDefault(); fNavigate("/auth/register/"); },
        i18n: "login.register_link",
      }));
    }

    const vForm = fEl("form", {
      class: "auth-card",
      onsubmit: async function fSubmitLogin(pEv) {
        pEv.preventDefault();
        vErr.hidden = true;
        vBtnSubmit.disabled = true;
        const vChosenLang = L.fGetLanguage();
        try {
          const dRes = await L.fApi("POST", "/api/auth/login", {
            email: vInEmail.value.trim(),
            password: vInPwd.value,
            next: vNext,
          });
          L.fSetCsrf(dRes.csrf || "");
          try {
            await L.fApi("PATCH", "/api/user/account", { language: vChosenLang });
          } catch (vLangErr) {
            // Non-fatal
          }
          window.location.assign(dRes.redirect || "/");
        } catch (vFailure) {
          vErr.hidden = false;
          vErr.textContent = L.fErrorText(vFailure);
        } finally {
          vBtnSubmit.disabled = false;
        }
      },
    }, [
      fBuildAuthLogo(),
      fEl("h1", { i18n: "login.heading" }),
      vErr,
      fEl("label", { class: "field" }, [fEl("span", { class: "field-label", i18n: "common.email" }), vInEmail]),
      fEl("label", { class: "field" }, [fEl("span", { class: "field-label", i18n: "common.password" }), vInPwd]),
      vBtnSubmit,
      fEl("div", { class: "auth-links" }, lLinks),
      fBuildAuthPrefsBar(),
    ]);

    vRoot.appendChild(vForm);
    vInEmail.focus();
  }

  function fRenderRegisterPage() {
    const vRoot = L.fClear(L.fById("auth-content"));
    document.title = fT("register.title") + " · PYMEHackers OSPal Vault";

    if (!dState.dSession || !dState.dSession.allow_registration) {
      vRoot.appendChild(fEl("div", { class: "auth-card" }, [
        fBuildAuthLogo(),
        fEl("h1", { i18n: "register.title" }),
        fEl("p", { class: "muted", i18n: "register.disabled_notice" }),
        fEl("a", {
          class: "button button-primary button-block",
          href: "/auth/login/",
          onclick: function fBackLogin(pEv) { pEv.preventDefault(); fNavigate("/auth/login/"); },
          i18n: "login.back_to_login",
        }),
        fBuildAuthPrefsBar(),
      ]));
      return;
    }

    const vErr = fEl("div", { class: "form-error", hidden: true });
    const vInName = fEl("input", { class: "input", type: "text", required: true, maxlength: "128" });
    const vInEmail = fEl("input", { class: "input", type: "email", required: true, maxlength: "254" });
    const vInPwd = fEl("input", { class: "input", type: "password", required: true, minlength: "8", maxlength: "128" });

    vRoot.appendChild(fEl("form", {
      class: "auth-card",
      onsubmit: async function fSubReg(pEv) {
        pEv.preventDefault();
        vErr.hidden = true;
        try {
          await L.fApi("POST", "/api/auth/register", {
            name: vInName.value.trim(),
            email: vInEmail.value.trim(),
            password: vInPwd.value,
            language: L.fGetLanguage(),
          });
          L.fToast(fT("register.created_ok"), false);
          fNavigate("/auth/login/");
        } catch (vFailure) {
          vErr.hidden = false;
          vErr.textContent = L.fErrorText(vFailure);
        }
      },
    }, [
      fBuildAuthLogo(),
      fEl("h1", { i18n: "register.title" }),
      vErr,
      fEl("label", { class: "field" }, [fEl("span", { class: "field-label", i18n: "users.col_name" }), vInName]),
      fEl("label", { class: "field" }, [fEl("span", { class: "field-label", i18n: "common.email" }), vInEmail]),
      fEl("label", { class: "field" }, [fEl("span", { class: "field-label", i18n: "common.password" }), vInPwd]),
      fEl("p", { class: "field-help", i18n: "account.password_policy" }),
      fEl("button", { type: "submit", class: "button button-primary button-block", i18n: "register.submit" }),
      fEl("a", {
        class: "button button-secondary button-block",
        href: "/auth/login/",
        onclick: function fBackLogin2(pEv) { pEv.preventDefault(); fNavigate("/auth/login/"); },
        i18n: "login.back_to_login",
      }),
      fBuildAuthPrefsBar(),
    ]));
  }

  function fRenderRecoverPage() {
    const vRoot = L.fClear(L.fById("auth-content"));
    document.title = fT("recover.title") + " · PYMEHackers OSPal Vault";
    const vResetToken = new URLSearchParams(window.location.search).get("token") || "";

    if (vResetToken) {
      const vErrR = fEl("div", { class: "form-error", hidden: true });
      const vInNewPwd = fEl("input", { class: "input", type: "password", required: true, minlength: "8", maxlength: "128" });
      vRoot.appendChild(fEl("form", {
        class: "auth-card",
        onsubmit: async function fDoReset(pEv) {
          pEv.preventDefault();
          vErrR.hidden = true;
          try {
            await L.fApi("POST", "/api/auth/reset", { token: vResetToken, password: vInNewPwd.value });
            L.fToast(fT("recover.reset_ok"), false);
            fNavigate("/auth/login/");
          } catch (vFailure) {
            vErrR.hidden = false;
            vErrR.textContent = L.fErrorText(vFailure);
          }
        },
      }, [
        fBuildAuthLogo(),
        fEl("h1", { i18n: "recover.new_password_title" }),
        vErrR,
        fEl("label", { class: "field" }, [fEl("span", { class: "field-label", i18n: "account.new_password" }), vInNewPwd]),
        fEl("p", { class: "field-help", i18n: "account.password_policy" }),
        fEl("button", { type: "submit", class: "button button-primary button-block", i18n: "common.save" }),
        fBuildAuthPrefsBar(),
      ]));
      return;
    }

    if (!dState.dSession || !dState.dSession.smtp_enabled) {
      vRoot.appendChild(fEl("div", { class: "auth-card" }, [
        fBuildAuthLogo(),
        fEl("h1", { i18n: "recover.title" }),
        fEl("p", { class: "muted", i18n: "recover.no_smtp_notice" }),
        fEl("a", {
          class: "button button-primary button-block",
          href: "/auth/login/",
          onclick: function fBackL(pEv) { pEv.preventDefault(); fNavigate("/auth/login/"); },
          i18n: "login.back_to_login",
        }),
        fBuildAuthPrefsBar(),
      ]));
      return;
    }

    const vErr = fEl("div", { class: "form-error", hidden: true });
    const vOk = fEl("div", { class: "form-success", hidden: true });
    const vInEmail = fEl("input", { class: "input", type: "email", required: true, maxlength: "254" });

    vRoot.appendChild(fEl("form", {
      class: "auth-card",
      onsubmit: async function fDoRec(pEv) {
        pEv.preventDefault();
        vErr.hidden = true;
        vOk.hidden = true;
        try {
          await L.fApi("POST", "/api/auth/recover", { email: vInEmail.value.trim() });
          vOk.hidden = false;
          vOk.textContent = fT("recover.sent_notice");
        } catch (vFailure) {
          vErr.hidden = false;
          vErr.textContent = L.fErrorText(vFailure);
        }
      },
    }, [
      fBuildAuthLogo(),
      fEl("h1", { i18n: "recover.title" }),
      vErr,
      vOk,
      fEl("label", { class: "field" }, [fEl("span", { class: "field-label", i18n: "common.email" }), vInEmail]),
      fEl("button", { type: "submit", class: "button button-primary button-block", i18n: "recover.submit" }),
      fEl("a", {
        class: "button button-secondary button-block",
        href: "/auth/login/",
        onclick: function fBackL2(pEv) { pEv.preventDefault(); fNavigate("/auth/login/"); },
        i18n: "login.back_to_login",
      }),
      fBuildAuthPrefsBar(),
    ]));
  }

  // --------------------------------------------------------
  // ROUTER
  // --------------------------------------------------------

  function fShowDashboardTab(pTabName) {
    if (dState.fCleanupView) {
      try {
        dState.fCleanupView();
      } catch (vErr) {
        // Ignore cleanup failure
      }
      dState.fCleanupView = null;
    }

    const dTab = ldTabs.find(function fFindTab(pItem) { return pItem.name === pTabName; });
    for (const vLink of document.querySelectorAll(".nav-item")) {
      const vActive = vLink.getAttribute("data-view") === pTabName;
      vLink.classList.toggle("active", vActive);
      if (vActive) {
        vLink.setAttribute("aria-current", "page");
      } else {
        vLink.removeAttribute("aria-current");
      }
    }

    const vTitleEl = L.fById("page-title");
    vTitleEl.setAttribute("data-i18n", dTab.key);
    vTitleEl.textContent = fT(dTab.key);
    document.title = fT(dTab.key) + " · PYMEHackers OSPal Vault";

    const vViewContainer = L.fClear(L.fById("view"));
    const fRenderFn = window.OSPalVaultViews[pTabName];
    if (typeof fRenderFn === "function") {
      dState.fCleanupView = fRenderFn(vViewContainer, {
        dSession: dState.dSession,
        fIsAdmin: fIsAdmin,
        fBase: fBase,
        fNavigate: fNavigate,
      }) || null;
    }
    L.fApplyTranslations(vViewContainer);
    window.scrollTo(0, 0);
  }

  function fRoute() {
    const vPath = window.location.pathname;
    if (vPath.startsWith("/auth/")) {
      L.fById("app-root").hidden = true;
      L.fById("auth-root").hidden = false;
      if (vPath === "/auth/register/") {
        fRenderRegisterPage();
      } else if (vPath === "/auth/recover/") {
        fRenderRecoverPage();
      } else if (dState.dSession && dState.dSession.authenticated) {
        const vNext = fSafeNext(new URLSearchParams(window.location.search).get("next"));
        window.location.replace(vNext || fHome());
      } else {
        fRenderLoginPage();
      }
      return;
    }

    if (!dState.dSession || !dState.dSession.authenticated) {
      window.location.replace("/auth/login/?next=" + encodeURIComponent(vPath + window.location.search));
      return;
    }

    L.fById("auth-root").hidden = true;
    L.fById("app-root").hidden = false;
    fInitShellOnce();
    fBuildSidebarNav();

    const aMatch = vPath.match(cDashboardRegex);
    const dTab = aMatch ? ldTabs.find(function fMatchTab(pT) { return pT.name === aMatch[2]; }) : null;
    if (!dTab || (dTab.adminOnly && !fIsAdmin())) {
      fNavigate(fHome(), true);
      return;
    }
    if (aMatch[1] !== fBoard()) {
      fNavigate(fBase() + dTab.name + "/" + window.location.search, true);
      return;
    }
    fShowDashboardTab(dTab.name);
  }

  async function fBoot() {
    L.fInitTheme();
    try {
      dState.dSession = await L.fApi("GET", "/api/auth/session");
    } catch (vErr) {
      dState.dSession = { authenticated: false };
    }
    L.fSetCsrf((dState.dSession && dState.dSession.csrf) || "");

    const vCandidateLang = (dState.dSession && dState.dSession.authenticated && dState.dSession.user && dState.dSession.user.language)
      || L.fStoredLanguage()
      || navigator.language
      || L.cDefaultLanguage;

    const vMatchedLang = L.aLanguages.find(function fExact(pC) { return pC.toLowerCase() === String(vCandidateLang).toLowerCase(); })
      || L.aLanguages.find(function fPrefix(pC) { return pC.slice(0, 2) === String(vCandidateLang).slice(0, 2).toLowerCase(); })
      || L.cDefaultLanguage;

    await L.fLoadLanguage(vMatchedLang);

    L.fOnLanguageChange(function fHandleLangSwitch() {
      L.fApplyTranslations(document);
      if (dState.dSession && dState.dSession.authenticated && !window.location.pathname.startsWith("/auth/")) {
        fRoute();
      }
    });

    window.addEventListener("popstate", fRoute);
    fRoute();

    window.setInterval(function fPollSession() {
      if (!dState.dSession || !dState.dSession.authenticated) {
        return;
      }
      fetch("/api/auth/session", { credentials: "same-origin", cache: "no-store", headers: { "X-Background": "1" } })
        .then(function fCheckResp(pResp) {
          if (pResp.status === 401) {
            window.location.replace("/auth/login/?next=" + encodeURIComponent(window.location.pathname + window.location.search));
          }
        })
        .catch(function fIgnore() {});
    }, 30000);
  }

  fBoot();
})();
