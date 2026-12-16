"use strict";

(function fBootTheme() {
  try {
    const vSaved = window.localStorage.getItem("ospalvault.theme");
    if (vSaved === "light" || vSaved === "dark") {
      document.documentElement.setAttribute("data-theme", vSaved);
      return;
    }
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
      document.documentElement.setAttribute("data-theme", "light");
    }
  } catch (vError) {
    document.documentElement.setAttribute("data-theme", "dark");
  }
})();
