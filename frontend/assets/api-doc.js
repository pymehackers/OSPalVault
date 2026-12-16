"use strict";

(async function fInitApiDoc() {
  try {
    const vSavedTheme = window.localStorage.getItem("ospalvault.theme");
    if (vSavedTheme === "light" || vSavedTheme === "dark") {
      document.documentElement.setAttribute("data-theme", vSavedTheme);
    }
  } catch (vErr) {
    // Default theme applies
  }

  const vRoot = document.getElementById("apidoc-root");
  const vTitle = document.getElementById("apidoc-title");
  const vDesc = document.getElementById("apidoc-desc");

  function fMake(pTag, pAttrs, pChildren) {
    const vEl = document.createElement(pTag);
    if (pAttrs) {
      for (const [vK, vV] of Object.entries(pAttrs)) {
        if (vK === "class") {
          vEl.className = vV;
        } else {
          vEl.setAttribute(vK, vV);
        }
      }
    }
    if (Array.isArray(pChildren)) {
      for (const vChild of pChildren) {
        if (vChild !== null && vChild !== undefined) {
          vEl.appendChild(typeof vChild === "string" ? document.createTextNode(vChild) : vChild);
        }
      }
    } else if (typeof pChildren === "string") {
      vEl.textContent = pChildren;
    }
    return vEl;
  }

  try {
    const [vRespSession, vRespSpec] = await Promise.all([
      fetch("/api/auth/session", { credentials: "same-origin" }),
      fetch("/api/doc/openapi.json", { credentials: "same-origin" }),
    ]);
    if (vRespSpec.status === 401) {
      window.location.assign("/auth/login/?next=%2Fapi%2Fdoc%2F");
      return;
    }
    const dSession = await vRespSession.json();
    const dSpec = await vRespSpec.json();
    const vCsrf = dSession.csrf || "";

    vTitle.textContent = (dSpec.info?.title || "API") + (dSpec.info?.version ? " v" + dSpec.info.version : "");
    vDesc.textContent = (dSpec.info && dSpec.info.description) || "";

    const dByTag = {};
    for (const dTag of (dSpec.tags || [])) {
      dByTag[dTag.name] = { description: dTag.description || "", ops: [] };
    }

    for (const [vPath, dMethods] of Object.entries(dSpec.paths || {})) {
      for (const [vMethod, dOp] of Object.entries(dMethods)) {
        const vTagName = (dOp.tags && dOp.tags[0]) || "General";
        if (!dByTag[vTagName]) {
          dByTag[vTagName] = { description: "", ops: [] };
        }
        dByTag[vTagName].ops.push({ vPath: vPath, vMethod: vMethod.toLowerCase(), dOp: dOp });
      }
    }

    for (const [vTagName, dGroup] of Object.entries(dByTag)) {
      if (!dGroup.ops.length) {
        continue;
      }
      const vSection = fMake("section", { class: "apidoc-tag-group" }, [
        fMake("div", null, [
          fMake("h2", null, vTagName),
          dGroup.description ? fMake("p", { class: "muted small" }, dGroup.description) : null,
        ]),
      ]);

      for (const dItem of dGroup.ops) {
        const vParamInput = fMake("input", {
          class: "input mono",
          type: "text",
          value: dItem.vPath,
          "aria-label": "Request URL",
        });
        let vBodyTextarea = null;
        if (dItem.dOp.requestBody) {
          const dSchema = (
            dItem.dOp.requestBody.content &&
            dItem.dOp.requestBody.content["application/json"] &&
            dItem.dOp.requestBody.content["application/json"].schema
          ) || {};
          const dExample = {};
          if (dSchema.properties) {
            for (const [vProp, dPropInfo] of Object.entries(dSchema.properties)) {
              dExample[vProp] = dPropInfo.example !== undefined ? dPropInfo.example : "";
            }
          }
          const dBodyExample = dItem.dOp.requestBody.content?.["application/json"]?.example || dExample;
          vBodyTextarea = fMake("textarea", {
            class: "textarea mono",
            rows: "5",
            "aria-label": "JSON request body",
          }, JSON.stringify(dBodyExample, null, 2));
        }

        const vBearerInput = (dItem.dOp.security && JSON.stringify(dItem.dOp.security).includes("IngestBearer"))
          ? fMake("input", { class: "input mono", type: "password", placeholder: "Bearer ov_...", "aria-label": "Bearer token" })
          : null;

        const vResultPre = fMake("pre", { class: "code-box", hidden: "hidden" }, "");
        const vBtnExec = fMake("button", { type: "button", class: "button button-primary button-sm" }, "Execute");
        vBtnExec.addEventListener("click", async function fRunOp() {
          vBtnExec.disabled = true;
          vResultPre.hidden = false;
          vResultPre.textContent = "Sending request…";
          try {
            const dHeaders = { "Accept": "application/json" };
            if (dItem.vMethod !== "get" && vCsrf) {
              dHeaders["X-CSRF-Token"] = vCsrf;
            }
            if (vBearerInput && vBearerInput.value.trim()) {
              const vRawAuth = vBearerInput.value.trim();
              dHeaders["Authorization"] = vRawAuth.toLowerCase().startsWith("bearer ") ? vRawAuth : ("Bearer " + vRawAuth);
            }
            const dInit = { method: dItem.vMethod.toUpperCase(), credentials: "same-origin", headers: dHeaders };
            if (vBodyTextarea) {
              dHeaders["Content-Type"] = "application/json";
              dInit.body = vBodyTextarea.value;
            }
            const vRes = await fetch(vParamInput.value.trim(), dInit);
            const vText = await vRes.text();
            let vPretty = vText;
            try {
              vPretty = JSON.stringify(JSON.parse(vText), null, 2);
            } catch (vJsonErr) {
              // Keep raw text
            }
            vResultPre.textContent = "HTTP " + vRes.status + "\n\n" + vPretty;
          } catch (vFetchErr) {
            vResultPre.textContent = "Error: " + String(vFetchErr);
          } finally {
            vBtnExec.disabled = false;
          }
        });

        const lParameters = (dItem.dOp.parameters || []).map(function fMapParam(pParam) {
          return fMake("li", { class: "small" }, [
            fMake("code", { class: "mono" }, pParam.name + " (" + pParam.in + ")"),
            pParam.description ? " — " + pParam.description : "",
          ]);
        });

        const vCard = fMake("details", { class: "op-card" }, [
          fMake("summary", { class: "op-summary" }, [
            fMake("span", { class: "op-method op-" + dItem.vMethod }, dItem.vMethod),
            fMake("span", { class: "op-path" }, dItem.vPath),
            fMake("span", { class: "op-desc" }, dItem.dOp.summary || ""),
          ]),
          fMake("div", { class: "op-body" }, [
            lParameters.length ? fMake("ul", null, lParameters) : null,
            fMake("label", { class: "field" }, [
              fMake("span", { class: "field-label" }, "Request URL"),
              vParamInput,
            ]),
            vBearerInput ? fMake("label", { class: "field" }, [
              fMake("span", { class: "field-label" }, "Ingestion Bearer Token"),
              vBearerInput,
            ]) : null,
            vBodyTextarea ? fMake("label", { class: "field" }, [
              fMake("span", { class: "field-label" }, "Request JSON Body"),
              vBodyTextarea,
            ]) : null,
            fMake("div", { class: "button-row" }, [vBtnExec]),
            vResultPre,
          ]),
        ]);
        vSection.appendChild(vCard);
      }
      vRoot.appendChild(vSection);
    }
  } catch (vError) {
    vDesc.textContent = "Failed to load OpenAPI specification: " + String(vError);
  }
})();
