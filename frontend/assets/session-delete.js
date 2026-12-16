"use strict";

window.OSPalVaultDeletion = (function fCreateSessionDeletion() {
  const L = window.OSPalVault;
  const fEl = L.fEl;
  const fT = L.fT;

  function fCreateController(pdCtx, pRefresh) {
    if (!pdCtx.fIsAdmin()) return null;
    let vDisposed = false;
    let vDialog = null;

    function fSingle(pUID) {
      return fOpen({ scope: "selected", session_uids: [pUID] }, 1);
    }

    async function fOpen(pdTarget, pExpected, pFilterText = "") {
      if (vDisposed || vDialog?.open || !pdCtx.fIsAdmin() || !pExpected) return;
      const vTitle = fEl("h2", { id: "delete-title" }, fT(pExpected === 1 ? "deletion.single" : "deletion.multiple"));
      const vBody = fEl("div", { class: "delete-review" });
      const vProgress = fEl("p", { class: "muted", role: "status" }, fT("common.loading"));
      const vError = fEl("p", { class: "form-error", role: "alert", hidden: true });
      const vCancel = fEl("button", {
        type: "button", class: "button button-secondary", autofocus: true, onclick: () => vModal.close(),
      }, fT("common.cancel"));
      const vConfirm = fEl("button", { type: "button", class: "button button-danger", hidden: true, disabled: true });
      const vModal = fEl("dialog", { class: "modal-card delete-session-dialog", "aria-labelledby": "delete-title" }, [
        vTitle, vProgress, vBody, vError, fEl("div", { class: "modal-actions" }, [vCancel, vConfirm]),
      ]);
      let vPending = false;
      let vReload = false;
      vDialog = vModal;
      vModal.addEventListener("cancel", pEv => {
        if (vPending) pEv.preventDefault();
      });
      vModal.addEventListener("close", () => {
        vModal.remove();
        if (vDialog === vModal) vDialog = null;
        if (!vDisposed && vReload) pRefresh(false);
      }, { once: true });
      document.body.appendChild(vModal);
      vModal.showModal();
      function fShowFailure(pErr) {
        vProgress.hidden = true;
        vConfirm.hidden = true;
        vError.hidden = false;
        vError.textContent = pErr.vStatus === 413 ? fT("deletion.tooLarge") : L.fErrorText(pErr);
        vReload = pErr.vStatus === 409 || pErr.vStatus === 413 || pErr.vCode === "network_error";
        vCancel.disabled = false;
        vCancel.textContent = fT("deletion.close");
        vCancel.focus();
      }

      try {
        const dPreview = await L.fApi("POST", "/api/admin/sessions/deletion-preview", pdTarget);
        if (vDisposed || !vModal.open) return;
        if (dPreview.count !== pExpected || !dPreview.confirmation || dPreview.scope !== pdTarget.scope) {
          fShowFailure({ vCode: "selection_changed", vStatus: 409 });
          return;
        }
        vProgress.hidden = true;
        vBody.append(
          fEl("strong", null, fT("deletion.scope_" + pdTarget.scope)),
          fEl("p", null, fT("deletion.totals", dPreview)),
          fEl("p", { class: "form-error" }, fT("deletion.permanent")),
        );
        if (pFilterText) vBody.appendChild(fEl("p", { class: "small" }, pFilterText));
        if (dPreview.recent) {
          vBody.appendChild(fEl("p", { class: "audit-notice" }, fT("deletion.recent", dPreview)));
        }
        if (dPreview.count > dPreview.sample.length) {
          vBody.appendChild(fEl("p", { class: "small muted" }, fT("deletion.sample", { n: dPreview.sample.length })));
        }
        vBody.appendChild(fEl("ul", { class: "delete-sample" }, dPreview.sample.map(pRow =>
          fEl("li", null, [
            fEl("strong", null, pRow.title || pRow.session_uid),
            fEl("div", { class: "muted small" }, [pRow.os_user + "@" + pRow.hostname, pRow.last_activity_at].filter(Boolean).join(" · ")),
            pRow.title ? fEl("div", { class: "mono muted" }, pRow.session_uid) : null,
          ])
        )));
        const vMulti = dPreview.count > 1 || pdTarget.scope === "all";
        const vCountInput = fEl("input", {
          class: "input", type: "text", inputmode: "numeric", autocomplete: "off",
          oninput: () => { vConfirm.disabled = vPending || vCountInput.value.trim() !== String(dPreview.count); },
        });
        if (vMulti) {
          vBody.appendChild(fEl("label", { class: "field" }, [
            fEl("span", { class: "field-label" }, fT("deletion.typeCount", dPreview)), vCountInput,
          ]));
        }
        vConfirm.textContent = fT("deletion.confirm", dPreview);
        vConfirm.hidden = false;
        vConfirm.disabled = vMulti;
        vConfirm.addEventListener("click", async () => {
          if (vDisposed || vPending || !vModal.open || (vMulti && vCountInput.value.trim() !== String(dPreview.count))) return;
          vPending = true;
          vCancel.disabled = vConfirm.disabled = vCountInput.disabled = true;
          vConfirm.textContent = fT("deletion.deleting");
          try {
            const dResult = await L.fApi("DELETE", "/api/admin/sessions", {
              ...pdTarget, count: dPreview.count, confirmation: dPreview.confirmation,
            });
            if (vDisposed) return;
            vModal.close();
            L.fToast(fT("deletion.success", dResult), false);
            pRefresh(true);
          } catch (vErr) {
            if (!vDisposed) fShowFailure(vErr);
          } finally {
            vPending = false;
          }
        });
      } catch (vErr) {
        if (!vDisposed && vModal.open) fShowFailure(vErr);
      }
    }

    function fDispose() {
      vDisposed = true;
      if (vDialog?.open) vDialog.close();
    }

    return { fSingle, fOpen, fDispose, fIsOpen: () => Boolean(vDialog?.open) };
  }

  function fCreateSelection(pdCtx, pRefresh) {
    const sChosen = new Set();
    let vCriteria = "";
    const dController = fCreateController(pdCtx, () => {
      sChosen.clear();
      pRefresh();
    });
    if (!dController) return null;

    function fPage(pldRows, pTotal, pdFilters, pdFields) {
      const vQuery = JSON.stringify(pdFilters);
      if (vCriteria !== vQuery) sChosen.clear();
      vCriteria = vQuery;
      const vFiltered = Object.keys(pdFilters).length > 0;
      const dBoxes = new Map();
      const vPage = fEl("input", { type: "checkbox", onchange: () => {
        for (const dRow of pldRows) {
          if (vPage.checked) sChosen.add(dRow.session_uid);
          else sChosen.delete(dRow.session_uid);
        }
        fSync();
      } });
      const vClear = fEl("button", {
        type: "button", class: "button button-secondary button-sm", onclick: () => { sChosen.clear(); fSync(); },
      }, fT("deletion.clear"));
      const vDeleteChosen = fEl("button", {
        type: "button", class: "button button-danger button-sm", onclick: () => {
          dController.fOpen({ scope: "selected", session_uids: Array.from(sChosen) }, sChosen.size);
        },
      });
      const vGroup = fEl("button", {
        type: "button", class: "button button-danger button-sm", onclick: () => {
          const lLabels = [];
          for (const [vKey, vField] of Object.entries(pdFields)) {
            const vValue = vField.value.trim();
            if ((pdFilters[vKey] || "") !== vValue) {
              L.fToast(fT("deletion.applyFirst"), true);
              return;
            }
            if (vValue) {
              const vLabel = vField.closest("label").querySelector(".field-label").textContent;
              lLabels.push(vLabel + " · " + (vField.selectedOptions?.[0]?.textContent || vValue));
            }
          }
          const dTarget = vFiltered ? { scope: "filtered", filters: pdFilters } : { scope: "all" };
          dController.fOpen(dTarget, pTotal, lLabels.join(" / "));
        },
      }, fT(vFiltered ? "deletion.group" : "deletion.all", { count: pTotal }));
      const vBar = fEl("div", { class: "session-selection" }, [
        fEl("label", { class: "checkbox-line" }, [vPage, fEl("span", null, fT("deletion.page"))]),
        fEl("div", { class: "button-row" }, [vClear, vDeleteChosen, vGroup]),
      ]);

      function fSync() {
        let vChecked = 0;
        for (const dRow of pldRows) {
          const vChosen = sChosen.has(dRow.session_uid);
          if (vChosen) vChecked += 1;
          const vBox = dBoxes.get(dRow.session_uid);
          if (vBox) vBox.checked = vChosen;
        }
        vPage.checked = vChecked === pldRows.length;
        vPage.indeterminate = vChecked > 0 && !vPage.checked;
        vClear.hidden = !sChosen.size;
        vDeleteChosen.disabled = !sChosen.size;
        vDeleteChosen.textContent = fT("deletion.chosen", { count: sChosen.size });
        // Whole-vault removal is offered only after explicitly checking the entire page.
        vGroup.hidden = vFiltered ? sChosen.size > 0 : !vPage.checked || sChosen.size >= pTotal;
      }

      function fCheckbox(pdRow) {
        const vUID = pdRow.session_uid;
        const vBox = fEl("input", {
          type: "checkbox", checked: sChosen.has(vUID),
          "aria-label": fT("deletion.select", { name: pdRow.title || vUID }),
          onchange: () => {
            if (vBox.checked) sChosen.add(vUID);
            else sChosen.delete(vUID);
            fSync();
          },
        });
        dBoxes.set(vUID, vBox);
        return fEl("label", { class: "session-check" }, [vBox]);
      }

      function fDeleteButton(pdRow) {
        return fEl("button", {
          type: "button", class: "button button-sm session-remove",
          "aria-label": fT("deletion.remove", { name: pdRow.title || pdRow.session_uid }),
          onclick: () => dController.fSingle(pdRow.session_uid),
        }, fT("common.delete"));
      }
      fSync();
      return { vBar, fCheckbox, fDeleteButton };
    }
    return { fPage, fDispose: dController.fDispose, fClear: () => sChosen.clear() };
  }

  return { fCreateController, fCreateSelection };
})();
