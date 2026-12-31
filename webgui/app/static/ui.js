/* Scutarius reusable UI components (vanilla JS, progressive enhancement). */
(function () {
  "use strict";

  var PAGE_LANG = (document.documentElement.getAttribute("lang") || "de").toLowerCase();
  function tr(de, en) {
    return PAGE_LANG.indexOf("en") === 0 ? en : de;
  }

  var SVG = {
    x: '<path d="m6 6 12 12M18 6 6 18"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 8h.01"/>',
    check: '<circle cx="12" cy="12" r="9"/><path d="m8 12 2.5 2.5L16 9"/>',
    alert: '<circle cx="12" cy="12" r="9"/><path d="M12 8v5"/><path d="M12 16h.01"/>',
    warning: '<path d="M10.3 3.7 2.6 17a2 2 0 0 0 1.7 3h15.4a2 2 0 0 0 1.7-3L13.7 3.7a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
    help: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 1 1 4.3 1.8c-.9.7-1.8 1.2-1.8 2.7"/><path d="M12 17h.01"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    minus: '<circle cx="12" cy="12" r="9"/><path d="M8 12h8"/>',
    grip: '<circle cx="9" cy="6" r="1"/><circle cx="15" cy="6" r="1"/><circle cx="9" cy="12" r="1"/><circle cx="15" cy="12" r="1"/><circle cx="9" cy="18" r="1"/><circle cx="15" cy="18" r="1"/>',
    edit: '<path d="M4 20h4l10-10-4-4L4 16v4Z"/><path d="m13 7 4 4"/>',
    'arrow-up': '<path d="M12 19V5"/><path d="m6 11 6-6 6 6"/>',
    'arrow-down': '<path d="M12 5v14"/><path d="m6 13 6 6 6-6"/>',
    trash: '<path d="M4 7h16"/><path d="M9 7V4h6v3"/><path d="m6 7 1 13h10l1-13"/><path d="M10 11v5M14 11v5"/>'
  };

  function svgIcon(name, size) {
    size = size || 16;
    return '<svg class="ds-icon" width="' + size + '" height="' + size +
      '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">' +
      (SVG[name] || SVG.info) + "</svg>";
  }

  function setStatus(el, kind, label) {
    if (!el) return;
    var tone = kind || "neutral";
    var iconName = tone === "ok" || tone === "up" ? "check"
      : (tone === "unknown" ? "help" : (tone === "pending" ? "clock" : (tone === "disabled" ? "minus" : (tone === "warn" || tone === "degraded" ? "warning" : "alert"))));
    el.className = "ds-status ds-status--" + tone;
    el.innerHTML = svgIcon(iconName, 13) + '<span data-status-label></span>';
    var labelEl = el.querySelector("[data-status-label]");
    if (labelEl) labelEl.textContent = label || "";
  }

  function toast(message, kind) {
    if (!message) return;
    var region = document.querySelector("[data-toast-region]");
    if (!region) {
      region = document.createElement("div");
      region.className = "ds-toast-region";
      region.setAttribute("data-toast-region", "");
      region.setAttribute("role", "status");
      region.setAttribute("aria-live", "polite");
      document.body.appendChild(region);
    }
    var tone = kind === "error" ? "err" : (kind || "info");
    var iconName = tone === "ok" ? "check" : (tone === "err" || tone === "danger" ? "alert" : (tone === "warn" ? "warning" : "info"));
    var el = document.createElement("div");
    el.className = "ds-toast ds-toast--" + tone;
    el.setAttribute("role", tone === "err" || tone === "danger" ? "alert" : "status");
    el.innerHTML = svgIcon(iconName, 16) + '<div class="ds-toast-body"></div>' +
      '<button type="button" class="ds-toast-close" aria-label="' + tr("Hinweis schließen", "Dismiss notification") + '">' + svgIcon("x", 15) + "</button>";
    el.querySelector(".ds-toast-body").textContent = String(message);
    var closeBtn = el.querySelector(".ds-toast-close");
    closeBtn.addEventListener("click", function () { el.remove(); });
    region.appendChild(el);
    window.setTimeout(function () { if (el.parentNode) el.remove(); }, 6000);
    return el;
  }

  function cleanUrlFor(dialog) {
    var clean = dialog && dialog.getAttribute("data-clean-url");
    if (!clean) return;
    try {
      var target = new URL(clean, window.location.href);
      var current = new URL(window.location.href);
      if (target.pathname === current.pathname) {
        window.history.replaceState(null, "", target.pathname + target.search + target.hash);
      }
    } catch (err) { /* ignore */ }
  }

  function openDialog(dialog, trigger) {
    if (!dialog) return;
    dialog._dsTrigger = trigger || document.activeElement;
    if (typeof dialog.showModal === "function") {
      if (dialog.open) dialog.close();
      try { dialog.showModal(); }
      catch (err) { dialog.setAttribute("open", ""); }
    } else {
      dialog.setAttribute("open", "");
    }
  }

  function closeDialog(dialog) {
    if (!dialog) return;
    dialog._dsDirty = false;
    var discard = dialog.querySelector(".ds-dialog-discard");
    if (discard) discard.remove();
    cleanUrlFor(dialog);
    if (typeof dialog.close === "function" && dialog.open) dialog.close();
    else dialog.removeAttribute("open");
    if (dialog._dsTrigger && typeof dialog._dsTrigger.focus === "function") {
      try { dialog._dsTrigger.focus(); } catch (err) { /* ignore */ }
    }
  }

  function showDiscardPrompt(dialog) {
    if (!dialog) return;
    var existing = dialog.querySelector(".ds-dialog-discard");
    if (existing) {
      var keep = existing.querySelector("[data-discard-cancel]");
      if (keep) keep.focus();
      return;
    }
    var bar = document.createElement("div");
    bar.className = "ds-dialog-discard ds-feedback ds-feedback--warn";
    bar.setAttribute("role", "alert");
    bar.innerHTML = '<div class="ds-feedback-body">' + tr("Ungespeicherte Änderungen. Dialog wirklich schließen?", "Unsaved changes. Close the dialog anyway?") + '</div>' +
      '<div class="ds-inline"><button type="button" class="ds-btn ds-btn--sm" data-discard-cancel>' + tr("Weiter bearbeiten", "Keep editing") + '</button>' +
      '<button type="button" class="ds-btn ds-btn--sm ds-btn--danger" data-discard-accept>' + tr("Verwerfen", "Discard") + '</button></div>';
    var head = dialog.querySelector(".ds-dialog-head, .ds-drawer-head");
    if (head && head.parentNode) head.parentNode.insertBefore(bar, head.nextSibling);
    else dialog.insertBefore(bar, dialog.firstChild);
    bar.querySelector("[data-discard-cancel]").addEventListener("click", function () {
      bar.remove();
      var first = dialog.querySelector("input:not([type=hidden]):not([disabled]), select:not([disabled]), textarea:not([disabled])");
      if (first) first.focus();
    });
    bar.querySelector("[data-discard-accept]").addEventListener("click", function () {
      dialog._dsDirty = false;
      closeDialog(dialog);
    });
    bar.querySelector("[data-discard-cancel]").focus();
  }

  function requestCloseDialog(dialog) {
    if (!dialog) return;
    if (dialog._dsDirty) { showDiscardPrompt(dialog); return; }
    closeDialog(dialog);
  }

  function initDialogs() {
    // Upgrade server-rendered fallback dialogs to native modal dialogs.
    document.querySelectorAll("dialog.ds-dialog[open], dialog.ds-drawer[open]").forEach(function (dialog) {
      dialog._dsFallbackOpen = true;
      if (typeof dialog.showModal === "function") {
        try {
          dialog.close();
          dialog.showModal();
        } catch (err) { /* keep open fallback */ }
      }
    });

    document.addEventListener("click", function (event) {
      var target = event.target;
      if (!target || !target.closest) return;
      var opener = target.closest("[data-dialog-open], [data-drawer-open]");
      if (opener) {
        var id = opener.getAttribute("data-dialog-open") || opener.getAttribute("data-drawer-open");
        var dialog = id ? document.getElementById(id) : null;
        if (dialog && (dialog.tagName || "").toLowerCase() === "dialog") {
          event.preventDefault();
          openDialog(dialog, opener);
          return;
        }
      }
      var closer = target.closest("[data-dialog-close]");
      if (closer) {
        var owner = closer.closest("dialog");
        if (owner && owner.open) {
          event.preventDefault();
          requestCloseDialog(owner);
        }
      }
    });

    document.querySelectorAll("dialog.ds-dialog, dialog.ds-drawer").forEach(function (dialog) {
      dialog.addEventListener("input", function (event) {
        if (event.target && event.target.closest && event.target.closest("form")) dialog._dsDirty = true;
      });
      dialog.addEventListener("change", function (event) {
        if (event.target && event.target.closest && event.target.closest("form")) dialog._dsDirty = true;
      });
      dialog.addEventListener("click", function (event) {
        if (event.target === dialog) requestCloseDialog(dialog);
      });
      dialog.addEventListener("cancel", function (event) {
        if (dialog._dsDirty) {
          event.preventDefault();
          showDiscardPrompt(dialog);
        } else {
          cleanUrlFor(dialog);
        }
      });
    });
  }

  var pendingConfirm = null;

  function initConfirm() {
    var dialog = document.getElementById("ds-confirm-dialog");
    if (!dialog) return;
    var titleEl = dialog.querySelector("[data-confirm-title]");
    var messageEl = dialog.querySelector("[data-confirm-message]");
    var acceptBtn = dialog.querySelector("[data-confirm-accept]");
    var iconWrap = dialog.querySelector("[data-confirm-icon]");

    function closeConfirm() {
      pendingConfirm = null;
      if (dialog.open) dialog.close();
    }

    function acceptConfirm() {
      if (!pendingConfirm) return;
      var pending = pendingConfirm;
      pendingConfirm = null;
      if (dialog.open) dialog.close();
      pending.form.__dsConfirmed = true;
      try {
        if (typeof pending.form.requestSubmit === "function") pending.form.requestSubmit(pending.submitter || undefined);
        else pending.form.submit();
      } catch (err) {
        pending.form.submit();
      }
    }

    document.addEventListener("submit", function (event) {
      var form = event.target;
      if (!form || form.tagName !== "FORM") return;
      if (form.__dsConfirmed) {
        delete form.__dsConfirmed;
        return;
      }
      var message = form.getAttribute("data-confirm");
      if (!message) return;
      event.preventDefault();
      pendingConfirm = { form: form, submitter: event.submitter || null, message: message };
      var tone = form.getAttribute("data-confirm-tone") || "danger";
      if (titleEl) titleEl.textContent = form.getAttribute("data-confirm-title") || tr("Aktion bestätigen", "Confirm action");
      if (messageEl) messageEl.textContent = message;
      if (acceptBtn) {
        acceptBtn.textContent = form.getAttribute("data-confirm-action") || tr("Bestätigen", "Confirm");
        acceptBtn.className = "ds-btn " + (tone === "primary" ? "ds-btn--primary" : "ds-btn--danger");
      }
      if (iconWrap) {
        iconWrap.classList.toggle("is-primary", tone === "primary");
        iconWrap.innerHTML = svgIcon(tone === "primary" ? "info" : "warning", 20);
      }
      openDialog(dialog, event.submitter);
    }, true);

    dialog.querySelectorAll("[data-confirm-cancel]").forEach(function (btn) {
      btn.addEventListener("click", closeConfirm);
    });
    if (acceptBtn) acceptBtn.addEventListener("click", acceptConfirm);
    dialog.addEventListener("cancel", function () { pendingConfirm = null; });
    dialog.addEventListener("click", function (event) {
      if (event.target === dialog) closeConfirm();
    });
  }

  // Reusable tab controller. Supports both legacy button panels and link tabs.
  function initTabs(root, tabAttr, panelAttr, activatePanel) {
    if (!root) return;
    var buttons = Array.prototype.slice.call(root.querySelectorAll("[" + tabAttr + "]"));
    if (!buttons.length) return;
    function activate(name, updateUrl, href) {
      buttons.forEach(function (button) {
        var active = button.getAttribute(tabAttr) === name;
        button.classList.toggle("active", active);
        button.setAttribute("aria-selected", active ? "true" : "false");
      });
      if (activatePanel) activatePanel(name);
      if (!root.closest("dialog")) {
        document.querySelectorAll("[data-tab-action]").forEach(function (el) {
          el.hidden = el.getAttribute("data-tab-action") !== name;
        });
      }
      if (updateUrl && href) {
        try { window.history.replaceState(null, "", href); } catch (err) { /* ignore */ }
      }
    }
    buttons.forEach(function (button) {
      button.addEventListener("click", function (event) {
        var name = button.getAttribute(tabAttr);
        if (button.tagName === "A") {
          event.preventDefault();
          activate(name, true, button.getAttribute("href"));
        } else {
          activate(name, false, "");
        }
      });
    });
    var initial = root.getAttribute("data-initial-tab");
    if (initial) activate(initial, false, "");
  }

  function initLegacyTabs(spec) {
    spec = spec || [];
    spec.forEach(function (item) {
      var roots = Array.prototype.slice.call(document.querySelectorAll(item.root));
      roots.forEach(function (root) {
        var scope = item.scope && root.closest(item.scope);
        var panels = Array.prototype.slice.call(
          (scope || document).querySelectorAll(item.panel)
        );
        initTabs(root, item.tab, item.panel, function (name) {
          panels.forEach(function (panel) {
            panel.hidden = panel.getAttribute(item.panelAttr) !== name;
          });
        });
      });
    });
  }

  function initDataTables() {
    document.querySelectorAll("table[data-ds-table]").forEach(function (table) {
      var id = table.getAttribute("data-ds-table");
      var tbody = table.querySelector("tbody");
      if (!tbody) return;
      var rows = Array.prototype.slice.call(tbody.querySelectorAll("tr[data-ds-row]"));
      if (!rows.length) return;
      var originalOrder = rows.slice();
      var searchInput = document.querySelector('[data-ds-table-search="' + id + '"]');
      var filterInputs = Array.prototype.slice.call(document.querySelectorAll('[data-ds-table-filter="' + id + '"]'));
      var countEls = Array.prototype.slice.call(document.querySelectorAll('[data-ds-table-count="' + id + '"]'));
      var noMatch = tbody.querySelector("tr[data-ds-table-nomatch]");
      var sortButtons = Array.prototype.slice.call(table.querySelectorAll("[data-ds-sort]"));
      var sortState = { key: "", dir: "" };

      function rowFilterValue(row, field) {
        var value = row.getAttribute("data-filter-" + field);
        return value === null ? (row.textContent || "") : value;
      }

      function applyFilters() {
        var needle = searchInput ? (searchInput.value || "").trim().toLowerCase() : "";
        var visible = 0;
        rows.forEach(function (row) {
          var show = true;
          if (needle && (row.textContent || "").toLowerCase().indexOf(needle) < 0) show = false;
          if (show) {
            for (var i = 0; i < filterInputs.length; i += 1) {
              var input = filterInputs[i];
              var wanted = (input.value || "").trim().toLowerCase();
              if (!wanted) continue;
              var field = input.getAttribute("data-ds-filter-field") || input.getAttribute("name") || "";
              var actual = rowFilterValue(row, field).toLowerCase();
              var accepted = wanted.split(",").map(function (item) { return item.trim(); });
              if (accepted.indexOf(actual) < 0 && actual.indexOf(wanted) < 0) { show = false; break; }
            }
          }
          row.classList.toggle("is-hidden", !show);
          if (show) visible += 1;
        });
        if (noMatch) noMatch.hidden = !(visible === 0);
        countEls.forEach(function (el) {
          el.textContent = visible === rows.length
            ? tr(rows.length + " Einträge", rows.length + " entries")
            : tr(visible + " von " + rows.length + " Einträgen", visible + " of " + rows.length + " entries");
        });
      }

      function restoreOriginalOrder() {
        originalOrder.forEach(function (row) { tbody.appendChild(row); });
        if (noMatch) tbody.appendChild(noMatch);
      }

      function sortValue(row, key) {
        var explicit = row.getAttribute("data-sort-" + key);
        if (explicit !== null) return explicit.toLowerCase();
        var cell = row.querySelector('[data-col="' + key + '"]');
        return (cell ? cell.textContent : row.textContent || "").trim().toLowerCase();
      }

      function applySort() {
        sortButtons.forEach(function (btn) {
          var key = btn.getAttribute("data-ds-sort");
          var state = key === sortState.key ? sortState.dir : "";
          btn.setAttribute("data-ds-sort-state", state);
          var th = btn.closest("th");
          if (th) th.setAttribute("aria-sort", state === "asc" ? "ascending" : (state === "desc" ? "descending" : "none"));
        });
        if (!sortState.key) {
          restoreOriginalOrder();
          applyFilters();
          return;
        }
        var sorted = originalOrder.slice().sort(function (a, b) {
          var av = sortValue(a, sortState.key);
          var bv = sortValue(b, sortState.key);
          var cmp = av.localeCompare(bv, undefined, { numeric: true, sensitivity: "base" });
          return sortState.dir === "desc" ? -cmp : cmp;
        });
        sorted.forEach(function (row) { tbody.appendChild(row); });
        if (noMatch) tbody.appendChild(noMatch);
        table.setAttribute("data-ds-sorted", sortState.key + ":" + sortState.dir);
        applyFilters();
      }

      sortButtons.forEach(function (btn) {
        btn.addEventListener("click", function () {
          var key = btn.getAttribute("data-ds-sort");
          if (sortState.key !== key) { sortState.key = key; sortState.dir = "asc"; }
          else if (sortState.dir === "asc") sortState.dir = "desc";
          else { sortState.key = ""; sortState.dir = ""; }
          applySort();
        });
      });

      if (searchInput) {
        searchInput.addEventListener("input", applyFilters);
        searchInput.addEventListener("search", applyFilters);
      }
      filterInputs.forEach(function (input) {
        input.addEventListener("change", applyFilters);
        input.addEventListener("input", applyFilters);
      });

      table._dsResetSort = function () {
        if (!sortState.key) return;
        sortState.key = "";
        sortState.dir = "";
        applySort();
      };
      applyFilters();
    });
  }

  function initPending() {
    document.querySelectorAll("[data-pending-banner]").forEach(function (banner) {
      var until = parseInt(banner.getAttribute("data-countdown-until") || "0", 10);
      var target = banner.querySelector("[data-countdown-target]");
      if (!target || !until) return;
      var confirmBtn = banner.querySelector('form[action="/interfaces/confirm"] button[type="submit"]');
      function tick() {
        var remaining = Math.max(0, until - Math.floor(Date.now() / 1000));
        var h = Math.floor(remaining / 3600);
        var m = Math.floor((remaining % 3600) / 60);
        var s = remaining % 60;
        var text = (h > 0 ? h + ":" : "") +
          String(m).padStart(2, "0") + ":" + String(s).padStart(2, "0");
        target.textContent = remaining > 0 ? text : tr("abgelaufen", "expired");
        target.classList.toggle("is-expired", remaining === 0);
        if (remaining === 0 && confirmBtn) confirmBtn.disabled = true;
      }
      tick();
      window.setInterval(tick, 1000);
    });
  }

  function initFeedback() {
    document.querySelectorAll("[data-dismiss-feedback]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var box = btn.closest(".ds-feedback, .ds-banner");
        if (box) box.remove();
      });
    });
  }

  function fieldErrorElement(field) {
    var container = field.closest(".ds-field") || field.parentNode;
    if (!container) return null;
    var existing = container.querySelector(".ds-field-error");
    if (existing) return existing;
    var el = document.createElement("span");
    el.className = "ds-field-error";
    el.setAttribute("aria-live", "polite");
    container.appendChild(el);
    return el;
  }

  function initValidation() {
    document.addEventListener("invalid", function (event) {
      var field = event.target;
      if (!field || !field.closest) return;
      var form = field.form;
      if (!form) return;
      var message = field.validationMessage || tr("Ungültiger Wert", "Invalid value");
      field.setAttribute("aria-invalid", "true");
      var err = fieldErrorElement(field);
      if (err) err.textContent = message;
      var summary = form.querySelector(".ds-form-error-summary");
      if (!summary) {
        summary = document.createElement("div");
        summary.className = "ds-feedback ds-feedback--err ds-form-error-summary ds-field--wide";
        summary.setAttribute("role", "alert");
        var body = document.createElement("div");
        body.className = "ds-feedback-body";
        summary.appendChild(body);
        form.insertBefore(summary, form.firstChild);
      }
      var body = summary.querySelector(".ds-feedback-body");
      var items = form.querySelectorAll(":invalid");
      body.textContent = tr("Bitte Eingaben prüfen: ", "Please check your input: ") + items.length + " " + tr("Feld(er) ungültig.", "invalid field(s).");
    }, true);
    document.addEventListener("input", function (event) {
      var field = event.target;
      if (!field || !field.closest) return;
      field.removeAttribute("aria-invalid");
      var container = field.closest(".ds-field") || field.parentNode;
      var err = container && container.querySelector ? container.querySelector(".ds-field-error") : null;
      if (err) err.textContent = "";
      var form = field.form;
      var summary = form && form.querySelector(".ds-form-error-summary");
      if (summary) summary.remove();
    });
  }

  function initDrafts() {
    var KEY = "scutarius-form-draft";
    function safeFields(form) {
      var fields = [];
      Array.prototype.slice.call(form.elements || []).forEach(function (el) {
        if (!el.name || el.disabled) return;
        var type = (el.type || "").toLowerCase();
        if (type === "password" || /password|secret|token/i.test(el.name)) return;
        if (type === "checkbox") {
          fields.push([el.name, el.checked ? "1" : "0"]);
        } else if (type === "radio") {
          if (el.checked) fields.push([el.name, el.value]);
        } else if (type !== "file" && type !== "submit" && type !== "button") {
          fields.push([el.name, el.value]);
        }
      });
      return fields;
    }
    document.addEventListener("submit", function (event) {
      var form = event.target;
      if (!form || form.tagName !== "FORM") return;
      if (event.defaultPrevented) return;
      try {
        var action = form.getAttribute("action") || window.location.pathname;
        window.sessionStorage.setItem(KEY, JSON.stringify({ action: action, fields: safeFields(form) }));
      } catch (err) { /* ignore */ }
    });
    var hasError = document.querySelector(".ds-feedback--err, .flash.err");
    if (!hasError) {
      try { window.sessionStorage.removeItem(KEY); } catch (err) { /* ignore */ }
      return;
    }
    try {
      var raw = window.sessionStorage.getItem(KEY);
      if (!raw) return;
      var draft = JSON.parse(raw);
      window.sessionStorage.removeItem(KEY);
      if (!draft || !draft.action) return;
      var forms = Array.prototype.slice.call(document.querySelectorAll("form"));
      var target = forms.find(function (form) { return (form.getAttribute("action") || window.location.pathname) === draft.action; });
      if (!target) return;
      (draft.fields || []).forEach(function (pair) {
        if (!Array.isArray(pair) || pair.length < 2) return;
        var els = target.querySelectorAll('[name="' + String(pair[0]).replace(/"/g, '\\"') + '"]');
        Array.prototype.forEach.call(els, function (el) {
          var type = (el.type || "").toLowerCase();
          if (type === "checkbox") el.checked = pair[1] === "1" || pair[1] === "true";
          else if (type === "radio") el.checked = el.value === pair[1];
          else if (type !== "password" && type !== "file" && type !== "hidden") el.value = pair[1];
        });
      });
      var dialog = target.closest("dialog.ds-dialog, dialog.ds-drawer");
      if (dialog) {
        dialog._dsDirty = true;
        if (!dialog.open) {
          openDialog(dialog);
        } else if (typeof dialog.showModal === "function" && dialog.matches && !dialog.matches(":modal")) {
          try { dialog.close(); dialog.showModal(); } catch (err) { /* keep open fallback */ }
        }
      }
      var msgEl = document.querySelector(".ds-feedback--err .ds-feedback-body, .flash.err");
      var summary = document.createElement("div");
      summary.className = "ds-feedback ds-feedback--err ds-form-error-summary ds-field--wide";
      summary.setAttribute("role", "alert");
      var body = document.createElement("div");
      body.className = "ds-feedback-body";
      body.textContent = msgEl ? msgEl.textContent : tr("Speichern fehlgeschlagen. Eingaben wurden erhalten.", "Save failed. Your input was preserved.");
      summary.appendChild(body);
      if (!target.querySelector(".ds-form-error-summary")) target.insertBefore(summary, target.firstChild);
    } catch (err) { /* ignore */ }
  }

  function initSubmitGuard() {
    document.addEventListener("submit", function (event) {
      var form = event.target;
      if (!form || form.tagName !== "FORM") return;
      if (event.defaultPrevented) return;
      if (form.__dsSubmitting) {
        event.preventDefault();
        return;
      }
      form.__dsSubmitting = true;
      var buttons = Array.prototype.slice.call(form.querySelectorAll('button[type="submit"], button:not([type])'));
      window.setTimeout(function () {
        buttons.forEach(function (btn) {
          if (btn.disabled) return;
          btn.disabled = true;
          btn.setAttribute("data-ds-guard-disabled", "1");
        });
      }, 0);
    });
    window.addEventListener("pageshow", function () {
      document.querySelectorAll("form").forEach(function (form) {
        form.__dsSubmitting = false;
        form.querySelectorAll('button[data-ds-guard-disabled="1"]').forEach(function (btn) {
          btn.disabled = false;
          btn.removeAttribute("data-ds-guard-disabled");
        });
      });
    });
  }

  function initPageDirtyGuard() {
    var dirty = false;
    function mark(event) {
      var target = event.target;
      if (!target || !target.closest) return;
      var form = target.closest('form[method="post" i]');
      if (form && !target.closest("dialog")) dirty = true;
    }
    document.addEventListener("input", mark, true);
    document.addEventListener("change", mark, true);
    document.addEventListener("submit", function (event) {
      var form = event.target;
      if (!form || form.tagName !== "FORM" || event.defaultPrevented) return;
      if ((form.getAttribute("method") || "get").toLowerCase() === "post") {
        dirty = false;
      }
    });
    window.addEventListener("beforeunload", function (event) {
      if (!dirty) return undefined;
      event.preventDefault();
      event.returnValue = "";
      return "";
    });
  }

  function initMobileNav() {
    var toggle = document.querySelector("[data-nav-toggle]");
    var sidebar = document.getElementById("app-sidebar");
    if (!toggle || !sidebar) return;
    var scrim = document.querySelector(".nav-scrim");
    function label(open) {
      toggle.setAttribute(
        "aria-label",
        open ? tr("Menü schließen", "Close menu") : tr("Menü öffnen", "Open menu")
      );
    }
    function setOpen(open) {
      document.body.classList.toggle("nav-open", open);
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      if (scrim) scrim.hidden = !open;
      label(open);
    }
    toggle.addEventListener("click", function () {
      setOpen(!document.body.classList.contains("nav-open"));
    });
    document.querySelectorAll("[data-nav-close]").forEach(function (node) {
      node.addEventListener("click", function () { setOpen(false); });
    });
    sidebar.querySelectorAll("a").forEach(function (link) {
      link.addEventListener("click", function () { setOpen(false); });
    });
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && document.body.classList.contains("nav-open")) {
        setOpen(false);
      }
    });
    window.addEventListener("resize", function () {
      if (window.innerWidth > 900) setOpen(false);
    });
    label(false);
  }

  function init() {
    initMobileNav();
    initFeedback();
    initConfirm();
    initDialogs();
    initDataTables();
    initPending();
    initValidation();
    initDrafts();
    initSubmitGuard();
    initPageDirtyGuard();
  }

  window.ScutariusUI = {
    tr: tr,
    icon: svgIcon,
    setStatus: setStatus,
    toast: toast,
    openDialog: openDialog,
    closeDialog: closeDialog,
    initTabs: initTabs,
    initLegacyTabs: initLegacyTabs,
    initDataTables: initDataTables
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
