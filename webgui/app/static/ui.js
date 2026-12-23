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
    minus: '<circle cx="12" cy="12" r="9"/><path d="M8 12h8"/>'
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
    cleanUrlFor(dialog);
    if (typeof dialog.close === "function" && dialog.open) dialog.close();
    else dialog.removeAttribute("open");
    if (dialog._dsTrigger && typeof dialog._dsTrigger.focus === "function") {
      try { dialog._dsTrigger.focus(); } catch (err) { /* ignore */ }
    }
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
          closeDialog(owner);
        }
      }
    });

    document.querySelectorAll("dialog.ds-dialog, dialog.ds-drawer").forEach(function (dialog) {
      dialog.addEventListener("click", function (event) {
        if (event.target === dialog) closeDialog(dialog);
      });
      dialog.addEventListener("cancel", function () {
        cleanUrlFor(dialog);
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
      var root = document.querySelector(item.root);
      if (!root) return;
      var panels = Array.prototype.slice.call(document.querySelectorAll(item.panel));
      initTabs(root, item.tab, item.panel, function (name) {
        panels.forEach(function (panel) {
          panel.hidden = panel.getAttribute(item.panelAttr) !== name;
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

  function init() {
    initFeedback();
    initConfirm();
    initDialogs();
    initDataTables();
    initPending();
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
