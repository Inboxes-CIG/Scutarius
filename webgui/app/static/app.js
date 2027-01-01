(function () {
  "use strict";

  var PAGE_LANG = (document.documentElement.getAttribute("lang") || "de").toLowerCase();
  function tr(de, en) {
    return PAGE_LANG.indexOf("en") === 0 ? en : de;
  }

  // Geo-IP country filter (matches German/English names and ISO code)
  document.querySelectorAll("[data-geoip-filter]").forEach(function (input) {
    var scope = input.closest("form") || document;
    var labels = scope.querySelectorAll("[data-geoip-country]");
    var empty = scope.querySelector("[data-geoip-empty]");
    var applyGeoFilter = function () {
      var needle = (input.value || "").trim().toLowerCase();
      var visible = 0;
      labels.forEach(function (label) {
        var haystack = (label.getAttribute("data-geoip-country") || "").toLowerCase();
        var match = needle === "" || haystack.indexOf(needle) >= 0;
        label.hidden = !match;
        label.style.display = match ? "" : "none";
        if (match) visible += 1;
      });
      if (empty) {
        empty.hidden = !(needle !== "" && visible === 0);
      }
    };
    input.addEventListener("input", applyGeoFilter);
    input.addEventListener("search", applyGeoFilter);
    input.addEventListener("keyup", applyGeoFilter);
    applyGeoFilter();
  });

  // Interface add panel (type chooser -> form)
  var addPanel = document.getElementById("add-iface-panel");
  if (addPanel) {
    var chooser = addPanel.querySelector("[data-add-chooser]");
    var addForms = addPanel.querySelectorAll("[data-add-form]");
    var showChooser = function () {
      if (chooser) chooser.hidden = false;
      addForms.forEach(function (form) { form.hidden = true; });
    };
    addPanel.addEventListener("toggle", function () {
      if (!addPanel.open) showChooser();
    });
    addPanel.addEventListener("close", showChooser);
    addPanel.querySelectorAll("[data-add-type]").forEach(function (button) {
      button.addEventListener("click", function () {
        var type = button.getAttribute("data-add-type");
        if (chooser) chooser.hidden = true;
        addForms.forEach(function (form) {
          form.hidden = form.getAttribute("data-add-form") !== type;
        });
      });
    });
    addPanel.querySelectorAll("[data-add-back]").forEach(function (button) {
      button.addEventListener("click", showChooser);
    });
  }

  // Ethernet autonegotiation: speed/duplex only apply when autoneg is off
  document.querySelectorAll("[data-autoneg]").forEach(function (checkbox) {
    var scope = checkbox.closest("form") || document;
    var speed = scope.querySelector("[data-autoneg-speed]");
    var duplex = scope.querySelector("[data-autoneg-duplex]");
    var sync = function () {
      if (speed) speed.disabled = checkbox.checked;
      if (duplex) duplex.disabled = checkbox.checked;
    };
    checkbox.addEventListener("change", sync);
    sync();
  });

  // Syslog target kind: standard syslog vs Scutarius Custos sender
  document.querySelectorAll("form[data-syslog-form]").forEach(function (form) {
    var kind = form.querySelector("[data-syslog-kind]");
    var proto = form.querySelector("[data-syslog-proto]");
    var syslogGroup = form.querySelector('[data-syslog-sources="syslog"]');
    var custosGroup = form.querySelector('[data-syslog-sources="custos"]');
    if (!kind) return;
    var sync = function (changed) {
      var isCustos = kind.value === "custos";
      if (proto) {
        if (isCustos) proto.value = "tcp";
        proto.disabled = isCustos;
      }
      if (syslogGroup) {
        syslogGroup.hidden = isCustos;
        syslogGroup.disabled = isCustos;
      }
      if (custosGroup) {
        custosGroup.hidden = !isCustos;
        custosGroup.disabled = !isCustos;
      }
      if (!changed) return;
      var group = isCustos ? custosGroup : syslogGroup;
      if (!group) return;
      var boxes = group.querySelectorAll('input[type="checkbox"]');
      var anyChecked = Array.prototype.some.call(boxes, function (box) { return box.checked; });
      if (!anyChecked) {
        var all = group.querySelector('input[value="all"]');
        if (all) all.checked = true;
      }
    };
    kind.addEventListener("change", function () { sync(true); });
    sync(false);
  });

  // Interface forms: show the DHCP default-route option only with a DHCP client.
  document.querySelectorAll('form[action="/interfaces/update"], form[action="/interfaces/add"]').forEach(function (form) {
    var dhcp4 = form.querySelector('input[name="dhcp4"]');
    var dhcp6 = form.querySelector('input[name="dhcp6"]');
    var route = form.querySelector("[data-dhcp-route]");
    if (!route || (!dhcp4 && !dhcp6)) return;
    var sync = function () {
      route.hidden = !((dhcp4 && dhcp4.checked) || (dhcp6 && dhcp6.checked));
    };
    if (dhcp4) dhcp4.addEventListener("change", sync);
    if (dhcp6) dhcp6.addEventListener("change", sync);
    sync();
  });

  // VRRP form: v2 only IPv4, v3 has no authentication
  document.querySelectorAll("[data-vrrp-form]").forEach(function (form) {
    var version = form.querySelector("[data-vrrp-version]");
    var family = form.querySelector("[data-vrrp-family]");
    var auth = form.querySelector("[data-vrrp-auth]");
    var pass = form.querySelector('input[name="auth_pass"]');
    if (!version) return;
    var sync = function () {
      var v3 = version.value === "3";
      if (family) {
        if (!v3) family.value = "ipv4";
        family.disabled = !v3;
      }
      if (auth) {
        if (v3) auth.value = "none";
        auth.disabled = v3;
      }
      if (pass) {
        pass.disabled = v3 || !auth || auth.value === "none";
      }
    };
    version.addEventListener("change", sync);
    if (auth) auth.addEventListener("change", sync);
    sync();
  });

  // Firewall filter rules: zone and explicit interface are mutually exclusive per side.
  document.querySelectorAll('form[action="/firewall/filter/add"], form[action="/firewall/filter/update"]').forEach(function (form) {
    [["source_zone", "iif"], ["dest_zone", "oif"]].forEach(function (pair) {
      var zone = form.querySelector('[name="' + pair[0] + '"]');
      var iface = form.querySelector('[name="' + pair[1] + '"]');
      if (!zone || !iface) return;
      var sync = function (changed) {
        if (changed === zone) {
          if (zone.value) iface.value = "";
          iface.disabled = !!zone.value;
        } else {
          if (iface.value) zone.value = "";
          zone.disabled = !!iface.value;
        }
      };
      zone.addEventListener("change", function () { sync(zone); });
      iface.addEventListener("change", function () { sync(iface); });
      if (zone.value) iface.disabled = true;
      else if (iface.value) zone.disabled = true;
    });
  });

  // Reusable tab controller for all legacy tab groups (and firewall link tabs).
  if (window.ScutariusUI) {
    ScutariusUI.initLegacyTabs([
      { root: "[data-fw-tabs]", tab: "data-fw-tab", panel: "[data-fw-panel]", panelAttr: "data-fw-panel" },
      { root: "[data-net-tabs]", tab: "data-net-tab", panel: "[data-net-panel]", panelAttr: "data-net-panel" },
      { root: "[data-oc-tabs]", tab: "data-oc-tab", panel: "[data-oc-panel]", panelAttr: "data-oc-panel" },
      { root: "[data-ovpn-tabs]", tab: "data-ovpn-tab", panel: "[data-ovpn-panel]", panelAttr: "data-ovpn-panel" },
      { root: "[data-ipsec-tabs]", tab: "data-ipsec-tab", panel: "[data-ipsec-panel]", panelAttr: "data-ipsec-panel" },
      { root: "[data-dns-tabs]", tab: "data-dns-tab", panel: "[data-dns-panel]", panelAttr: "data-dns-panel" },
      { root: "[data-dhcp-tabs]", tab: "data-dhcp-tab", panel: "[data-dhcp-panel]", panelAttr: "data-dhcp-panel" },
      { root: "[data-ids-tabs]", tab: "data-ids-tab", panel: "[data-ids-panel]", panelAttr: "data-ids-panel" },
      { root: "[data-sys-tabs]", tab: "data-sys-tab", panel: "[data-sys-panel]", panelAttr: "data-sys-panel" },
      { root: "[data-rule-tabs]", tab: "data-rule-tab", panel: "[data-rule-panel]", panelAttr: "data-rule-panel", scope: "form" }
    ]);
  }

  // Reorderable firewall/NAT/OpenConnect rule tables (drag handle + up/down buttons)
  function firewallCsrf() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? (meta.getAttribute("content") || "") : "";
  }

  function setReorderStatus(message, isError) {
    document.querySelectorAll("[data-reorder-status]").forEach(function (el) {
      el.textContent = message || "";
      el.style.color = isError ? "var(--ds-danger)" : "var(--ds-text-muted)";
    });
  }

  document.querySelectorAll("tbody[data-sortable]").forEach(function (tbody) {
    var kind = tbody.getAttribute("data-sortable");

    function ruleRows() {
      return Array.prototype.slice.call(tbody.querySelectorAll("tr[data-rule-id]"));
    }

    function orderKey() {
      return ruleRows().map(function (row) { return row.getAttribute("data-rule-id"); }).join(",");
    }

    function persistOrder() {
      var ids = ruleRows().map(function (row) { return row.getAttribute("data-rule-id"); });
      var token = firewallCsrf();
      var reorderUrl = tbody.getAttribute("data-reorder-url") || "/firewall/reorder";
      var reorderGroup = tbody.getAttribute("data-reorder-group") || "";
      var payload = { csrf: token, kind: kind, ids: ids };
      if (reorderGroup) payload.group = reorderGroup;
      setReorderStatus(tr("Speichere Reihenfolge...", "Saving order..."), false);
      fetch(reorderUrl, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json",
          "X-CSRF-Token": token
        },
        body: JSON.stringify(payload)
      })
        .then(function (response) {
          return response.json().then(function (data) {
            return { ok: response.ok, data: data };
          });
        })
        .then(function (result) {
          if (!result.ok || !result.data.ok) throw new Error(result.data.error || tr("Fehler", "Error"));
          setReorderStatus(tr("Reihenfolge gespeichert", "Order saved"), false);
        })
        .catch(function (error) {
          setReorderStatus(tr("Fehler: ", "Error: ") + error.message, true);
          ScutariusUI.toast(tr("Reihenfolge konnte nicht gespeichert werden: ", "Order could not be saved: ") + error.message, "error");
          window.location.reload();
        });
    }

    function resetTableSort() {
      var table = tbody.closest("table");
      if (table && typeof table._dsResetSort === "function") table._dsResetSort();
    }

    function moveRow(row, direction) {
      if (!row) return;
      resetTableSort();
      var sibling = direction === "up" ? row.previousElementSibling : row.nextElementSibling;
      while (sibling && !sibling.hasAttribute("data-rule-id")) {
        sibling = direction === "up" ? sibling.previousElementSibling : sibling.nextElementSibling;
      }
      if (!sibling) return;
      if (direction === "up") tbody.insertBefore(row, sibling);
      else tbody.insertBefore(sibling, row);
      persistOrder();
    }

    tbody.addEventListener("click", function (event) {
      var target = event.target;
      if (!target || !target.closest) return;
      var button = target.closest("[data-move]");
      if (!button || !tbody.contains(button)) return;
      event.preventDefault();
      moveRow(button.closest("tr[data-rule-id]"), button.getAttribute("data-move"));
    });

    var dragged = null;
    var dragStartOrder = "";

    ruleRows().forEach(function (row) {
      var handle = row.querySelector(".drag-handle");
      if (!handle) return;
      handle.setAttribute("draggable", "true");
      handle.addEventListener("dragstart", function (event) {
        resetTableSort();
        dragged = row;
        dragStartOrder = orderKey();
        row.classList.add("dragging");
        try {
          event.dataTransfer.effectAllowed = "move";
          event.dataTransfer.setData("text/plain", row.getAttribute("data-rule-id") || "");
        } catch (err) { /* ignore */ }
      });
      handle.addEventListener("dragend", function () {
        row.classList.remove("dragging");
        dragged = null;
        if (orderKey() !== dragStartOrder) persistOrder();
      });
    });

    tbody.addEventListener("dragover", function (event) {
      if (!dragged) return;
      event.preventDefault();
      try { event.dataTransfer.dropEffect = "move"; } catch (err) { /* ignore */ }
      var target = event.target;
      if (!target || !target.closest) return;
      var overRow = target.closest("tr[data-rule-id]");
      if (!overRow || overRow === dragged || !tbody.contains(overRow)) return;
      var rect = overRow.getBoundingClientRect();
      if ((event.clientY - rect.top) > (rect.height / 2)) {
        tbody.insertBefore(dragged, overRow.nextElementSibling);
      } else {
        tbody.insertBefore(dragged, overRow);
      }
    });

    tbody.addEventListener("drop", function (event) {
      if (dragged) event.preventDefault();
    });
  });

  // Site-to-Site: selecting an IPsec profile fills overridden fields; dynamic
  // remote (%any) forces IKEv2, policy mode, receiver start action and MOBIKE.
  document.querySelectorAll("[data-s2s-form]").forEach(function (form) {
    var select = form.querySelector("[data-s2s-profile]");
    var dynamic = form.querySelector("[data-s2s-dynamic]");
    var host = form.querySelector("[data-s2s-host]");
    var remoteId = form.querySelector("[data-s2s-remote-id]");
    var mode = form.querySelector("[data-s2s-mode]");
    var version = form.querySelector('[data-s2s-field="version"]');
    var startAction = form.querySelector('[data-s2s-field="start_action"]');
    var mobike = form.querySelector('[data-s2s-field="mobike"]');
    var vtiFields = form.querySelectorAll("[data-s2s-vti]");
    var dynamicRequired = form.querySelectorAll("[data-s2s-dynamic-required]");
    var syncDynamic = function () {
      var on = !!(dynamic && dynamic.checked);
      if (host) {
        host.required = !on;
        host.disabled = on;
      }
      if (remoteId) remoteId.required = on;
      dynamicRequired.forEach(function (field) { field.required = on; });
      if (mode) {
        var vtiOption = mode.querySelector('option[value="vti"]');
        if (on) mode.value = "policy";
        if (vtiOption) vtiOption.disabled = on;
      }
      if (version) {
        var v1Option = version.querySelector('option[value="1"]');
        if (on) version.value = "2";
        if (v1Option) v1Option.disabled = on;
      }
      if (startAction) {
        if (on) startAction.value = "none";
        startAction.disabled = on;
      }
      if (mobike) {
        if (on) mobike.checked = true;
        mobike.disabled = on;
      }
      vtiFields.forEach(function (field) { field.disabled = on; });
    };
    if (dynamic) dynamic.addEventListener("change", syncDynamic);
    if (select) {
      var syncFromProfile = function () {
        var option = select.options[select.selectedIndex];
        if (!option || !option.value) {
          syncDynamic();
          return;
        }
        var assign = function (field, value) {
          var input = form.querySelector('[data-s2s-field="' + field + '"]');
          if (input) input.value = value || "";
        };
        assign("version", option.getAttribute("data-version") || "2");
        assign("proposals", option.getAttribute("data-proposals"));
        assign("esp_proposals", option.getAttribute("data-esp-proposals"));
        assign("dpd_delay", option.getAttribute("data-dpd-delay"));
        assign("dpd_action", option.getAttribute("data-dpd-action"));
        assign("start_action", option.getAttribute("data-start-action"));
        if (mobike) mobike.checked = option.getAttribute("data-mobike") === "1";
        syncDynamic();
      };
      select.addEventListener("change", syncFromProfile);
      form.querySelectorAll('[data-s2s-field="proposals"], [data-s2s-field="esp_proposals"]').forEach(function (field) {
        field.addEventListener("change", function () {
          if (select.value) select.value = "";
        });
      });
    }
    syncDynamic();
  });

  // IPsec proposal builder: ordered strongSwan combinations from dropdown fields.
  document.querySelectorAll("form[data-ipsec-proposal-builder]").forEach(function (form) {
    var lang = (document.documentElement.lang || "de").toLowerCase();
    var ui = window.ScutariusUI || {};
    var icon = ui.icon || function () { return ""; };
    function tr(de, en) { return lang.indexOf("en") === 0 ? en : de; }
    var kindSel = form.querySelector("[data-ipsec-builder-kind]");
    var list = form.querySelector("[data-ipsec-combo-list]");
    var hidden = form.querySelector("[data-ipsec-builder-value]");
    var empty = form.querySelector("[data-ipsec-builder-empty]");
    var enc = form.querySelector('[data-builder-field="encryption"]');
    var integrity = form.querySelector('[data-builder-field="integrity"]');
    var integrityWrap = form.querySelector("[data-builder-integrity]");
    var prf = form.querySelector('[data-builder-field="prf"]');
    var prfWrap = form.querySelector('[data-builder-kind-field="ike"]');
    var dh = form.querySelector('[data-builder-field="dh"]');
    var preview = form.querySelector("[data-ipsec-builder-preview]");
    var addBtn = form.querySelector("[data-ipsec-builder-add]");
    var msg = form.querySelector("[data-ipsec-builder-msg]");
    var preset = form.querySelector("[data-ipsec-proposal-preset]");
    if (!list || !hidden || !enc || !integrity || !dh) return;
    var encOptions = Array.from(enc.options).map(function (opt) { return opt.value; });
    var integrityOptions = Array.from(integrity.options).map(function (opt) { return opt.value; });
    var prfOptions = prf ? Array.from(prf.options).map(function (opt) { return opt.value; }).filter(Boolean) : [];
    var dhOptions = Array.from(dh.options).map(function (opt) { return opt.value; }).filter(Boolean);
    var dhNone = dh.querySelector("[data-dh-none]");
    var dragged = null;

    function currentKind() { return kindSel ? kindSel.value : "ike"; }
    function encryptionIsAead(value) {
      var opt = Array.from(enc.options).find(function (item) { return item.value === value; });
      return !!(opt && opt.getAttribute("data-aead") === "1");
    }
    function setMessage(text) { if (msg) msg.textContent = text || ""; }
    function currentCombo() {
      var encValue = enc.value || "";
      if (!encValue) return "";
      var parts = [encValue];
      var aead = encryptionIsAead(encValue);
      if (!aead && integrity.value) parts.push(integrity.value);
      if (currentKind() === "ike" && prf && prf.value) parts.push(prf.value);
      if (dh.value) parts.push(dh.value);
      return parts.join("-");
    }
    function updatePreview() {
      if (preview) preview.textContent = currentCombo() || "-";
    }
    function syncAead() {
      var aead = encryptionIsAead(enc.value);
      if (integrityWrap) integrityWrap.hidden = aead;
      integrity.disabled = aead;
      updatePreview();
    }
    function syncKind() {
      var kind = currentKind();
      if (prfWrap) prfWrap.hidden = kind !== "ike";
      if (prf) prf.disabled = kind !== "ike";
      if (dhNone) dhNone.disabled = kind === "ike";
      if (kind === "ike" && !dh.value) dh.value = "ecp384";
      syncAead();
    }
    function rowValues() {
      return Array.from(list.querySelectorAll(".ipsec-combo-row")).map(function (row) {
        return row.getAttribute("data-combo") || "";
      }).filter(Boolean);
    }
    function syncHidden() {
      var values = rowValues();
      hidden.value = values.join(",");
      if (empty) empty.hidden = values.length > 0;
    }
    function parseCombo(combo, kind) {
      var parts = String(combo || "").split("-").filter(Boolean);
      if (!parts.length) return null;
      var encValue = parts.shift();
      if (encOptions.indexOf(encValue) < 0) return null;
      var parsed = { kind: kind, encryption: encValue, integrity: "", prf: "", dh: "" };
      var aead = encryptionIsAead(encValue);
      if (!aead && parts.length && integrityOptions.indexOf(parts[0]) >= 0) {
        parsed.integrity = parts.shift();
      }
      if (kind === "ike" && parts.length && prfOptions.indexOf(parts[0]) >= 0) {
        parsed.prf = parts.shift();
      }
      if (parts.length && dhOptions.indexOf(parts[0]) >= 0) {
        parsed.dh = parts.shift();
      }
      if (parts.length) return null;
      if (!aead && !parsed.integrity) return null;
      if (kind === "ike" && !parsed.dh) return null;
      return parsed;
    }
    function loadCombo(combo) {
      var parsed = parseCombo(combo, currentKind()) || parseCombo(combo, currentKind() === "ike" ? "esp" : "ike");
      if (!parsed) return false;
      if (kindSel && parsed.kind !== kindSel.value) kindSel.value = parsed.kind;
      enc.value = parsed.encryption;
      if (parsed.integrity) integrity.value = parsed.integrity;
      if (prf) prf.value = parsed.prf || "";
      if (dh) dh.value = parsed.dh || "";
      syncKind();
      return true;
    }
    function bindRow(row) {
      var editBtn = row.querySelector("[data-combo-edit]");
      var upBtn = row.querySelector("[data-combo-up]");
      var downBtn = row.querySelector("[data-combo-down]");
      var removeBtn = row.querySelector("[data-combo-remove]");
      if (editBtn) {
        editBtn.addEventListener("click", function () {
          var combo = row.getAttribute("data-combo") || "";
          if (!loadCombo(combo)) {
            setMessage(tr("Diese Kombination kann nicht im Baukasten bearbeitet werden.", "This combination cannot be edited in the builder."));
            return;
          }
          row.remove();
          setMessage(tr("Kombination in den Baukasten geladen.", "Combination loaded into the builder."));
          syncHidden();
        });
      }
      if (upBtn) {
        upBtn.addEventListener("click", function () {
          var prev = row.previousElementSibling;
          if (prev && prev.classList.contains("ipsec-combo-row")) {
            list.insertBefore(row, prev);
            syncHidden();
          }
        });
      }
      if (downBtn) {
        downBtn.addEventListener("click", function () {
          var next = row.nextElementSibling;
          if (next && next.classList.contains("ipsec-combo-row")) {
            list.insertBefore(next, row);
            syncHidden();
          }
        });
      }
      if (removeBtn) {
        removeBtn.addEventListener("click", function () {
          row.remove();
          syncHidden();
        });
      }
      row.addEventListener("dragstart", function (event) {
        dragged = row;
        row.classList.add("is-dragging");
        if (event.dataTransfer) {
          event.dataTransfer.effectAllowed = "move";
          event.dataTransfer.setData("text/plain", row.getAttribute("data-combo") || "");
        }
      });
      row.addEventListener("dragend", function () {
        row.classList.remove("is-dragging");
        dragged = null;
        syncHidden();
      });
    }
    function addRow(combo) {
      var row = document.createElement("li");
      row.className = "ipsec-combo-row";
      row.setAttribute("draggable", "true");
      row.setAttribute("data-combo", combo);
      row.innerHTML =
        '<span class="ipsec-combo-handle" aria-hidden="true">' + icon("grip", 14) + '</span>' +
        '<code class="ipsec-combo-text"></code>' +
        '<div class="ipsec-combo-actions">' +
        '<button type="button" class="ds-icon-btn ds-icon-btn--sm" data-combo-edit aria-label="' + tr("Kombination bearbeiten", "Edit combination") + '">' + icon("edit", 13) + '</button>' +
        '<button type="button" class="ds-icon-btn ds-icon-btn--sm" data-combo-up aria-label="' + tr("Nach oben", "Move up") + '">' + icon("arrow-up", 13) + '</button>' +
        '<button type="button" class="ds-icon-btn ds-icon-btn--sm" data-combo-down aria-label="' + tr("Nach unten", "Move down") + '">' + icon("arrow-down", 13) + '</button>' +
        '<button type="button" class="ds-icon-btn ds-icon-btn--sm ds-icon-btn--danger" data-combo-remove aria-label="' + tr("Kombination entfernen", "Remove combination") + '">' + icon("trash", 13) + '</button>' +
        '</div>';
      row.querySelector(".ipsec-combo-text").textContent = combo;
      bindRow(row);
      list.appendChild(row);
      return row;
    }
    function addCurrent() {
      setMessage("");
      var combo = currentCombo();
      var kind = currentKind();
      if (!enc.value) { setMessage(tr("Bitte eine Verschlüsselung wählen.", "Please choose an encryption.")); return; }
      if (!encryptionIsAead(enc.value) && !integrity.value) {
        setMessage(tr("Bitte eine Integrität wählen.", "Please choose an integrity algorithm."));
        return;
      }
      if (kind === "ike" && !dh.value) {
        setMessage(tr("Für IKE ist eine DH-Gruppe erforderlich.", "A DH group is required for IKE."));
        return;
      }
      if (rowValues().indexOf(combo) >= 0) {
        setMessage(tr("Diese Kombination ist bereits vorhanden.", "This combination already exists."));
        return;
      }
      addRow(combo);
      hidden.value = rowValues().join(",");
      if (empty) empty.hidden = true;
    }

    if (kindSel) kindSel.addEventListener("change", function () { setMessage(""); syncKind(); });
    enc.addEventListener("change", syncAead);
    [integrity, prf, dh].forEach(function (field) {
      if (field) field.addEventListener("change", updatePreview);
    });
    if (addBtn) addBtn.addEventListener("click", addCurrent);
    list.addEventListener("dragover", function (event) {
      if (!dragged) return;
      event.preventDefault();
      var row = event.target && event.target.closest ? event.target.closest(".ipsec-combo-row") : null;
      if (!row || row === dragged || !list.contains(row)) return;
      var rect = row.getBoundingClientRect();
      var before = event.clientY < rect.top + rect.height / 2;
      if (before) list.insertBefore(dragged, row);
      else list.insertBefore(dragged, row.nextSibling);
    });
    list.addEventListener("drop", function (event) {
      if (dragged) event.preventDefault();
    });
    Array.from(list.querySelectorAll(".ipsec-combo-row")).forEach(bindRow);
    form.addEventListener("submit", syncHidden);

    // Opening the add dialog from the IKE/ESP list resets the builder and selects
    // the matching proposal type (the dialog is opened in-page via JS).
    if (preset) {
      document.querySelectorAll("[data-dialog-open=\"proposal-add\"][data-proposal-kind]").forEach(function (link) {
        link.addEventListener("click", function () {
          var wanted = link.getAttribute("data-proposal-kind");
          if (wanted !== "ike" && wanted !== "esp") return;
          form.reset();
          Array.from(list.querySelectorAll(".ipsec-combo-row")).forEach(function (row) { row.remove(); });
          if (kindSel) kindSel.value = wanted;
          syncKind();
          syncHidden();
          setMessage("");
        });
      });
    }

    // Standard template chooser fills kind/name/description and the ordered list.
    if (preset) {
      preset.addEventListener("change", function () {
        var opt = preset.options[preset.selectedIndex];
        if (!opt || !opt.value) return;
        var kind = opt.getAttribute("data-ipsec-kind");
        var name = form.querySelector('[name="name"]');
        var desc = form.querySelector('[name="description"]');
        if (kind && kindSel) kindSel.value = kind;
        if (name) name.value = opt.getAttribute("data-ipsec-name") || "";
        if (desc) desc.value = opt.getAttribute("data-ipsec-desc") || "";
        var value = opt.getAttribute("data-ipsec-value") || "";
        Array.from(list.querySelectorAll(".ipsec-combo-row")).forEach(function (row) { row.remove(); });
        value.split(",").forEach(function (combo) {
          var trimmed = combo.trim();
          if (trimmed) addRow(trimmed);
        });
        syncKind();
        syncHidden();
        setMessage("");
      });
    }
    syncKind();
    syncHidden();
  });

  // Blocklist preset chooser: fills name/url/family/description.
  var blPreset = document.querySelector("[data-blocklist-preset]");
  if (blPreset) {
    var blForm = blPreset.closest("form");
    blPreset.addEventListener("change", function () {
      var opt = blPreset.options[blPreset.selectedIndex];
      if (!blForm || !opt || !opt.value) return;
      ["name", "url", "family", "description"].forEach(function (field) {
        var input = blForm.querySelector('[name="' + field + '"]');
        var value = opt.getAttribute("data-" + field);
        if (input && value !== null) input.value = value;
      });
    });
  }

  // WireGuard: show split-tunnel network/DNS fields only when not full tunnel
  document.querySelectorAll("[data-wg-peer-form]").forEach(function (form) {
    var full = form.querySelector("[data-wg-full]");
    var split = form.querySelector("[data-wg-split]");
    if (!full || !split) return;
    var syncWgSplit = function () {
      split.hidden = full.checked;
    };
    full.addEventListener("change", syncWgSplit);
    syncWgSplit();
  });

  // Dynamic DNS: show provider-specific fields
  document.querySelectorAll("[data-ddns-form]").forEach(function (form) {
    var provider = form.querySelector("[data-ddns-provider]");
    if (!provider) return;
    var syncProvider = function () {
      var value = provider.value;
      form.querySelectorAll("[data-ddns-for]").forEach(function (field) {
        var providers = (field.getAttribute("data-ddns-for") || "").split(/\s+/);
        field.hidden = providers.indexOf(value) === -1;
      });
    };
    provider.addEventListener("change", syncProvider);
    syncProvider();
  });

  // LDAP / AD filter presets
  var ldapForm = document.querySelector('form[action="/openconnect/ldap"]');
  if (ldapForm) {
    document.querySelectorAll("[data-ldap-preset]").forEach(function (button) {
      button.addEventListener("click", function () {
        var preset = button.getAttribute("data-ldap-preset");
        var userFilter = ldapForm.querySelector('[name="user_filter"]');
        var groupFilter = ldapForm.querySelector('[name="group_filter"]');
        if (preset === "ad") {
          if (userFilter) userFilter.value = "(&(objectClass=user)(sAMAccountName={username}))";
        } else {
          if (userFilter) userFilter.value = "(&(objectClass=inetOrgPerson)(uid={username}))";
        }
        if (groupFilter && !groupFilter.value) {
          groupFilter.value = "(|(member={dn})(uniqueMember={dn})(memberUid={username}))";
        }
      });
    });
  }

  // Certificates add panel (chooser -> form)
  var certPanel = document.getElementById("add-cert-panel");
  if (certPanel) {
    var certChooser = certPanel.querySelector("[data-cert-chooser]");
    var certForms = certPanel.querySelectorAll("[data-cert-form]");
    var resetCert = function () {
      if (certChooser) certChooser.hidden = false;
      certForms.forEach(function (form) { form.hidden = true; });
    };
    var showCertForm = function (kind) {
      if (certChooser) certChooser.hidden = true;
      certForms.forEach(function (form) {
        form.hidden = form.getAttribute("data-cert-form") !== kind;
      });
    };
    certPanel.addEventListener("toggle", function () {
      if (!certPanel.open) resetCert();
    });
    certPanel.addEventListener("close", resetCert);
    certPanel.querySelectorAll("[data-cert-open]").forEach(function (button) {
      button.addEventListener("click", function () {
        showCertForm(button.getAttribute("data-cert-open"));
      });
    });
  }

  // Service status refresh (dashboard)
  function refreshServices() {
    if (!document.querySelector("[data-svc]")) return;
    fetch("/api/status", { headers: { Accept: "application/json" }, credentials: "same-origin" })
      .then(function (response) {
        if (!response.ok) throw new Error("status");
        return response.json();
      })
      .then(function (status) {
        document.querySelectorAll("[data-svc]").forEach(function (el) {
          var state = (status.services || {})[el.getAttribute("data-svc")] || "unknown";
          var kind = state === "active" ? "ok" : (state === "unknown" ? "unknown" : "down");
          if (window.ScutariusUI && ScutariusUI.setStatus) ScutariusUI.setStatus(el, kind, state);
          else { el.textContent = state; el.className = "badge " + (kind === "ok" ? "ok" : "bad"); }
        });
      })
      .catch(function () {});
  }
  window.setInterval(refreshServices, 15000);
  refreshServices();

  // Live dashboard (traffic, CPU/memory/disk, btop-like processes)
  var liveRoot = document.querySelector("[data-dashboard-live]");
  if (!liveRoot) return;

  var sparkHistory = {};

  function fmtDuration(seconds) {
    seconds = parseInt(seconds, 10) || 0;
    if (seconds <= 0) return "-";
    var days = Math.floor(seconds / 86400);
    var hours = Math.floor((seconds % 86400) / 3600);
    var minutes = Math.floor((seconds % 3600) / 60);
    if (days) return days + "d " + hours + "h";
    if (hours) return hours + "h " + minutes + "m";
    return minutes + "m";
  }

  function fmtBytes(value) {
    value = parseFloat(value) || 0;
    var units = ["B", "KiB", "MiB", "GiB", "TiB"];
    var i = 0;
    while (value >= 1024 && i < units.length - 1) {
      value /= 1024;
      i += 1;
    }
    return (i === 0 ? Math.round(value) : value.toFixed(1)) + " " + units[i];
  }

  function fmtRate(value) {
    return fmtBytes(value) + "/s";
  }

  function setDash(key, text) {
    document.querySelectorAll('[data-dash="' + key + '"]').forEach(function (el) {
      el.textContent = text;
    });
  }

  function setBar(key, value) {
    var pct = Math.max(0, Math.min(100, parseFloat(value) || 0));
    document.querySelectorAll('[data-bar="' + key + '"]').forEach(function (el) {
      el.style.width = pct + "%";
    });
  }

  function setIfaceField(name, field, text) {
    document.querySelectorAll('[data-iface-' + field + '="' + name + '"]').forEach(function (el) {
      el.textContent = text;
    });
  }

  function pushSpark(key, rx, tx) {
    var hist = sparkHistory[key];
    if (!hist) {
      hist = [];
      sparkHistory[key] = hist;
    }
    hist.push({ rx: rx || 0, tx: tx || 0 });
    if (hist.length > 60) hist.shift();
  }

  function cssColor(name, fallback) {
    try {
      var value = window.getComputedStyle(document.documentElement).getPropertyValue(name).trim();
      return value || fallback;
    } catch (err) {
      return fallback;
    }
  }

  function drawSpark(key) {
    var canvas = document.querySelector('[data-spark="' + key + '"]');
    if (!canvas) return;
    var ctx = canvas.getContext("2d");
    if (!ctx) return;
    var hist = sparkHistory[key] || [];
    var w = canvas.width;
    var h = canvas.height;
    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = cssColor("--ds-bg-subtle", "#10151a");
    ctx.fillRect(0, 0, w, h);
    ctx.strokeStyle = cssColor("--ds-border-subtle", "rgba(255,255,255,0.08)");
    ctx.beginPath();
    ctx.moveTo(0, h - 0.5);
    ctx.lineTo(w, h - 0.5);
    ctx.stroke();
    if (hist.length === 0) return;
    var isCpu = key === "__cpu__";
    var max = isCpu ? 100 : 1;
    hist.forEach(function (point) {
      if (point.rx > max) max = point.rx;
      if (!isCpu && point.tx > max) max = point.tx;
    });
    max = max * 1.15 || 1;
    function line(prop, color) {
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      hist.forEach(function (point, idx) {
        var x = hist.length === 1 ? w : (idx / (hist.length - 1)) * (w - 2) + 1;
        var y = h - 2 - Math.min(1, point[prop] / max) * (h - 4);
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.stroke();
    }
    var rxColor = cssColor("--ds-accent", "#2eb8aa");
    var txColor = cssColor("--ds-info", "#6aa7dd");
    if (isCpu) {
      line("rx", rxColor);
    } else {
      line("tx", txColor);
      line("rx", rxColor);
    }
  }

  function makeCell(text, cls) {
    var cell = document.createElement("td");
    if (cls) cell.className = cls;
    cell.textContent = text;
    return cell;
  }

  function renderProcesses(list, count) {
    setDash("proc-count", String(count || 0));
    var tbody = document.querySelector("[data-dash-procs]");
    if (!tbody) return;
    tbody.textContent = "";
    if (!list || list.length === 0) {
      var empty = document.createElement("tr");
      var cell = makeCell("Keine Prozessdaten verfügbar.", "muted");
      cell.colSpan = 6;
      empty.appendChild(cell);
      tbody.appendChild(empty);
      return;
    }
    list.forEach(function (p) {
      var row = document.createElement("tr");
      row.appendChild(makeCell(String(p.pid)));
      row.appendChild(makeCell(String(p.user || "?")));
      row.appendChild(makeCell(Number(p.cpu_pct || 0).toFixed(1), "right"));
      row.appendChild(makeCell(fmtBytes((p.rss_kb || 0) * 1024), "right"));
      row.appendChild(makeCell(String(p.state || "-")));
      row.appendChild(makeCell(String(p.command || p.name || ""), "proc-cmd"));
      tbody.appendChild(row);
    });
  }

  function refreshDashboard() {
    fetch("/api/dashboard", { headers: { Accept: "application/json" }, credentials: "same-origin" })
      .then(function (response) {
        if (!response.ok) throw new Error("dashboard");
        return response.json();
      })
      .then(function (data) {
        setDash("uptime", fmtDuration(data.uptime));
        setDash("load", (data.load || []).join(" / "));
        setDash("load-small", (data.load || []).join(" / "));
        setDash("time", new Date().toLocaleTimeString("de-DE"));
        setDash("cpu-pct", Number(data.cpu_pct || 0).toFixed(1));
        setBar("cpu", data.cpu_pct);
        var tempRow = document.querySelector("[data-cpu-temp-row]");
        if (tempRow) {
          var temp = data.cpu_temp;
          if (temp && temp.celsius !== null && temp.celsius !== undefined && !isNaN(Number(temp.celsius))) {
            tempRow.hidden = false;
            setDash("cpu-temp", Number(temp.celsius).toFixed(1));
            setDash("cpu-temp-label", temp.label || "");
          } else {
            tempRow.hidden = true;
          }
        }
        var mem = data.mem || {};
        setDash("mem-pct", Number(mem.percent || 0).toFixed(1));
        setDash("mem-used", fmtBytes(mem.used) + " / " + fmtBytes(mem.total));
        setDash("swap-used", fmtBytes(mem.swap_used) + " / " + fmtBytes(mem.swap_total));
        setDash("swap-pct", Number(mem.swap_percent || 0).toFixed(1));
        setBar("mem", mem.percent);
        var disk = data.disk || {};
        setDash("disk-pct", Number(disk.percent || 0).toFixed(1));
        setDash("disk-used", fmtBytes(disk.used) + " / " + fmtBytes(disk.total));
        setBar("disk", disk.percent);

        var net = data.net || {};
        Object.keys(net).forEach(function (name) {
          var n = net[name];
          setIfaceField(name, "rx-rate", fmtRate(n.rx_bps));
          setIfaceField(name, "tx-rate", fmtRate(n.tx_bps));
          setIfaceField(name, "rx-total", fmtBytes(n.rx_bytes));
          setIfaceField(name, "tx-total", fmtBytes(n.tx_bytes));
          setIfaceField(name, "rx-pps", String(Math.round(n.rx_pps || 0)));
          setIfaceField(name, "tx-pps", String(Math.round(n.tx_pps || 0)));
          var badge = document.querySelector('[data-iface-state="' + name + '"]');
          if (badge) {
            var st = n.operstate || "unknown";
            var stKind = st === "up" ? "ok" : (st === "unknown" ? "unknown" : "down");
            if (window.ScutariusUI && ScutariusUI.setStatus) ScutariusUI.setStatus(badge, stKind, st);
            else { badge.textContent = st; badge.className = "badge " + (stKind === "ok" ? "ok" : "warn"); }
          }
          pushSpark(name, n.rx_bps || 0, n.tx_bps || 0);
          drawSpark(name);
        });
        pushSpark("__cpu__", data.cpu_pct || 0, 0);
        drawSpark("__cpu__");
        renderProcesses(data.processes || [], data.process_count || 0);
      })
      .catch(function () {});
  }

  document.addEventListener("themechange", function () {
    Object.keys(sparkHistory).forEach(function (key) { drawSpark(key); });
  });

  window.setInterval(refreshDashboard, 2000);
  refreshDashboard();
})();

// ---------------------------------------------------------------------------
// Phase 7: diagnostics terminal form field visibility
// ---------------------------------------------------------------------------
(function () {
  var form = document.querySelector("[data-diag-form]");
  if (!form) return;
  var select = form.querySelector("[data-diag-kind]");
  if (!select) return;
  function updateDiagFields() {
    var kind = select.value;
    form.querySelectorAll("[data-diag-for]").forEach(function (el) {
      var kinds = (el.getAttribute("data-diag-for") || "").split(/\s+/);
      el.hidden = kinds.indexOf(kind) < 0;
    });
  }
  select.addEventListener("change", updateDiagFields);
  updateDiagFields();
})();

// ---------------------------------------------------------------------------
// Phase 7: Torch live traffic + top conntrack flows
// ---------------------------------------------------------------------------
(function () {
  var root = document.querySelector("[data-torch-root]");
  if (!root) return;
  var torchLang = (document.documentElement.getAttribute("lang") || "de").toLowerCase();
  function tr(de, en) {
    return torchLang.indexOf("en") === 0 ? en : de;
  }
  var ifaceBody = root.querySelector("[data-torch-ifaces]");
  var flowBody = root.querySelector("[data-torch-flows]");
  var stateEl = root.querySelector("[data-torch-state]");
  var timeEl = root.querySelector("[data-torch-time]");
  var noteEl = root.querySelector("[data-torch-flows-note]");
  var filtersEl = root.querySelector("[data-torch-filters]");
  if (!ifaceBody || !flowBody) return;
  var previous = {};
  var lastTime = 0;
  var torchBusy = false;

  function torchFilterParams() {
    var params = new URLSearchParams();
    if (filtersEl) {
      filtersEl.querySelectorAll("[data-torch-filter]").forEach(function (el) {
        var key = el.getAttribute("data-torch-filter");
        var val = String(el.value || "").trim();
        if (key && val) params.set(key, val);
      });
    }
    return params;
  }

  function fmtBytes(value) {
    var num = Number(value || 0);
    var units = ["B", "KiB", "MiB", "GiB", "TiB"];
    var idx = 0;
    while (num >= 1024 && idx < units.length - 1) {
      num /= 1024;
      idx += 1;
    }
    return (idx === 0 ? Math.round(num) : num.toFixed(1)) + " " + units[idx];
  }

  function fmtRate(bytesPerSec) {
    var num = Number(bytesPerSec || 0);
    if (num < 1024) return Math.round(num) + " B/s";
    if (num < 1024 * 1024) return (num / 1024).toFixed(1) + " KiB/s";
    return (num / (1024 * 1024)).toFixed(2) + " MiB/s";
  }

  function makeCell(text, cls) {
    var td = document.createElement("td");
    if (cls) td.className = cls;
    td.textContent = text;
    return td;
  }

  function makeBadge(text, cls) {
    var span = document.createElement("span");
    span.className = "badge " + cls;
    span.textContent = text;
    return span;
  }

  function emptyRow(body, columns, text) {
    var tr = document.createElement("tr");
    var td = document.createElement("td");
    td.colSpan = columns;
    td.className = "muted";
    td.textContent = text;
    tr.appendChild(td);
    body.appendChild(tr);
  }

  function render(data) {
    var now = Number(data.time || Date.now() / 1000);
    var dt = lastTime > 0 ? now - lastTime : 0;
    var interfaces = data.interfaces || {};
    ifaceBody.textContent = "";
    var names = Object.keys(interfaces).sort();
    if (!names.length) {
      emptyRow(ifaceBody, 8, tr("Keine Interfaces gefunden.", "No interfaces found."));
    }
    names.forEach(function (name) {
      var s = interfaces[name];
      var old = previous[name] || s;
      var rxRate = dt > 0 ? Math.max(0, (s.rx_bytes - old.rx_bytes) / dt) : 0;
      var txRate = dt > 0 ? Math.max(0, (s.tx_bytes - old.tx_bytes) / dt) : 0;
      var rxPps = dt > 0 ? Math.max(0, (s.rx_packets - old.rx_packets) / dt) : 0;
      var txPps = dt > 0 ? Math.max(0, (s.tx_packets - old.tx_packets) / dt) : 0;
      var tr = document.createElement("tr");
      var tdName = document.createElement("td");
      var code = document.createElement("code");
      code.textContent = name;
      tdName.appendChild(code);
      tr.appendChild(tdName);
      var tdState = document.createElement("td");
      var st = s.operstate || "unknown";
      tdState.appendChild(makeBadge(st, st === "up" ? "ok" : "warn"));
      tr.appendChild(tdState);
      tr.appendChild(makeCell(fmtRate(rxRate), "right"));
      tr.appendChild(makeCell(fmtRate(txRate), "right"));
      tr.appendChild(makeCell(String(Math.round(rxPps)), "right"));
      tr.appendChild(makeCell(String(Math.round(txPps)), "right"));
      tr.appendChild(makeCell(fmtBytes(s.rx_bytes), "right"));
      tr.appendChild(makeCell(fmtBytes(s.tx_bytes), "right"));
      ifaceBody.appendChild(tr);
    });
    previous = interfaces;
    lastTime = now;

    flowBody.textContent = "";
    var flows = data.flows || [];
    var total = Number(data.flows_total || flows.length);
    var filtered = Number(data.flows_filtered || flows.length);
    var activeFilters = data.filters && Object.keys(data.filters).some(function (key) {
      return key !== "limit" && String(data.filters[key] || "").trim() !== "";
    });
    if (noteEl) {
      if (data.flows_error) {
        noteEl.textContent = tr("Conntrack nicht verfügbar: ", "Conntrack unavailable: ") + data.flows_error;
      } else if (flows.length) {
        noteEl.textContent = activeFilters
          ? tr(filtered + " von " + total + " Verbindungen (Filter aktiv, Anzeige max. " + flows.length + ").",
               filtered + " of " + total + " connections (filter active, showing max. " + flows.length + ").")
          : tr("Top " + flows.length + " von " + total + " Verbindungen nach Bytes (max. " + (data.filters ? data.filters.limit : 100) + ").",
               "Top " + flows.length + " of " + total + " connections by bytes (max. " + (data.filters ? data.filters.limit : 100) + ").");
      } else if (filtered === 0 && total > 0) {
        noteEl.textContent = tr("Keine Verbindungen passen zu den Filtern (" + total + " insgesamt).",
                                "No connections match the filters (" + total + " total).");
      } else {
        noteEl.textContent = tr("Keine Conntrack-Verbindungen vorhanden (Quelle: " + (data.flows_source || "unbekannt") + ").",
                                "No conntrack connections present (source: " + (data.flows_source || "unknown") + ").");
      }
    }
    if (!flows.length) {
      emptyRow(flowBody, 7, data.flows_error ? tr("(Conntrack nicht verfügbar)", "(conntrack unavailable)") : tr("(keine Verbindungen)", "(no connections)"));
    }
    flows.forEach(function (flow) {
      var row = document.createElement("tr");
      row.appendChild(makeCell(flow.proto || "-"));
      var tdState = document.createElement("td");
      tdState.appendChild(makeBadge(flow.state || "-", flow.state === "ESTABLISHED" ? "ok" : "warn"));
      row.appendChild(tdState);
      row.appendChild(makeCell((flow.src || "") + (flow.sport ? ":" + flow.sport : ""), "small"));
      row.appendChild(makeCell((flow.dst || "") + (flow.dport ? ":" + flow.dport : ""), "small"));
      row.appendChild(makeCell(flow.iface || "-", "small"));
      row.appendChild(makeCell(String(flow.packets || 0), "right"));
      row.appendChild(makeCell(fmtBytes(flow.bytes), "right"));
      flowBody.appendChild(row);
    });
    if (timeEl) timeEl.textContent = tr("Stand ", "Updated ") + new Date().toLocaleTimeString();
    if (stateEl) {
      stateEl.textContent = tr("Aktualisierung aktiv", "Live refresh active");
      stateEl.className = "badge ok";
    }
  }

  function refreshTorch() {
    if (torchBusy) return;
    torchBusy = true;
    if (stateEl && stateEl.className.indexOf("badge bad") < 0) {
      stateEl.textContent = tr("Lade Torch…", "Loading Torch…");
      stateEl.className = "badge warn";
    }
    var params = torchFilterParams();
    var url = "/api/torch" + (params.toString() ? "?" + params.toString() : "");
    fetch(url, { headers: { Accept: "application/json" }, credentials: "same-origin" })
      .then(function (resp) {
        return resp.json().then(function (data) {
          if (!resp.ok || !data.ok) throw new Error(data.error || ("HTTP " + resp.status));
          return data;
        });
      })
      .then(function (data) {
        render(data);
        if (stateEl) {
          stateEl.textContent = tr("Aktualisierung aktiv", "Live refresh active");
          stateEl.className = "badge ok";
        }
      })
      .catch(function (err) {
        if (stateEl) {
          stateEl.textContent = tr("Torch nicht verfügbar: ", "Torch unavailable: ") + err.message;
          stateEl.className = "badge bad";
        }
      })
      .finally(function () { torchBusy = false; });
  }

  if (filtersEl) {
    var apply = filtersEl.querySelector("[data-torch-apply]");
    if (apply) apply.addEventListener("click", refreshTorch);
    filtersEl.querySelectorAll("select").forEach(function (el) {
      el.addEventListener("change", refreshTorch);
    });
    filtersEl.querySelectorAll("input").forEach(function (el) {
      el.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") { ev.preventDefault(); refreshTorch(); }
      });
      el.addEventListener("change", refreshTorch);
    });
  }
  window.setInterval(refreshTorch, 2000);
  refreshTorch();
})();

(function () {
  if (document.querySelector("[data-update-running], [data-os-update-running]")) {
    window.setTimeout(function () { window.location.reload(); }, 5000);
  }
})();

// OpenConnect local users: toggle password vs imported hash fields.
(function () {
  document.querySelectorAll("form[data-user-credential-form]").forEach(function (form) {
    var radios = form.querySelectorAll('input[name="credential_mode"]');
    var hashType = form.querySelector('select[name="hash_type"]');
    function sync() {
      var checked = form.querySelector('input[name="credential_mode"]:checked');
      var mode = checked ? checked.value : "password";
      form.querySelectorAll("[data-cred-panel]").forEach(function (panel) {
        var panelMode = panel.getAttribute("data-cred-panel");
        var show = panelMode === mode;
        if (panel.hasAttribute("data-hash-binding")) {
          show = show && !!hashType && hashType.value === "encrypted";
        }
        panel.hidden = !show;
        panel.querySelectorAll("input, select, textarea").forEach(function (field) {
          if (field.name === "credential_mode") return;
          field.disabled = !show;
        });
      });
    }
    radios.forEach(function (radio) { radio.addEventListener("change", sync); });
    if (hashType) hashType.addEventListener("change", sync);
    sync();
  });
})();

// ---------------------------------------------------------------------------
// Logs: loading indicator, filter forms, service logs fetch + follow mode
// ---------------------------------------------------------------------------
(function () {
  function tr(de, en) {
    var lang = (document.documentElement.lang || "de").toLowerCase();
    return lang.indexOf("en") === 0 ? en : de;
  }

  document.querySelectorAll("form[data-log-form]").forEach(function (form) {
    form.addEventListener("submit", function () {
      var status = form.querySelector("[data-log-form-status]");
      if (status) status.hidden = false;
      var button = form.querySelector("button[type='submit']");
      if (button) {
        button.disabled = true;
        button.textContent = tr("Lade…", "Loading…");
      }
    });
  });

  var form = document.querySelector("[data-logs-form]");
  if (!form) return;
  var output = document.querySelector("[data-log-output]");
  var loading = document.querySelector("[data-logs-loading]");
  var status = document.querySelector("[data-log-status]");
  var errorBox = document.querySelector("[data-logs-error]");
  var meta = document.querySelector("[data-logs-meta]");
  var button = form.querySelector("[data-logs-submit]");
  var sourceSelect = form.querySelector("[data-logs-source]");
  var unitField = form.querySelector("[data-logs-unit-field]");
  var followBox = form.querySelector("[data-logs-follow]");
  var newButton = document.querySelector("[data-logs-new]");
  var followState = document.querySelector("[data-logs-follow-state]");
  var timer = null;
  var busy = false;
  var paused = false;
  var pendingOutput = null;

  function updateUnitVisibility() {
    if (!unitField || !sourceSelect) return;
    unitField.hidden = sourceSelect.value !== "unit";
  }

  function updateFollowUi() {
    var checked = !!(followBox && followBox.checked);
    if (followState) {
      followState.textContent = tr("Follow-Modus: ", "Follow mode: ") + (paused ? tr("pausiert", "paused") : (checked ? tr("aktiv", "active") : tr("aus", "off")));
    }
    if (newButton) newButton.hidden = !(paused && pendingOutput !== null);
  }

  function setLoading(on) {
    if (loading) loading.hidden = !on;
    if (status) {
      if (window.ScutariusUI && ScutariusUI.setStatus) {
        ScutariusUI.setStatus(status, on ? "warn" : "ok", on ? tr("Verarbeite Logs…", "Processing logs…") : tr("Bereit", "Ready"));
      } else {
        status.textContent = on ? tr("Verarbeite Logs…", "Processing logs…") : tr("Bereit", "Ready");
        status.className = "badge " + (on ? "warn" : "");
      }
    }
    if (button) {
      button.disabled = on;
      button.textContent = on ? tr("Lade…", "Loading…") : tr("Anzeigen", "Show");
    }
  }

  function showError(message) {
    if (errorBox) {
      errorBox.textContent = message || "";
      errorBox.hidden = !message;
    }
  }

  function loadLogs() {
    if (busy) return;
    busy = true;
    setLoading(true);
    var params = new URLSearchParams(new FormData(form));
    params.delete("follow");
    params.set("tab", "services");
    fetch("/api/logs?" + params.toString(), {
      headers: { Accept: "application/json" },
      credentials: "same-origin"
    })
      .then(function (resp) {
        return resp.json().then(function (data) {
          if (!resp.ok || !data.ok) throw new Error(data.error || ("HTTP " + resp.status));
          return data;
        });
      })
      .then(function (data) {
        var nextOutput = data.output || tr("Keine Logeinträge.", "No log entries.");
        if (output && paused && nextOutput !== output.textContent) {
          pendingOutput = nextOutput;
        } else {
          if (output) {
            output.textContent = nextOutput;
            if (followBox && followBox.checked && !paused) output.scrollTop = output.scrollHeight;
          }
          pendingOutput = null;
        }
        updateFollowUi();
        showError("");
        if (meta) {
          var srcLabel = data.source === "unit"
            ? tr("Dienst ", "service ") + data.unit
            : data.source === "journal" ? tr("System-Journal", "system journal") : "/var/log/syslog";
          meta.textContent = tr("Quelle: ", "Source: ") + srcLabel
            + (data.query ? " · " + tr("Filter: ", "filter: ") + data.query : "")
            + (followBox && followBox.checked ? " · " + tr("Follow-Mode aktiv", "follow mode active") : "")
            + " · " + new Date().toLocaleTimeString();
        }
        try {
          history.replaceState(null, "", "/logs?" + params.toString()
            + (followBox && followBox.checked ? "&follow=1" : ""));
        } catch (err) { /* ignore */ }
      })
      .catch(function (err) {
        showError(tr("Logs konnten nicht geladen werden: ", "Logs could not be loaded: ") + err.message);
      })
      .finally(function () {
        busy = false;
        setLoading(false);
      });
  }

  function scheduleFollow() {
    if (timer) {
      window.clearInterval(timer);
      timer = null;
    }
    if (followBox && followBox.checked) {
      timer = window.setInterval(loadLogs, 2000);
    }
  }

  if (output) {
    output.addEventListener("scroll", function () {
      if (!followBox || !followBox.checked) return;
      var nearBottom = output.scrollHeight - output.scrollTop - output.clientHeight < 36;
      if (!nearBottom && !paused) {
        paused = true;
        updateFollowUi();
      } else if (nearBottom && paused) {
        paused = false;
        if (pendingOutput !== null) {
          output.textContent = pendingOutput;
          pendingOutput = null;
        }
        updateFollowUi();
      }
    });
  }
  if (newButton) {
    newButton.addEventListener("click", function () {
      if (output && pendingOutput !== null) {
        output.textContent = pendingOutput;
        pendingOutput = null;
        output.scrollTop = output.scrollHeight;
      }
      paused = false;
      updateFollowUi();
    });
  }
  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    updateUnitVisibility();
    paused = false;
    pendingOutput = null;
    updateFollowUi();
    loadLogs();
    scheduleFollow();
  });
  if (sourceSelect) sourceSelect.addEventListener("change", updateUnitVisibility);
  if (followBox) followBox.addEventListener("change", function () {
    paused = false;
    pendingOutput = null;
    updateFollowUi();
    scheduleFollow();
  });
  updateUnitVisibility();
  updateFollowUi();
  if (followBox && followBox.checked) scheduleFollow();
})();

// DNS filter background update: poll job status while running and refresh on completion.
(function () {
  "use strict";
  var box = document.querySelector("[data-dnsfilter-job]");
  if (!box) return;
  var state = box.getAttribute("data-job-state") || "";
  if (state !== "starting" && state !== "running") return;
  var lang = (document.documentElement.getAttribute("lang") || "de").toLowerCase();
  function tr(de, en) { return lang.indexOf("en") === 0 ? en : de; }
  var timer = null;
  function formatMb(value) {
    return (Math.max(0, Number(value) || 0) / 1048576).toFixed(1) + " MB";
  }
  function translateJobMessage(text) {
    var value = text || "";
    if (lang.indexOf("en") !== 0) return value;
    var patterns = [
      [/^Quellen aktualisiert: (\d+) ok, (\d+) Fehler, (\d+) Domains geladen$/, "Sources updated: $1 ok, $2 error(s), $3 domains loaded"],
      [/^Quellenabruf fehlgeschlagen: (\d+) Fehler$/, "Source fetch failed: $1 error(s)"],
      [/^Lade Quelle (\d+)\/(\d+): (.+)$/, "Loading source $1/$2: $3"],
      [/^Filter wird angewendet\.\.\.$/, "Applying filter..."],
      [/^Quellen werden geladen\.\.\.$/, "Loading sources..."],
      [/^Update wird gestartet\.\.\.$/, "Update is starting..."],
      [/^Update abgebrochen \(Hintergrundprozess nicht mehr aktiv\)$/, "Update aborted (background process is no longer running)"],
      [/^Start fehlgeschlagen: (.+)$/, "Start failed: $1"],
      [/^(HTTP \d+: .+) - neuer Versuch in (\d+) s$/, "$1 - retrying in $2 s"]
    ];
    for (var i = 0; i < patterns.length; i += 1) {
      if (patterns[i][0].test(value)) return value.replace(patterns[i][0], patterns[i][1]);
    }
    return value;
  }
  function update(job) {
    if (!job) return;
    var message = box.querySelector("[data-dnsfilter-job-message]");
    if (message) message.textContent = translateJobMessage(job.message || "");
    var progress = box.querySelector("[data-dnsfilter-job-progress]");
    if (progress) {
      var parts = [];
      parts.push(tr("Quellen: ", "Sources: ") + (job.sources_done || 0) + "/" + (job.sources_total || 0));
      parts.push(tr("geladen: ", "loaded: ") + (job.domains_loaded || 0) + tr(" Domains", " domains"));
      if (job.current_source_name) parts.push(tr("aktuell: ", "current: ") + job.current_source_name);
      if (job.phase === "apply") parts.push(tr("Filter wird angewendet...", "Applying filter..."));
      if (job.current_bytes) {
        parts.push(formatMb(job.current_bytes) + (job.current_total_bytes ? " / " + formatMb(job.current_total_bytes) : ""));
      }
      if (job.phase === "wait" && job.retry_at) {
        var remaining = Math.max(0, (job.retry_at || 0) - Math.floor(Date.now() / 1000));
        parts.push(tr("Rate-Limit: neuer Versuch in ", "Rate limit: retrying in ") + remaining + " s");
      }
      progress.textContent = parts.join(" · ");
    }
  }
  function poll() {
    fetch("/dnsfilter/update/status", {
      method: "GET",
      credentials: "same-origin",
      headers: { "Accept": "application/json" }
    })
      .then(function (response) { return response.json(); })
      .then(function (data) {
        if (!data || !data.ok || !data.job) return;
        var job = data.job;
        update(job);
        if (job.state === "starting" || job.state === "running") {
          timer = window.setTimeout(poll, 2000);
        } else {
          if (timer) window.clearTimeout(timer);
          window.setTimeout(function () { window.location.reload(); }, 800);
        }
      })
      .catch(function () {
        timer = window.setTimeout(poll, 5000);
      });
  }
  timer = window.setTimeout(poll, 1200);
})();
