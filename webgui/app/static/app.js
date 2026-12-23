(function () {
  "use strict";

  var PAGE_LANG = (document.documentElement.getAttribute("lang") || "de").toLowerCase();
  function tr(de, en) {
    return PAGE_LANG.indexOf("en") === 0 ? en : de;
  }

  // Confirm dialogs for destructive forms
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.getAttribute("data-confirm"))) {
        event.preventDefault();
      }
    });
  });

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

  // Interfaces tabs
  var tabRoot = document.querySelector("[data-net-tabs]");
  if (tabRoot) {
    var buttons = tabRoot.querySelectorAll("[data-net-tab]");
    var panels = document.querySelectorAll("[data-net-panel]");
    var activate = function (name) {
      buttons.forEach(function (button) {
        button.classList.toggle("active", button.getAttribute("data-net-tab") === name);
      });
      panels.forEach(function (panel) {
        panel.hidden = panel.getAttribute("data-net-panel") !== name;
      });
    };
    buttons.forEach(function (button) {
      button.addEventListener("click", function () {
        activate(button.getAttribute("data-net-tab"));
      });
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

  // Firewall tabs
  var fwRoot = document.querySelector("[data-fw-tabs]");
  if (fwRoot) {
    var fwButtons = fwRoot.querySelectorAll("[data-fw-tab]");
    var fwPanels = document.querySelectorAll("[data-fw-panel]");
    var activateFw = function (name) {
      fwButtons.forEach(function (button) {
        button.classList.toggle("active", button.getAttribute("data-fw-tab") === name);
      });
      fwPanels.forEach(function (panel) {
        panel.hidden = panel.getAttribute("data-fw-panel") !== name;
      });
    };
    fwButtons.forEach(function (button) {
      button.addEventListener("click", function () {
        activateFw(button.getAttribute("data-fw-tab"));
      });
    });
  }

  // Reorderable firewall/NAT/OpenConnect rule tables (drag handle + up/down buttons)
  function firewallCsrf() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? (meta.getAttribute("content") || "") : "";
  }

  function setReorderStatus(message, isError) {
    document.querySelectorAll("[data-reorder-status]").forEach(function (el) {
      el.textContent = message || "";
      el.style.color = isError ? "var(--bad)" : "var(--muted)";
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
          window.alert(tr("Reihenfolge konnte nicht gespeichert werden: ", "Order could not be saved: ") + error.message);
          window.location.reload();
        });
    }

    function moveRow(row, direction) {
      if (!row) return;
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

  // OpenConnect tabs (Server / Gruppen / LDAP)
  var ocRoot = document.querySelector("[data-oc-tabs]");
  if (ocRoot) {
    var ocButtons = ocRoot.querySelectorAll("[data-oc-tab]");
    var ocPanels = document.querySelectorAll("[data-oc-panel]");
    var activateOc = function (name) {
      ocButtons.forEach(function (button) {
        button.classList.toggle("active", button.getAttribute("data-oc-tab") === name);
      });
      ocPanels.forEach(function (panel) {
        panel.hidden = panel.getAttribute("data-oc-panel") !== name;
      });
    };
    ocButtons.forEach(function (button) {
      button.addEventListener("click", function () {
        activateOc(button.getAttribute("data-oc-tab"));
      });
    });
  }

  // IPsec tabs (Site-to-Site / Proposals & Profile)
  var ipsecRoot = document.querySelector("[data-ipsec-tabs]");
  if (ipsecRoot) {
    var ipsecButtons = ipsecRoot.querySelectorAll("[data-ipsec-tab]");
    var ipsecPanels = document.querySelectorAll("[data-ipsec-panel]");
    var activateIpsec = function (name) {
      ipsecButtons.forEach(function (button) {
        button.classList.toggle("active", button.getAttribute("data-ipsec-tab") === name);
      });
      ipsecPanels.forEach(function (panel) {
        panel.hidden = panel.getAttribute("data-ipsec-panel") !== name;
      });
    };
    ipsecButtons.forEach(function (button) {
      button.addEventListener("click", function () {
        activateIpsec(button.getAttribute("data-ipsec-tab"));
      });
    });
  }

  // Site-to-Site: selecting an IPsec profile fills the overridden fields
  document.querySelectorAll("[data-s2s-form]").forEach(function (form) {
    var select = form.querySelector("[data-s2s-profile]");
    if (!select) return;
    var syncFromProfile = function () {
      var option = select.options[select.selectedIndex];
      if (!option || !option.value) return;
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
      var mobike = form.querySelector('[data-s2s-field="mobike"]');
      if (mobike) mobike.checked = option.getAttribute("data-mobike") === "1";
    };
    select.addEventListener("change", syncFromProfile);
  });

  // DNS tabs (DNS-Server / DNS-Filter / Dynamic DNS)
  var dnsRoot = document.querySelector("[data-dns-tabs]");
  if (dnsRoot) {
    var dnsButtons = dnsRoot.querySelectorAll("[data-dns-tab]");
    var dnsPanels = document.querySelectorAll("[data-dns-panel]");
    var activateDns = function (name) {
      dnsButtons.forEach(function (button) {
        button.classList.toggle("active", button.getAttribute("data-dns-tab") === name);
      });
      dnsPanels.forEach(function (panel) {
        panel.hidden = panel.getAttribute("data-dns-panel") !== name;
      });
    };
    dnsButtons.forEach(function (button) {
      button.addEventListener("click", function () {
        activateDns(button.getAttribute("data-dns-tab"));
      });
    });
  }

  // DHCP tabs (DHCPv4 / IPv6-Server / Statische Leases / Aktuelle Leases)
  var dhcpRoot = document.querySelector("[data-dhcp-tabs]");
  if (dhcpRoot) {
    var dhcpButtons = dhcpRoot.querySelectorAll("[data-dhcp-tab]");
    var dhcpPanels = document.querySelectorAll("[data-dhcp-panel]");
    var activateDhcp = function (name) {
      dhcpButtons.forEach(function (button) {
        button.classList.toggle("active", button.getAttribute("data-dhcp-tab") === name);
      });
      dhcpPanels.forEach(function (panel) {
        panel.hidden = panel.getAttribute("data-dhcp-panel") !== name;
      });
    };
    dhcpButtons.forEach(function (button) {
      button.addEventListener("click", function () {
        activateDhcp(button.getAttribute("data-dhcp-tab"));
      });
    });
  }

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

  // IDS tabs (Status & Modus / Custom-Regeln / SID-Deaktivierung / Alerts)
  var idsRoot = document.querySelector("[data-ids-tabs]");
  if (idsRoot) {
    var idsButtons = idsRoot.querySelectorAll("[data-ids-tab]");
    var idsPanels = document.querySelectorAll("[data-ids-panel]");
    var activateIds = function (name) {
      idsButtons.forEach(function (button) {
        button.classList.toggle("active", button.getAttribute("data-ids-tab") === name);
      });
      idsPanels.forEach(function (panel) {
        panel.hidden = panel.getAttribute("data-ids-panel") !== name;
      });
    };
    idsButtons.forEach(function (button) {
      button.addEventListener("click", function () {
        activateIds(button.getAttribute("data-ids-tab"));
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

  // System tabs
  var sysRoot = document.querySelector("[data-sys-tabs]");
  if (sysRoot) {
    var sysButtons = sysRoot.querySelectorAll("[data-sys-tab]");
    var sysPanels = document.querySelectorAll("[data-sys-panel]");
    var activateSys = function (name) {
      sysButtons.forEach(function (button) {
        button.classList.toggle("active", button.getAttribute("data-sys-tab") === name);
      });
      sysPanels.forEach(function (panel) {
        panel.hidden = panel.getAttribute("data-sys-panel") !== name;
      });
    };
    sysButtons.forEach(function (button) {
      button.addEventListener("click", function () {
        activateSys(button.getAttribute("data-sys-tab"));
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
          el.textContent = state;
          el.className = "badge " + (state === "active" ? "ok" : "bad");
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
    ctx.fillStyle = cssColor("--spark-bg", "#081019");
    ctx.fillRect(0, 0, w, h);
    ctx.strokeStyle = cssColor("--spark-grid", "rgba(255,255,255,0.08)");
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
    var rxColor = cssColor("--spark-rx", "#2dd4bf");
    var txColor = cssColor("--spark-tx", "#60a5fa");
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
            badge.textContent = st;
            badge.className = "badge " + (st === "up" ? "ok" : "warn");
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
  if (document.querySelector("[data-update-running]")) {
    window.setTimeout(function () { window.location.reload(); }, 5000);
  }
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
  var timer = null;
  var busy = false;

  function updateUnitVisibility() {
    if (!unitField || !sourceSelect) return;
    unitField.hidden = sourceSelect.value !== "unit";
  }

  function setLoading(on) {
    if (loading) loading.hidden = !on;
    if (status) {
      status.textContent = on ? tr("Verarbeite Logs…", "Processing logs…") : tr("Bereit", "Ready");
      status.className = "badge " + (on ? "warn" : "");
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
        if (output) output.textContent = data.output || tr("Keine Logeinträge.", "No log entries.");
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
        if (output && followBox && followBox.checked) {
          output.scrollTop = output.scrollHeight;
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

  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    updateUnitVisibility();
    loadLogs();
    scheduleFollow();
  });
  if (sourceSelect) sourceSelect.addEventListener("change", updateUnitVisibility);
  if (followBox) followBox.addEventListener("change", scheduleFollow);
  updateUnitVisibility();
  if (followBox && followBox.checked) scheduleFollow();
})();
