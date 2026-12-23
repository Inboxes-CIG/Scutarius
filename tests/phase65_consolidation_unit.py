"""Phase 65 consolidation tests: single CSS system, shell/nav, second reference pages, interaction rules."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {str(detail)[:1200]}")
        FAILURES.append(name)


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def main() -> int:
    config = load("config")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    css = (APP / "static" / "style.css").read_text(encoding="utf-8")
    ui_js = (APP / "static" / "ui.js").read_text(encoding="utf-8")
    app_js = (APP / "static" / "app.js").read_text(encoding="utf-8")
    base = (APP / "templates" / "base.html").read_text(encoding="utf-8")
    firewall = (APP / "templates" / "firewall.html").read_text(encoding="utf-8")
    openconnect = (APP / "templates" / "openconnect.html").read_text(encoding="utf-8")
    dashboard = (APP / "templates" / "dashboard.html").read_text(encoding="utf-8")
    interfaces = (APP / "templates" / "interfaces.html").read_text(encoding="utf-8")
    ids = (APP / "templates" / "ids.html").read_text(encoding="utf-8")
    logs = (APP / "templates" / "logs.html").read_text(encoding="utf-8")
    blocklists = (APP / "templates" / "blocklists.html").read_text(encoding="utf-8")
    geoip = (APP / "templates" / "geoip.html").read_text(encoding="utf-8")
    multiwan = (APP / "templates" / "multiwan.html").read_text(encoding="utf-8")
    qos = (APP / "templates" / "qos.html").read_text(encoding="utf-8")
    account = (APP / "templates" / "account.html").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")

    check(
        "one authoritative stylesheet exists and is linked everywhere",
        (APP / "static" / "style.css").is_file()
        and not (APP / "static" / "design-system.css").exists()
        and "design-system.css" not in base
        and "design-system.css" not in (APP / "templates" / "login.html").read_text(encoding="utf-8")
        and base.count('rel="stylesheet"') == 1,
    )
    check(
        "consolidated stylesheet is flat, contrast-safe and free of gradients/glow/animations",
        "linear-gradient" not in css
        and "radial-gradient" not in css
        and "@keyframes" not in css
        and "glow" not in css.lower()
        and "backdrop-filter" not in css
        and "box-shadow: none" in css
        and html_light(css)
        and "--ds-accent" in css
        and "--ds-space-1" in css
        and "--ds-font-mono" in css,
    )
    check(
        "legacy compatibility variables are gone instead of duplicating the token system",
        not re.search(r"^\s*--(?:bg|panel|border|text|muted|accent|ok|warn|bad|radius|shadow):", css, re.M)
        and len(re.findall(r"^:root,\s*$", css, re.M)) == 1
        and len(re.findall(r'^html\[data-theme="light"\]\s*\{', css, re.M)) == 1,
    )

    check(
        "shell has flat single Firewall entry and shared page header blocks",
        'href="/firewall"' in base
        and "nav-group" not in base
        and "nav-subnav" not in base
        and "{% block page_header %}" in base
        and 'class="ds-page-head"' in base
        and "{% block page_description %}" in base
        and "{% block page_status %}" in base
        and '{% include "_top_actions.html" %}' in base
        and "{% block actions %}" in base,
    )
    check(
        "Firewall keeps deep links with in-page family segmented control and link tabs",
        'aria-label="Adressfamilie"' in firewall
        and 'href="/firewall?family=ipv4&amp;tab={{ active_tab }}"' in firewall
        and 'href="/firewall?family=ipv6&amp;tab={{ active_tab }}"' in firewall
        and 'href="{{ filter_url }}" data-ds-tab="filter"' in firewall
        and "data-fw-panel=\"nat\"" in firewall
        and 'class="ds-btn" type="submit">{{ ui.icon(\'refresh\', 15) }} Neu laden' in firewall,
    )

    check(
        "OpenConnect uses unified header, link tabs, local user dialogs and inline group-rule view",
        "{% block page_header %}" in openconnect
        and 'href="/openconnect?tab=server" data-oc-tab="server"' in openconnect
        and 'href="/openconnect?tab=radii" data-oc-tab="radius"' not in openconnect
        and 'href="/openconnect?tab=radius" data-oc-tab="radius"' in openconnect
        and "ui.dialog('user-add'" in openconnect
        and "ui.dialog('edit-user'" in openconnect
        and 'data-dialog-open="user-add"' in openconnect
        and "show_group_rules = edit_group and" in openconnect
        and "edit_group and not show_group_rules" in openconnect
        and 'id="group-rules"' in openconnect
        and "data-ds-table=\"oc-users\"" in openconnect
        and "data-ds-table=\"oc-sessions\"" in openconnect
        and "data-ds-table=\"oc-groups\"" in openconnect
        and openconnect.count("<details class=\"ds-help\"") >= 4
        and "open_dialog not in (" in main_py
        and "\"group-rule-add\"," in main_py
        and "data-confirm=" not in openconnect.split("id=\"group-drawer\"", 1)[1].split("</dialog>", 1)[0]
        and "data-confirm=" not in openconnect.split("ui.dialog('edit-user'", 1)[1].split("{% endcall %}", 1)[0],
    )
    check(
        "Dashboard prioritizes operations, real data and collapsed details",
        "Operativer Zustand" in dashboard
        and dashboard.index('id="dash-ops-title"') < dashboard.index('<h2>Interfaces und Traffic</h2>') < dashboard.index('id="dash-vpn-sec-title"') < dashboard.index('id="dash-res-title"') < dashboard.index('id="dashboard-details"')
        and "Management-Zugriff" in dashboard
        and "Kritische Alerts" in dashboard
        and "Netzwerkbestätigung" in dashboard
        and '{% include "_pending_banner.html" %}' in dashboard
        and "critical_alerts" in main_py
        and "pending_raw = store.load(\"pending.json\", None)" in main_py
        and "gui_access_enabled" in main_py
        and "'unbekannt'" in dashboard
        and "telemetry.cpu_pct if telemetry else '0.0'" not in dashboard
        and '<details class="card ds-card" id="dashboard-details">' in dashboard
        and "data-dash=\"cpu-pct\"" in dashboard
        and "data-iface-rx-rate" in dashboard
        and "data-dash-procs" in dashboard
        and "data-svc=\"{{ unit }}\"" in dashboard,
    )
    check(
        "Interfaces uses link tabs, drawers and prominent pending banner",
        '{% include "_pending_banner.html" %}' in interfaces
        and 'id="pending"' in (APP / "templates" / "_pending_banner.html").read_text(encoding="utf-8")
        and ".ds-pending-banner { position: sticky" in css
        and 'href="/interfaces?tab=ifaces" data-net-tab="ifaces"' in interfaces
        and 'href="/interfaces?tab=vrrp" data-net-tab="vrrp"' in interfaces
        and 'class="ds-drawer ds-drawer--wide" id="edit"' in interfaces
        and 'class="ds-drawer ds-drawer--wide" id="edit-vrrp"' in interfaces
        and 'data-confirm-tone="danger"' in interfaces,
    )
    check(
        "IDS separates sections, uses link tabs, dialog rules and collapsed help",
        '{% block page_description %}' in ids
        and '{% block page_status %}' in ids
        and 'href="/ids?tab=status" data-ids-tab="status"' in ids
        and 'href="/ids?tab=alerts" data-ids-tab="alerts"' in ids
        and "ui.dialog('rule-add'" in ids
        and "ui.dialog('edit-rule'" in ids
        and 'data-dialog-open="rule-add"' in ids
        and 'open_dialog not in ("rule-add",)' in main_py
        and ids.count("<details class=\"ds-help\"") >= 5
        and 'data-panel="eve"' not in ids
        and "data-ids-panel=\"eve\"" in ids,
    )
    check(
        "Logs uses shared filters/tables and follow pause with new-entry action",
        'class="tabs ds-tabs"' in logs
        and logs.count('class="ds-filter-bar"') >= 3
        and 'class="ds-table-wrap"' in logs
        and 'data-logs-new' in logs
        and 'data-logs-follow-state' in logs
        and "Follow-Modus:" in logs
        and "paused = true" in app_js
        and "pendingOutput" in app_js
        and "Neue Einträge anzeigen" in (APP / "i18n_catalog.py").read_text(encoding="utf-8")
        and "ScutariusUI.setStatus(status" in app_js,
    )
    check(
        "Security/network pages use unified headers, status, help, filter bars and shared tables",
        all("{% block page_description %}" in page and "{% block page_status %}" in page and "{% block actions %}" in page for page in (blocklists, geoip, multiwan, qos))
        and 'class="ds-page-meta"' in blocklists
        and 'class="ds-page-meta"' in geoip
        and 'class="ds-page-meta"' in multiwan
        and 'class="ds-page-meta"' in qos
        and 'data-ds-table="bl-lists"' in blocklists
        and 'class="ds-filter-bar"' in blocklists
        and '<details class="ds-help"' in blocklists
        and 'data-confirm-tone="danger"' in blocklists
        and '<details class="add-rule"' not in blocklists
        and '<details class="ds-help"' in geoip
        and 'data-geoip-filter' in geoip
        and 'data-geoip-country="{{ c.search|lower }}"' in geoip
        and 'class="ds-country-grid"' in geoip
        and 'data-ds-table="geo-ip"' not in geoip
        and 'data-ds-table="mw-providers"' in multiwan
        and 'class="ds-filter-bar"' in multiwan
        and 'data-confirm-tone="danger"' in multiwan
        and '<details class="add-rule"' not in multiwan
        and 'id="edit-qos"' in qos
        and 'data-ds-table="qos-interfaces"' in qos
        and 'data-ds-table="qos-classes"' in qos
        and 'class="ds-filter-bar"' in qos
        and '<details class="ds-help"' in qos
        and 'data-confirm-tone="danger"' in qos
        and '<details class="add-rule"' not in qos
        and 'ui.dialog(\'bl-add\'' in blocklists
        and 'data-dialog-open="bl-add"' in blocklists
        and 'ui.drawer(\'provider-add\'' in multiwan
        and 'ui.drawer(\'edit-provider\'' in multiwan
        and 'data-drawer-open="provider-add"' in multiwan
        and 'ui.dialog(\'qos-add\'' in qos
        and 'ui.drawer(\'class-add\'' in qos
        and 'ui.drawer(\'edit-class\'' in qos
        and 'open_dialog not in ("bl-add",)' in main_py
        and 'open_dialog not in ("provider-add",)' in main_py
        and 'open_dialog not in ("qos-add", "class-add")' in main_py
        and 'mw_health' in multiwan
        and 'health[status if status in ("up", "down") else "unknown"] += 1' in main_py
        and 'add_target = "/blocklists?dialog=bl-add#bl-add"' in main_py
        and 'add_target = "/multiwan?dialog=provider-add#provider-add"' in main_py
        and 'add_target = "/qos?dialog=qos-add#qos-add"' in main_py
        and '.ds-country-grid {' in css
        and "{% block page_description %}" in account
        and "{% block page_status %}" in account
        and 'class="ds-form-grid"' in account
        and 'action="/account/password"' in account
        and '<details class="add-rule"' not in account,
    )
    check(
        "Interaction rules are enforced centrally: dirty dialogs, validation, draft restore, double-submit guard",
        "showDiscardPrompt" in ui_js
        and "requestCloseDialog" in ui_js
        and "Ungespeicherte Änderungen" in ui_js
        and "initValidation" in ui_js
        and "ds-form-error-summary" in ui_js
        and "ds-field-error" in ui_js
        and "initDrafts" in ui_js
        and "sessionStorage" in ui_js
        and "initSubmitGuard" in ui_js
        and "__dsSubmitting" in ui_js
        and "dialog.ds-dialog[open] {\n    width: 100vw" in css
        and "dialog.ds-drawer[open] {\n    width: 100vw; max-width: 100vw; height: 100dvh; max-height: 100dvh;" in css
        and "initPageDirtyGuard" in ui_js
        and "if (event.defaultPrevented) return;" in ui_js
        and 'fields.push([el.name, el.checked ? "1" : "0"])' in ui_js
        and "function initPageDirtyGuard" in ui_js
        and "form_target = _firewall_url(family, \"filter\", dialog=\"filter-add\")" in main_py
        and "edit_target = _firewall_url(family, \"filter\", edit_rule=rule_id)" in main_py
        and "error_target = \"/openconnect?tab=users&dialog=user-add#user-add\"" in main_py
        and "add_target = \"/ids?tab=rules&dialog=rule-add#rule-add\"" in main_py,
    )
    check(
        "All remaining pages and add panels are migrated to dialogs/drawers",
        not any(
            '<details class="add-rule"' in (APP / "templates" / name).read_text(encoding="utf-8")
            for name in (
                "wireguard.html", "ipsec.html", "dhcp_static_panel.html", "dns_server_panel.html",
                "dnsfilter_panel.html", "ddns_panel.html", "scripts.html", "diagnose.html",
                "system.html", "routing.html", "interfaces.html", "openconnect.html",
            )
        )
        and "ui.drawer('add-iface-panel'" in interfaces
        and "ui.dialog('zone-add'" in interfaces
        and "ui.dialog('edit-ldap-user'" in openconnect
        and "ui.dialog('group-rule-add'" in openconnect
        and "ui.drawer('add-cert-panel'" in (APP / "templates" / "system.html").read_text(encoding="utf-8")
        and "ui.drawer('edit-pbr'" in (APP / "templates" / "routing.html").read_text(encoding="utf-8")
        and "ui.drawer('script-add'" in (APP / "templates" / "scripts.html").read_text(encoding="utf-8")
        and "ui.drawer('netwatch-add'" in (APP / "templates" / "diagnose.html").read_text(encoding="utf-8"),
    )
    check(
        "No external network resources or new frameworks were introduced",
        not re.search(r'(?:src|href)=["\']https?://', base + firewall + openconnect + dashboard + interfaces + ids + logs + blocklists + geoip + multiwan + qos + account)
        and "cdn." not in (css + ui_js + app_js).lower()
        and "bootstrap" not in (css + ui_js + app_js).lower()
        and "tailwind" not in (css + ui_js + app_js).lower(),
    )
    check(
        "All template texts including consolidated pages are translated",
        all(
            key in i18n_catalog.TEXT_EN
            for page in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(page.read_text(encoding="utf-8"))
        ),
    )
    check("version stays 0.8.25", config.PRODUCT_VERSION == "0.8.25", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 65 consolidation unit tests passed.")
    return 0


def html_light(css: str) -> bool:
    return 'html[data-theme="light"]' in css and 'html[data-theme="dark"]' in css


if __name__ == "__main__":
    raise SystemExit(main())
