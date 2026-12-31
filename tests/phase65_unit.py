"""Phase 65 unit tests: design system and Firewall reference migration."""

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
    theme_js = (APP / "static" / "theme.js").read_text(encoding="utf-8")
    base = (APP / "templates" / "base.html").read_text(encoding="utf-8")
    ui = (APP / "templates" / "_ui.html").read_text(encoding="utf-8")
    top_actions = (APP / "templates" / "_top_actions.html").read_text(encoding="utf-8")
    confirm = (APP / "templates" / "_confirm_dialog.html").read_text(encoding="utf-8")
    pending = (APP / "templates" / "_pending_banner.html").read_text(encoding="utf-8")
    firewall = (APP / "templates" / "firewall.html").read_text(encoding="utf-8")
    openconnect = (APP / "templates" / "openconnect.html").read_text(encoding="utf-8")
    interfaces = (APP / "templates" / "interfaces.html").read_text(encoding="utf-8")
    login = (APP / "templates" / "login.html").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")

    # ------------------------------------------------------- design tokens
    required_tokens = [
        "--ds-bg", "--ds-surface", "--ds-border", "--ds-text", "--ds-text-muted",
        "--ds-accent", "--ds-info", "--ds-success", "--ds-warning", "--ds-danger",
        "--ds-space-1", "--ds-space-4", "--ds-space-8",
        "--ds-font-sans", "--ds-font-mono", "--ds-text-xs", "--ds-text-2xl",
        "--ds-radius-md", "--ds-shadow-md", "--ds-focus", "--ds-z-dialog",
    ]
    check(
        "consolidated stylesheet defines semantic dark and light tokens",
        "html[data-theme=\"dark\"]" in css
        and "html[data-theme=\"light\"]" in css
        and all(token in css for token in required_tokens),
    )
    check(
        "design system styles buttons, badges, forms, tables, tabs, dialogs, drawers, feedback and toasts",
        all(sel in css for sel in (
            ".ds-btn", ".ds-status", ".ds-field", ".ds-form-grid", ".ds-table-wrap",
            ".ds-table thead th", "position: sticky", ".ds-tabs", ".ds-filter-bar",
            "dialog.ds-dialog", "dialog.ds-drawer", ".ds-toast", ".ds-feedback",
            ".ds-banner", ".ds-pending-banner", ".ds-empty", ".ds-confirm-dialog",
        ))
        and "position: fixed; inset: 0; margin: auto" in css
        and "position: sticky; top: 0" in css,
    )
    status_classes = ["--ok", "--up", "--warn", "--danger", "--down", "--info", "--pending", "--degraded", "--disabled", "--unknown", "--neutral"]
    check(
        "status states are visually distinct and include icon/text slots",
        all(("ds-status" + item) in css for item in status_classes)
        and "fallback = {'ok': 'check-circle'" in ui
        and "'pending': 'clock'" in ui
        and "'degraded': 'alert-triangle'" in ui
        and "'disabled': 'minus-circle'" in ui
        and "'unknown': 'help-circle'" in ui
        and "'down': 'x-circle'" in ui,
    )
    check(
        "design system includes responsive and reduced-motion rules",
        "@media (max-width: 900px)" in css
        and "@media (max-width: 600px)" in css
        and "prefers-reduced-motion" in css
        and "width: min(520px, 100vw)" in css,
    )

    # --------------------------------------------------------- inline icons
    check(
        "shared UI macro provides inline SVG icons instead of emojis",
        "<svg class=" in ui
        and "stroke=\"currentColor\"" in ui
        and "aria-hidden=\"true\"" in ui
        and all(name in ui for name in ("'sun'", "'moon'", "'shield'", "'plus'", "'trash'", "'grip'", "'search'"))
        and "theme-icon-sun" in top_actions
        and "theme-icon-moon" in top_actions
        and "theme-icon-sun" in login
        and "🌍" not in base
        and "☀" not in base
        and "textContent" not in theme_js,
    )
    check(
        "base shell includes skip link, design system, reusable JS, toasts, confirm dialog and shared header",
        'href="/static/style.css' in base
        and "design-system.css" not in base
        and not (APP / "static" / "design-system.css").exists()
        and base.index("ui.js") < base.index("app.js")
        and 'href="#main-content"' in base
        and 'id="main-content"' in base
        and "data-toast-region" in base
        and '{% include "_confirm_dialog.html" %}' in base
        and '{% include "_top_actions.html" %}' in base
        and "{% block page_header %}" in base
        and "WebGUI nur im LAN/VPN erreichbar" not in base,
    )
    check(
        "no external CDN or network resources are referenced by the migrated UI",
        not re.search(r'(?:src|href)=["\']https?://', base + login + firewall + ui + top_actions + confirm + pending)
        and "fonts.googleapis" not in css
        and "cdn." not in (css + ui_js + app_js).lower(),
    )

    # ----------------------------------------------------- reusable JS UI
    check(
        "reusable UI component handles native dialogs with server fallback URLs",
        "showModal" in ui_js
        and "data-dialog-open" in ui_js
        and "data-dialog-close" in ui_js
        and "data-clean-url" in ui_js
        and "data-drawer-open" in ui_js
        and "dialog.ds-dialog[open], dialog.ds-drawer[open]" in ui_js,
    )
    check(
        "reusable confirm dialog and toasts replace native confirm/alert",
        "ds-confirm-dialog" in confirm
        and "data-confirm-message" in confirm
        and "data-confirm-accept" in confirm
        and "requestSubmit" in ui_js
        and "ScutariusUI.toast" in app_js
        and "window.confirm" not in app_js
        and "window.alert" not in app_js
        and "window.confirm" not in ui_js
        and "window.alert" not in ui_js
        and "data-confirm-tone" in firewall
        and "data-confirm-action" in firewall,
    )
    check(
        "table component provides search, filters, sorting, result count and empty-match row",
        "initDataTables" in ui_js
        and "data-ds-table-search" in ui_js
        and "data-ds-table-filter" in ui_js
        and "data-ds-sort" in ui_js
        and "data-ds-table-count" in ui_js
        and "data-ds-table-nomatch" in ui_js
        and "localeCompare" in ui_js
        and "_dsResetSort" in app_js,
    )
    check(
        "repeated tab logic uses the shared tab component",
        "initLegacyTabs" in ui_js
        and "ScutariusUI.initLegacyTabs([" in app_js
        and 'root: "[data-oc-tabs]"' in app_js
        and 'root: "[data-dhcp-tabs]"' in app_js
        and 'root: "[data-ipsec-tabs]"' in app_js
        and app_js.count("activate = function") == 0,
    )
    check(
        "pending network banner has countdown and confirm/rollback forms",
        "ds-pending-banner" in pending
        and "data-countdown-until" in pending
        and "data-countdown-target" in pending
        and 'action="/interfaces/confirm"' in pending
        and 'action="/interfaces/rollback"' in pending
        and "initPending" in ui_js
        and "setInterval(tick, 1000)" in ui_js
        and '{% include "_pending_banner.html" %}' in interfaces
        and '"Netzwerk-Aenderung wartet auf Bestaetigung"' not in interfaces,
    )

    # ------------------------------------------------ firewall reference page
    check(
        "Firewall page uses unified title/description/status/action header and link tabs",
        "{% block page_header %}" in firewall
        and 'class="ds-page-head"' in firewall
        and 'class="ds-breadcrumb"' in firewall
        and 'class="ds-page-title"' in firewall
        and 'class="ds-page-desc"' in firewall
        and 'class="ds-page-actions"' in firewall
        and 'class="ds-page-meta"' in firewall
        and 'class="ds-tabs"' in firewall
        and 'href="{{ filter_url }}"' in firewall
        and 'href="{{ nat_url }}"' in firewall
        and 'href="{{ lists_url }}"' in firewall
        and "data-fw-panel=\"nat\"" in firewall,
    )
    check(
        "Firewall tables have toolbars, sticky headers, sorting, empty states and row actions",
        firewall.count('class="ds-filter-bar"') >= 4
        and firewall.count('data-ds-table=') >= 4
        and 'class="ds-table-wrap"' in firewall
        and firewall.count('data-col=') >= 9
        and firewall.count('class="ds-row-actions"') >= 4
        and firewall.count('class="ds-empty"') >= 3
        and "data-ds-table-nomatch" in firewall
        and 'data-ds-sort="proto"' in firewall
        and 'data-ds-sort="desc"' in firewall
        and "data-reorder-status" in firewall,
    )
    check(
        "Firewall add/edit forms are native dialogs with query-string fallback",
        firewall.count("{% call ui.dialog(") >= 8
        and all(dialog_id in firewall for dialog_id in (
            "chain-add", "filter-add", "edit-rule", "srcnat-add", "edit-srcnat",
            "dstnat-add", "edit-dstnat", "list-add", "edit-list",
        ))
        and 'dialog=filter-add' in firewall
        and 'dialog=chain-add' in firewall
        and 'dialog=srcnat-add' in firewall
        and 'dialog=dstnat-add' in firewall
        and 'dialog=list-add' in firewall
        and 'data-dialog-open="filter-add"' in firewall
        and '<details class="add-rule"' not in firewall
        and 'href="{{ filter_url }}" data-dialog-close' in firewall,
    )
    check(
        "Firewall routes, CSRF, family fields and server validation remain wired",
        firewall.count("<form") == firewall.count('name="family"')
        and all(action in firewall for action in (
            "/firewall/reload", "/firewall/chain/add", "/firewall/chain/delete",
            "/firewall/filter/add", "/firewall/filter/update", "/firewall/filter/delete",
            "/firewall/filter/defaults", "/firewall/nat/srcnat/add", "/firewall/nat/srcnat/update",
            "/firewall/nat/srcnat/delete", "/firewall/nat/dstnat/add", "/firewall/nat/dstnat/update",
            "/firewall/nat/dstnat/delete", "/firewall/lists/add", "/firewall/lists/update",
            "/firewall/lists/delete",
        ))
        and firewall.count('name="csrf"') == firewall.count("<form")
        and "open_dialog = request.query_params.get(\"dialog\", \"\")" in main_py
        and "filter_url=_firewall_url(family, \"filter\")" in main_py
        and "nat_url=_firewall_url(family, \"nat\")" in main_py
        and "lists_url=_firewall_url(family, \"lists\")" in main_py
        and "Filterregel gehoert zur anderen Adressfamilie" in main_py,
    )
    check(
        "destructive confirmations name the concrete object and use danger tone",
        all(s in firewall for s in (
            "Chain „{{ chain }}“ löschen?",
            "Filterregel „{{ r.get('desc') or (r.action ~ ' ' ~ r.proto) }}“",
            "srcnat-Regel „{{ r.desc or (r.action ~ ' nach ' ~ (r.to or r.oif or wan)) }}“ löschen?",
            "Portfreigabe „{{ r.desc or (r.proto|upper ~ ' ' ~ r.ext_port ~ ' → ' ~ r.int_ip ~ ':' ~ r.int_port) }}“ löschen?",
            "Adressliste „{{ lst.name }}“ löschen?",
            'data-confirm-tone="danger"',
        ))
        and "Filterregel loeschen?" not in firewall
        and "srcnat-Regel loeschen?" not in firewall
        and "Portfreigabe loeschen?" not in firewall,
    )
    check(
        "Firewall page does not expose secret or credential fields",
        not any(token in firewall.lower() for token in ("password", "secret", "private_key", "pre_shared", "preshared"))
        and "secret" not in main_py.split("def firewall(", 1)[1].split("\n@app.", 1)[0].lower(),
    )

    # ---------------------------------------- complex objects use drawers
    check(
        "OpenConnect group form uses a native side drawer with fallback",
        'class="ds-drawer ds-drawer--wide" id="group-drawer"' in openconnect
        and "open_dialog == 'group-add'" in openconnect
        and 'href="/openconnect?tab=groups&amp;dialog=group-add#group-drawer"' in openconnect
        and 'data-dialog-open="group-drawer"' in openconnect
        and "openconnect/groups/add" in openconnect
        and "openconnect/groups/update" in openconnect
        and "open_dialog = request.query_params.get(\"dialog\", \"\")" in main_py
        and "\"group-add\"," in main_py
        and "\"group-rule-add\"," in main_py
        and "\"ldap-user-add\"," in main_py,
    )
    check(
        "Interfaces edit form uses a native side drawer while keeping routes",
        'class="ds-drawer ds-drawer--wide" id="edit"' in interfaces
        and 'data-clean-url="/interfaces?tab=ifaces"' in interfaces
        and 'action="/interfaces/update"' in interfaces
        and 'action="/interfaces/add"' in interfaces
        and "data-add-chooser" in interfaces,
    )

    # --------------------------------------------------- translation/no secrets
    check(
        "All templates including new UI component texts have English translations",
        all(
            key in i18n_catalog.TEXT_EN
            for page in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(page.read_text(encoding="utf-8"))
        )
        and i18n_catalog.TEXT_EN.get("Zum Inhalt springen") == "Skip to content"
        and i18n_catalog.TEXT_EN.get("Filterregeln:") == "Filter rules:",
    )
    check("product version is 0.8.57", config.PRODUCT_VERSION == "0.8.57", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 65 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
