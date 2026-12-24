"""Phase 67 unit tests: OpenConnect lockout/failure log, disconnect button, mobile nav."""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import openconnect as oc  # noqa: E402
import vpnlog  # noqa: E402

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


templates = {p.name: p.read_text(encoding="utf-8") for p in (APP / "templates").glob("*.html")}
main_py = (APP / "main.py").read_text(encoding="utf-8")
root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
helper = (REPO / "provision" / "helper" / "scutarius-vpn-auth").read_text(encoding="utf-8")
ui_js = (APP / "static" / "ui.js").read_text(encoding="utf-8")
css = (APP / "static" / "style.css").read_text(encoding="utf-8")

# ------------------------------------------------------- OpenConnect settings
defaults = oc.default_settings()
check(
    "OpenConnect defaults include lockout policy",
    defaults["lockout_enabled"] is True
    and defaults["lockout_attempts"] == 5
    and defaults["lockout_minutes"] == 15,
    str(defaults),
)
normalized = oc.normalize_settings(
    {"lockout_enabled": False, "lockout_attempts": "3", "lockout_minutes": "30"}
)
check(
    "OpenConnect lockout settings normalize",
    normalized["lockout_enabled"] is False
    and normalized["lockout_attempts"] == 3
    and normalized["lockout_minutes"] == 30,
    str(normalized),
)
for bad in ({"lockout_attempts": 0}, {"lockout_attempts": 21}, {"lockout_minutes": 0}, {"lockout_minutes": 1441}):
    try:
        oc.normalize_settings(bad)
    except oc.OpenConnectError:
        pass
    else:
        check(f"invalid lockout setting rejected {bad}", False)

groups = oc.default_groups_state("10.30.0.0/24")
auth_cfg = oc.render_auth_config(
    groups,
    oc.default_ldap_settings(),
    oc.default_radius_settings(),
    oc.default_totp_state(),
    {**defaults, "lockout_enabled": True, "lockout_attempts": 7, "lockout_minutes": 45},
)
check(
    "auth.json carries lockout policy for PAM helper",
    '"lockout"' in auth_cfg
    and '"enabled": true' in auth_cfg
    and '"attempts": 7' in auth_cfg
    and '"seconds": 2700' in auth_cfg,
    auth_cfg[-400:],
)
check(
    "OpenConnect settings route parses lockout fields",
    '"lockout_enabled": form.get("lockout_enabled") == "on"' in main_py
    and 'form.get("lockout_attempts", "5")' in main_py
    and 'form.get("lockout_minutes", "15")' in main_py,
)

# ------------------------------------------------------- PAM helper lockout
check(
    "PAM helper implements per-IP failure tracking and lockout",
    "AUTH_STATE_FILE = Path(\"/etc/scutarius/vpn-auth-state.json\")" in helper
    and "def auth_record_failure(" in helper
    and "def auth_lock_for(" in helper
    and "def auth_record_blocked(" in helper
    and "def auth_clear_ip(" in helper
    and "def normalize_client_ip(" in helper
    and 'os.environ.get(name, "")' in helper
    and '"PAM_RHOST"' in helper
    and "auth_blocked" in helper
    and "auth_fail" in helper
    and "bad_credentials" in helper
    and "totp_required" in helper
    and "IP {ip or '-'} nach" in helper
    and 'Login blockiert: IP {ip} gesperrt bis ' in helper
    and "os.chmod(tmp_name, 0o640)" in helper,
    "helper lockout functions missing",
)
check(
    "PAM helper never writes the supplied password to state/log",
    'event = {\n            "service": "openconnect",\n            "type": "auth_fail",\n            "time": now,\n            "ip": ip,\n            "user": user,\n            "reason": reason[:40],\n            "attempts": count,\n        }' in helper
    and "password=" not in helper.split("def auth_record_failure(", 1)[1].split("def auth_clear_ip(", 1)[0],
)

# ---------------------------------------------- roothelper status/log/unban
check(
    "Root helper exposes OC session disconnect and IP unban",
    "def ocserv_disconnect(" in root_py
    and '["occtl", "-s", str(OCSERV_OCCTL_SOCKET), "disconnect", "id", ident]' in root_py
    and '["occtl", "-s", str(OCSERV_OCCTL_SOCKET), "disconnect", "user", user]' in root_py
    and "def vpn_auth_unban(" in root_py
    and '"unblock"' in root_py
    and 'elif action == "ocserv-disconnect":' in root_py
    and 'elif action == "vpn-auth-unban":' in root_py
    and "def _vpn_auth_state_view(" in root_py
    and '"auth": _vpn_auth_state_view()' in root_py
    and "occtl_session" not in root_py,
)
check(
    "Main has disconnect and lockout clear routes plus combined events",
    '@app.post("/openconnect/sessions/disconnect")' in main_py
    and '@app.post("/openconnect/lockout/clear")' in main_py
    and 'json_call, "ocserv-disconnect"' in main_py
    and 'json_call, "vpn-auth-unban"' in main_py
    and "oc_events=oc_events[:600]" in main_py
    and "auth_lockouts=auth_state.get(\"lockouts\") or []" in main_py
    and "vpnlogmod.openconnect_events(vpn_log)" in main_py,
)

# --------------------------------------------------------- OpenConnect UI
oc_html = templates["openconnect.html"]
check(
    "OpenConnect UI exposes lockout settings, disconnect button and failure log",
    'name="lockout_enabled"' in oc_html
    and 'name="lockout_attempts"' in oc_html
    and 'name="lockout_minutes"' in oc_html
    and "Brute-Force-Schutz" in oc_html
    and 'action="/openconnect/sessions/disconnect"' in oc_html
    and "Trennen" in oc_html
    and 'data-ds-table="oc-log"' in oc_html
    and 'data-ds-table="oc-lockouts"' in oc_html
    and 'action="/openconnect/lockout/clear"' in oc_html
    and "Anmeldefehler" in oc_html
    and "IP gesperrt" in oc_html
    and "oc_events" in oc_html
    and "vpn_log.openconnect.events|list|reverse|list" not in oc_html
    and 'e.event_kind ==' in oc_html,
)

# ------------------------------------------------------- anonymous filtering
state = vpnlog.default_state()
vpnlog.record_openconnect_snapshot(
    state,
    [
        {"id": "x1", "user": "(none)", "remote_ip": "203.0.113.9", "raw_connected_at": 1000},
        {"id": "x2", "user": "admincig", "group": "vpn-homeoffice", "group_label": "HomeOffice", "remote_ip": "203.0.113.9", "vpn_ip": "10.30.0.22", "raw_connected_at": 1000},
    ],
    now=1010,
)
check(
    "OpenConnect log ignores anonymous placeholder sessions",
    len(state["openconnect"]["active"]) == 1
    and "x1" not in " ".join(state["openconnect"]["active"].keys())
    and len([e for e in vpnlog.openconnect_events(state) if e.get("user") == "admincig"]) == 1
    and all(e.get("user") not in ("(none)", "", "-") for e in vpnlog.openconnect_events(state)),
    str(state["openconnect"]),
)
old_state = vpnlog.normalize_state(
    {
        "openconnect": {
            "active": {"x": {"user": "(none)", "since": 1}},
            "events": [
                {"service": "openconnect", "type": "connect", "time": 1, "user": "(none)"},
                {"service": "openconnect", "type": "connect", "time": 2, "user": "okuser"},
            ],
        }
    }
)
check(
    "Old anonymous entries are hidden from OpenConnect event list",
    [e["user"] for e in vpnlog.openconnect_events(old_state)] == ["okuser"]
    and not old_state["openconnect"]["active"],
)

# --------------------------------------------------------------- mobile nav
base_html = templates["base.html"]
check(
    "Mobile navigation is collapsible via hamburger drawer",
    'class="mobile-topbar"' in base_html
    and "data-nav-toggle" in base_html
    and 'id="app-sidebar"' in base_html
    and "data-nav-close" in base_html
    and "nav-scrim" in base_html
    and 'aria-controls="app-sidebar"' in base_html
    and "function initMobileNav()" in ui_js
    and "document.body.classList.toggle(\"nav-open\", open)" in ui_js
    and "window.innerWidth > 900" in ui_js
    and "body.nav-open .sidebar" in css
    and "transform: translateX(-105%)" in css
    and "visibility: hidden" in css
    and "flex-direction: row" not in css.split("@media (max-width: 900px)", 1)[1].split("}", 1)[0],
)
check(
    "Mobile navigation labels are translated",
    "Menü öffnen" in base_html and "Menü schließen" in base_html
    and "req.lang" not in base_html,
)
import i18n_catalog  # noqa: E402

check(
    "OpenConnect status labels have runtime English translations",
    all(
        key in i18n_catalog.RUNTIME_EN
        for key in (
            "Anmeldefehler",
            "Angemeldet",
            "Abgemeldet",
            "IP gesperrt",
            "Sperre aufgehoben",
            "Trennen",
        )
    ),
)

check("product version is 0.8.28", config.PRODUCT_VERSION == "0.8.28", config.PRODUCT_VERSION)

print()
if failures:
    print(f"FAILURES ({len(failures)}): " + "; ".join(failures))
    raise SystemExit(1)
print("All Phase 67 unit tests passed.")
