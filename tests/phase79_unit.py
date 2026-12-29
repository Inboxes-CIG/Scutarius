"""Phase 79 unit tests: IPsec site-to-site peers with dynamic remote (%any)."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import ipsecprofiles  # noqa: E402
import s2s as s2smod  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def expect_error(name: str, fn, fragment: str = "") -> None:
    try:
        fn()
    except s2smod.S2sError as exc:
        check(name, fragment in str(exc), str(exc))
    except Exception as exc:  # noqa: BLE001
        check(name, False, f"{type(exc).__name__}: {exc}")
    else:
        check(name, False, "kein S2sError")


def conn_raw(**overrides) -> dict:
    raw = {
        "id": "p79conn00001",
        "name": "p79-dyn",
        "enabled": "on",
        "dynamic_remote": "on",
        "remote_host": "",
        "local_id": "fw01.example",
        "remote_id": "branch79@example",
        "version": "2",
        "auth": "psk",
        "psk": "p79-secret-123",
        "proposals": "",
        "esp_proposals": "",
        "mode": "policy",
        "local_ts": "192.168.56.0/24",
        "remote_ts": "192.168.79.0/24",
        "dpd_delay": "30s",
        "dpd_action": "restart",
        "start_action": "trap",
        "mobike": "off",
    }
    raw.update(overrides)
    return raw


# --------------------------------------------------------------- normalization
default = s2smod.default_connection()
check(
    "Default IPsec connection stays non-dynamic with fixed remote host",
    default.get("dynamic_remote") is False and default.get("remote_host") == "203.0.113.10",
    str(default),
)
dyn = s2smod.normalize_connection(conn_raw(), set())
check(
    "Dynamic connection accepts empty remote host and forces responder settings",
    dyn["dynamic_remote"] is True
    and dyn["remote_host"] == ""
    and dyn["remote_id"] == "branch79@example"
    and dyn["mode"] == "policy"
    and dyn["vti_if"] == ""
    and dyn["mark"] == 0
    and dyn["version"] == 2
    and dyn["start_action"] == "none"
    and dyn["mobike"] is True
    and dyn["local_ts"] == ["192.168.56.0/24"]
    and dyn["remote_ts"] == ["192.168.79.0/24"],
    str(dyn),
)
dyn_marker = s2smod.normalize_connection(
    conn_raw(dynamic_remote="off", remote_host="%any"), set()
)
check(
    "remote_host=%any is recognized as dynamic remote",
    dyn_marker["dynamic_remote"] is True
    and dyn_marker["remote_host"] == ""
    and dyn_marker["mode"] == "policy",
    str(dyn_marker),
)
dyn_default_mode = s2smod.normalize_connection(conn_raw(mode=""), set())
check(
    "Dynamic connection without explicit mode defaults to policy",
    dyn_default_mode["mode"] == "policy",
    str(dyn_default_mode),
)
expect_error(
    "Dynamic connection rejects VTI mode",
    lambda: s2smod.normalize_connection(conn_raw(mode="vti"), set()),
    "Policy-based",
)
expect_error(
    "Dynamic connection rejects IKEv1",
    lambda: s2smod.normalize_connection(conn_raw(version="1"), set()),
    "IKEv2",
)
expect_error(
    "Dynamic connection requires explicit remote ID",
    lambda: s2smod.normalize_connection(conn_raw(remote_id=""), set()),
    "Remote-ID ist Pflicht",
)
expect_error(
    "Dynamic connection requires local traffic selector",
    lambda: s2smod.normalize_connection(conn_raw(local_ts=""), set()),
    "Traffic-Selector",
)
expect_error(
    "Dynamic connection requires remote traffic selector",
    lambda: s2smod.normalize_connection(conn_raw(remote_ts=""), set()),
    "Traffic-Selector",
)
expect_error(
    "Dynamic connection rejects wildcard remote selector",
    lambda: s2smod.normalize_connection(conn_raw(remote_ts="0.0.0.0/0"), set()),
    "0.0.0.0/0",
)
expect_error(
    "Non-dynamic connection still requires a remote host",
    lambda: s2smod.normalize_connection(
        conn_raw(dynamic_remote="off", remote_host=""), set()
    ),
    "Remote-Host",
)
fixed = s2smod.normalize_connection(
    conn_raw(dynamic_remote="off", remote_host="198.51.100.79", mode="vti"), set()
)
check(
    "Fixed-host connection keeps VTI, ID fallback and start action",
    fixed["dynamic_remote"] is False
    and fixed["remote_host"] == "198.51.100.79"
    and fixed["mode"] == "vti"
    and fixed["start_action"] == "trap"
    and fixed["mobike"] is False,
    str(fixed),
)

# --------------------------------------------------------------- state/render
state = s2smod.normalize_state(
    {"psk": "global-psk-123", "connections": [conn_raw()]}
)
normalized = state["connections"][0]
check(
    "Normalized dynamic state round-trips and allocates no VTI resources",
    s2smod.normalize_state(state) == state
    and normalized["vti_if"] == ""
    and normalized["mark"] == 0
    and s2smod.summary(state)["connections"] == 1,
    str(state),
)
conf = s2smod.render_connections(state)
check(
    "Dynamic connection renders remote_addrs=%any with receiver action",
    "remote_addrs = %any" in conf
    and "local_addrs = %any" in conf
    and "version = 2" in conf
    and "mobike = yes" in conf
    and "start_action = none" in conf
    and "local_ts = 192.168.56.0/24" in conf
    and "remote_ts = 192.168.79.0/24" in conf
    and "mark_in" not in conf
    and "mark_out" not in conf
    and "id = branch79@example" in conf,
    conf,
)
secrets = s2smod.render_secrets(state)
check(
    "Dynamic connection PSK secret binds both identities and never id2=%any",
    "id1 = fw01.example" in secrets
    and "id2 = branch79@example" in secrets
    and "secret = \"p79-secret-123\"" in secrets
    and "%any" not in secrets,
    secrets,
)
mixed = s2smod.normalize_state(
    {
        "psk": "global-psk-123",
        "connections": [
            conn_raw(id="p79conn00001", name="p79-dyn"),
            {
                **conn_raw(
                    id="p79conn00002",
                    name="p79-fixed",
                    dynamic_remote="off",
                    remote_host="198.51.100.80",
                    mode="vti",
                    version="2",
                ),
                "remote_ts": "192.168.80.0/24",
            },
        ],
    }
)
mixed_conf = s2smod.render_connections(mixed)
check(
    "Mixed dynamic and fixed connections render independently",
    mixed_conf.count("remote_addrs = %any") == 1
    and "remote_addrs = 198.51.100.80" in mixed_conf
    and mixed["connections"][0]["dynamic_remote"] is True
    and mixed["connections"][1]["dynamic_remote"] is False,
    mixed_conf,
)

# ---------------------------------------------------------------- profiles
profile_state = ipsecprofiles.normalize_state(
    {
        "version": 1,
        "proposals": [
            {
                "id": "aaaaaaaaaaaa",
                "name": "ike79",
                "kind": "ike",
                "value": "aes256gcm16-prfsha384-ecp384",
                "description": "",
            },
            {
                "id": "bbbbbbbbbbbb",
                "name": "esp79",
                "kind": "esp",
                "value": "aes256gcm16-ecp384",
                "description": "",
            },
        ],
        "profiles": [
            {
                "id": "cccccccccccc",
                "name": "v1-start",
                "description": "",
                "version": 1,
                "ike_proposal_id": "aaaaaaaaaaaa",
                "esp_proposal_id": "bbbbbbbbbbbb",
                "dpd_delay": "30s",
                "dpd_action": "restart",
                "start_action": "start",
                "mobike": False,
            }
        ],
    }
)
resolved = ipsecprofiles.resolve_connections(
    [conn_raw(profile_id="cccccccccccc")], profile_state
)[0]
check(
    "Dynamic connection profile resolution keeps IKEv2 + receiver + MOBIKE",
    resolved["version"] == 2
    and resolved["start_action"] == "none"
    and resolved["mobike"] is True,
    str(resolved),
)
_ = copy.deepcopy(resolved)  # keep explicit no-shared-state check style

# -------------------------------------------------------------------- wiring
main_py = (APP / "main.py").read_text(encoding="utf-8")
s2s_form = (APP / "templates" / "s2s_form.html").read_text(encoding="utf-8")
ipsec_html = (APP / "templates" / "ipsec.html").read_text(encoding="utf-8")
app_js = (APP / "static" / "app.js").read_text(encoding="utf-8")
check(
    "S2S form offers dynamic remote checkbox and disables fixed-host fields",
    'name="dynamic_remote"' in s2s_form
    and "data-s2s-dynamic" in s2s_form
    and "Keine feste Remote-IP – Partner baut Verbindung auf (dynamisch / %any)" in s2s_form
    and "data-s2s-host" in s2s_form
    and "data-s2s-remote-id" in s2s_form
    and "data-s2s-vti" in s2s_form
    and "data-s2s-dynamic-required" in s2s_form
    and 'name="local_ts"' in s2s_form
    and 'name="remote_ts"' in s2s_form,
)
check(
    "Main form parsing persists dynamic_remote and audit marks dynamic peers",
    '"dynamic_remote": form.get("dynamic_remote") == "on"' in main_py
    and 'remote_detail = "dynamic" if conn.get("dynamic_remote")' in main_py
    and 'remote={remote_detail}' in main_py,
)
check(
    "IPsec table shows dynamic badge and remote ID",
    'c.dynamic_remote' in ipsec_html
    and 'dynamisch / %any' in ipsec_html
    and 'Remote-ID:' in ipsec_html,
)
check(
    "S2S JS enforces policy mode, IKEv2, receiver, MOBIKE and required fields",
    "data-s2s-dynamic" in app_js
    and 'mode.value = "policy"' in app_js
    and 'version.value = "2"' in app_js
    and 'startAction.value = "none"' in app_js
    and "mobike.checked = true" in app_js
    and "host.required = !on" in app_js
    and "remoteId.required = on" in app_js
    and "field.required = on" in app_js
    and "syncDynamic();" in app_js,
)
check(
    "Changed IPsec templates keep balanced HTML/Jinja blocks",
    s2s_form.count("<label") == s2s_form.count("</label>")
    and s2s_form.count("{% if") == s2s_form.count("{% endif %}")
    and ipsec_html.count("<div") == ipsec_html.count("</div>")
    and ipsec_html.count("{% if") == ipsec_html.count("{% endif %}"),
)
missing_i18n = [
    (tp.name, key)
    for tp in (APP / "templates").glob("*.html")
    for key in i18n.extract_template_keys(tp.read_text(encoding="utf-8"))
    if key and key not in i18n_catalog.TEXT_EN
]
check(
    "Dynamic IPsec strings are translated to English",
    not missing_i18n
    and i18n_catalog.TEXT_EN.get("Keine feste Remote-IP – Partner baut Verbindung auf (dynamisch / %any)")
    == "No fixed remote IP – partner initiates connection (dynamic / %any)"
    and i18n_catalog.TEXT_EN.get("Remote-ID (Pflicht bei dynamisch; leer = Remote-Host)")
    == "Remote ID (required for dynamic; empty = remote host)"
    and i18n_catalog.RUNTIME_EN.get("Dynamischer Partner: IKEv2 ist erforderlich")
    == "Dynamic partner: IKEv2 is required"
    and i18n.translate_runtime(
        "Dynamischer Partner: Remote Netze duerfen kein 0.0.0.0/0 oder ::/0 enthalten", "en"
    )
    == "Dynamic partner: Remote networks must not contain 0.0.0.0/0 or ::/0",
    str(missing_i18n[:5]),
)

check("product version is 0.8.40", config.PRODUCT_VERSION == "0.8.40", config.PRODUCT_VERSION)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 79 unit tests passed.")
