"""Phase 51 unit tests: FQDN identity defaults and separate TOTP tab."""

from __future__ import annotations

import importlib.util
import sys
import urllib.parse
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def main() -> int:
    config = load("config")
    openconnect = load("openconnect")
    s2s = load("s2s")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    check(
        "effective_fqdn uses configured FQDN and falls back to hostname.lan",
        config.effective_fqdn({"fqdn": "edge.example.lan", "hostname": "edge"})
        == "edge.example.lan"
        and config.effective_fqdn({"fqdn": "", "hostname": "gw"}) == "gw.lan"
        and config.effective_fqdn({"hostname": "node"}) == "node.lan"
        and config.effective_fqdn({"hostname": ""}) == "fw01.lan",
    )

    expected_issuer = f"{config.effective_fqdn()} VPN"
    check(
        "TOTP issuer defaults to configured FQDN + VPN",
        openconnect.default_totp_issuer() == expected_issuer
        and openconnect.default_totp_issuer({"fqdn": "edge.example.lan"})
        == "edge.example.lan VPN",
        openconnect.default_totp_issuer(),
    )
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    uri = openconnect.build_otpauth_uri("alice", secret)
    parsed = urllib.parse.urlsplit(uri)
    query = urllib.parse.parse_qs(parsed.query)
    check(
        "TOTP otpauth URI uses FQDN issuer",
        parsed.path == "/" + urllib.parse.quote(f"{expected_issuer}:alice", safe=":")
        and query.get("issuer") == [expected_issuer],
        uri,
    )
    explicit = openconnect.build_otpauth_uri(
        "bob", secret, issuer="other.example.lan VPN"
    )
    explicit_parsed = urllib.parse.urlsplit(explicit)
    explicit_query = urllib.parse.parse_qs(explicit_parsed.query)
    check(
        "TOTP otpauth URI accepts explicit issuer",
        explicit_parsed.path == "/other.example.lan%20VPN:bob"
        and explicit_query.get("issuer") == ["other.example.lan VPN"],
        explicit,
    )

    fqdn_defaults = openconnect.default_radius_settings({"fqdn": "edge.example.lan"})
    check(
        "RADIUS NAS-Identifier default uses configured FQDN",
        fqdn_defaults["nas_id"] == "edge.example.lan"
        and openconnect.default_radius_settings()["nas_id"] == config.effective_fqdn(),
        str(fqdn_defaults),
    )
    long_fqdn = ("a" * 60) + ".example.lan"
    long_nas = openconnect.default_radius_settings({"fqdn": long_fqdn})["nas_id"]
    check(
        "RADIUS default NAS-Identifier stays within 64 characters",
        len(long_nas) <= 64 and long_nas and long_nas[0] == "a",
        long_nas,
    )
    normalized_radius = openconnect.normalize_radius_settings(
        {"enabled": False, "server": "", "secret": "", "nas_id": ""},
        {"groups": []},
        {"fqdn": "edge.example.lan"},
    )
    check(
        "RADIUS normalization accepts cfg and falls back to FQDN",
        normalized_radius["nas_id"] == "edge.example.lan",
        str(normalized_radius),
    )

    check(
        "Site-to-site default connection uses configured FQDN as local ID",
        s2s.default_connection()["local_id"] == config.effective_fqdn()
        and s2s.default_connection("custom.example.lan")["local_id"]
        == "custom.example.lan",
    )

    raw_conn = {
        "id": "abc123def456",
        "name": "site-test",
        "remote_host": "198.51.100.10",
    }
    conn = s2s.normalize_connection(raw_conn)
    explicit_conn = s2s.normalize_connection({**raw_conn, "local_id": "legacy-fw"})
    check(
        "Site-to-site local ID defaults to FQDN and keeps explicit values",
        conn["local_id"] == config.effective_fqdn()
        and explicit_conn["local_id"] == "legacy-fw",
        f"{conn['local_id']} / {explicit_conn['local_id']}",
    )
    fallback_state = {
        "connections": [
            {
                "name": "site-test",
                "enabled": True,
                "remote_host": "198.51.100.10",
                "remote_id": "peer01",
                "auth": "psk",
                "psk": "testing1234",
                "local_ts": ["192.168.56.0/24"],
                "remote_ts": ["192.168.77.0/24"],
            }
        ]
    }
    rendered_connections = s2s.render_connections(fallback_state)
    rendered_secrets = s2s.render_secrets(fallback_state)
    check(
        "S2S render fallbacks also use configured FQDN instead of fw01",
        f"id = {config.effective_fqdn()}" in rendered_connections
        and f"id1 = {config.effective_fqdn()}" in rendered_secrets
        and f"id2 = peer01" in rendered_secrets
        and "id = fw01\n" not in rendered_connections
        and "id1 = fw01\n" not in rendered_secrets,
        rendered_connections,
    )

    html = (APP / "templates" / "openconnect.html").read_text(encoding="utf-8")
    check(
        "OpenConnect has separate RADIUS and TOTP tabs and panels",
        'data-oc-tab="radius">RADIUS</a>' in html
        and 'data-oc-tab="totp">TOTP</a>' in html
        and 'data-oc-tab="auth"' not in html
        and 'data-oc-panel="radius"' in html
        and 'data-oc-panel="totp"' in html
        and 'data-oc-panel="auth"' not in html,
    )
    radius_start = html.index('data-oc-panel="radius"')
    totp_start = html.index('data-oc-panel="totp"')
    radius_panel = html[radius_start:totp_start]
    totp_panel = html[totp_start:]
    check(
        "RADIUS panel contains RADIUS and TOTP panel contains TOTP",
        "RADIUS-Client" in radius_panel
        and "TOTP als zweiter Faktor" not in radius_panel
        and "TOTP als zweiter Faktor" in totp_panel
        and "RADIUS-Client" not in totp_panel,
    )
    check(
        "Edit/list links and status text point to the split tabs",
        "tab=radius&amp;edit_radius_user=" in radius_panel
        and "tab=totp&amp;edit_totp=" in totp_panel
        and "Tab TOTP" in html
        and "RADIUS &amp; TOTP" not in html,
    )

    main_py = (APP / "main.py").read_text(encoding="utf-8")
    check(
        "OpenConnect page accepts radius/totp tabs and keeps old auth alias",
        'if active_tab not in ("server", "groups", "users", "sessions", "log", "ldap", "radius", "totp"):' in main_py
        and 'if active_tab == "auth":' in main_py
        and 'active_tab = "totp" if edit_totp_raw else "radius"' in main_py
        and "totp_issuer = ocmod.default_totp_issuer(cfg)" in main_py
        and "issuer=totp_issuer" in main_py,
    )
    check(
        "RADIUS and TOTP routes redirect to their own tabs",
        'error_url = f"/openconnect?tab=totp&edit_totp=' in main_py
        and 'error_url = f"/openconnect?tab=radius&edit_radius_user=' in main_py
        and 'return back("/openconnect?tab=totp", ok=f"TOTP fuer {username} angelegt")' in main_py
        and 'return back("/openconnect?tab=radius"' in main_py
        and "tab=auth" not in main_py,
    )
    check(
        "RADIUS save route no longer hardcodes fw01 as NAS ID fallback",
        'ocmod.default_radius_settings()["nas_id"]' in main_py
        and 'str(form.get("nas_id", "fw01"))' not in main_py,
    )

    s2s_form = (APP / "templates" / "s2s_form.html").read_text(encoding="utf-8")
    system_html = (APP / "templates" / "system.html").read_text(encoding="utf-8")
    check(
        "Prefilled site-to-site local ID and PKI CA use configured FQDN",
        'value="{{ c.local_id if c else default_local_id }}"' in s2s_form
        and "'fw01'" not in s2s_form
        and 'value="{{ cfg.fqdn }} CA"' in system_html
        and 'value="fw01 CA"' not in system_html
        and "default_local_id=appconfig.effective_fqdn()" in main_py,
    )

    check(
        "All template keys are translated and new TOTP tab status text has EN",
        all(
            key in i18n_catalog.TEXT_EN
            for template in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        )
        and i18n_catalog.TEXT_EN.get(
            "TOTP: §0§ Eintrag/Einträge; Secret = 2FA automatisch (Tab TOTP)"
        )
        == "TOTP: {0} entry/entries; secret = automatic 2FA (TOTP tab)",
    )
    check("product version is 0.8.54", config.PRODUCT_VERSION == "0.8.54", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 51 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
