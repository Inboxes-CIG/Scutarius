"""Phase 73 unit tests: per-connection IPsec PSK fix, OpenVPN off by default."""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import openvpn as ov  # noqa: E402
import s2s as s2smod  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def conn_raw(**overrides) -> dict:
    raw = {
        "id": "p73conn00001",
        "name": "p73-site",
        "enabled": "on",
        "remote_host": "198.51.100.73",
        "local_id": "fw01.example",
        "remote_id": "fw02.example",
        "version": "2",
        "auth": "psk",
        "psk": "",
        "proposals": "",
        "esp_proposals": "",
        "local_ts": "192.168.56.0/24",
        "remote_ts": "192.168.77.0/24",
        "dpd_delay": "30s",
        "dpd_action": "restart",
        "start_action": "trap",
        "mobike": "on",
    }
    raw.update(overrides)
    return raw


# ------------------------------------------------------ per-connection PSK fix
state = s2smod.normalize_state(
    {
        "psk": "global-shared-123",
        "connections": [
            conn_raw(psk="custom-own-psk-73"),
            conn_raw(id="p73conn00002", name="p73-fallback", psk=""),
        ],
    }
)
secrets = s2smod.render_secrets(state)
own_block = secrets.split("ike-p73-site {", 1)[1].split("    }", 1)[0]
fallback_block = secrets.split("ike-p73-fallback {", 1)[1].split("    }", 1)[0]
check(
    "Per-connection PSK secret is bound to both local and remote identity",
    "id1 = fw01.example" in own_block
    and "id2 = fw02.example" in own_block
    and 'secret = "custom-own-psk-73"' in own_block
    and "id1 = fw01.example" in fallback_block
    and "id2 = fw02.example" in fallback_block
    and 'secret = "global-shared-123"' in fallback_block
    and secrets.count("ike-p73-site") == 1
    and secrets.count("ike-p73-fallback") == 1,
    secrets,
)
check(
    "Two ID selectors make the specific PSK win over wildcard global PSK",
    own_block.count("id") >= 2 and "custom-own-psk-73" in own_block,
)

# ------------------------------------------------------ edit form PSK handling
check(
    "Empty PSK field keeps existing per-connection PSK unless clear is checked",
    s2smod.merge_psk("", "custom-own-psk-73", False) == "custom-own-psk-73"
    and s2smod.merge_psk("new-psk-123", "custom-own-psk-73", False) == "new-psk-123"
    and s2smod.merge_psk("", "custom-own-psk-73", True) == ""
    and s2smod.merge_psk("", "", False) == "",
)
main_py = (APP / "main.py").read_text(encoding="utf-8")
s2s_form = (APP / "templates" / "s2s_form.html").read_text(encoding="utf-8")
check(
    "S2S form offers explicit clear checkbox and main uses merge_psk",
    'name="psk_clear"' in s2s_form
    and "PSK für diese Verbindung entfernen" in s2s_form
    and "gesetzt (leer lassen = unverändert)" in s2s_form
    and "s2smod.merge_psk(" in main_py
    and 'form.get("psk_clear") == "on"' in main_py,
)
try:
    s2smod.normalize_connection(conn_raw(psk="short"), set())
except s2smod.S2sError:
    check("Too short per-connection PSK is rejected", True)
else:
    check("Too short per-connection PSK is rejected", False)
check(
    "Empty per-connection PSK stays valid as global fallback",
    s2smod.normalize_connection(conn_raw(psk=""), set())["psk"] == "",
)
missing_i18n = [
    key
    for key in i18n.extract_template_keys(s2s_form)
    if key and key not in i18n_catalog.TEXT_EN
]
check("PSK form strings are translated to English", not missing_i18n, str(missing_i18n[:5]))
check(
    "English runtime translations for new PSK/OpenVPN labels exist",
    i18n_catalog.RUNTIME_EN.get("gesetzt (leer lassen = unverändert)")
    == "set (leave empty = unchanged)"
    and i18n_catalog.RUNTIME_EN.get("User-VPN aus") == "User VPN off",
)

# ------------------------------------------------------ OpenVPN default off
defaults = ov.default_settings()
check(
    "OpenVPN default settings keep user VPN and site-to-site disabled",
    defaults["user_vpn"]["enabled"] is False
    and defaults["s2s"]["enabled"] is False
    and ov.normalize_settings({})["user_vpn"]["enabled"] is False,
    str(defaults),
)
explicit_on = ov.normalize_settings(
    {"user_vpn": {**defaults["user_vpn"], "enabled": True}, "s2s": defaults["s2s"]}
)
check(
    "OpenVPN can still be enabled explicitly",
    explicit_on["user_vpn"]["enabled"] is True,
)
openvpn_html = (APP / "templates" / "openvpn.html").read_text(encoding="utf-8")
check(
    "OpenVPN header shows disabled status for default-off state",
    "User-VPN aus" in openvpn_html and "not uv.enabled" in openvpn_html,
)
install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
verify_sh = (REPO / "provision" / "verify.sh").read_text(encoding="utf-8")
check(
    "Installer migrates untouched previous OpenVPN default to disabled",
    '.tmp-openvpn-' in install_sh
    and 'entry_count("openvpn-users.json", "users") == 0' in install_sh
    and 'entry_count("openvpn-s2s.json", "peers") == 0' in install_sh
    and 'uv["enabled"] = False' in install_sh
    and "Earlier releases created OpenVPN user-VPN enabled by default" in install_sh,
)
check(
    "Installer/updater final verification and summary include OpenVPN status",
    'check "$(t "OpenVPN User-VPN deaktiviert (Standard)"' in install_sh
    and 'check "$(t "OpenVPN Site-to-Site deaktiviert (Standard)"' in install_sh
    and 'printf \'  %s: %s\\n\' "$(t "OpenVPN           "' in install_sh
    and "User-VPN ${OVPN_UV_PORT}/${OVPN_UV_PROTO}" in install_sh
    and "deaktiviert (Standard; Aktivierung/Konfiguration in der WebGUI)" in install_sh
    and 'OpenVPN User-VPN deaktiviert (Zustand)' in verify_sh,
)

check("product version is 0.8.59", config.PRODUCT_VERSION == "0.8.59", config.PRODUCT_VERSION)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 73 unit tests passed.")
