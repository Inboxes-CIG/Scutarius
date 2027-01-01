"""Phase 72 unit tests: OpenVPN integration, background DNS updates, IPsec UI fixes."""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import configbackup as cfgmod  # noqa: E402
import diagnostics as diagmod  # noqa: E402
import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import openconnect as ocmod  # noqa: E402
import openconnect_hashes as oh  # noqa: E402
import openvpn as ov  # noqa: E402
import rules  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def expect_error(name: str, fn) -> None:
    try:
        fn()
    except ov.OpenVpnError:
        check(name, True)
    except Exception as exc:  # noqa: BLE001
        check(name, False, f"{type(exc).__name__}: {exc}")
    else:
        check(name, False, "kein OpenVpnError")


CFG = {
    "wan_if": "wan0",
    "lan_if": "lan0",
    "lan_net": "192.168.56.0/24",
    "wg_net": "10.10.0.0/24",
    "wg_port": 51820,
    "ipsec_pool": "10.20.0.0/24",
}
ZONES = {
    "adopted": True,
    "zones": {
        "wan": {"label": "WAN", "management": False, "outbound": False},
        "lan": {"label": "LAN", "management": True, "outbound": True},
    },
    "interfaces": [
        {"name": "wan0", "zone": "wan", "kind": "physical", "addresses": ["203.0.113.10/24"]},
        {"name": "lan0", "zone": "lan", "kind": "physical", "addresses": ["192.168.56.10/24"]},
    ],
    "vrrp": [],
}

# ------------------------------------------------------------ OpenVPN settings
settings = ov.normalize_settings({})
check(
    "OpenVPN defaults cover disabled user VPN and site-to-site with IPv4 + IPv6",
    settings["user_vpn"]["enabled"] is False
    and settings["user_vpn"]["port"] == 1194
    and settings["user_vpn"]["network"] == "10.40.0.0/24"
    and settings["user_vpn"]["ipv6_network"] == "fd40::/64"
    and settings["user_vpn"]["full_tunnel"] is True
    and settings["s2s"]["enabled"] is False
    and settings["s2s"]["port"] == 1195
    and settings["s2s"]["ipv6_network"] == "fd50::/64",
    str(settings),
)
expect_error(
    "non-private IPv4 user network rejected",
    lambda: ov.normalize_settings(
        {"user_vpn": {**settings["user_vpn"], "network": "8.8.8.0/24"}, "s2s": settings["s2s"]}
    ),
)
expect_error(
    "IPv6 network must be /64",
    lambda: ov.normalize_settings(
        {"user_vpn": {**settings["user_vpn"], "ipv6_network": "fd40::/48"}, "s2s": settings["s2s"]}
    ),
)
expect_error(
    "invalid public host rejected",
    lambda: ov.normalize_settings(
        {"user_vpn": {**settings["user_vpn"], "public_host": "bad host\nremote evil"}, "s2s": settings["s2s"]}
    ),
)
custom = ov.normalize_settings(
    {
        "user_vpn": {
            **settings["user_vpn"],
            "proto": "tcp",
            "port": "1443",
            "dns": "1.1.1.1, 2606:4700:4700::1111",
            "routes": "192.168.99.0/24, fd99::/64",
            "public_host": "vpn.example.test",
        },
        "s2s": {
            **settings["s2s"],
            "enabled": True,
            "local_networks": ["192.168.56.0/24", "fd30::/64"],
            "public_host": "195.51.100.10",
        },
    }
)
check(
    "OpenVPN normalization parses ports, DNS, routes and hosts",
    custom["user_vpn"]["proto"] == "tcp"
    and custom["user_vpn"]["port"] == 1443
    and custom["user_vpn"]["dns"] == ["1.1.1.1", "2606:4700:4700::1111"]
    and custom["user_vpn"]["routes"] == ["192.168.99.0/24", "fd99::/64"]
    and custom["s2s"]["enabled"] is True
    and custom["s2s"]["local_networks"] == ["192.168.56.0/24", "fd30::/64"],
    str(custom),
)

# ------------------------------------------------------------ users / hashes
secret = "JBSWY3DPEHPK3PXP"
pwhash = oh.hash_password("TestPass!2026")
user_a = ov.normalize_user(
    {
        "username": "alice",
        "password_hash": pwhash,
        "totp_secret": secret,
        "enabled": True,
        "static_ip4": "10.40.0.20",
        "static_ip6": "fd40::20",
        "desc": "Test",
        "created_at": 1,
    }
)
check(
    "OpenVPN password hashing and TOTP secret normalization",
    oh.verify_password("TestPass!2026", {"type": "pbkdf2", "hash": user_a["password_hash"]})
    and not oh.verify_password("WrongPass!2026", {"type": "pbkdf2", "hash": user_a["password_hash"]})
    and user_a["totp_secret"] == ocmod.normalize_totp_secret(secret),
)
check(
    "OpenVPN public user hides password hash and TOTP secret",
    "password_hash" not in ov.public_user(user_a)
    and "totp_secret" not in ov.public_user(user_a)
    and ov.public_user(user_a)["totp_enabled"] is True,
)
ov.validate_user_network(user_a, settings, {})
user_b = ov.normalize_user(
    {"username": "bob", "password_hash": pwhash, "static_ip4": "10.40.0.21", "created_at": 1}
)
ov.validate_user_network(user_b, settings, {"alice": user_a})
for label, candidate in (
    ("server IPv4", {"username": "x", "static_ip4": "10.40.0.1"}),
    ("broadcast IPv4", {"username": "x", "static_ip4": "10.40.0.255"}),
    ("outside IPv4", {"username": "x", "static_ip4": "10.41.0.5"}),
    ("duplicate IPv4", {"username": "x", "static_ip4": "10.40.0.20"}),
    ("server IPv6", {"username": "x", "static_ip6": "fd40::1"}),
    ("duplicate IPv6", {"username": "x", "static_ip6": "fd40::20"}),
):
    try:
        ov.validate_user_network(candidate, settings, {"alice": user_a})
    except ov.OpenVpnError:
        check(f"static IP validation rejects {label}", True)
    else:
        check(f"static IP validation rejects {label}", False)

PEM_CA = "-----BEGIN CERTIFICATE-----\nMIIBCA\n-----END CERTIFICATE-----\n"
PEM_CERT = "-----BEGIN CERTIFICATE-----\nMIIBCB\n-----END CERTIFICATE-----\n"
PEM_KEY = "-----BEGIN PRIVATE KEY-----\nMIIBCK\n-----END PRIVATE KEY-----\n"
PEM_TLS = "-----BEGIN OpenVPN Static key V1-----\nabcd\n-----END OpenVPN Static key V1-----\n"

# ------------------------------------------------------------ config rendering
server_text = ov.render_user_server_config(settings, {"alice": user_a})
client_text = ov.render_user_client_config(settings, "vpn.example.test", PEM_CA, PEM_TLS)
check(
    "User-VPN server uses username/password auth without client certificates",
    f"port {settings['user_vpn']['port']}" in server_text
    and "server 10.40.0.0 255.255.255.0" in server_text
    and "server-ipv6 fd40::/64" in server_text
    and "verify-client-cert none" in server_text
    and "username-as-common-name" in server_text
    and "auth-user-pass-verify /usr/local/sbin/scutarius-openvpn-auth via-file" in server_text
    and "tls-crypt /etc/openvpn/scutarius/tls-crypt.key" in server_text
    and "dh /etc/openvpn/scutarius/dh.pem" in server_text
    and "management /run/scutarius-openvpn-user.sock unix" in server_text
    and "management-client-user root" in server_text
    and "management-client-group root" in server_text
    and 'push "redirect-gateway def1 bypass-dhcp ipv6"' in server_text
    and 'push "dhcp-option DNS 1.1.1.1"' in server_text,
    server_text[:500],
)
check(
    "User-VPN client .ovpn embeds CA/tls-crypt but no client cert/key",
    "client" in client_text
    and "remote vpn.example.test 1194" in client_text
    and "auth-user-pass" in client_text
    and "<ca>" in client_text
    and "<tls-crypt>" in client_text
    and "<cert>" not in client_text
    and "<key>" not in client_text
    and "PRIVATE KEY" not in client_text
    and "TOTP" in client_text,
    client_text[:400],
)
ccd = ov.render_user_ccd(settings, {"alice": user_a, "bob": user_b})
check(
    "Static IPs render into ccd with netmask and IPv6 gateway",
    ccd["alice"] == "ifconfig-push 10.40.0.20 255.255.255.0\nifconfig-ipv6-push fd40::20/64 fd40::1\n"
    and "bob" in ccd
    and "ifconfig-ipv6-push" not in ccd["bob"],
    str(ccd),
)

s2s_settings = ov.normalize_settings(
    {
        "user_vpn": {**settings["user_vpn"], "enabled": True},
        "s2s": {
            **settings["s2s"],
            "enabled": True,
            "local_networks": ["192.168.56.0/24", "fd30::/64"],
        },
    }
)
s2s_state = ov.normalize_s2s_state(
    {
        "peers": [
            {"id": "111111111111", "name": "branch-a", "enabled": True, "remote_networks": "192.168.88.0/24, fd88::/64"},
            {"id": "222222222222", "name": "branch-b", "enabled": False, "remote_networks": "192.168.89.0/24"},
        ],
        "clients": [
            {
                "id": "abcdef123456",
                "name": "uplink",
                "enabled": True,
                "remote_host": "198.51.100.20",
                "remote_port": "1194",
                "proto": "udp",
                "ca_cert": PEM_CA,
                "client_cert": PEM_CERT,
                "client_key": PEM_KEY,
                "tls_crypt": PEM_TLS,
                "remote_networks": "192.168.77.0/24, fd77::/64",
            }
        ],
    }
)
s2s_server_text, s2s_ccd = ov.render_s2s_server_config(s2s_settings, s2s_state)
peer_text = ov.render_peer_client_config(
    s2s_settings, s2s_state["peers"][0], "195.51.100.10", PEM_CA, PEM_TLS, PEM_CERT, PEM_KEY
)
s2s_client_text = ov.render_s2s_client_config(s2s_state["clients"][0])
check(
    "Site-to-Site server renders IPv4/IPv6 routes, iroutes and disabled peers",
    "server 10.50.0.0 255.255.255.0" in s2s_server_text
    and "server-ipv6 fd50::/64" in s2s_server_text
    and 'push "route 192.168.56.0 255.255.255.0"' in s2s_server_text
    and 'push "route-ipv6 fd30::/64"' in s2s_server_text
    and "route 192.168.88.0 255.255.255.0" in s2s_server_text
    and "route-ipv6 fd88::/64" in s2s_server_text
    and "ccd-exclusive" in s2s_server_text
    and "management /run/scutarius-openvpn-s2s.sock unix" in s2s_server_text
    and s2s_ccd["111111111111"] == "iroute 192.168.88.0 255.255.255.0\niroute-ipv6 fd88::/64\n"
    and s2s_ccd["222222222222"] == "disable\n",
    s2s_server_text[:500],
)
check(
    "Peer .ovpn embeds peer certificate/key and outgoing client config uses routes",
    "remote 195.51.100.10 1195" in peer_text
    and "<cert>" in peer_text
    and "<key>" in peer_text
    and "<tls-crypt>" in peer_text
    and "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305" in peer_text
    and "remote 198.51.100.20 1194" in s2s_client_text
    and "dev ovpncabcdef1234" in s2s_client_text
    and "route 192.168.77.0 255.255.255.0" in s2s_client_text
    and "route-ipv6 fd77::/64" in s2s_client_text
    and ov.client_interface_name(s2s_state["clients"][0]) == "ovpncabcdef1234"
    and len(ov.client_interface_name(s2s_state["clients"][0])) <= 15,
    s2s_client_text[:400],
)

# ------------------------------------------------------------ firewall rules
ovpn_payload = {
    "settings": s2s_settings,
    "s2s": s2s_state,
}
legacy_fw = rules.render_firewall(CFG, [], [], None, [], [], {}, openvpn=ovpn_payload)
zone_fw = rules.render_firewall(CFG, [], [], ZONES, [], [], {}, openvpn=ovpn_payload)
for label, fw in (("legacy", legacy_fw), ("zone", zone_fw)):
    check(
        f"{label} firewall opens OpenVPN ports and forwards user/s2s/client traffic",
        'iifname "wan0" udp dport 1194 accept comment "openvpn user"' in fw
        and 'iifname "wan0" udp dport 1195 accept comment "openvpn s2s"' in fw
        and 'iifname "ovpns0" oifname "wan0" accept comment "openvpn user"' in fw
        and 'iifname "ovpns0" oifname "lan0" accept comment "openvpn user"' in fw
        and 'iifname "lan0" oifname "ovpns0" accept comment "openvpn user"' in fw
        and 'iifname "ovpns1" accept comment "openvpn s2s"' in fw
        and 'oifname "ovpns1" accept comment "openvpn s2s"' in fw
        and 'iifname "ovpncabcdef1234" accept comment "openvpn client"' in fw
        and 'iifname "ovpns0" tcp dport 22 accept' in fw,
    )
    check(
        f"{label} firewall masquerades OpenVPN IPv4/IPv6 user traffic",
        (label != "legacy" or "10.40.0.0/24" in fw)
        and "openvpn ipv6 nat" in fw
        and "ip6 saddr fd40::/64" in fw,
    )
plain_fw = rules.render_firewall(CFG, [], [], None, [], [], {})
check(
    "Firewall without OpenVPN config contains no OpenVPN rules",
    "openvpn user" not in plain_fw
    and "openvpn s2s" not in plain_fw
    and 'iifname "ovpns0"' not in plain_fw
    and "openvpn ipv6 nat" not in plain_fw,
)
try:
    rules.render_firewall(
        CFG,
        [],
        [],
        None,
        [],
        [],
        {},
        openvpn={"settings": {"user_vpn": {"enabled": True, "port": 99999}}},
    )
except rules.RuleError:
    check("Firewall rejects invalid OpenVPN port", True)
else:
    check("Firewall rejects invalid OpenVPN port", False)

# ------------------------------------------------------------ helper / UI wiring
root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
main_py = (APP / "main.py").read_text(encoding="utf-8")
helper_py = (REPO / "provision" / "helper" / "scutarius-openvpn-auth").read_text(encoding="utf-8")
openvpn_html = (APP / "templates" / "openvpn.html").read_text(encoding="utf-8")
dnsfilter_html = (APP / "templates" / "dnsfilter_panel.html").read_text(encoding="utf-8")
dashboard_html = (APP / "templates" / "dashboard.html").read_text(encoding="utf-8")
install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
base_html = (APP / "templates" / "base.html").read_text(encoding="utf-8")
app_js = (APP / "static" / "app.js").read_text(encoding="utf-8")
ui_js = (APP / "static" / "ui.js").read_text(encoding="utf-8")
ipsec_html = (APP / "templates" / "ipsec.html").read_text(encoding="utf-8")
css = (APP / "static" / "style.css").read_text(encoding="utf-8")

check(
    "OpenVPN auth helper enforces password + TOTP, enabled users and lockout",
    "def verify_totp(" in helper_py
    and 'password[-6:].isdigit()' in helper_py
    and 'fail("totp_required")' in helper_py
    and 'fail("bad_credentials")' in helper_py
    and 'fail("disabled")' in helper_py
    and "locked_until" in helper_py
    and 'raw = Path(argv[0]).read_text' in helper_py
    and 'password = parts[1].rstrip("\\r")' in helper_py
    and "verify_password(auth_password" in helper_py,
)
check(
    "Root helper implements OpenVPN PKI, apply, sessions, users and peer configs",
    "def _ensure_openvpn_pki(" in root_py
    and "dhparam" in root_py
    and "def openvpn_apply(" in root_py
    and "def openvpn_user_set(" in root_py
    and "def openvpn_peer_config(" in root_py
    and "def openvpn_s2s_client_set(" in root_py
    and "def _openvpn_mgmt(" in root_py
    and "status 3" in root_py
    and '"openvpn-status"' in root_py
    and '"openvpn-apply"' in root_py
    and "render_user_ccd(settings" in root_py
    and '"openvpn", lambda: openvpn_apply()' in root_py,
)
check(
    "Root helper no longer injects ephemeral nft rules; firewall uses static renderer",
    'def openvpn_firewall_apply() -> dict:\n    return apply_firewall()' in root_py
    and 'clean("inet", "input")' not in root_py
    and 'comment "scutarius-openvpn"' not in root_py
    and 'openvpn={"settings": openvpn_settings, "s2s": openvpn_s2s}' in root_py,
)
check(
    "Main routes expose OpenVPN page, settings sections, users and downloads",
    '@app.get("/openvpn"' in main_py
    and '@app.post("/openvpn/settings")' in main_py
    and '@app.get("/openvpn/user-vpn/config")' in main_py
    and '@app.post("/openvpn/users/save")' in main_py
    and '@app.get("/openvpn/s2s/peer/config")' in main_py
    and "import openvpn as ovpnmod" in main_py
    and 'section = str(form.get("section") or "").strip().lower()' in main_py,
)
check(
    "OpenVPN UI has tabs, split settings, TOTP QR dialog, download links and i18n",
    'data-ovpn-tabs' in openvpn_html
    and 'name="section" value="user"' in openvpn_html
    and 'name="section" value="s2s"' in openvpn_html
    and "/openvpn/user-vpn/config" in openvpn_html
    and "/openvpn/s2s/peer/config?id=" in openvpn_html
    and "TOTP-QR-Code" in openvpn_html
    and "totp_enabled" in openvpn_html
    and i18n_catalog.RUNTIME_EN.get("OpenVPN-Benutzer hinzufügen") == "Add OpenVPN user"
    and i18n_catalog.RUNTIME_EN.get("OpenVPN-Site-to-Site-Peer hinzufügen") == "Add OpenVPN site-to-site peer"
    and "OpenVPN" in base_html
    and 'page == \'openvpn\'' in base_html
    and "{ root: \"[data-ovpn-tabs]\", tab: \"data-ovpn-tab\", panel: \"[data-ovpn-panel]\", panelAttr: \"data-ovpn-panel\" }" in app_js,
)
missing_openvpn = [
    key
    for key in i18n.extract_template_keys(openvpn_html)
    if key and key not in i18n_catalog.TEXT_EN
]
check("OpenVPN template strings are fully translated to English", not missing_openvpn, str(missing_openvpn[:5]))
check(
    "OpenVPN is wired into dashboard, services, diagnostics and backup",
    "ovpn_state" in dashboard_html
    and "/openvpn?tab=log" in dashboard_html
    and "scutarius-openvpn-user" in config.SERVICES
    and "scutarius-openvpn-s2s-server" in config.SERVICES
    and "scutarius-openvpn-user" in diagmod.JOURNAL_UNITS
    and "scutarius-openvpn-s2s-server" in diagmod.JOURNAL_UNITS
    and "openvpn.json" in cfgmod.STATE_FILES
    and "openvpn-users.json" in cfgmod.STATE_FILES
    and "openvpn-s2s.json" in cfgmod.STATE_FILES
    and "openvpn-users.json" in cfgmod.SENSITIVE_STATE_FILES
    and "openvpn-s2s.json" in cfgmod.SENSITIVE_STATE_FILES
    and "openvpn/scutarius/tls-crypt.key" in cfgmod.SYSTEM_FILES,
)
check(
    "Installer installs OpenVPN package, units, helper and applies config",
    "openvpn jq curl" in install_sh
    and "scutarius-openvpn-auth" in install_sh
    and "scutarius-openvpn-user.service" in install_sh
    and "scutarius-openvpn-client@.service" in install_sh
    and "openvpn-apply" in install_sh
    and "prov_openvpn" not in install_sh,
)
check(
    "DNS update runs as detached background job with retry and status polling",
    "def dns_filter_update_start(" in root_py
    and "def dns_filter_update_run(" in root_py
    and "start_new_session=True" in root_py
    and "dns-filter-update-run" in root_py
    and "DNS_FILTER_JOB_FILE" in root_py
    and "Retry-After" in root_py
    and "exc.code in (429, 502, 503, 504)" in root_py
    and '"update_job": _dns_filter_job_read()' in root_py
    and 'json_call, "dns-filter-update-start", timeout=30' in main_py
    and '@app.get("/dnsfilter/update/status")' in main_py,
)
update_route = main_py[
    main_py.index('@app.post("/dnsfilter/update")') : main_py.index('@app.get("/dnsfilter/update/status")')
]
check(
    "DNS update request returns immediately instead of fetching synchronously",
    "dns-filter-fetch" not in update_route
    and "timeout=1800" not in update_route
    and 'source["domains_file"]' not in update_route
    and 'source["error"]' not in update_route,
)
check(
    "DNS filter UI shows background job status and polls it",
    "data-dnsfilter-job" in dnsfilter_html
    and "/dnsfilter/update/status" in app_js
    and "data-dnsfilter-job-progress" in dnsfilter_html
    and "ds-job-box" in css
    and any(k.startswith("Quellen-Update im Hintergrund gestartet") for k in i18n_catalog.RUNTIME_EN),
)
missing_dns = [
    key
    for key in i18n.extract_template_keys(dnsfilter_html)
    if key and key not in i18n_catalog.TEXT_EN
]
check("DNS filter template strings are fully translated", not missing_dns, str(missing_dns[:5]))

# ------------------------------------------------------------ IPsec UI fixes
check(
    "JS icon set contains the proposal-builder action icons",
    "grip:" in ui_js
    and "edit:" in ui_js
    and "'arrow-up':" in ui_js
    and "'arrow-down':" in ui_js
    and "trash:" in ui_js
    and "SVG[name] || SVG.info" in ui_js,
)
check(
    "IKE/ESP add links pass the requested proposal kind and reset the builder",
    ipsec_html.count('data-proposal-kind="ike"') >= 2
    and ipsec_html.count('data-proposal-kind="esp"') >= 1
    and '[data-dialog-open=\\"proposal-add\\"][data-proposal-kind]' in app_js
    and "form.reset();" in app_js
    and "kindSel.value = wanted;" in app_js,
)

check("product version is 0.8.63", config.PRODUCT_VERSION == "0.8.63", config.PRODUCT_VERSION)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 72 unit tests passed.")
