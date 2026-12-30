"""Phase 30 unit tests: LAN-to-LAN IPsec, VTI (route-based) vs policy-based."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))
import configbackup as cfg  # noqa: E402
import rules  # noqa: E402
import s2s as s2smod  # noqa: E402

CFG = {
    "wan_if": "wan0",
    "lan_if": "lan0",
    "lan_net": "192.168.56.0/24",
    "wg_net": "10.10.0.0/24",
    "wg_port": 51820,
    "ipsec_pool": "10.20.0.0/24",
}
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
    except s2smod.S2sError:
        check(name, True)
    except Exception as exc:  # noqa: BLE001
        check(name, False, f"{type(exc).__name__}: {exc}")
    else:
        check(name, False, "kein S2sError")


def conn_raw(**overrides) -> dict:
    raw = {
        "id": "conn00000001",
        "name": "p30-vti",
        "enabled": "on",
        "remote_host": "198.51.100.30",
        "local_id": "fw01",
        "remote_id": "peer01",
        "version": "2",
        "auth": "psk",
        "psk": "p30-secret-123",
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


# ----------------------------------------------------------- mode + VTI fields
default_conn = s2smod.normalize_connection(conn_raw(), set())
check(
    "connection defaults to VTI mode without explicit vti_if/mark yet",
    default_conn.get("mode") == "vti"
    and default_conn.get("vti_if") == ""
    and default_conn.get("mark") == 0,
    str(default_conn),
)
policy_conn = s2smod.normalize_connection(conn_raw(mode="policy"), set())
check("connection accepts policy mode", policy_conn.get("mode") == "policy")
expect_error("invalid mode rejected", lambda: s2smod.normalize_connection(conn_raw(mode="gre"), set()))
expect_error("invalid vti_if rejected", lambda: s2smod.normalize_connection(conn_raw(vti_if="wg0"), set()))
expect_error(
    "too long vti_if rejected",
    lambda: s2smod.normalize_connection(conn_raw(vti_if="vti-123456789012"), set()),
)
expect_error(
    "mark below VTI range rejected",
    lambda: s2smod.normalize_connection(conn_raw(mark="1"), set()),
)
expect_error(
    "mark above VTI range rejected",
    lambda: s2smod.normalize_connection(conn_raw(mark="60000"), set()),
)
expect_error(
    "non-numeric mark rejected",
    lambda: s2smod.normalize_connection(conn_raw(mark="abc"), set()),
)

state_vti = s2smod.normalize_state({"psk": "global-psk-123", "connections": [conn_raw()]})
c_vti = state_vti["connections"][0]
check(
    "VTI connection gets automatic vti_if + unique mark in range",
    c_vti["vti_if"] == "vti-p30-vti" and c_vti["mark"] == 50000 and c_vti["mode"] == "vti",
    str(c_vti),
)
state_policy = s2smod.normalize_state({"psk": "x", "connections": [conn_raw(mode="policy")]})
c_pol = state_policy["connections"][0]
check(
    "policy connection does not allocate VTI interface/mark",
    c_pol["mode"] == "policy"
    and c_pol["vti_if"] == ""
    and c_pol["mark"] == 0,
    str(c_pol),
)
mixed = s2smod.normalize_state(
    {
        "psk": "x",
        "connections": [
            conn_raw(id="conn00000001", name="p30-vti", remote_ts="192.168.77.0/24"),
            conn_raw(
                id="conn00000002",
                name="p30-policy",
                mode="policy",
                remote_host="198.51.100.31",
                remote_ts="192.168.78.0/24",
            ),
        ],
    }
)
check(
    "mixed state keeps VTI and policy connections independently",
    mixed["connections"][0]["mode"] == "vti"
    and mixed["connections"][0]["mark"] == 50000
    and mixed["connections"][1]["mode"] == "policy"
    and mixed["connections"][1]["mark"] == 0,
    str(mixed),
)
check(
    "normalized mixed state round-trips (policy mark 0 accepted as auto/empty)",
    s2smod.normalize_state(mixed) == mixed,
    str(s2smod.normalize_state(mixed)),
)
auto2 = s2smod.normalize_state(
    {
        "psk": "x",
        "connections": [
            conn_raw(id="conn00000001", name="abcdefghijkl-one"),
            conn_raw(id="conn00000002", name="abcdefghijkl-two", remote_host="198.51.100.32"),
        ],
    }
)
auto_ifaces = [c["vti_if"] for c in auto2["connections"]]
auto_marks = [c["mark"] for c in auto2["connections"]]
check(
    "automatic VTI names and marks stay unique for long/colliding names",
    len(set(auto_ifaces)) == 2
    and all(s2smod.VTI_IF_RE.fullmatch(name) for name in auto_ifaces)
    and len(set(auto_marks)) == 2
    and sorted(auto_marks) == [50000, 50001],
    f"{auto_ifaces} {auto_marks}",
)
expect_error(
    "duplicate explicit VTI interface rejected",
    lambda: s2smod.normalize_state(
        {
            "connections": [
                conn_raw(id="conn00000001", vti_if="vti-dup", mark="50010"),
                conn_raw(id="conn00000002", name="other", vti_if="vti-dup", mark="50011"),
            ]
        }
    ),
)
expect_error(
    "duplicate explicit VTI mark rejected",
    lambda: s2smod.normalize_state(
        {
            "connections": [
                conn_raw(id="conn00000001", vti_if="vti-one", mark="50010"),
                conn_raw(id="conn00000002", name="other", vti_if="vti-two", mark="50010"),
            ]
        }
    ),
)
check(
    "explicit valid vti_if/mark preserved",
    s2smod.normalize_state(
        {"connections": [conn_raw(vti_if="vti-custom", mark="50123")]}
    )["connections"][0]["vti_if"] == "vti-custom"
    and s2smod.normalize_state(
        {"connections": [conn_raw(vti_if="vti-custom", mark="50123")]}
    )["connections"][0]["mark"] == 50123,
)

# ------------------------------------------------------------- config render
conf = s2smod.render_connections(mixed)
check(
    "VTI connection renders mark_in/mark_out, policy connection does not",
    "p30-vti {" in conf
    and "p30-policy {" in conf
    and conf.count("mark_in =") == 1
    and conf.count("mark_out =") == 1
    and "mark_in = 50000" in conf
    and "mark_out = 50000" in conf
    and "local_ts = 192.168.56.0/24" in conf
    and "remote_ts = 192.168.78.0/24" in conf
    and "mark_in" not in conf.split("p30-policy {", 1)[1],
    conf,
)
check(
    "generated swanctl config has no Roadwarrior pool/prefab names",
    "rw-ikev" not in conf and "rw-pool" not in conf and "pools {" not in conf,
    conf,
)
check(
    "render is deterministic",
    s2smod.render_connections(mixed) == conf,
)
secrets = s2smod.render_secrets(mixed)
check(
    "secrets remain S2S-only and support global fallback",
    "ike-p30-vti" in secrets
    and 'secret = "p30-secret-123"' in secrets
    and "ike-p30-policy" in secrets,
    secrets,
)

# ------------------------------------------------------------ firewall rules
base_state = {
    "adopted": True,
    "zones": {
        "wan": {"outbound": False, "management": False},
        "lan": {"outbound": True, "management": True},
    },
    "interfaces": [
        {"name": "wan0", "zone": "wan", "kind": "ethernet"},
        {"name": "lan0", "zone": "lan", "kind": "ethernet"},
    ],
}
legacy_plain = rules.render_firewall(CFG, [], [], None, [], [], {})
check(
    "legacy firewall without policy S2S keeps VTI LAN rules and plain NAT",
    'iifname "vti-*" oifname "lan0" accept' in legacy_plain
    and 'iifname "lan0" oifname "vti-*" accept' in legacy_plain
    and 'oifname "wan0" ip saddr { 192.168.56.0/24, 10.10.0.0/24 } masquerade' in legacy_plain
    and "10.20.0.0/24" not in legacy_plain
    and 'iifname "wan0" ip saddr 10.20.0.0/24 accept' not in legacy_plain,
    legacy_plain[:2000],
)
legacy_policy = rules.render_firewall(
    CFG, [], [], None, [], [], {}, ipsec_policy_nets=["192.168.78.0/24"]
)
check(
    "legacy firewall allows policy S2S remote net only from IPsec and exempts it from NAT",
    'iifname "wan0" ipsec in ip saddr 192.168.78.0/24 accept' in legacy_policy
    and 'iifname "wan0" ip saddr 192.168.78.0/24 accept' not in legacy_policy
    and 'oifname "wan0" ip saddr { 192.168.56.0/24, 10.10.0.0/24 } ip daddr != 192.168.78.0/24 masquerade' in legacy_policy
    and "10.20.0.0/24" not in legacy_policy,
    legacy_policy[:2000],
)
zone_plain = rules.render_firewall(CFG, [], [], copy.deepcopy(base_state), [], [], {})
check(
    "zones firewall without policy S2S uses VTI rules and plain NAT",
    'iifname "vti-*" oifname "lan0" accept' in zone_plain
    and 'iifname "lan0" oifname "vti-*" accept' in zone_plain
    and 'oifname "wan0" masquerade' in zone_plain
    and "10.20.0.0/24" not in zone_plain
    and 'iifname "wan0" ip saddr 10.20.0.0/24 accept' not in zone_plain,
    zone_plain[:2000],
)
zone_policy = rules.render_firewall(
    CFG,
    [],
    [],
    copy.deepcopy(base_state),
    [],
    [],
    {},
    ipsec_policy_nets=["192.168.78.0/24", "bad; rule", "0.0.0.0/0"],
)
check(
    "zones firewall includes IPsec policy remote net in forward and NAT exemption",
    'iifname "wan0" ipsec in ip saddr 192.168.78.0/24 accept' in zone_policy
    and 'iifname "wan0" ip saddr 192.168.78.0/24 accept' not in zone_policy
    and 'oifname "wan0" ip daddr != 192.168.78.0/24 masquerade' in zone_policy
    and "10.20.0.0/24" not in zone_policy
    and "bad; rule" not in zone_policy
    and "0.0.0.0/0" not in zone_policy,
    zone_policy[:2000],
)

# --------------------------------------------------------------- source/template
main_text = (repo / "webgui" / "app" / "main.py").read_text(encoding="utf-8")
root_text = (repo / "webgui" / "app" / "roothelper.py").read_text(encoding="utf-8")
install_text = (repo / "provision" / "install.sh").read_text(encoding="utf-8")
verify_text = (repo / "provision" / "verify.sh").read_text(encoding="utf-8")
form_html = (repo / "webgui" / "app" / "templates" / "s2s_form.html").read_text(encoding="utf-8")
ipsec_html = (repo / "webgui" / "app" / "templates" / "ipsec.html").read_text(encoding="utf-8")
drop_in = repo / "provision" / "strongswan" / "scutarius.conf"
check(
    "old prefabricated strongSwan template removed, VTI drop-in exists",
    not (repo / "provision" / "strongswan" / "20-connections.conf").exists()
    and drop_in.is_file()
    and "install_routes = no" in drop_in.read_text(encoding="utf-8")
    and "connmark" in drop_in.read_text(encoding="utf-8")
    and "load = no" in drop_in.read_text(encoding="utf-8"),
)
check(
    "installer has no Roadwarrior/prefab setup and configures VTI defaults",
    "rw-ikev2" not in install_text
    and "rw-ikev1" not in install_text
    and "20-connections.conf" in install_text
    and "rm -f /etc/swanctl/conf.d/20-connections.conf" in install_text
    and "provision/strongswan/scutarius.conf" in install_text
    and "/etc/strongswan.d/scutarius.conf" in install_text,
)
check(
    "verify script checks no RW/prefab and strongSwan VTI defaults",
    "rw-ikev" in verify_text
    and "vorgefertigte Verbindungsvorlage" in verify_text
    and "install_routes = no" in verify_text
    and "rw-ikev2 geladen" not in verify_text,
)
check(
    "main parses mode/vti_if/mark and preserves existing values",
    '"mode": str(form.get("mode", (existing or {}).get("mode", "vti")) or "vti")' in main_text
    and '"vti_if": str(vti_raw)' in main_text
    and '"mark": str(mark_raw)' in main_text
    and "await run_in_threadpool(json_call, \"ipsec-s2s-apply\", timeout=120)" in main_text,
)
check(
    "root helper reconciles VTI interfaces/routes only for mode vti",
    "def _resolve_ipsec_remote(" in root_text
    and "def _ipsec_underlay_local(" in root_text
    and "def _ipsec_reconcile_vti(" in root_text
    and 'str(conn.get("mode") or "vti") != "vti"' in root_text
    and '"ip", "link", "add", vti_if, "type", "vti",' in root_text
    and '"local", local_ip, "remote", remote_ip, "key", str(mark),' in root_text
    and '["ip", "route", "replace", str(network), "dev", vti_if]' in root_text
    and 'disable_policy=1' in root_text,
)
check(
    "root helper passes policy remote nets to firewall + multiwan exemptions",
    "def _ipsec_policy_nets_from_state(" in root_text
    and 'ipsec_policy_nets=ipsec_policy_nets' in root_text
    and "extra_exempt_nets=extra_exempt_nets" in root_text
    and "multiwan_refreshed" in root_text,
)
check(
    "S2S form offers per-connection mode select plus VTI fields",
    'name="mode"' in form_html
    and 'value="vti"' in form_html
    and 'value="policy"' in form_html
    and 'name="vti_if"' in form_html
    and 'name="mark"' in form_html
    and "Policy-based (Traffic-Selector)" in form_html
    and 'name="profile_id"' in form_html
    and "data-s2s-profile" in form_html,
)
check(
    "IPsec page describes VTI/Policy LAN-to-LAN without RW/prefab wording",
    "LAN-to-LAN: VTI oder Policy-based" in ipsec_html
    and "rw-ikev2" not in ipsec_html
    and "rw-ikev1" not in ipsec_html
    and "Vorbereitete Verbindungen" not in ipsec_html
    and "c.mode == 'vti'" in ipsec_html
    and "Policy-based (Traffic-Selector)" in ipsec_html,
)
for name, text in (("s2s_form.html", form_html), ("ipsec.html", ipsec_html)):
    check(
        f"{name} tags remain balanced",
        text.count("<form") == text.count("</form>")
        and text.count("<section") == text.count("</section>")
        and text.count("<div") == text.count("</div>")
        and text.count("<details") == text.count("</details>"),
    )
check(
    "backup: VTI drop-in allowed, old prefab never restored",
    cfg.is_allowed_archive_path("strongswan/scutarius.conf")
    and cfg.is_restore_path("strongswan/scutarius.conf")
    and cfg.is_allowed_archive_path("strongswan/20-connections.conf")
    and cfg.is_restore_path("strongswan/20-connections.conf") is False
    and cfg.is_restore_path("netplan/60-scutarius.yaml") is False,
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 30 unit tests passed.")
