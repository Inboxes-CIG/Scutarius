"""Phase 33 unit tests: WireGuard and IPsec default off until configured in WebGUI."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))
import rules  # noqa: E402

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
        "wan": {"outbound": False, "management": False},
        "lan": {"outbound": True, "management": True},
    },
    "interfaces": [
        {"name": "wan0", "zone": "wan", "kind": "ethernet"},
        {"name": "lan0", "zone": "lan", "kind": "ethernet"},
    ],
}
FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


install_text = (repo / "provision" / "install.sh").read_text(encoding="utf-8")
verify_text = (repo / "provision" / "verify.sh").read_text(encoding="utf-8")
root_text = (repo / "webgui" / "app" / "roothelper.py").read_text(encoding="utf-8")
rules_text = (repo / "webgui" / "app" / "rules.py").read_text(encoding="utf-8")
main_text = (repo / "webgui" / "app" / "main.py").read_text(encoding="utf-8")
wizard_text = (repo / "provision" / "console_wizard.sh").read_text(encoding="utf-8")
readme = (repo / "README.md").read_text(encoding="utf-8")

# ------------------------------------------------------------------ installer
check(
    "fresh install seeds WireGuard disabled (no default active interface)",
    '_wg_default = _wireguard.default_state(cfg)' in install_text
    and 'for _iface in _wg_default.get("interfaces", []):' in install_text
    and '_iface["enabled"] = False' in install_text
    and 'write_if_missing("wireguard.json", json.dumps(_wg_default, indent=2)' in install_text,
)
check(
    "installer no longer force-enables/starts wg-quick@wg0",
    "systemctl enable wg-quick@wg0" not in install_text
    and "systemctl restart wg-quick@wg0" not in install_text
    and 'wait_active wg-quick@wg0 30 || die "wg0 startet nicht"' not in install_text
    and "WG_ENABLED_COUNT=$(jq -r '[.interfaces[]? | select(.enabled == true)] | length'" in install_text
    and "jq -r '.active | length' /tmp/wg-apply.json" in install_text,
)
check(
    "installer no longer generates or prints a default IPsec PSK",
    'IPSEC_PSK="$(random_secret)"' not in install_text
    and "SHOW_IPSEC_PSK" not in install_text
    and "IPSEC_PSK_GENERATED" not in install_text
    and "validate_secret IPSEC_PSK" in install_text
    and 'if [[ -n "$IPSEC_PSK" ]]; then' in install_text,
)
check(
    "installer strongSwan step lets helpers manage off/active state",
    'systemctl enable strongswan >/dev/null 2>&1' not in install_text
    and "systemctl restart strongswan\nwait_active strongswan" not in install_text
    and "ipsec-psk-apply | tee /tmp/ipsec-psk-apply.json" in install_text
    and "ipsec-s2s-apply | tee /tmp/ipsec-s2s-apply.json" in install_text
    and 'IPsec deaktiviert (Standard; Konfiguration in der WebGUI)' in install_text
    and 'WireGuard deaktiviert (Standard; Aktivierung/Konfiguration in der WebGUI)' in install_text,
)
check(
    "installer self-checks accept inactive VPNs but verify active ones",
    "IPSEC_ACTIVE_SHOW=$(jq -r" in install_text
    and '$(t "WireGuard deaktiviert (Standard)" "WireGuard disabled (default)")' in install_text
    and '$(t "IPsec deaktiviert (Standard)" "IPsec disabled (default)")' in install_text
    and '$(t "WireGuard aktiv" "WireGuard active")' in install_text
    and '$(t "strongSwan aktiv" "strongSwan active")' in install_text,
)
check(
    "installer final output reports off/active WireGuard and IPsec by state",
    '$(t "deaktiviert (Standard; Aktivierung/Konfiguration in der WebGUI)" "disabled (default; enable/configure in the WebGUI)")' in install_text
    and '$(t "deaktiviert (Standard; Konfiguration in der WebGUI)" "disabled (default; configure in the WebGUI)")' in install_text
    and 'aktiv (Endpoint $LAN_IP:$WG_PORT)' in install_text
    and 'aktiv (Site-to-Site, VTI/Policy pro Verbindung)' in install_text,
)
check(
    "verify.sh checks VPN units conditionally from state",
    "WG_ENABLED_VERIFY=$(jq -r" in verify_text
    and "IPSEC_CONFIGURED_VERIFY=$(jq -r" in verify_text
    and "for unit in nftables suricata scutarius fail2ban; do" in verify_text
    and 'WireGuard deaktiviert (Standard; Aktivierung in der WebGUI)' in verify_text
    and 'IPsec deaktiviert (Standard; Konfiguration in der WebGUI)' in verify_text,
)

# ---------------------------------------------------------------- root helper
check(
    "config() exposes WireGuard enabled flag and ipsec_configured state",
    '"enabled": bool(item.get("enabled", True))' in root_text
    and '{"name": "wg0", "network": result["wg_net"], "port": result["wg_port"], "enabled": False}' in root_text
    and 'result["ipsec_configured"] = bool(' in root_text
    and 'str(ipsec_raw.get("psk") or "").strip() or ipsec_raw.get("connections")' in root_text,
)
check(
    "apply_psk handles inactive IPsec (removes 10-psk, stops strongSwan) and activates on config",
    "def _ipsec_configured_data(data: object) -> bool:" in root_text
    and 'run(["systemctl", "disable", "--now", "strongswan"], timeout=40)' in root_text
    and "psk_path.unlink(missing_ok=True)" in root_text
    and 'return {"ok": True, "enabled": False}' in root_text
    and 'return {"ok": True, "enabled": True}' in root_text
    and "def _ensure_strongswan_running()" in root_text,
)
check(
    "ipsec_s2s_apply, reload and status honor inactive state",
    "configured = _ipsec_configured_data(state)" in root_text
    and 'if configured:\n            running, run_error = _ensure_strongswan_running()' in root_text
    and '"active": configured' in root_text
    and 'if not _ipsec_configured_data(data):\n        _ensure_strongswan_stopped()\n        return {"ok": True, "enabled": False}' in root_text
    and "IPsec ist deaktiviert (Standard)." in root_text,
)
check(
    "WebGUI POST /ipsec/psk applies both psk and s2s/firewall with rollback",
    'json_call("ipsec-psk-apply", timeout=30)\n        json_call("ipsec-s2s-apply", timeout=120)' in main_text
    and 'return back("/ipsec", ok="PSK gespeichert, IPsec aktiviert und geladen")' in main_text
    and 'if result.get("enabled") is False:' in main_text,
)

# ----------------------------------------------------------------- firewall
wg_disabled_cfg = dict(CFG, ipsec_configured=False, wg_interfaces=[
    {"name": "wg0", "network": "10.10.0.0/24", "port": 51820, "enabled": False}
])
wg_enabled_cfg = dict(CFG, ipsec_configured=True, wg_interfaces=[
    {"name": "wg0", "network": "10.10.0.0/24", "port": 51820, "enabled": True}
])
legacy_off = rules.render_firewall(wg_disabled_cfg, [], [], None, [], [], {})
zone_off = rules.render_firewall(wg_disabled_cfg, [], [], copy.deepcopy(ZONES), [], [], {})
legacy_on = rules.render_firewall(wg_enabled_cfg, [], [], None, [], [], {})
zone_on = rules.render_firewall(wg_enabled_cfg, [], [], copy.deepcopy(ZONES), [], [], {})
for label, text in (("legacy", legacy_off), ("zones", zone_off)):
    check(
        f"{label} firewall with WG+IPsec off exposes no WG/IPsec ports, rules or forwards",
        "51820" not in text
        and "udp dport { 500, 4500 } accept" not in text
        and "meta l4proto esp accept" not in text
        and "meta l4proto ah accept" not in text
        and 'iifname "vti-*"' not in text
        and 'iifname "wg0"' not in text
        and "iifname \"wan0\" udp dport 51820" not in text,
        text[:1800],
    )
for label, text in (("legacy", legacy_on), ("zones", zone_on)):
    check(
        f"{label} firewall with enabled WG/IPsec keeps service ports and rules",
        "udp dport 51820 accept" in text
        and "udp dport { 500, 4500 } accept" in text
        and "meta l4proto esp accept" in text
        and "meta l4proto ah accept" in text
        and 'iifname "vti-*"' in text
        and 'iifname "wg0"' in text,
        text[:1800],
    )
legacy_legacy = rules.render_firewall(CFG, [], [], None, [], [], {})
check(
    "legacy cfg without new flags keeps previous active IPsec/WG behavior",
    "udp dport { 500, 4500 } accept" in legacy_legacy
    and "udp dport 51820 accept" in legacy_legacy
    and 'iifname "vti-*"' in legacy_legacy,
)
check(
    "rules.py skips disabled WireGuard interfaces and honors ipsec_configured",
    'if item.get("enabled") is False:' in rules_text
    and 'ipsec_active = bool(cfg.get("ipsec_configured", True))' in rules_text
    and "if ipsec_active:" in rules_text,
)

# ------------------------------------------------------------ wizard / README
check(
    "interactive wizard has no WireGuard/IPsec prompts and documents default off",
    "WireGuard-Netz (privates IPv4-CIDR)" not in wizard_text
    and "WireGuard-UDP-Port" not in wizard_text
    and "Globaler IPsec-PSK" not in wizard_text
    and '$(t "WireGuard             " "WireGuard             ")' in wizard_text
    and "Standard deaktiviert (bestehende Konfiguration bleibt erhalten)" in wizard_text
    and "Standard deaktiviert bis Konfiguration in der WebGUI" in wizard_text
    and '"7/7 Admin-Benutzer"' in wizard_text
    and '"6/7 WebGUI-Port"' in wizard_text,
)
readme_flat = " ".join(readme.split())
check(
    "README documents WireGuard/IPsec/OpenVPN default off until WebGUI configuration",
    "WireGuard, IPsec, OpenVPN und OpenConnect werden im Installer nicht abgefragt" in readme_flat
    and "standardmäßig **deaktiviert**" in readme_flat
    and "IPsec-PSK wird nicht mehr" in readme_flat
    and "kein strongSwan-Dienst" in readme_flat
    and "OpenVPN bleibt deaktiviert" in readme_flat,
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 33 unit tests passed.")
