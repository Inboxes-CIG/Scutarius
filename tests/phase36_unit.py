"""Phase 36 unit tests: fresh-install Suricata IDS interface initialization fix."""

from __future__ import annotations

import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))
import suricata as sur  # noqa: E402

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
    except sur.SuricataError as exc:
        check(name, True, str(exc))
    except Exception as exc:  # noqa: BLE001
        check(name, False, f"{type(exc).__name__}: {exc}")
    else:
        check(name, False, "kein SuricataError")


# ---------------------------------------------------------------- defaults
check(
    "default_state() keeps legacy wan0 for compatibility",
    sur.default_state()["ids_interface"] == "wan0"
    and sur.default_state()["mode"] == "ips",
)
check(
    "default_state(interface) seeds the configured WAN interface",
    sur.default_state("enp1s0")["ids_interface"] == "enp1s0"
    and sur.default_state("ENP2S0")["ids_interface"] == "enp2s0",
)
check(
    "default_state rejects invalid/loopback seed and falls back to wan0",
    sur.default_state("lo")["ids_interface"] == "wan0"
    and sur.default_state("bad iface!")["ids_interface"] == "wan0",
)

# --------------------------------------------------- fresh install validation
fresh_interfaces = ["enp1s0", "enp2s0", "wg0"]
legacy_ips = sur.normalize_state(
    {"version": 2, "mode": "ips", "ids_interface": "wan0", "rules": [], "disabled_sids": []},
    fresh_interfaces,
)
check(
    "IPS state with legacy wan0 accepts real NIC inventory and falls back",
    legacy_ips["mode"] == "ips"
    and legacy_ips["ids_interface"] == "enp1s0"
    and legacy_ips["ids_interface"] in fresh_interfaces,
    str(legacy_ips),
)
check(
    "IPS state with renamed/unknown ids_interface falls back to known interface",
    sur.normalize_state(
        {"mode": "ips", "ids_interface": "eth9"}, fresh_interfaces
    )["ids_interface"]
    == "enp1s0",
)
check(
    "IPS state with configured WAN interface keeps it",
    sur.normalize_state(
        {"mode": "ips", "ids_interface": "enp2s0"}, fresh_interfaces
    )["ids_interface"]
    == "enp2s0",
)
check(
    "empty ids_interface still chooses wan0 when present or first known interface",
    sur.normalize_state({"mode": "ips"}, ["wan0", "enp1s0"])["ids_interface"] == "wan0"
    and sur.normalize_state({"mode": "ips"}, ["enp1s0", "enp2s0"])["ids_interface"]
    == "enp1s0",
)
expect_error(
    "IDS mode still rejects non-configured capture interface",
    lambda: sur.normalize_state(
        {"mode": "ids", "ids_interface": "wan0"}, fresh_interfaces
    ),
)
expect_error(
    "IDS mode still rejects unknown capture interface",
    lambda: sur.normalize_state(
        {"mode": "ids", "ids_interface": "eth9"}, fresh_interfaces
    ),
)
expect_error(
    "IDS mode still rejects loopback",
    lambda: sur.normalize_state({"mode": "ids", "ids_interface": "lo"}, fresh_interfaces),
)
check(
    "IDS mode accepts configured real interface",
    sur.normalize_state(
        {"mode": "ids", "ids_interface": "ENP2S0"}, fresh_interfaces
    )["ids_interface"]
    == "enp2s0",
)

# ------------------------------------------------------------- installer/UI
install_text = (repo / "provision" / "install.sh").read_text(encoding="utf-8")
root_text = (repo / "webgui" / "app" / "roothelper.py").read_text(encoding="utf-8")
main_text = (repo / "webgui" / "app" / "main.py").read_text(encoding="utf-8")
check(
    "installer seeds Suricata with configured WAN interface",
    "import interfaces as _interfaces" in install_text
    and '_wan_if_sur = str(existing.get("wan_if") or cfg.get("wan_if") or "wan0").strip().lower()' in install_text
    and "json.dumps(_suricata.default_state(_wan_if_sur), indent=2)" in install_text,
)
check(
    "installer repairs existing IPS state with legacy/default IDS interface",
    "_sur_state_path = state / \"suricata.json\"" in install_text
    and "_sur_norm = _suricata.normalize_state(_sur_raw, _known_sur_ifaces)" in install_text
    and "if _sur_norm != _sur_raw:" in install_text
    and "_sur_state_path.write_text(json.dumps(_sur_norm, indent=2)" in install_text,
)
check(
    "roothelper known-interface list includes configured WAN/LAN first",
    'add(cfg.get("wan_if"))' in root_text
    and 'add(cfg.get("lan_if"))' in root_text
    and 'add("wg0")' in root_text
    and 'raw = read_json(INTERFACES_FILE, None)' in root_text,
)
check(
    "roothelper still uses registry file validation for IDS interface",
    "surmod.normalize_state(raw, _known_network_interfaces())" in root_text,
)
check(
    "WebGUI interface list still includes configured WAN/LAN and system NICs",
    "suricata_interface_names" in main_text
    and 'for key in ("wan_if", "lan_if")' in main_text
    and '/sys/class/net' in main_text,
)

# Check that a simulated fresh-install state (real NIC names + legacy state)
# renders the firewall including IPS NFQUEUE without raising.
check(
    "simulated fresh-install state passes normalize and IPS mode",
    legacy_ips["mode"] == "ips"
    and sur.render_systemd_override(legacy_ips["mode"], legacy_ips["ids_interface"]).find("-q 0") >= 0,
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 36 unit tests passed.")
