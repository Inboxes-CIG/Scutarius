"""Phase 61 unit tests: optional Shared-/64 NDP proxy (ndppd) for IPv6 server."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import types
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

HAS_YAML = False
try:
    import yaml  # type: ignore
    HAS_YAML = True
except ModuleNotFoundError:  # local Windows dev environment without PyYAML
    _yaml = types.ModuleType("yaml")
    _yaml.safe_load = lambda text: {}
    _yaml.safe_dump = lambda data, **kwargs: json.dumps(data, indent=2, ensure_ascii=False)
    _yaml.YAMLError = ValueError
    sys.modules["yaml"] = _yaml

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


ZONES = {
    "wan": {"label": "WAN", "outbound": False, "management": False, "fixed": True},
    "lan": {"label": "LAN", "outbound": True, "management": True, "fixed": True},
    "dmz": {"label": "DMZ", "outbound": True, "management": False, "fixed": True},
    "mgmt": {"label": "MGMT", "outbound": False, "management": True, "fixed": True},
}
INVENTORY = [
    {"name": "wan0", "mac": "08:00:27:aa:00:01", "kind": "physical"},
    {"name": "lan0", "mac": "08:00:27:aa:00:02", "kind": "physical"},
]


def make_state(ifaces, server=None, wan_v6="2001:db8:1:2::2/64", lan_v6="2001:db8:1:2::1000/64"):
    srv = {
        "enabled": True,
        "mode": "slaac",
        "ndp_proxy": True,
        "ndp_upstream": "",
    }
    if server:
        srv.update(server)
    return {
        "version": ifaces.STATE_VERSION,
        "adopted": True,
        "zones": ZONES,
        "interfaces": [
            {
                "name": "wan0",
                "kind": "physical",
                "zone": "wan",
                "addresses": ["203.0.113.2/24", wan_v6],
                "dhcp4": False,
                "dhcp6": False,
                "accept_ra": False,
                "gateway": "203.0.113.1",
                "gateway6": "2001:db8:1:2::1",
                "dns_servers": [],
                "dhcp_server": {"enabled": False},
                "dns": {"enabled": False},
                "ipv6_server": ifaces.default_ipv6_server(),
            },
            {
                "name": "lan0",
                "kind": "physical",
                "zone": "lan",
                "addresses": ["192.168.56.1/24", lan_v6],
                "dhcp4": False,
                "dhcp6": False,
                "accept_ra": False,
                "gateway": "",
                "gateway6": "",
                "dns_servers": [],
                "dhcp_server": {"enabled": False},
                "dns": {"enabled": False},
                "ipv6_server": srv,
            },
        ],
        "vrrp": [],
        "dhcp_static": [],
        "dns_static": [],
        "dns": {"upstream": ["1.1.1.1", "9.9.9.9"]},
    }


def main() -> int:
    config = load("config")
    interfaces = load("interfaces")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    default = interfaces.default_ipv6_server()
    check(
        "IPv6 server defaults include disabled NDP proxy fields",
        default["ndp_proxy"] is False and default["ndp_upstream"] == "",
        str(default),
    )

    raw = make_state(interfaces)
    state = interfaces.normalize_state(copy.deepcopy(raw), INVENTORY)
    lan = next(i for i in state["interfaces"] if i["name"] == "lan0")
    srv = lan["ipv6_server"]
    check(
        "NDP proxy option normalizes and resolves auto WAN upstream with shared /64",
        srv["ndp_proxy"] is True
        and srv["ndp_upstream"] == ""
        and len(interfaces.ndp_proxy_rules(state)) == 1
        and interfaces.ndp_proxy_rules(state)[0]["upstream"]["name"] == "wan0"
        and str(interfaces.ndp_proxy_rules(state)[0]["prefix"]) == "2001:db8:1:2::/64",
        str(srv),
    )
    text, count = interfaces.render_ndppd(state)
    check(
        "ndppd renderer emits proxy block and rule for shared /64",
        count == 1
        and "proxy wan0 {" in text
        and "router no" in text
        and "rule 2001:db8:1:2::/64 {" in text
        and "iface lan0" in text
        and interfaces.render_ndppd(state)[0] == text,
        text,
    )
    explicit_raw = make_state(interfaces, server={"ndp_upstream": "wan0"})
    explicit_state = interfaces.normalize_state(explicit_raw, INVENTORY)
    explicit_srv = next(i for i in explicit_state["interfaces"] if i["name"] == "lan0")["ipv6_server"]
    check(
        "Explicit WAN upstream is preserved and accepted",
        explicit_srv["ndp_upstream"] == "wan0"
        and interfaces.ndp_proxy_rules(explicit_state)[0]["upstream"]["name"] == "wan0",
    )

    disabled_raw = make_state(
        interfaces,
        server={"ndp_proxy": False},
        lan_v6="2001:db8:1:3::1000/64",
    )
    disabled_state = interfaces.normalize_state(copy.deepcopy(disabled_raw), INVENTORY)
    ndp_off_text, ndp_off_count = interfaces.render_ndppd(disabled_state)
    check(
        "Disabled NDP proxy renders no proxy block",
        ndp_off_count == 0
        and "no NDP proxy interfaces enabled" in ndp_off_text
        and "\nproxy " not in ndp_off_text,
    )

    def expect_error(name: str, builder) -> None:
        failed = False
        try:
            interfaces.normalize_state(builder(), INVENTORY)
        except interfaces.InterfaceError:
            failed = True
        check(name, failed)

    expect_error(
        "NDP proxy requires active IPv6 server",
        lambda: make_state(interfaces, server={"enabled": False}),
    )
    expect_error(
        "NDP proxy rejects non-/64 LAN prefix",
        lambda: make_state(interfaces, lan_v6="2001:db8:1:2::1000/65", wan_v6="2001:db8:1:2::2/64"),
    )
    expect_error(
        "NDP proxy rejects non-WAN upstream selection",
        lambda: make_state(interfaces, server={"ndp_upstream": "lan0"}),
    )
    expect_error(
        "NDP proxy rejects unknown upstream selection",
        lambda: make_state(interfaces, server={"ndp_upstream": "wan9"}),
    )
    expect_error(
        "NDP proxy rejects WAN with different prefix",
        lambda: make_state(interfaces, wan_v6="2001:db8:9::2/64"),
    )
    expect_error(
        "Overlapping /64 LAN/WAN is rejected without NDP proxy",
        lambda: make_state(interfaces, server={"ndp_proxy": False}),
    )

    # ------------------------------------------------------------- netplan
    def payload(text: str) -> dict:
        if HAS_YAML:
            return yaml.safe_load(text)["network"]
        return json.loads(text[text.index("{") :])["network"]

    net = payload(interfaces.render_netplan(state))
    wan_cfg = net["ethernets"]["wan0"]
    lan_cfg = net["ethernets"]["lan0"]
    wan_routes = wan_cfg.get("routes") or []
    lan_routes = lan_cfg.get("routes") or []
    check(
        "Shared-/64 netplan turns WAN/LAN addresses into /128 with explicit routes",
        "203.0.113.2/24" in wan_cfg["addresses"]
        and "2001:db8:1:2::2/128" in wan_cfg["addresses"]
        and "192.168.56.1/24" in lan_cfg["addresses"]
        and "2001:db8:1:2::1000/128" in lan_cfg["addresses"]
        and any(r.get("to") == "2001:db8:1:2::1/128" and r.get("scope") == "link" and r.get("metric") == 50 for r in wan_routes)
        and any(r.get("to") == "default" and r.get("via") == "2001:db8:1:2::1" for r in wan_routes)
        and any(r.get("to") == "2001:db8:1:2::/64" and r.get("scope") == "link" and r.get("metric") == 100 for r in lan_routes),
        repr(net),
    )
    plain_net = payload(interfaces.render_netplan(disabled_state))
    plain_wan_routes = plain_net["ethernets"]["wan0"].get("routes") or []
    check(
        "Netplan without NDP proxy keeps /64 addresses and no link-scope shared routes",
        plain_net["ethernets"]["wan0"]["addresses"] == ["203.0.113.2/24", "2001:db8:1:2::2/64"]
        and plain_net["ethernets"]["lan0"]["addresses"] == ["192.168.56.1/24", "2001:db8:1:3::1000/64"]
        and not any(r.get("scope") == "link" for r in plain_wan_routes)
        and not any(r.get("to") == "2001:db8:1:2::/64" for r in (plain_net["ethernets"]["lan0"].get("routes") or [])),
        repr(plain_net),
    )

    # --------------------------------------------------------- UI / helper
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    template = (APP / "templates" / "dhcp_ipv6_panel.html").read_text(encoding="utf-8")
    install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
    check(
        "Root helper manages ndppd config, unit, test and service lifecycle",
        'NDPPD_CONF = Path("/etc/ndppd.conf")' in root_py
        and 'NDPPD_UNIT_NAME = "scutarius-ndppd.service"' in root_py
        and "def _ndppd_test(text: str) -> None:" in root_py
        and "def _check_ndppd_requirements() -> None:" in root_py
        and "render_ndppd(state)" in root_py
        and "write_file(NDPPD_CONF, ndppd_text, 0o644)" in root_py
        and 'run(["systemctl", "restart", NDPPD_UNIT_NAME], timeout=60)' in root_py
        and 'run(["systemctl", "disable", "--now", NDPPD_UNIT_NAME], timeout=60)' in root_py
        and "NDPPD_CONF, ndppd_text" in root_py
        and "def _restore_files" in root_py
        and '(NDPPD_UNIT_NAME, "ndppd.enabled", NDPPD_CONF)' in root_py
        and '"ndppd": service_state(NDPPD_UNIT_NAME)' in root_py,
    )
    check(
        "Installer package list includes ndppd",
        "kea-dhcp6-server ndppd isc-dhcp-client" in install_sh,
    )
    check(
        "DHCP IPv6 GUI exposes NDP proxy checkbox and WAN upstream select",
        'name="ndp_proxy"' in template
        and 'name="ndp_upstream"' in template
        and "NDP-Proxy aktiv (Shared-/64" in template
        and "wan_interfaces" in template
        and "leases_status.services.ndppd" in template
        and 'wan_interfaces=wan_interfaces' in main_py
        and '"ndp_proxy": form.get("ndp_proxy") == "on"' in main_py
        and '"ndp_upstream": str(form.get("ndp_upstream", "") or "").strip()' in main_py
        and "NDP-Proxy (Shared-/64):" in template
        and "ndp_proxy=True" not in main_py,
    )
    check(
        "All template keys including NDP proxy texts have English translations",
        all(
            key in i18n_catalog.TEXT_EN
            for page in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(page.read_text(encoding="utf-8"))
        )
        and i18n_catalog.TEXT_EN.get("NDP-Proxy aktiv (Shared-/64, WAN &rarr; LAN)")
        == "NDP proxy active (shared /64, WAN &rarr; LAN)"
        and i18n_catalog.TEXT_EN.get("Upstream-Interface (WAN) für NDP-Proxy")
        == "Upstream interface (WAN) for NDP proxy",
    )
    check("product version is 0.8.25", config.PRODUCT_VERSION == "0.8.25", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 61 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
