"""Phase 25 unit tests: first-run installer wizard (hostname/FQDN + topology)."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import installer as inst  # noqa: E402
import interfaces as ifc  # noqa: E402

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


def expect_error(name: str, fn) -> None:
    try:
        fn()
    except inst.InstallerError as exc:
        check(name, True, str(exc))
    else:
        check(name, False, "kein InstallerError")


INV = [
    {"name": "wan0", "kind": "physical", "mac": "08:00:27:aa:00:01", "state": "up", "master": "", "addresses": ["10.0.2.15/24"]},
    {"name": "lan0", "kind": "physical", "mac": "08:00:27:aa:00:02", "state": "up", "master": "", "addresses": ["192.168.56.10/24"]},
    {"name": "lan1", "kind": "physical", "mac": "08:00:27:aa:00:03", "state": "up", "master": "", "addresses": []},
    {"name": "mgmt0", "kind": "physical", "mac": "08:00:27:aa:00:04", "state": "up", "master": "", "addresses": []},
    {"name": "down0", "kind": "physical", "mac": "08:00:27:aa:00:05", "state": "down", "master": "", "addresses": []},
]
CFG = {
    "site_name": "fw01",
    "hostname": "fw01",
    "fqdn": "fw01.lan",
    "lan_ip": "192.168.56.10",
    "lan_net": "192.168.56.0/24",
    "wg_endpoint": "192.168.56.10",
}


def form(**overrides):
    values = {
        "hostname": "fw01",
        "fqdn": "fw01.example.lan",
        "wan_if": "wan0",
        "wan_dhcp4": True,
        "wan_address4": "",
        "wan_address6": "",
        "wan_gateway": "",
        "wan_gateway6": "",
        "dedicated_mgmt": False,
        "mgmt_if": "mgmt0",
        "mgmt_ipv4": "",
        "mgmt_ipv6": "",
        "create_bridge": False,
        "bridge_name": "br0",
        "bridge_auto": False,
        "bridge_members": [],
        "lan_if": "lan0",
        "lan_ipv4": "192.168.10.1/24",
        "lan_ipv6": "",
    }
    values.update(overrides)
    return values


def build(**overrides):
    return inst.build_state(form(**overrides), ifc.default_state(), INV, CFG)


def by_name(state: dict, name: str) -> dict:
    return next(item for item in state["interfaces"] if item["name"] == name)


# --------------------------------------------------------- hostname/FQDN
check("valid hostname/FQDN", inst.validate_host_fqdn("Fw01", "FW01.Example.LAN.") == ("fw01", "fw01.example.lan"))
expect_error("empty hostname rejected", lambda: inst.normalize_hostname(""))
expect_error("hostname underscore rejected", lambda: inst.normalize_hostname("fw_01"))
expect_error("hostname leading dash rejected", lambda: inst.normalize_hostname("-fw01"))
expect_error("FQDN without dot rejected", lambda: inst.normalize_fqdn("fw01", "fw01"))
expect_error("FQDN wrong first label rejected", lambda: inst.normalize_fqdn("router.example.lan", "fw01"))
expect_error("FQDN label underscore rejected", lambda: inst.normalize_fqdn("fw01.bad_label.lan", "fw01"))

# --------------------------------------------------------- simple LAN
simple = build()
state = simple["state"]
check("simple: adopted state", state["adopted"] is True)
check("simple: hostname/FQDN in result", simple["hostname"] == "fw01" and simple["fqdn"] == "fw01.example.lan")
wan0 = by_name(state, "wan0")
lan0 = by_name(state, "lan0")
mgmt0 = by_name(state, "mgmt0")
check("simple: WAN DHCPv4", wan0["zone"] == "wan" and wan0["dhcp4"] is True and not wan0["addresses"])
check("simple: LAN IPv4 on selected interface", lan0["zone"] == "lan" and lan0["addresses"] == ["192.168.10.1/24"])
check("simple: unused NICs remain unconfigured DMZ", mgmt0["zone"] == "dmz" and mgmt0["addresses"] == [] and not mgmt0["dhcp4"])
check("simple: management on LAN", state["management"] == {"interface": "lan0", "ip": "192.168.10.1"})
check("simple: LAN zone keeps management permission", state["zones"]["lan"]["management"] is True)
updates = simple["config_updates"]
check(
    "simple: config updates include hostname/FQDN/topology",
    updates["site_name"] == "fw01"
    and updates["hostname"] == "fw01"
    and updates["fqdn"] == "fw01.example.lan"
    and updates["wan_if"] == "wan0"
    and updates["lan_if"] == "lan0"
    and updates["lan_ip"] == "192.168.10.1"
    and updates["lan_net"] == "192.168.10.0/24"
    and updates["wg_endpoint"] == "192.168.10.1",
    str(updates),
)
summary = simple["summary"]
check(
    "simple: summary",
    summary["lan_interface"] == "lan0"
    and summary["lan_kind"] == "physical"
    and summary["mgmt_interface"] == ""
    and summary["mgmt_ipv4"] == "192.168.10.1/24"
    and summary["bridge_members"] == [],
)

# --------------------------------------------------------- IPv6 + netplan
v6 = build(lan_ipv6="fd00:10::1/64")
v6_lan = by_name(v6["state"], "lan0")
netplan_text = ifc.render_netplan(v6["state"])
import yaml  # noqa: E402

np_doc = yaml.safe_load(netplan_text)["network"]
check(
    "IPv6 LAN address in state and netplan",
    v6_lan["addresses"] == ["192.168.10.1/24", "fd00:10::1/64"]
    and np_doc["ethernets"]["lan0"]["addresses"] == ["192.168.10.1/24", "fd00:10::1/64"],
)

# --------------------------------------------------------- dedicated mgmt
ded = build(
    dedicated_mgmt=True,
    mgmt_if="mgmt0",
    mgmt_ipv4="10.99.0.1/24",
    mgmt_ipv6="fd00:99::1/64",
)
ded_state = ded["state"]
ded_mgmt = by_name(ded_state, "mgmt0")
ded_lan = by_name(ded_state, "lan0")
check(
    "dedicated mgmt: management interface/IP + zone",
    ded_state["management"] == {"interface": "mgmt0", "ip": "10.99.0.1"}
    and ded_mgmt["zone"] == "mgmt"
    and ded_mgmt["addresses"] == ["10.99.0.1/24", "fd00:99::1/64"],
)
check(
    "dedicated mgmt: LAN loses management permission",
    ded_lan["zone"] == "lan"
    and ded_lan["addresses"] == ["192.168.10.1/24"]
    and ded_state["zones"]["lan"]["management"] is False
    and ded_state["zones"]["mgmt"]["management"] is True,
)
check(
    "dedicated mgmt: summary + config keep LAN target",
    ded["summary"]["mgmt_interface"] == "mgmt0"
    and ded["summary"]["mgmt_ipv4"] == "10.99.0.1/24"
    and ded["config_updates"]["lan_if"] == "lan0",
)
ded_np = yaml.safe_load(ifc.render_netplan(ded_state))["network"]
check(
    "dedicated mgmt: netplan addresses split correctly",
    ded_np["ethernets"]["mgmt0"]["addresses"] == ["10.99.0.1/24", "fd00:99::1/64"]
    and ded_np["ethernets"]["lan0"]["addresses"] == ["192.168.10.1/24"],
)

# --------------------------------------------------------- link detection
ded_auto = build(dedicated_mgmt=True, mgmt_if="__auto__", mgmt_ipv4="10.99.1.1/24", lan_if="lan0")
check(
    "dedicated mgmt auto detection avoids WAN/LAN and requires active link",
    ded_auto["state"]["management"]["interface"] == "lan1"
    and by_name(ded_auto["state"], "lan1")["zone"] == "mgmt",
    str(ded_auto["state"]["management"]),
)
lan_auto = build(lan_if="__auto__")
check(
    "LAN auto detection picks active non-WAN link",
    lan_auto["summary"]["lan_interface"] == "lan0"
    and lan_auto["state"]["management"] == {"interface": "lan0", "ip": "192.168.10.1"},
)
auto_both = build(dedicated_mgmt=True, mgmt_if="__auto__", mgmt_ipv4="10.99.2.1/24", lan_if="__auto__")
check(
    "LAN and mgmt auto detection pick distinct active links",
    auto_both["summary"]["lan_interface"] == "lan0"
    and auto_both["state"]["management"]["interface"] == "lan1",
    f"lan={auto_both['summary']['lan_interface']} mgmt={auto_both['state']['management']}",
)

# --------------------------------------------------------- bridge create
bridge = build(
    dedicated_mgmt=True,
    mgmt_if="mgmt0",
    mgmt_ipv4="10.99.3.1/24",
    create_bridge=True,
    bridge_name="br0",
    bridge_members=["lan0", "lan1"],
    lan_ipv4="192.168.50.1/24",
    lan_ipv6="fd00:50::1/64",
)
bstate = bridge["state"]
br = by_name(bstate, "br0")
check(
    "manual bridge: members, L3 and zone",
    br["kind"] == "bridge"
    and br["zone"] == "lan"
    and br["members"] == ["lan0", "lan1"]
    and br["addresses"] == ["192.168.50.1/24", "fd00:50::1/64"],
)
check(
    "manual bridge: member NICs have no L3",
    by_name(bstate, "lan0")["addresses"] == []
    and by_name(bstate, "lan0")["dhcp4"] is False
    and by_name(bstate, "lan1")["addresses"] == [],
)
check(
    "manual bridge: management stays on dedicated MGMT",
    bstate["management"] == {"interface": "mgmt0", "ip": "10.99.3.1"}
    and by_name(bstate, "mgmt0")["zone"] == "mgmt",
)
check(
    "manual bridge: summary/config reference bridge",
    bridge["summary"]["lan_interface"] == "br0"
    and bridge["summary"]["lan_kind"] == "bridge"
    and bridge["summary"]["bridge_members"] == ["lan0", "lan1"]
    and bridge["config_updates"]["lan_if"] == "br0"
    and bridge["config_updates"]["lan_net"] == "192.168.50.0/24",
)
bridge_np = yaml.safe_load(ifc.render_netplan(bstate))["network"]
check(
    "manual bridge: netplan bridge with members",
    "br0" in bridge_np.get("bridges", {})
    and bridge_np["bridges"]["br0"]["interfaces"] == ["lan0", "lan1"]
    and bridge_np["bridges"]["br0"]["addresses"] == ["192.168.50.1/24", "fd00:50::1/64"],
)

bridge_auto = build(
    dedicated_mgmt=True,
    mgmt_if="mgmt0",
    mgmt_ipv4="10.99.4.1/24",
    create_bridge=True,
    bridge_auto=True,
    bridge_members=["down0"],
    lan_ipv4="192.168.51.1/24",
)
check(
    "bridge auto detection uses only up links except WAN/mgmt",
    bridge_auto["summary"]["bridge_members"] == ["lan0", "lan1"]
    and bridge_auto["summary"]["mgmt_interface"] == "mgmt0",
    str(bridge_auto["summary"]),
)
bridge_auto_all = build(create_bridge=True, bridge_auto=True, lan_ipv4="192.168.52.1/24")
check(
    "bridge auto detection without dedicated mgmt includes all active non-WAN links",
    bridge_auto_all["summary"]["bridge_members"] == ["lan0", "lan1", "mgmt0"],
    str(bridge_auto_all["summary"]),
)

# --------------------------------------------------------- existing bridge LAN
existing_bridge = ifc.normalize_state(
    {
        "adopted": False,
        "interfaces": [
            {"name": "wan0", "kind": "physical", "mac": "08:00:27:aa:00:01", "zone": "wan", "dhcp4": True},
            {"name": "lan0", "kind": "physical", "mac": "08:00:27:aa:00:02", "zone": "lan"},
            {"name": "lan1", "kind": "physical", "mac": "08:00:27:aa:00:03", "zone": "lan"},
            {"name": "br0", "kind": "bridge", "zone": "lan", "members": ["lan0", "lan1"], "addresses": ["192.168.70.1/24"]},
        ],
    },
    INV,
)
existing_result = inst.build_state(
    form(create_bridge=False, lan_if="br0", lan_ipv4="192.168.71.1/24"),
    existing_bridge,
    INV,
    CFG,
)
check(
    "existing bridge can be used as LAN target",
    existing_result["summary"]["lan_interface"] == "br0"
    and existing_result["summary"]["lan_kind"] == "bridge"
    and by_name(existing_result["state"], "br0")["addresses"] == ["192.168.71.1/24"]
    and existing_result["state"]["management"] == {"interface": "br0", "ip": "192.168.71.1"},
)
defaults_existing = inst.default_form(existing_bridge, INV, CFG)
check(
    "default form detects existing LAN bridge and its members",
    defaults_existing["create_bridge"] is True
    and defaults_existing["bridge_name"] == "br0"
    and defaults_existing["bridge_members"] == ["lan0", "lan1"]
    and defaults_existing["lan_ipv4"] == "192.168.70.1/24",
    str(defaults_existing),
)

# --------------------------------------------------------- default form
defaults = inst.default_form(simple["state"], INV, {**CFG, **simple["config_updates"]})
check(
    "default form derives hostname/FQDN/topology from state+config",
    defaults["hostname"] == "fw01"
    and defaults["fqdn"] == "fw01.example.lan"
    and defaults["wan_if"] == "wan0"
    and defaults["wan_dhcp4"] is True
    and defaults["dedicated_mgmt"] is False
    and defaults["lan_if"] == "lan0"
    and defaults["lan_ipv4"] == "192.168.10.1/24",
    str(defaults),
)
check(
    "default form keeps dedicated mgmt values",
    inst.default_form(ded_state, INV, CFG)["dedicated_mgmt"] is True
    and inst.default_form(ded_state, INV, CFG)["mgmt_if"] == "mgmt0"
    and inst.default_form(ded_state, INV, CFG)["mgmt_ipv4"] == "10.99.0.1/24",
)

# --------------------------------------------------------- WAN static
static_wan = build(
    wan_dhcp4=False,
    wan_address4="203.0.113.2/24",
    wan_gateway="203.0.113.1",
    wan_address6="2001:db8::2/64",
    wan_gateway6="2001:db8::1",
)
swan = by_name(static_wan["state"], "wan0")
check(
    "static WAN IPv4/IPv6 + gateways",
    swan["dhcp4"] is False
    and swan["addresses"] == ["203.0.113.2/24", "2001:db8::2/64"]
    and swan["gateway"] == "203.0.113.1"
    and swan["gateway6"] == "2001:db8::1",
)

# --------------------------------------------------------- validation errors
expect_error("missing LAN IPv4 rejected", lambda: build(lan_ipv4=""))
expect_error("invalid LAN IPv4 rejected", lambda: build(lan_ipv4="192.168.10.1"))
expect_error("IPv6 in IPv4 field rejected", lambda: build(lan_ipv4="fd00::1/64"))
expect_error("IPv4 in IPv6 field rejected", lambda: build(lan_ipv6="192.168.10.2/24"))
expect_error("/0 LAN network rejected", lambda: build(lan_ipv4="0.0.0.0/0"))
expect_error("dedicated mgmt without IPv4 rejected", lambda: build(dedicated_mgmt=True, mgmt_if="mgmt0"))
expect_error("mgmt interface equals WAN rejected", lambda: build(dedicated_mgmt=True, mgmt_if="wan0", mgmt_ipv4="10.0.0.1/24"))
expect_error("bridge without members rejected", lambda: build(create_bridge=True, bridge_members=[]))
expect_error("bridge with WAN member rejected", lambda: build(create_bridge=True, bridge_members=["wan0"]))
expect_error("bridge with unknown member rejected", lambda: build(create_bridge=True, bridge_members=["nope0"]))
expect_error("bridge name colliding with physical NIC rejected", lambda: build(create_bridge=True, bridge_name="lan0", bridge_members=["lan1"]))
expect_error(
    "management interface as bridge member rejected",
    lambda: build(dedicated_mgmt=True, mgmt_if="mgmt0", mgmt_ipv4="10.99.9.1/24", create_bridge=True, bridge_members=["lan0", "mgmt0"]),
)
expect_error(
    "LAN interface equals dedicated mgmt rejected",
    lambda: build(dedicated_mgmt=True, mgmt_if="mgmt0", mgmt_ipv4="10.99.9.1/24", lan_if="mgmt0"),
)
expect_error(
    "management/LAN subnet overlap rejected",
    lambda: build(dedicated_mgmt=True, mgmt_if="mgmt0", mgmt_ipv4="192.168.10.2/24"),
)
expect_error("static WAN without IPv4 rejected", lambda: build(wan_dhcp4=False, wan_address4=""))
expect_error("invalid WAN gateway rejected", lambda: build(wan_dhcp4=False, wan_address4="203.0.113.2/24", wan_gateway="203.0.113.999"))
expect_error(
    "no active LAN link detected rejected",
    lambda: inst.build_state(
        form(lan_if="__auto__"),
        ifc.default_state(),
        [INV[0], INV[4]],
        CFG,
    ),
)
expect_error(
    "no physical interfaces rejected",
    lambda: inst.build_state(form(), ifc.default_state(), [], CFG),
)
expect_error("malformed JSON payload rejected", lambda: inst.validate_payload("{bad", INV))
expect_error("non-object payload rejected", lambda: inst.validate_payload("[]", INV))

# --------------------------------------------------------- form parsing
class FakeForm:
    def __init__(self, data=None, lists=None):
        self.data = data or {}
        self.lists = lists or {}

    def get(self, key, default=""):
        return self.data.get(key, default)

    def getlist(self, key):
        return self.lists.get(key, [])


parsed = inst.values_from_form(
    FakeForm(
        {
            "hostname": "  fw02 ",
            "fqdn": " fw02.test.lan ",
            "wan_if": "wan0",
            "dedicated_mgmt": "on",
            "create_bridge": "on",
            "bridge_name": " br1 ",
            "lan_ipv4": " 10.0.0.1/24 ",
        },
        {"bridge_members": ["lan0", " lan1 ", ""]},
    )
)
check(
    "values_from_form parses checkboxes, strings and members",
    parsed["hostname"] == "fw02"
    and parsed["fqdn"] == "fw02.test.lan"
    and parsed["dedicated_mgmt"] is True
    and parsed["create_bridge"] is True
    and parsed["bridge_auto"] is False
    and parsed["wan_dhcp4"] is False
    and parsed["bridge_members"] == ["lan0", "lan1"],
    str(parsed),
)
check("default form has all expected keys", set(inst.default_form(None, INV, {})) >= set(inst.BASE_FORM))

# --------------------------------------------------------- source/wiring checks
installer_html = (repo / "webgui" / "app" / "templates" / "installer.html").read_text(encoding="utf-8")
base_html = (repo / "webgui" / "app" / "templates" / "base.html").read_text(encoding="utf-8")
main_py = (repo / "webgui" / "app" / "main.py").read_text(encoding="utf-8")
roothelper_py = (repo / "webgui" / "app" / "roothelper.py").read_text(encoding="utf-8")
app_js = (repo / "webgui" / "app" / "static" / "app.js").read_text(encoding="utf-8")
style_css = (repo / "webgui" / "app" / "static" / "style.css").read_text(encoding="utf-8")
config_py = (repo / "webgui" / "app" / "config.py").read_text(encoding="utf-8")
interfaces_py = (repo / "webgui" / "app" / "interfaces.py").read_text(encoding="utf-8")
install_sh = (repo / "provision" / "install.sh").read_text(encoding="utf-8")

check("installer template has all required field names", all(
    f'name="{name}"' in installer_html
    for name in (
        "hostname", "fqdn", "wan_if", "wan_dhcp4", "wan_address4", "wan_address6",
        "dedicated_mgmt", "mgmt_if", "mgmt_ipv4", "mgmt_ipv6", "create_bridge",
        "bridge_name", "bridge_auto", "bridge_members", "lan_if", "lan_ipv4", "lan_ipv6",
    )
))
check(
    "installer template has 4 wizard steps and actions",
    installer_html.count('data-wizard-step="') >= 4
    and 'formaction="/installer/preview"' in installer_html
    and 'formaction="/installer/apply"' in installer_html
    and "data-wizard-progress" in installer_html
    and "data-detect-link" in installer_html
    and "data-add-member" in installer_html
    and "Weitere Interfaces zur Bridge hinzufuegen?" in installer_html,
)
check("installer template has no modal dialog", "<dialog" not in installer_html)
check(
    "installer template handles link detection and extra bridge members",
    "Aktiv/Up" in installer_html.replace("aktiv/Up", "Aktiv/Up")
    and "bridge-member-template" in installer_html
    and "data-detect-exclude" in installer_html,
)
check(
    "main wires installer routes, redirects and payload helpers",
    "import installer as installermod" in main_py
    and '@app.get("/installer"' in main_py
    and '@app.post("/installer/preview"' in main_py
    and '@app.post("/installer/apply"' in main_py
    and 'RedirectResponse("/installer"' in main_py
    and '"installer-plan"' in main_py
    and '"installer-apply"' in main_py
    and '"installer.apply"' in main_py,
)
check(
    "root helper exposes validated installer plan/apply",
    "def installer_plan(" in roothelper_py
    and "def installer_apply(" in roothelper_py
    and 'action == "installer-plan"' in roothelper_py
    and 'action == "installer-apply"' in roothelper_py
    and "cfg_override=cfg_updates" in roothelper_py
    and "def _apply_os_hostname(" in roothelper_py
    and "cfg_updates" in roothelper_py,
)
check(
    "app.js controls wizard steps, toggles, link detection and extra members",
    'querySelector("[data-wizard]")' in app_js
    and "data-wizard-step" in app_js
    and "data-add-member" in app_js
    and "data-detect-link" in app_js
    and "data-dedicated-mgmt" in app_js
    and "data-create-bridge" in app_js
    and "data-wan-dhcp" in app_js,
)
check("wizard CSS present", ".wizard-progress" in style_css and ".wizard-ready .wizard-step" in style_css)
check(
    "base navigation shows Einrichtung only before adoption",
    "{% if not network_adopted %}" in base_html and 'href="/installer"' in base_html,
)
check(
    "config defaults include hostname and FQDN",
    '"hostname": "fw01"' in config_py and '"fqdn": "fw01.lan"' in config_py,
)
check(
    "normalize_state prefers dedicated MGMT zone over LAN",
    interfaces_py.index('c[0]["zone"] == "mgmt"') < interfaces_py.index('c[0]["zone"] == "lan"'),
)
check(
    "provisioning seeds hostname/FQDN",
    '"hostname": os.environ.get("SITE_HOSTNAME") or "fw01"' in install_sh
    and '"fqdn": os.environ.get("SITE_FQDN") or "fw01.lan"' in install_sh,
)

print()
if failures:
    print(f"FAILURES ({len(failures)}): " + "; ".join(failures))
    raise SystemExit(1)
print("All Phase 25 unit tests passed.")
