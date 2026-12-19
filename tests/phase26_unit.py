"""Phase 26 unit tests: WireGuard interface MTU (state, render, GUI, apply)."""

from __future__ import annotations

import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))
import wireguard as wg  # noqa: E402

CFG = {
    "wan_if": "wan0",
    "lan_if": "lan0",
    "lan_ip": "192.168.56.10",
    "lan_net": "192.168.56.0/24",
    "wg_net": "10.10.0.0/24",
    "wg_port": 51820,
    "wg_endpoint": "192.168.56.10",
    "ipsec_pool": "10.20.0.0/24",
}
KEY_A = "A" * 42 + "E="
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
    except wg.WireGuardError:
        check(name, True)
    except Exception as exc:  # noqa: BLE001
        check(name, False, f"{type(exc).__name__}: {exc}")
    else:
        check(name, False, "kein WireGuardError")


def iface_raw(**overrides) -> dict:
    raw = {
        "name": "wg0",
        "port": 51820,
        "network": "10.10.0.0/24",
        "endpoint": "192.168.56.10",
        "enabled": True,
    }
    raw.update(overrides)
    return raw


# --------------------------------------------------------- normalization
legacy = wg.normalize_state({"interfaces": [iface_raw()], "peers": []}, CFG)
check(
    "legacy interface without MTU keeps exact keyset",
    set(legacy["interfaces"][0]) == {"name", "port", "network", "endpoint", "enabled"},
    str(legacy["interfaces"][0]),
)
for value in (576, 1280, 1380, 1500, 65535, "576", " 1380 "):
    state = wg.normalize_state({"interfaces": [iface_raw(mtu=value)], "peers": []}, CFG)
    iface = state["interfaces"][0]
    check(f"valid MTU {value!r} normalized to int", iface.get("mtu") == int(str(value).strip()), str(iface))

for value in ("", "   ", None):
    state = wg.normalize_state({"interfaces": [iface_raw(mtu=value)], "peers": []}, CFG)
    check(f"empty MTU {value!r} omitted from state", "mtu" not in state["interfaces"][0], str(state["interfaces"][0]))

for value in (575, 65536, 0, -1, 68, True, False, "abc", "1280.5", "12 80", "+1280"):
    expect_error(
        f"invalid MTU {value!r} rejected",
        lambda v=value: wg.normalize_state({"interfaces": [iface_raw(mtu=v)], "peers": []}, CFG),
    )
check(
    "default_state and suggest_interface stay without MTU",
    "mtu" not in wg.default_state(CFG)["interfaces"][0]
    and "mtu" not in wg.suggest_interface(wg.default_state(CFG), CFG),
)
check(
    "existing second interface MTU preserved independently",
    wg.normalize_state(
        {
            "interfaces": [
                iface_raw(),
                iface_raw(name="wg1", port=51821, network="10.11.0.0/24", mtu=1420),
            ],
            "peers": [],
        },
        CFG,
    )["interfaces"][1].get("mtu") == 1420,
)

# ------------------------------------------------------------- rendering
iface_mtu = wg.normalize_state({"interfaces": [iface_raw(mtu=1380)], "peers": []}, CFG)["interfaces"][0]
rendered = wg.render_interface_conf(iface_mtu, [], KEY_A)
check("wg-quick conf contains MTU line", "MTU = 1380" in rendered["conf"], rendered["conf"])
check("fast wg syncconf does not contain MTU line", "MTU" not in rendered["fast"], rendered["fast"])
iface_plain = wg.normalize_state({"interfaces": [iface_raw()], "peers": []}, CFG)["interfaces"][0]
rendered_plain = wg.render_interface_conf(iface_plain, [], KEY_A)
check(
    "interface without MTU renders no MTU line",
    "MTU" not in rendered_plain["conf"] and "MTU" not in rendered_plain["fast"],
)
check(
    "parse_conf_mtu reads rendered MTU and ignores absent/invalid",
    wg.parse_conf_mtu(rendered["conf"]) == 1380
    and wg.parse_conf_mtu(rendered_plain["conf"]) is None
    and wg.parse_conf_mtu("[Interface]\nMTU = auto\n") is None
    and wg.parse_conf_mtu(None) is None,
)

# ----------------------------------------------------------- GUI/wiring source
tpl = repo / "webgui" / "app" / "templates" / "wireguard.html"
main_py = repo / "webgui" / "app" / "main.py"
roothelper_py = repo / "webgui" / "app" / "roothelper.py"
wireguard_html = tpl.read_text(encoding="utf-8")
main_text = main_py.read_text(encoding="utf-8")
root_text = roothelper_py.read_text(encoding="utf-8")

check(
    "GUI add + edit forms both have optional MTU field 576-65535",
    wireguard_html.count('name="mtu"') == 2
    and wireguard_html.count('min="576" max="65535"') == 2
    and "edit_interface.mtu if edit_interface.mtu is defined" in wireguard_html
    and 'placeholder="leer = automatisch"' in wireguard_html
    and "MTU automatisch" in wireguard_html
    and "MTU {{ i.mtu }}" in wireguard_html,
)
check(
    "main parses/preserves MTU and audits it",
    'result["mtu"] = str(mtu_raw).strip()' in main_text
    and 'result["mtu"] = existing["mtu"]' in main_text
    and "mtu={iface.get('mtu', 'auto')}" in main_text
    and "mtu={record.get('mtu', 'auto')}" in main_text,
)
check(
    "root helper applies MTU live and restarts when MTU is cleared",
    "def parse_conf_mtu" in (repo / "webgui" / "app" / "wireguard.py").read_text(encoding="utf-8")
    and "wgmod.parse_conf_mtu(" in root_text
    and '["ip", "link", "set", "dev", name, "mtu", str(mtu_value)]' in root_text
    and "force_restart = running and item.get(\"mtu\") is None and old_has_mtu" in root_text
    and '"mtu": item.get("mtu")' in root_text,
)
check(
    "wireguard template tags remain balanced",
    wireguard_html.count("<form") == wireguard_html.count("</form>")
    and wireguard_html.count("<section") == wireguard_html.count("</section>")
    and wireguard_html.count("<div") == wireguard_html.count("</div>"),
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 26 unit tests passed.")
