"""Phase 55 unit tests: Geo-IP only applies to incoming new connections."""

from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

try:
    import yaml  # noqa: F401
except ModuleNotFoundError:  # local Windows dev environment without PyYAML
    _yaml = types.ModuleType("yaml")
    _yaml.safe_load = lambda text: {}
    _yaml.safe_dump = lambda data, **kwargs: ""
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


def main() -> int:
    config = load("config")
    geoip = load("geoip")
    rules = load("rules")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    feeds = {
        "de": {
            "ipv4": ["1.2.3.0/24"],
            "ipv6": ["2001:4860::/32"],
            "updated_at": 100,
        }
    }

    cfg = {
        "wan_if": "wan0",
        "lan_if": "lan0",
        "gui_port": 8443,
        "ipsec_pool": "10.20.0.0/24",
        "ipsec_configured": False,
        "wireguard": {"enabled": False},
    }
    fw_state = {
        "adopted": True,
        "zones": {
            "wan": {"outbound": False, "management": False},
            "lan": {"outbound": True, "management": True},
        },
        "interfaces": [
            {"name": "wan0", "kind": "physical", "zone": "wan", "addresses": ["203.0.113.2/24"],
             "dhcp4": False, "dhcp_server": {"enabled": False}, "dns": {"enabled": False}},
            {"name": "lan0", "kind": "physical", "zone": "lan", "addresses": ["192.168.56.1/24"],
             "dhcp4": False, "dhcp_server": {"enabled": False}, "dns": {"enabled": True}},
        ],
        "management": {"interface": "lan0", "ip": "192.168.56.1"},
    }

    for mode in ("block", "allow"):
        state = geoip.normalize_state(
            {
                "enabled": True,
                "mode": mode,
                "countries": ["de"],
                "feeds": feeds,
            }
        )
        sets, inp, fwd, out = rules._geoip_fragments(state)
        inp_text, fwd_text, out_text = "\n".join(inp), "\n".join(fwd), "\n".join(out)
        check(
            f"{mode}: Geo-IP emits no output/destination filtering",
            out == []
            and "geoip allow ipv4 dst" not in fwd_text
            and "geoip allow ipv6 dst" not in fwd_text
            and "geoip ipv4 dst" not in fwd_text
            and "geoip ipv6 dst" not in fwd_text
            and "ip daddr @geo_ipv4" not in inp_text + fwd_text
            and "ip6 daddr @geo_ipv6" not in inp_text + fwd_text,
            fwd_text,
        )
        check(
            f"{mode}: Geo-IP input/forward only match ct state new source addresses",
            inp_text.count("ct state new ip saddr") >= 1
            and inp_text.count("ct state new ip6 saddr") >= 1
            and fwd_text.count("ct state new ip saddr") >= 1
            and fwd_text.count("ct state new ip6 saddr") >= 1
            and all("ct state new" in line for line in inp + fwd if "geoip" in line and "comment" in line),
            inp_text + "\n" + fwd_text,
        )
        full = rules.render_firewall(
            cfg,
            [],
            [],
            state=fw_state,
            filter_rules=rules.default_filter_rules(["wan0"]),
            geoip=state,
        )
        input_chain = full.split("chain input {", 1)[1].split("chain forward {", 1)[0]
        forward_chain = full.split("chain forward {", 1)[1].split("chain output {", 1)[0]
        output_chain = full.split("chain output {", 1)[1].split("chain nat", 1)[0]
        check(
            f"{mode}: rendered firewall keeps Geo-IP out of output and destination checks",
            "geoip" not in output_chain
            and "ct state new ip saddr" in input_chain
            and "ct state new ip saddr" in forward_chain
            and "drop comment \"geoip allow ipv4 dst\"" not in forward_chain
            and "drop comment \"geoip ipv4 dst\"" not in forward_chain
            and "@geo_ipv4" not in output_chain
            and "@geo_ipv6" not in output_chain,
            output_chain,
        )
        check(
            f"{mode}: established reply packets are accepted later in input/forward",
            input_chain.index("ct state new ip saddr")
            < input_chain.index("Allow established and related input")
            and forward_chain.index("ct state new ip saddr")
            < forward_chain.index("Allow established and related forward"),
        )
        if inp and fwd:
            log_lines = [
                line for line in inp + fwd
                if "log prefix" in line and "geoip" in line
            ]
            check(
                f"{mode}: Geo-IP block-log rules also use ct state new and source only",
                bool(log_lines)
                and all("ct state new" in line and "daddr" not in line for line in log_lines),
                str(log_lines),
            )

    # Whitelist still exempts incoming sources; destination rules are gone.
    allow_wl = geoip.normalize_state(
        {
            "enabled": True,
            "mode": "allow",
            "countries": ["de"],
            "whitelist": ["203.0.113.10", "2001:db8::10"],
            "feeds": feeds,
        }
    )
    _sets, w_inp, w_fwd, w_out = rules._geoip_fragments(allow_wl)
    w_inp_text, w_fwd_text = "\n".join(w_inp), "\n".join(w_fwd)
    check(
        "Whitelist exempts whitelisted incoming sources only",
        "ct state new ip saddr != @geo_ipv4 ip saddr != @geo_local_ipv4 ip saddr != @geo_whitelist_ipv4 drop"
        in w_inp_text
        and "ct state new ip6 saddr != @geo_ipv6 ip6 saddr != @geo_local_ipv6 ip6 saddr != @geo_whitelist_ipv6 drop"
        in w_fwd_text
        and w_out == []
        and "ip daddr" not in w_inp_text + w_fwd_text,
    )

    html = (APP / "templates" / "geoip.html").read_text(encoding="utf-8")
    check(
        "Geo-IP UI documents incoming-only filtering and unaffected outgoing traffic",
        "nur für eingehende neue Verbindungen" in html
        and "ausgehende Verbindungen und Antwortpakete bestehender Verbindungen bleiben unberührt" in html
        and "Quelle und Ziel" not in html
        and "sowie <code>output</code>" not in html
        and "Ausgehende Verbindungen bleiben unberührt" in html,
    )
    check(
        "Incoming-only Geo-IP texts are translated and all template keys exist",
        all(
            key in i18n_catalog.TEXT_EN
            for template in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        )
        and ": Eingehende neue Verbindungen von Quell-IPs aus den ausgewählten Ländern werden blockiert." in i18n_catalog.TEXT_EN
        and ": Eingehende neue Verbindungen sind nur von Quell-IPs aus den ausgewählten Ländern erlaubt; alle anderen öffentlichen Quell-IPs werden verworfen. Ausgehende Verbindungen bleiben unberührt. Private/LAN-/VPN-/Link-Local-Netze bleiben im Allowlist-Modus ausgenommen. Allowlist-Regeln greifen je IP-Familie erst, wenn für die ausgewählten Länder Netze geladen sind (kein Lockout bei fehlenden Feeds)." in i18n_catalog.TEXT_EN,
    )
    check("product version is 0.8.28", config.PRODUCT_VERSION == "0.8.28", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 55 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
