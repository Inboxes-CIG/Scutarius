"""Phase 54 unit tests: Geo-IP IP/CIDR whitelist exceptions."""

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

    check(
        "Geo-IP default state has an empty whitelist",
        geoip.default_state()["whitelist"] == [],
    )
    parsed = geoip.parse_whitelist(
        "203.0.113.10, 2001:db8::10 203.0.113.10\n192.168.50.5/32"
    )
    check(
        "Geo-IP whitelist parses/dedupes/sorts IPv4/IPv6/private entries",
        parsed
        == ["192.168.50.5/32", "203.0.113.10/32", "2001:db8::10/128"],
        str(parsed),
    )
    for bad in ("0.0.0.0/0", "::/0", "not-an-ip"):
        failed = False
        try:
            geoip.parse_whitelist(bad)
        except geoip.GeoIpError:
            failed = True
        check(f"Geo-IP whitelist rejects {bad}", failed)
    too_many_failed = False
    try:
        geoip.parse_whitelist([f"192.0.2.{i}/32" for i in range(1, 258)])
    except geoip.GeoIpError:
        too_many_failed = True
    check("Geo-IP whitelist enforces maximum entries", too_many_failed)

    state = geoip.normalize_state(
        {
            "enabled": True,
            "mode": "block",
            "countries": ["de"],
            "whitelist": ["203.0.113.0/25", "203.0.113.128/25", "2001:db8::10"],
            "feeds": {
                "de": {
                    "ipv4": ["1.2.3.0/24"],
                    "ipv6": ["2001:4860::/32"],
                    "updated_at": 100,
                }
            },
        }
    )
    check(
        "Geo-IP state stores sorted whitelist and collapses networks",
        state["whitelist"]
        == ["203.0.113.0/25", "203.0.113.128/25", "2001:db8::10/128"]
        and geoip.effective_whitelist(state)
        == (["203.0.113.0/24"], ["2001:db8::10"])
        and geoip.summary(state)["whitelist"] == 3,
        str(state["whitelist"]),
    )
    old_state = geoip.normalize_state({"enabled": False, "countries": []})
    check("Old Geo-IP state without whitelist normalizes to empty list", old_state["whitelist"] == [])

    full_whitelist = ["203.0.113.10", "2001:db8::10"]
    block_state = geoip.normalize_state(
        {
            "enabled": True,
            "mode": "block",
            "countries": ["de"],
            "whitelist": full_whitelist,
            "feeds": {
                "de": {
                    "ipv4": ["1.2.3.0/24"],
                    "ipv6": ["2001:4860::/32"],
                    "updated_at": 100,
                }
            },
        }
    )
    sets, inp, fwd, out = rules._geoip_fragments(block_state)
    set_text = "\n".join(sets)
    inp_text, fwd_text, out_text = "\n".join(inp), "\n".join(fwd), "\n".join(out)
    check(
        "Blocklist renders whitelist sets and exempts whitelisted incoming sources",
        "set geo_whitelist_ipv4 {" in set_text
        and "set geo_whitelist_ipv6 {" in set_text
        and "203.0.113.10" in set_text
        and "2001:db8::10" in set_text
        and "ct state new ip saddr @geo_ipv4 ip saddr != @geo_whitelist_ipv4 drop" in inp_text
        and "ct state new ip saddr @geo_ipv4 ip saddr != @geo_whitelist_ipv4 drop" in fwd_text
        and "ip daddr @geo_ipv4" not in fwd_text
        and "geoip ipv4 dst" not in fwd_text
        and out == [],
        inp_text + "\n" + fwd_text + "\n" + out_text,
    )
    check(
        "Blocklist block-log rules include ct state new and whitelist exemption",
        'ct state new ip saddr @geo_ipv4 ip saddr != @geo_whitelist_ipv4 limit rate 60/minute burst 120 packets log prefix "scutarius:BLOCK:geoip-block-ipv4-src "'
        in inp_text,
        inp_text,
    )

    allow_state = geoip.normalize_state(
        {
            "enabled": True,
            "mode": "allow",
            "countries": ["de"],
            "whitelist": full_whitelist,
            "feeds": {
                "de": {
                    "ipv4": ["1.2.3.0/24"],
                    "ipv6": ["2001:4860::/32"],
                    "updated_at": 100,
                }
            },
        }
    )
    a_sets, a_inp, a_fwd, a_out = rules._geoip_fragments(allow_state)
    a_set_text = "\n".join(a_sets)
    a_inp_text, a_fwd_text, a_out_text = "\n".join(a_inp), "\n".join(a_fwd), "\n".join(a_out)
    check(
        "Allowlist also exempts whitelisted incoming sources and leaves outgoing traffic unfiltered",
        "set geo_whitelist_ipv4 {" in a_set_text
        and "set geo_local_ipv4 {" in a_set_text
        and "ct state new ip saddr != @geo_ipv4 ip saddr != @geo_local_ipv4 ip saddr != @geo_whitelist_ipv4 drop"
        in a_inp_text
        and "ct state new ip saddr != @geo_ipv4 ip saddr != @geo_local_ipv4 ip saddr != @geo_whitelist_ipv4 drop"
        in a_fwd_text
        and "ip daddr != @geo_ipv4" not in a_fwd_text
        and a_out == []
        and "ct state new ip6 saddr != @geo_ipv6 ip6 saddr != @geo_local_ipv6 ip6 saddr != @geo_whitelist_ipv6 drop"
        in a_inp_text,
        a_inp_text,
    )
    no_wl = geoip.normalize_state(
        {
            "enabled": True,
            "mode": "allow",
            "countries": ["de"],
            "feeds": {"de": {"ipv4": ["1.2.3.0/24"], "ipv6": ["2001:4860::/32"]}},
        }
    )
    n_sets, n_inp, _n_fwd, _n_out = rules._geoip_fragments(no_wl)
    check(
        "Empty whitelist omits whitelist sets and conditions",
        "geo_whitelist" not in "\n".join(n_sets)
        and "geo_whitelist" not in "\n".join(n_inp),
    )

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
    fw = rules.render_firewall(cfg, [], [], state=fw_state, geoip=block_state)
    check(
        "Full firewall ruleset contains whitelist sets and incoming-only exempt drop conditions",
        "set geo_whitelist_ipv4 {" in fw
        and "ct state new ip saddr @geo_ipv4 ip saddr != @geo_whitelist_ipv4 drop" in fw
        and "ct state new ip6 saddr @geo_ipv6 ip6 saddr != @geo_whitelist_ipv6 drop" in fw
        and "ip daddr @geo_ipv4 ip daddr != @geo_whitelist_ipv4 drop" not in fw
        and "ip6 daddr @geo_ipv6 ip6 daddr != @geo_whitelist_ipv6 drop" not in fw,
    )

    main_py = (APP / "main.py").read_text(encoding="utf-8")
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    geo_html = (APP / "templates" / "geoip.html").read_text(encoding="utf-8")
    check(
        "Geo-IP settings route parses/saves whitelist and audits its count",
        'whitelist = geomod.parse_whitelist(form.get("whitelist", ""))' in main_py
        and 'candidate["whitelist"] = whitelist' in main_py
        and "whitelist={len(normalized.get('whitelist') or [])}" in main_py
        and "Whitelist {len(normalized.get('whitelist') or [])}" in main_py,
    )
    check(
        "Geo-IP UI exposes whitelist textarea, status count and explanation",
        'name="whitelist"' in geo_html
        and "{{ geo_state.whitelist|join('\\n') }}" in geo_html
        and "{{ geo_state.whitelist|length }}" in geo_html
        and "niemals durch" in geo_html
        and "Aufgeführte Quell-IPs/CIDRs" in geo_html,
    )
    check(
        "Root helper preserves whitelist through state normalization on update",
        "state = geomod.normalize_state(raw)" in root_py
        and "normalized = geomod.normalize_state(state)" in root_py,
    )
    check(
        "Whitelist UI texts have English translations and all template keys exist",
        all(
            key in i18n_catalog.TEXT_EN
            for template in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        )
        and i18n_catalog.TEXT_EN.get("Whitelist") == "Whitelist"
        and i18n_catalog.TEXT_EN.get("Whitelist: immer erlaubte IPs/CIDRs (eine pro Zeile oder kommagetrennt; IPv4/IPv6; 0.0.0.0/0 und ::/0 sind nicht erlaubt)")
        == "Whitelist: always-allowed IPs/CIDRs (one per line or comma-separated; IPv4/IPv6; 0.0.0.0/0 and ::/0 are not allowed)",
    )
    check("product version is 0.8.18", config.PRODUCT_VERSION == "0.8.18", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 54 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
