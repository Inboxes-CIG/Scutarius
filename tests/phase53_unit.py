"""Phase 53 unit tests: external GUI access allowlist and block log."""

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
    guiaccess = load("guiaccess")
    rules = load("rules")
    blocklog = load("blocklog")
    geoip = load("geoip")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    # ------------------------------------------------------- GUI access settings
    parsed = guiaccess.parse_ips("203.0.113.10, 2001:db8::10/128 203.0.113.10")
    check(
        "GUI access parses/dedupes/sorts IPv4 and IPv6 sources",
        parsed == ["203.0.113.10/32", "2001:db8::10/128"],
        str(parsed),
    )
    for bad in ("0.0.0.0/0", "::/0", "not-an-ip"):
        failed = False
        try:
            guiaccess.parse_ips(bad)
        except guiaccess.GuiAccessError:
            failed = True
        check(f"GUI access rejects {bad}", failed)
    no_ips_failed = False
    try:
        guiaccess.normalize_settings(
            {"gui_access_enabled": True, "gui_access_ips": ""}, strict=True
        )
    except guiaccess.GuiAccessError:
        no_ips_failed = True
    check("GUI access rejects enabled without source IPs", no_ips_failed)
    loaded = guiaccess.normalize_settings(
        {"gui_access_enabled": True, "gui_access_ips": ["bad-ip", "203.0.113.10"]},
        strict=False,
    )
    check(
        "GUI access load mode tolerates malformed saved entries",
        loaded == {"enabled": True, "ips": ["203.0.113.10/32"]},
        str(loaded),
    )
    check(
        "GUI access active_networks returns only when enabled",
        guiaccess.active_networks(
            {"gui_access_enabled": True, "gui_access_ips": ["203.0.113.10"]}
        )
        == ["203.0.113.10/32"]
        and guiaccess.active_networks(
            {"gui_access_enabled": False, "gui_access_ips": ["203.0.113.10"]}
        )
        == [],
    )
    check(
        "config defaults contain disabled external GUI access",
        config.DEFAULT_CONFIG["gui_access_enabled"] is False
        and config.DEFAULT_CONFIG["gui_access_ips"] == [],
    )

    # ------------------------------------------------------- firewall render
    cfg = {
        "wan_if": "wan0",
        "lan_if": "lan0",
        "gui_port": 8443,
        "ipsec_pool": "10.20.0.0/24",
        "ipsec_configured": False,
        "wireguard": {"enabled": False},
        "gui_access_enabled": True,
        "gui_access_ips": ["203.0.113.10/32", "2001:db8::10/128"],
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
    zone_text = rules.render_firewall(
        cfg,
        [],
        [],
        state=fw_state,
        filter_rules=rules.default_filter_rules(["wan0"]),
    )
    input_chain = zone_text.split("chain input {", 1)[1].split("chain forward {", 1)[0]
    check(
        "Firewall accepts GUI port on WAN only for configured IPv4/IPv6 sources",
        'iifname "wan0" ip saddr 203.0.113.10/32 tcp dport 8443 accept comment "gui access"' in input_chain
        and 'iifname "wan0" ip6 saddr 2001:db8::10/128 tcp dport 8443 accept comment "gui access"' in input_chain
        and 'iifname "lan0" tcp dport 8443 accept' in input_chain,
        input_chain,
    )
    legacy_text = rules.render_firewall(cfg, [], [], state=None)
    check(
        "Legacy firewall render also adds WAN GUI access lines",
        'iifname "wan0" ip saddr 203.0.113.10/32 tcp dport 8443 accept comment "gui access"'
        in legacy_text,
    )
    off_cfg = dict(cfg, gui_access_enabled=False)
    off_text = rules.render_firewall(off_cfg, [], [], state=fw_state)
    check(
        "Firewall omits GUI access rules when disabled",
        'comment "gui access"' not in off_text,
    )

    # ------------------------------------------------------- block log parser
    sample = "\n".join(
        [
            "2026-12-22T12:00:00+0000 fw01 kernel: scutarius:BLOCK:geoip-allow-ipv4-src IN=wan0 OUT= MAC=aa:bb SRC=203.0.113.99 DST=192.168.56.10 LEN=60 PROTO=UDP SPT=12345 DPT=9999",
            "2026-12-22T12:00:01+0000 fw01 kernel: scutarius:BLOCK:blocklist-ipv4-dst IN=lan0 OUT=wan0 SRC=192.168.56.5 DST=198.51.100.7 LEN=60 PROTO=TCP SPT=4444 DPT=80",
            "2026-12-22T12:00:02+0000 fw01 kernel: scutarius:RULE:drop:Admin HTTPS IN=wan0 SRC=198.51.100.1 DST=203.0.113.2 PROTO=TCP SPT=1111 DPT=443",
            "2026-12-22T12:00:03+0000 fw01 kernel: scutarius:BLOCK:default-defconf-forward-wan-drop-wan0 IN=wan0 SRC=198.51.100.2 DST=192.168.56.5 PROTO=TCP SPT=2222 DPT=80",
            "2026-12-22T12:00:04+0000 fw01 kernel: scutarius:BLOCK:group-default-deny-cigtest IN=vpns0 SRC=10.30.0.20 DST=192.168.88.1 PROTO=UDP SPT=5000 DPT=53",
            "2026-12-22T12:00:05+0000 fw01 kernel: scutarius: Admin HTTPS IN=wan0 SRC=1.2.3.4 DST=5.6.7.8",
            "2026-12-22T12:00:06+0000 fw01 kernel: unrelated message",
        ]
    )
    entries = blocklog.parse_journal(sample, max_entries=10)
    by_reason = {entry["reason"]: entry for entry in entries}
    check(
        "Block log parses journal lines newest first with packet fields",
        len(entries) == 6
        and entries[0]["reason"] == "rule-log"
        and entries[-1]["src"] == "203.0.113.99"
        and entries[-1]["dst"] == "192.168.56.10"
        and entries[-1]["proto"] == "UDP"
        and entries[-1]["dpt"] == "9999"
        and entries[-1]["in"] == "wan0",
        str(entries[:2]),
    )
    check(
        "Block log maps automatic drop reasons",
        by_reason["geoip-allow-ipv4-src"]["reason_label"]
        == "Geo-IP-Allowlist: IPv4-Quelle nicht erlaubt"
        and by_reason["blocklist-ipv4-dst"]["reason_label"]
        == "IP-Blockliste: IPv4-Ziel blockiert"
        and by_reason["default-defconf-forward-wan-drop-wan0"]["reason_label"]
        == "Standardregel: WAN-Forward ohne DNAT/Erlaubnis"
        and by_reason["group-default-deny-cigtest"]["reason_label"]
        == "OpenConnect-Gruppe cigtest: Standardaktion verweigern",
        str([e["reason_label"] for e in entries]),
    )
    check(
        "Block log parses explicit rule logs and legacy log prefix",
        by_reason["rule-drop"]["action"] == "drop"
        and by_reason["rule-drop"]["reason_label"] == "Filterregel: Admin HTTPS"
        and by_reason["rule-drop"]["rule_label"] == "Admin HTTPS"
        and by_reason["rule-log"]["reason_label"] == "Filterregel (Logging): Admin HTTPS",
        str(by_reason.get("rule-drop")),
    )
    check(
        "Block log search matches IP, reason and interface case-insensitively",
        blocklog.matches_query(entries[-1], "203.0.113.99")
        and blocklog.matches_query(entries[-1], "allowlist")
        and blocklog.matches_query(entries[-1], "WAN0")
        and not blocklog.matches_query(entries[-1], "blocklist"),
    )
    check(
        "Block reason labels have English translations",
        i18n.translate_runtime("Geo-IP-Allowlist: IPv4-Quelle nicht erlaubt", "en")
        == "Geo-IP allowlist: IPv4 source not allowed"
        and i18n.translate_runtime("OpenConnect-Gruppe cigtest: Standardaktion verweigern", "en")
        == "OpenConnect group cigtest: default deny"
        and i18n.translate_runtime("Filterregel: Admin HTTPS", "en")
        == "Filter rule: Admin HTTPS",
    )

    # ------------------------------------------------------- nft log rules
    user_rule = rules.normalize_filter_rule(
        {
            "chain": "forward",
            "action": "drop",
            "proto": "tcp",
            "dest": "10.0.0.0/8",
            "dport": "443",
            "desc": "Admin HTTPS",
            "log": True,
        },
        [],
    )
    rendered_rule = rules._filter_line(user_rule)
    check(
        "Explicit rule log prefix includes action and description",
        'log prefix "scutarius:RULE:drop:Admin HTTPS " drop comment "Admin HTTPS"'
        in rendered_rule,
        rendered_rule,
    )
    allow_state = geoip.normalize_state(
        {
            "enabled": True,
            "mode": "allow",
            "countries": ["de"],
            "feeds": {
                "de": {
                    "ipv4": ["1.2.3.0/24"],
                    "ipv6": ["2001:4860::/32"],
                    "updated_at": 100,
                }
            },
        }
    )
    geo_text = rules.render_firewall(
        cfg, [], [], state=fw_state, geoip=allow_state
    )
    check(
        "Geo-IP allowlist drops are preceded by limited block-log rules",
        'limit rate 60/minute burst 120 packets log prefix "scutarius:BLOCK:geoip-allow-ipv4-src "'
        in geo_text
        and 'limit rate 60/minute burst 120 packets log prefix "scutarius:BLOCK:geoip-allow-ipv6-dst "'
        in geo_text
        and 'ip saddr != @geo_ipv4 ip saddr != @geo_local_ipv4 drop comment "geoip allow ipv4 src"'
        in geo_text,
    )
    check(
        "Default drop rules and unmatched policies are logged",
        'log prefix "scutarius:BLOCK:default-defconf-forward-wan-drop-wan0 "' in zone_text
        and 'limit rate 60/minute burst 120 packets log prefix "scutarius:BLOCK:input-policy "' in zone_text
        and 'limit rate 60/minute burst 120 packets log prefix "scutarius:BLOCK:forward-policy "' in zone_text
        and zone_text.index('log prefix "scutarius:BLOCK:input-policy "')
        < zone_text.index('counter comment "unmatched input"'),
    )

    # ------------------------------------------------------- wiring / UI
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    system_html = (APP / "templates" / "system.html").read_text(encoding="utf-8")
    logs_html = (APP / "templates" / "logs.html").read_text(encoding="utf-8")
    serve = (REPO / "provision" / "helper" / "scutarius-serve").read_text(encoding="utf-8")
    verify_sh = (REPO / "provision" / "verify.sh").read_text(encoding="utf-8")
    install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
    check(
        "System GUI offers external access settings with admin route",
        'data-sys-tab="gui"' in system_html
        and 'data-sys-panel="gui"' in system_html
        and 'action="/system/gui-access"' in system_html
        and 'name="ips"' in system_html
        and '@app.post("/system/gui-access")' in main_py
        and "giamod.parse_ips" in main_py
        and 'json_call, "gui-restart"' in main_py
        and '"system.gui_access"' in main_py
        and "gui_access=giamod.load_settings()" in main_py,
    )
    check(
        "Launcher binds all interfaces only when external access is enabled with IPs",
        "external_access_enabled" in serve
        and 'hosts = ["0.0.0.0"]' in serve
        and 'hosts.append("::")' in serve
        and "server.run(sockets=sockets)" in serve
        and "management_ip" in serve,
    )
    check(
        "Verify script understands external wildcard listener and firewall rules",
        "GUI_EXTERNAL" in verify_sh
        and 'comment "gui access"' in verify_sh
        and 'gui_access_ips' in verify_sh,
    )
    check(
        "Installer fresh config includes GUI access defaults",
        '"gui_access_enabled": False' in install_sh
        and '"gui_access_ips": []' in install_sh
        and config.DEFAULT_CONFIG["gui_access_enabled"] is False
        and config.DEFAULT_CONFIG["gui_access_ips"] == [],
    )
    check(
        "Root helper exposes block-log/gui-restart and forwards GUI access config",
        "def block_log(" in root_py
        and 'journalctl", "-k"' in root_py
        and 'action == "block-log"' in root_py
        and "def gui_restart(" in root_py
        and 'action == "gui-restart"' in root_py
        and '"gui_port": int(cfg.get("gui_port"' in root_py
        and '"gui_access_enabled": cfg.get("gui_access_enabled", False)' in root_py
        and '"gui_access_ips": cfg.get("gui_access_ips") or []' in root_py,
    )
    check(
        "Logs page has service and block-log tabs with parsed table",
        "Block-Log" in logs_html
        and 'name="tab" value="blocks"' in logs_html
        and "block_entries" in logs_html
        and "e.reason_label|tr" in logs_html
        and '@app.get("/logs"' in main_py
        and 'json_call("block-log", "1000"' in main_py
        and "blocklogmod.matches_query" in main_py,
    )
    check(
        "All template keys are translated and new labels have EN",
        all(
            key in i18n_catalog.TEXT_EN
            for template in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        )
        and i18n_catalog.TEXT_EN.get("Block-Log") == "Block log"
        and i18n_catalog.TEXT_EN.get("GUI-Zugriff") == "GUI access"
        and i18n_catalog.RUNTIME_EN.get("Externer GUI-Zugriff aktiv: mindestens eine Quell-IP/CIDR angeben")
        == "External GUI access enabled: specify at least one source IP/CIDR",
    )
    check("product version is 0.8.13", config.PRODUCT_VERSION == "0.8.13", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 53 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
