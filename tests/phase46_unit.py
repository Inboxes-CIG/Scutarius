"""Phase 46 unit tests: automatic port-80 NAT bypass for ACME HTTP-01."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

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
    acme = load("acme")
    config = load("config")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    # --------------------------------------------------- DNAT rule matching
    listing = """table ip nat {
\tchain prerouting { # handle 1
\t\ttype nat hook prerouting priority dstnat; policy accept;
\t\tiifname "wan0" tcp dport 444 dnat to 192.168.254.5:444 comment "Test" # handle 4
\t\tiifname "wan0" tcp dport 80 dnat to 192.168.56.50:80 comment "Web" # handle 5
\t\tiifname "wan0" ip daddr 203.0.113.3 tcp dport 80-90 dnat to 192.168.56.51:80 # handle 6
\t\tiifname "wan0" tcp dport { 80, 443 } dnat to 192.168.56.52:80 # handle 7
\t\tiifname "wan0" udp dport 80 dnat to 192.168.56.53:80 # handle 8
\t\tiifname "wan0" tcp dport 8080 dnat to 192.168.56.54:80 # handle 9
\t\tiifname "wan0" tcp dport 79-81 dnat to 192.168.56.55:80 # handle 10
\t}
}"""
    conflicts = acme.parse_dnat_rules_for_port(listing, 80)
    handles = [item["handle"] for item in conflicts]
    check(
        "DNAT parser finds TCP port 80, ranges, sets and ignores non-matching",
        handles == ["5", "6", "7", "10"],
        str(conflicts),
    )
    check(
        "DNAT parser strips handle from re-addable rule text",
        all("# handle" not in item["rule"] for item in conflicts)
        and conflicts[0]["rule"]
        == 'iifname "wan0" tcp dport 80 dnat to 192.168.56.50:80 comment "Web"',
        str(conflicts[0]),
    )
    check(
        "DNAT matcher ignores redirects/non-DNAT and supports single/range helper",
        not acme.dnat_rule_matches_port('iifname "wan0" tcp dport 80 accept', 80)
        and acme.dnat_rule_matches_port('iifname "wan0" tcp dport 1-1024 dnat to 10.0.0.2:80', 80)
        and not acme.dnat_rule_matches_port('iifname "wan0" tcp dport 81-90 dnat to 10.0.0.2:80', 80),
    )
    check(
        "empty chain listing yields no conflicts",
        acme.parse_dnat_rules_for_port("table ip nat {\n\tchain prerouting { # handle 1\n\t}\n}", 80) == [],
    )

    # --------------------------------------------------- root helper wiring
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    system_html = (APP / "templates" / "system.html").read_text(encoding="utf-8")
    check(
        "ACME helper suspends matching DNAT rules and restores via firewall-apply",
        "acmemod.parse_dnat_rules_for_port(listing.stdout or \"\", 80)" in root_py
        and '["nft", "delete", "rule", "ip", "nat", "prerouting", "handle", entry["handle"]]' in root_py
        and '"nft", "insert", "rule", "inet", "fw", "input"' in root_py
        and 'info["suspended_count"] = len(info["suspended"])' in root_py
        and "result = apply_firewall()" in root_py
        and 'info["restored"] = restored' in root_py
        and "Port-80-NAT-Wiederherstellung fehlgeschlagen" in root_py,
        "",
    )
    check(
        "ACME issue/renew return port80 restoration info",
        '"port80_suspended": int(result.get("port80_suspended") or 0)' in root_py
        and '"port80_restored": bool(result.get("port80_restored"))' in root_py
        and "port80_suspended" in main_py
        and "Port-80-NAT-Regel(n) temporär pausiert und wiederhergestellt" in main_py,
    )
    check(
        "system PKI page explains automatic port-80 NAT suspension",
        "während Ausstellung und Erneuerung automatisch kurz pausiert" in system_html
        and "wiederhergestellt" in system_html
        and "Bei aktiven Port-80-DNAT-Regeln" in system_html,
    )
    check(
        "new ACME texts are translated",
        i18n_catalog.TEXT_EN.get(
            "Bei aktiven Port-80-DNAT-Regeln (Firewall/NAT) werden diese während Ausstellung und Erneuerung automatisch kurz pausiert, damit HTTP-01 den lokalen certbot erreicht, und danach wiederhergestellt."
        )
        and i18n.translate_runtime(
            "Let's-Encrypt-Zertifikat ausgestellt (1 Port-80-NAT-Regel(n) temporär pausiert und wiederhergestellt)",
            "en",
        )
        == "Let's Encrypt certificate issued (1 port-80 NAT rule(s) temporarily suspended and restored)",
        i18n.translate_runtime(
            "Let's-Encrypt-Zertifikat ausgestellt (1 Port-80-NAT-Regel(n) temporär pausiert und wiederhergestellt)",
            "en",
        ),
    )
    check(
        "all template texts remain translated",
        all(
            key in i18n_catalog.TEXT_EN
            for template in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        ),
    )
    check("product version is 0.8.26", config.PRODUCT_VERSION == "0.8.26", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 46 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
