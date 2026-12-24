"""Phase 57 unit tests: Torch/conntrack accounting and robust flow collection."""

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
    config = load("config")
    diagnostics = load("diagnostics")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    sample = "\n".join(
        [
            "conntrack v1.4.9 (conntrack-tools): 3 flow entries have been shown.",
            "ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.56.1 dst=192.168.56.10 sport=57910 dport=22 packets=14 bytes=3001 src=192.168.56.10 dst=192.168.56.1 sport=22 dport=57910 packets=17 bytes=3522 [ASSURED] mark=101 use=1",
            "ipv4     2 udp      17 7 src=10.30.0.2 dst=1.1.1.1 sport=50000 dport=53 packets=2 bytes=168 src=1.1.1.1 dst=10.30.0.2 sport=53 dport=50000 mark=0 use=1",
            "ipv4     2 icmp     1 22 src=192.168.88.1 dst=1.1.1.1 type=8 code=0 id=48260 [UNREPLIED] src=1.1.1.1 dst=192.168.88.1 type=0 code=0 id=48260 mark=0 use=1",
        ]
    )
    flows = diagnostics.parse_conntrack(sample, 40)
    check(
        "Conntrack parser extracts counters and sorts by bytes",
        len(flows) == 3
        and flows[0]["proto"] == "tcp"
        and flows[0]["bytes"] == 3001
        and flows[0]["packets"] == 14
        and flows[0]["state"] == "ESTABLISHED"
        and flows[1]["proto"] == "udp"
        and flows[1]["bytes"] == 168
        and flows[1]["dport"] == "53"
        and flows[2]["proto"] == "icmp"
        and flows[2]["state"] == "UNREPLIED"
        and flows[2]["bytes"] == 0,
        str(flows),
    )
    check(
        "Conntrack parser handles IPv6 flows and limit",
        len(diagnostics.parse_conntrack(
            "ipv6 10 tcp 6 100 ESTABLISHED src=2001:db8::1 dst=2001:db8::2 sport=1234 dport=443 packets=5 bytes=500 src=2001:db8::2 dst=2001:db8::1 sport=443 dport=1234 [ASSURED]",
            limit=40,
        ))
        == 1
        and diagnostics.parse_conntrack(sample, 1)[0]["proto"] == "tcp",
    )

    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    rules_py = (APP / "rules.py").read_text(encoding="utf-8")
    install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
    diagnose_html = (APP / "templates" / "diagnose.html").read_text(encoding="utf-8")
    check(
        "Root helper enables conntrack accounting and retries/falls back for flows",
        "def _enable_conntrack_acct() -> bool:" in root_py
        and 'Path("/proc/sys/net/netfilter/nf_conntrack_acct")' in root_py
        and 'path.write_text("1' in root_py
        and 'path.read_text(encoding="utf-8").strip() == "1"' in root_py,
    )
    check(
        "Torch data uses longer timeout, proc fallback and accounting flag",
        'proc = run([conntrack_bin, *extra_args], timeout=20)' in root_py
        and 'try_conntrack(["-L", "-o", "extended"], "conntrack")' in root_py
        and 'Path("/proc/net/nf_conntrack")' in root_py
        and 'Path("/proc/net/ip_conntrack")' in root_py
        and '"accounting": accounting' in root_py
        and "accounting = _enable_conntrack_acct()" in root_py,
    )
    check(
        "Installer persists conntrack accounting sysctl",
        "net.netfilter.nf_conntrack_acct = 1" in install_sh
        and "modprobe nf_conntrack" in install_sh,
    )
    check(
        "Torch UI documents enabled packet/byte counters",
        "nf_conntrack_acct" in diagnose_html
        and "Paket-/Byte-Zähler werden über" in diagnose_html,
    )
    check(
        "Torch texts are translated and all template keys exist",
        all(
            key in i18n_catalog.TEXT_EN
            for template in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        )
        and i18n_catalog.TEXT_EN.get("nf_conntrack_acct") == "nf_conntrack_acct",
    )
    check("product version is 0.8.28", config.PRODUCT_VERSION == "0.8.28", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 57 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
