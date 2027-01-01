"""Phase 101 unit tests: symmetric rsyslog/Custos IPS bypass (ct mark)."""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import rules  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def chain(text: str, name: str) -> str:
    return text.split(f"chain {name} {{", 1)[1].split("}", 1)[0]


def main() -> int:
    readme_de = (REPO / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO / "README.en.md").read_text(encoding="utf-8")
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    verify_sh = (REPO / "provision" / "verify.sh").read_text(encoding="utf-8")

    check("product version is 0.8.63", config.PRODUCT_VERSION == "0.8.63", config.PRODUCT_VERSION)
    check(
        "README files document 0.8.63",
        "`0.8.63`" in readme_de and "`0.8.63`" in readme_en,
    )
    check(
        "changelog records release 0.8.63 / Phase 101 and keeps 0.8.62",
        "## 0.8.63 - " in changelog
        and "Phase 101" in changelog
        and "## 0.8.62 - " in changelog
        and "0x40000000" in changelog,
    )
    check(
        "agenda records Phase 101 / 0.8.63",
        "Phase 101" in agenda and "0.8.63" in agenda and "Phasen 0–101" in agenda,
    )
    for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md"):
        text = (REPO / "docs" / name).read_text(encoding="utf-8")
        check(f"docs/{name} documents Phase 101", "Phase 101" in text and "0.8.63" in text)

    cfg = {
        "wan_if": "wan0",
        "lan_if": "lan0",
        "lan_net": "192.168.56.0/24",
        "gui_port": 8443,
        "ipsec_configured": False,
    }
    fw_ips = rules.render_firewall(cfg, [], [], suricata_ips=True)
    fw_ids = rules.render_firewall(cfg, [], [], suricata_ips=False)
    ips_in = chain(fw_ips, "ips_input")
    ips_out = chain(fw_ips, "ips_output")
    out_chain = chain(fw_ips, "output")
    ids_out = chain(fw_ids, "output")

    check(
        "conntrack mark constant is defined",
        rules.RSYSLOG_CONNMARK == "0x40000000",
        rules.RSYSLOG_CONNMARK,
    )
    check(
        "IPS output marks rsyslog flows and bypasses NFQUEUE before queue rule",
        'meta skuid "syslog" ct mark set 0x40000000' in ips_out
        and 'meta skuid "syslog" return' in ips_out
        and "queue flags bypass to 0" in ips_out
        and ips_out.index('meta skuid "syslog" ct mark set 0x40000000')
        < ips_out.index('meta skuid "syslog" return')
        < ips_out.index("queue flags bypass to 0"),
        ips_out,
    )
    check(
        "IPS input bypasses marked rsyslog replies before queue rule",
        "ct mark 0x40000000 return" in ips_in
        and "queue flags bypass to 0" in ips_in
        and ips_in.index("ct mark 0x40000000 return")
        < ips_in.index("queue flags bypass to 0"),
        ips_in,
    )
    check(
        "plain output chain keeps UID syslog log-loop bypass",
        'meta skuid "syslog" return' in out_chain
        and "ct mark" not in out_chain,
        out_chain,
    )
    check(
        "IDS mode has no NFQUEUE chains and no ct mark bypass needed",
        "chain ips_input {" not in fw_ids
        and "chain ips_output {" not in fw_ids
        and 'meta skuid "syslog" return' in ids_out
        and "ct mark" not in fw_ids,
    )
    check(
        "verify.sh checks symmetric rsyslog bypass in IPS mode",
        "'meta skuid (\"syslog\"|[0-9]+) ct mark set 0x40000000'" in verify_sh
        and "ct mark 0x40000000 return" in verify_sh,
    )

    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + ", ".join(FAILURES))
        return 1
    print("All Phase 101 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
