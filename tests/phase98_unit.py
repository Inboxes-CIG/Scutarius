"""Phase 98 unit tests: installer honours cluster role during updates."""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def main() -> int:
    readme_de = (REPO / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO / "README.en.md").read_text(encoding="utf-8")
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")

    check("product version is 0.8.63", config.PRODUCT_VERSION == "0.8.63", config.PRODUCT_VERSION)
    check(
        "README files document 0.8.63",
        "`0.8.63`" in readme_de and "`0.8.63`" in readme_en,
    )
    check(
        "changelog records release 0.8.63 / Phase 98 and keeps 0.8.58",
        "## 0.8.63 - " in changelog
        and "Phase 98" in changelog
        and "## 0.8.58 - " in changelog
        and "Cluster-Standby" in changelog,
    )
    check(
        "agenda records Phase 98 / 0.8.63",
        "Phase 98" in agenda and "0.8.63" in agenda and "Phasen 0–101" in agenda,
    )
    for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md"):
        text = (REPO / "docs" / name).read_text(encoding="utf-8")
        check(f"docs/{name} documents Phase 98", "Phase 98" in text and "0.8.63" in text)
    check(
        "installer detects cluster standby and skips dnsmasq",
        "CLUSTER_ENABLED=0" in install_sh
        and "CLUSTER_STANDBY=0" in install_sh
        and "cluster-role" in install_sh
        and "dnsmasq im Cluster-Standby deaktiviert" in install_sh
        and "Cluster-Dienste an VRRP-Rolle angepasst" in install_sh
        and "/usr/local/sbin/scutarius-root cluster-vrrp-notify" in install_sh,
    )

    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + ", ".join(FAILURES))
        return 1
    print("All Phase 98 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
