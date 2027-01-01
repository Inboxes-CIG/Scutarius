"""Phase 99 unit tests: hot-added NICs stay unmanaged and appear in Add Interface."""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import i18n_catalog  # noqa: E402
import i18n  # noqa: E402
import interfaces as ifc  # noqa: E402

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
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    interfaces_py = (APP / "interfaces.py").read_text(encoding="utf-8")
    template = (APP / "templates" / "interfaces.html").read_text(encoding="utf-8")
    install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
    verify_sh = (REPO / "provision" / "verify.sh").read_text(encoding="utf-8")
    systemd_file = (REPO / "provision" / "systemd" / "99-scutarius-unmanaged.network").read_text(
        encoding="utf-8"
    )

    check("product version is 0.8.63", config.PRODUCT_VERSION == "0.8.63", config.PRODUCT_VERSION)
    check(
        "README files document 0.8.63",
        "`0.8.63`" in readme_de and "`0.8.63`" in readme_en,
    )
    check(
        "changelog records release 0.8.63 / Phase 99 and keeps 0.8.59",
        "## 0.8.63 - " in changelog
        and "Phase 99" in changelog
        and "## 0.8.59 - " in changelog
        and "99-scutarius-unmanaged.network" in changelog,
    )
    check(
        "agenda records Phase 99 / 0.8.63",
        "Phase 99" in agenda and "0.8.63" in agenda and "Phasen 0–101" in agenda,
    )
    for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md"):
        text = (REPO / "docs" / name).read_text(encoding="utf-8")
        check(f"docs/{name} documents Phase 99", "Phase 99" in text and "0.8.63" in text)

    check(
        "unmanaged catch-all network file is ordered before dracut default and disables management",
        "Kind=!*" in systemd_file
        and "Type=!loopback" in systemd_file
        and "Unmanaged=yes" in systemd_file
        and "10-netplan-lan0.network" < ifc.UNMANAGED_NETWORK_FILE < "zzzz-dracut-default.network"
        and ifc.render_unmanaged_network() == ifc.UNMANAGED_NETWORK_TEXT,
    )
    check(
        "roothelper writes catch-all unmanaged file on network apply",
        "ifaces.UNMANAGED_NETWORK_FILE" in root_py
        and "ifaces.render_unmanaged_network()" in root_py
        and "/etc/systemd/network" in root_py,
    )
    check(
        "installer installs catch-all file and reloads networkd",
        'provision/systemd/99-scutarius-unmanaged.network' in install_sh
        and "/etc/systemd/network/99-scutarius-unmanaged.network" in install_sh
        and "networkctl reload" in install_sh,
    )
    check(
        "verify checks catch-all unmanaged file",
        "99-scutarius-unmanaged.network" in verify_sh and "Unmanaged=yes" in verify_sh,
    )

    inv = [
        {
            "name": "lan0",
            "kind": "physical",
            "mac": "08:00:27:bb:00:02",
            "addresses": ["192.168.56.12/24", "fe80::1/64"],
            "master": "",
        },
        {
            "name": "enp0s16",
            "kind": "physical",
            "mac": "08:00:27:d2:ab:e3",
            "addresses": ["10.0.6.15/24", "fe80::a00:27ff:fed2:abe3/64"],
            "master": "",
        },
    ]
    state = {"interfaces": [{"name": "lan0", "kind": "physical", "mac": "08:00:27:bb:00:02"}]}
    unused = ifc.unused_physical(state, inv)
    check(
        "unused physical NIC with assigned address is offered in Add Interface",
        [item["name"] for item in unused] == ["enp0s16"],
        str(unused),
    )
    check(
        "interfaces template has refresh action and empty NIC hint translated",
        "Aktualisieren" in template
        and "Keine unbenutzten NICs - bitte aktualisieren" in template
        and "Keine unbenutzten NICs - bitte aktualisieren" in i18n_catalog.TEXT_EN,
    )
    missing = []
    for page in sorted((APP / "templates").glob("*.html")):
        keys = i18n.extract_template_keys(page.read_text(encoding="utf-8"))
        missing.extend(k for k in keys if k and k not in i18n_catalog.TEXT_EN)
    check("all template texts including new NIC hint are translated", not missing, str(missing[:5]))

    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + ", ".join(FAILURES))
        return 1
    print("All Phase 99 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
