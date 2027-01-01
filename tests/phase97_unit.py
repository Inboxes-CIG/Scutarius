"""Phase 97 unit tests: pre-install backup fix for rolling cluster updates."""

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
    wizard = (REPO / "provision" / "console_wizard.sh").read_text(encoding="utf-8")

    check("product version is 0.8.61", config.PRODUCT_VERSION == "0.8.61", config.PRODUCT_VERSION)
    check(
        "README files document 0.8.61",
        "`0.8.61`" in readme_de and "`0.8.61`" in readme_en,
    )
    check(
        "changelog records release 0.8.61 / Phase 97 and keeps 0.8.57",
        "## 0.8.61 - " in changelog
        and "Phase 97" in changelog
        and "## 0.8.57 - " in changelog
        and "Pre-Installations-Backup" in changelog,
    )
    check(
        "agenda records Phase 97 / 0.8.61",
        "Phase 97" in agenda and "0.8.61" in agenda and "Phasen 0–100" in agenda,
    )
    for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md"):
        text = (REPO / "docs" / name).read_text(encoding="utf-8")
        check(f"docs/{name} documents Phase 97", "Phase 97" in text and "0.8.61" in text)
    check(
        "pre-install backup excludes volatile cluster runtime files and retries",
        "for attempt in 1 2 3 4 5; do" in wizard
        and "--exclude='etc/scutarius/cluster-runtime.json'" in wizard
        and "--exclude='etc/scutarius/pending.json'" in wizard
        and "--warning=no-file-changed --warning=no-file-removed" in wizard
        and 'Pre-install backup failed' in wizard,
    )

    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + ", ".join(FAILURES))
        return 1
    print("All Phase 97 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
