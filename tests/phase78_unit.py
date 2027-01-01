"""Phase 78 unit tests: curl/bash quick installer get.sh."""

from __future__ import annotations

import shutil
import subprocess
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


get_sh = (REPO / "get.sh").read_text(encoding="utf-8")
readme_de = (REPO / "README.md").read_text(encoding="utf-8")
readme_en = (REPO / "README.en.md").read_text(encoding="utf-8")
wiki_de = (REPO / "wiki" / "Installation-DE.md").read_text(encoding="utf-8")
wiki_en = (REPO / "wiki" / "Installation-EN.md").read_text(encoding="utf-8")
ops = (REPO / "docs" / "OPERATIONS.md").read_text(encoding="utf-8")
arch = (REPO / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
caps = (REPO / "docs" / "CAPABILITIES.md").read_text(encoding="utf-8")
changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")

Q1 = "curl -fsSL https://raw.githubusercontent.com/Inboxes-CIG/Scutarius/main/get.sh -o /tmp/get.sh"
Q2 = "sudo bash /tmp/get.sh"

check(
    "get.sh exists at repository root with the expected download entrypoint",
    (REPO / "get.sh").is_file()
    and get_sh.startswith("#!/usr/bin/env bash\n")
    and Q1 in get_sh
    and Q2 in get_sh
    and "Inboxes-CIG/Scutarius" in get_sh
    and "refs/heads/${BRANCH}.tar.gz" in get_sh
    and "SCUTARIUS_GET_ARCHIVE_URL" in get_sh,
)
check(
    "get.sh requires only curl/tar/bash and cleans its temporary directory",
    "command -v curl" in get_sh
    and "command -v tar" in get_sh
    and 'mktemp -d "${TMPDIR:-/tmp}/scutarius-get.XXXXXX"' in get_sh
    and "trap cleanup EXIT" in get_sh
    and "trap 'exit 130' INT" in get_sh
    and "git clone" not in get_sh
    and "command -v git" not in get_sh,
)
check(
    "get.sh downloads/extracts the source tree and passes arguments to install.sh",
    'curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 "$ARCHIVE_URL" -o "$TMP/scutarius.tar.gz"' in get_sh
    and 'tar -xzf "$TMP/scutarius.tar.gz" -C "$TMP"' in get_sh
    and 'provision/install.sh' in get_sh
    and 'provision/console_wizard.sh' in get_sh
    and 'webgui/app/config.py' in get_sh
    and 'bash "$ROOT/provision/install.sh" "$@"' in get_sh
    and "exit \"$rc\"" in get_sh,
)
check(
    "get.sh handles root, amd64, download and archive errors clearly",
    'if [[ "$(id -u)" -ne 0 ]]; then' in get_sh
    and 'exec sudo bash "$0" "$@"' in get_sh
    and "x86_64|amd64)" in get_sh
    and "Unsupported architecture" in get_sh
    and "Download failed: $ARCHIVE_URL" in get_sh
    and "Archive could not be extracted" in get_sh
    and "Archive does not contain a valid Scutarius source tree" in get_sh,
)
check(
    "get.sh auto-selects --update for existing installations unless a mode flag is given",
    '-s /etc/scutarius/config.json && -s /etc/scutarius/users.json' in get_sh
    and "Existing Scutarius installation detected - starting update (--update)." in get_sh
    and "--update|--interactive|--non-interactive|--auto|-y|-i|--dry-run|-n|--backup-only|--help|-h" in get_sh
    and 'set -- --update "$@"' in get_sh
    and "Existing Scutarius installation detected - starting update (--update)." in get_sh,
)
check(
    "get.sh supports DE/EN output and language flags",
    "LANG_DE=0" in get_sh
    and "--de|--deutsch) LANG_DE=1" in get_sh
    and "--en|--english) LANG_DE=0" in get_sh
    and "Nicht als root gestartet" in get_sh
    and "Not started as root" in get_sh,
)

# Optional shell syntax check when bash is available on the test host.
bash = shutil.which("bash")
if not bash:
    for candidate in (
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
    ):
        if Path(candidate).is_file():
            bash = candidate
            break
if bash:
    proc = subprocess.run(
        [bash, "-n", str(REPO / "get.sh")],
        capture_output=True,
        text=True,
        timeout=30,
    )
    check(
        "get.sh passes bash syntax check",
        proc.returncode == 0,
        (proc.stderr or proc.stdout)[:300],
    )
else:
    print("SKIP get.sh bash syntax check (bash not found on this host)")

check(
    "READMEs document the curl/bash quick install as primary path",
    Q1 in readme_de
    and Q2 in readme_en
    and Q1 in readme_en
    and Q2 in readme_de
    and "get.sh" in readme_de
    and "get.sh" in readme_en
    and "automatisch" in readme_de and "--update" in readme_de
    and "automatically" in readme_en and "--update" in readme_en,
)
check(
    "Wiki installation pages document the one-liner",
    Q1 in wiki_de
    and Q2 in wiki_de
    and Q1 in wiki_en
    and Q2 in wiki_en
    and "get.sh" in wiki_de
    and "get.sh" in wiki_en,
)
check(
    "Docs/changelog/agenda record the simplified installer (Phase 78)",
    "## Phase 78" in ops
    and "get.sh" in ops
    and "Phase 78" in arch
    and "Phase 78" in caps
    and "0.8.63" in changelog
    and "Phase 78" in agenda
    and "curl -fsSL" in changelog,
)
check("product version is 0.8.63", config.PRODUCT_VERSION == "0.8.63", config.PRODUCT_VERSION)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 78 unit tests passed.")
