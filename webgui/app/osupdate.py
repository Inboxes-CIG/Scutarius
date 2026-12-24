"""Ubuntu/Debian OS update helpers for the system Update page.

The privileged helper runs apt-get update/dist-upgrade in a background
transient systemd unit and stores its state under /var/lib/scutarius.  This
module contains the pure parsing/format helpers so they can be unit tested
without root or apt.
"""

from __future__ import annotations

import re
import time
from pathlib import Path

UPDATE_DIR = Path("/var/lib/scutarius")
CHECK_FILE = UPDATE_DIR / "os-update-check.json"
STATUS_FILE = UPDATE_DIR / "os-update-status.json"
LOG_FILE = Path("/var/log/scutarius/os-update.log")
AUTO_UPGRADES_FILE = Path("/etc/apt/apt.conf.d/20auto-upgrades")
OS_RELEASE_FILE = Path("/etc/os-release")
REBOOT_REQUIRED_FILE = Path("/run/reboot-required")

MAX_PACKAGES = 500

_UPGRADABLE_RE = re.compile(
    r"^(?P<name>[^/\s]+)/(?P<repos>\S+)\s+(?P<new>\S+)\s+(?P<arch>\S+)\s+"
    r"\[upgradable from:\s+(?P<old>[^\]]+)\]$"
)
_AUTO_UPGRADE_RE = re.compile(
    r'^\s*APT::Periodic::Unattended-Upgrade\s+"(?P<value>[^"]*)"', re.MULTILINE
)


def parse_upgradable(text: object) -> list[dict]:
    """Parse `apt list --upgradable` output into package records."""
    packages: list[dict] = []
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("Listing") or line.startswith("WARNING"):
            continue
        match = _UPGRADABLE_RE.match(line)
        if not match:
            continue
        repos = match.group("repos")
        repo_list = [part.strip() for part in repos.split(",") if part.strip()]
        packages.append(
            {
                "name": match.group("name"),
                "repos": ", ".join(repo_list),
                "security": any(
                    part == "security" or part.endswith("-security")
                    for part in repo_list
                ),
                "new_version": match.group("new"),
                "old_version": match.group("old").strip(),
                "arch": match.group("arch"),
            }
        )
    packages.sort(key=lambda item: (str(item.get("name") or "").casefold(), str(item.get("repos") or "")))
    return packages


def summarize(packages: list[dict]) -> dict:
    items = [item for item in (packages or []) if isinstance(item, dict)]
    return {
        "count": len(items),
        "security_count": sum(1 for item in items if item.get("security")),
        "packages": items[:MAX_PACKAGES],
        "truncated": len(items) > MAX_PACKAGES,
    }


def build_check(
    packages: list[dict] | None,
    now: int | None = None,
    error: str = "",
) -> dict:
    result = {
        "checked_at": int(now if now is not None else time.time()),
        "error": str(error or "")[:300],
    }
    result.update(summarize([] if error else list(packages or [])))
    return result


def parse_auto_upgrades(text: object) -> bool:
    match = _AUTO_UPGRADE_RE.search(str(text or ""))
    if not match:
        return False
    return match.group("value").strip().lower() in ("1", "true", "yes", "on")


def auto_upgrades_enabled(path: Path | str = AUTO_UPGRADES_FILE) -> bool:
    try:
        return parse_auto_upgrades(Path(path).read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return False


def parse_os_release(text: object) -> dict[str, str]:
    data: dict[str, str] = {}
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            data[key] = value
    return data


def os_pretty_name(path: Path | str = OS_RELEASE_FILE) -> str:
    try:
        data = parse_os_release(Path(path).read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return ""
    return (
        data.get("PRETTY_NAME")
        or " ".join(part for part in (data.get("NAME"), data.get("VERSION")) if part)
        or data.get("NAME")
        or ""
    )


def reboot_required(path: Path | str = REBOOT_REQUIRED_FILE) -> bool:
    return Path(path).exists()
