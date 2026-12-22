"""Scutarius update checker and source archive downloader.

Updates are fetched from the project's public GitHub repository main branch
(version from webgui/app/config.py, source archive from the main tarball).
Only regular files/directories from the archive are extracted and the source
directory is verified before the privileged installer is started.
"""

from __future__ import annotations

import os
import re
import shutil
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = "Inboxes-CIG/Scutarius"
BRANCH = "main"
RAW_CONFIG_URL = f"https://raw.githubusercontent.com/{REPO}/{BRANCH}/webgui/app/config.py"
ARCHIVE_URL = f"https://github.com/{REPO}/archive/refs/heads/{BRANCH}.tar.gz"
USER_AGENT = "scutarius-updater/1.0"
MAX_CONFIG_BYTES = 512 * 1024
MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 5000

UPDATE_DIR = Path("/var/lib/scutarius")
CHECK_FILE = UPDATE_DIR / "update-check.json"
STATUS_FILE = UPDATE_DIR / "update-status.json"
SOURCE_DIR = UPDATE_DIR / "update-src"
LOG_FILE = Path("/var/log/scutarius/update.log")

_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
_CONFIG_VERSION_RE = re.compile(
    r'^\s*PRODUCT_VERSION\s*=\s*["\']([^"\']+)["\']', re.MULTILINE
)


class UpdateError(ValueError):
    pass


def parse_version(value: object) -> tuple[int, int, int]:
    text = str(value or "").strip()
    match = _VERSION_RE.fullmatch(text)
    if not match:
        raise UpdateError(f"Ungueltige Versionsnummer: {value!r}")
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def extract_version_from_config(text: object) -> str:
    match = _CONFIG_VERSION_RE.search(str(text or ""))
    if not match:
        raise UpdateError("PRODUCT_VERSION nicht in config.py gefunden")
    version = match.group(1).strip()
    parse_version(version)
    return version


def is_newer(candidate: object, current: object) -> bool:
    return parse_version(candidate) > parse_version(current)


def _version_url() -> str:
    return os.environ.get("SCUTARIUS_UPDATE_VERSION_URL") or RAW_CONFIG_URL


def _archive_url() -> str:
    return os.environ.get("SCUTARIUS_UPDATE_ARCHIVE_URL") or ARCHIVE_URL


def fetch_latest(timeout: int = 20, url: str | None = None) -> str:
    target = url or _version_url()
    request = urllib.request.Request(
        target,
        headers={"User-Agent": USER_AGENT, "Accept": "text/plain"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = getattr(response, "status", None)
            if status is not None and status != 200:
                raise UpdateError(f"HTTP {status} beim Abruf der Remote-Version")
            data = response.read(MAX_CONFIG_BYTES + 1)
    except UpdateError:
        raise
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise UpdateError(f"Remote-Version nicht erreichbar: {exc}") from exc
    if len(data) > MAX_CONFIG_BYTES:
        raise UpdateError("Remote-config.py ist zu gross")
    return extract_version_from_config(data.decode("utf-8", "replace"))


def check_for_update(current_version: str, timeout: int = 20) -> dict:
    current = str(current_version or "").strip()
    parse_version(current)
    result = {
        "checked_at": int(time.time()),
        "current": current,
        "latest": "",
        "update_available": False,
        "error": "",
    }
    try:
        latest = fetch_latest(timeout=timeout)
    except UpdateError as exc:
        result["error"] = str(exc)[:300]
        return result
    result["latest"] = latest
    result["update_available"] = is_newer(latest, current)
    return result


def _safe_members(tf: tarfile.TarFile, target: Path) -> list[tarfile.TarInfo]:
    members = tf.getmembers()
    if len(members) > MAX_ARCHIVE_MEMBERS:
        raise UpdateError("Update-Archiv enthaelt zu viele Eintraege")
    root = target.resolve()
    selected: list[tarfile.TarInfo] = []
    for member in members:
        name = str(member.name or "")
        if not name or name.startswith("/") or "\\" in name:
            raise UpdateError(f"Unsicherer Archiv-Pfad: {name!r}")
        parts = Path(name).parts
        if any(part == ".." for part in parts):
            raise UpdateError(f"Unsicherer Archiv-Pfad: {name!r}")
        if member.issym() or member.islnk() or member.isdev():
            raise UpdateError(f"Nicht erlaubter Archiv-Eintrag: {name!r}")
        if not (member.isfile() or member.isdir()):
            continue
        candidate = (target / name).resolve()
        if candidate != root and root not in candidate.parents:
            raise UpdateError(f"Archiv-Pfad ausserhalb des Zielordners: {name!r}")
        selected.append(member)
    return selected


def _find_source_root(extract_dir: Path) -> Path:
    candidates: list[Path] = []
    for child in sorted(extract_dir.iterdir()):
        if child.is_dir() and (child / "provision" / "install.sh").is_file():
            candidates.append(child)
    if len(candidates) != 1:
        raise UpdateError("Update-Archiv enthaelt kein eindeutiges Scutarius-Quellverzeichnis")
    root = candidates[0]
    if not (root / "webgui" / "app" / "config.py").is_file():
        raise UpdateError("Update-Archiv enthaelt keine webgui/app/config.py")
    if not (root / "provision" / "install.sh").is_file():
        raise UpdateError("Update-Archiv enthaelt kein provision/install.sh")
    return root


def download_and_extract(
    dest_dir: Path = SOURCE_DIR,
    url: str | None = None,
    timeout: int = 180,
) -> dict:
    dest = Path(dest_dir)
    parent = dest.parent
    work = parent / f".{dest.name}.tmp-{os.getpid()}-{int(time.time())}"
    if work.exists():
        shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True, exist_ok=False)
    archive_path = work / "source.tar.gz"
    extract_dir = work / "extract"
    target_url = url or _archive_url()
    try:
        request = urllib.request.Request(
            target_url,
            headers={"User-Agent": USER_AGENT, "Accept": "application/gzip"},
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status = getattr(response, "status", None)
                if status is not None and status != 200:
                    raise UpdateError(f"HTTP {status} beim Download des Updates")
                total = 0
                with open(archive_path, "wb") as handle:
                    while True:
                        chunk = response.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > MAX_ARCHIVE_BYTES:
                            raise UpdateError("Update-Archiv ist zu gross")
                        handle.write(chunk)
        except UpdateError:
            raise
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise UpdateError(f"Update-Download fehlgeschlagen: {exc}") from exc
        extract_dir.mkdir(parents=True, exist_ok=True)
        try:
            with tarfile.open(archive_path, "r:gz") as tf:
                members = _safe_members(tf, extract_dir)
                for member in members:
                    target = (extract_dir / member.name).resolve()
                    if member.isdir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    source = tf.extractfile(member)
                    if source is None:
                        continue
                    with source, open(target, "wb") as handle:
                        shutil.copyfileobj(source, handle)
                    mode = (member.mode & 0o755) or 0o644
                    try:
                        os.chmod(target, mode)
                    except OSError:
                        pass
        except tarfile.TarError as exc:
            raise UpdateError(f"Update-Archiv ungueltig: {exc}") from exc
        source_root = _find_source_root(extract_dir)
        version = extract_version_from_config(
            (source_root / "webgui" / "app" / "config.py").read_text(
                encoding="utf-8", errors="replace"
            )
        )
        if dest.exists():
            shutil.rmtree(dest)
        shutil.move(str(source_root), str(dest))
        return {"source_dir": str(dest), "version": version}
    finally:
        shutil.rmtree(work, ignore_errors=True)
