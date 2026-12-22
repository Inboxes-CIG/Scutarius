"""Phase 56 unit tests: GUI update check and background installation."""

from __future__ import annotations

import importlib.util
import io
import os
import sys
import tarfile
import tempfile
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


def make_tar(path: Path, entries: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))


def main() -> int:
    config = load("config")
    updater = load("updater")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    check(
        "Update version parser validates and compares semver",
        updater.parse_version("0.8.16") == (0, 8, 16)
        and updater.parse_version("v1.2.3") == (1, 2, 3)
        and updater.is_newer("0.8.17", "0.8.16")
        and not updater.is_newer("0.8.16", "0.8.16")
        and not updater.is_newer("0.8.15", "0.8.16"),
    )
    invalid_version = False
    try:
        updater.parse_version("0.8")
    except updater.UpdateError:
        invalid_version = True
    check("Update version parser rejects invalid version", invalid_version)
    check(
        "Update config parser extracts PRODUCT_VERSION",
        updater.extract_version_from_config('PRODUCT_NAME = "Scutarius"\nPRODUCT_VERSION = "0.9.1"\n')
        == "0.9.1",
    )

    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        remote_cfg = tmpdir / "config.py"
        remote_cfg.write_text('PRODUCT_VERSION = "9.9.9"\n', encoding="utf-8")
        old_env = os.environ.get("SCUTARIUS_UPDATE_VERSION_URL")
        os.environ["SCUTARIUS_UPDATE_VERSION_URL"] = remote_cfg.as_uri()
        try:
            checked = updater.check_for_update("0.8.16")
        finally:
            if old_env is None:
                os.environ.pop("SCUTARIUS_UPDATE_VERSION_URL", None)
            else:
                os.environ["SCUTARIUS_UPDATE_VERSION_URL"] = old_env
        check(
            "Update check reports a newer remote version",
            checked["current"] == "0.8.16"
            and checked["latest"] == "9.9.9"
            and checked["update_available"] is True
            and checked["error"] == "",
            str(checked),
        )

        archive = tmpdir / "update.tar.gz"
        make_tar(
            archive,
            {
                "Scutarius-main/provision/install.sh": b"#!/bin/bash\necho test\n",
                "Scutarius-main/webgui/app/config.py": b'PRODUCT_VERSION = "9.9.9"\n',
                "Scutarius-main/README.md": b"test\n",
            },
        )
        dest = tmpdir / "extracted-src"
        downloaded = updater.download_and_extract(dest, url=archive.as_uri())
        check(
            "Update archive download/extract validates source tree and version",
            downloaded["version"] == "9.9.9"
            and (dest / "provision" / "install.sh").is_file()
            and (dest / "webgui" / "app" / "config.py").is_file(),
            str(downloaded),
        )
        evil_archive = tmpdir / "evil.tar.gz"
        make_tar(
            evil_archive,
            {
                "Scutarius-main/provision/install.sh": b"echo evil\n",
                "Scutarius-main/webgui/app/config.py": b'PRODUCT_VERSION = "9.9.9"\n',
                "../outside.txt": b"bad",
            },
        )
        evil_dest = tmpdir / "evil-src"
        evil_rejected = False
        try:
            updater.download_and_extract(evil_dest, url=evil_archive.as_uri())
        except updater.UpdateError:
            evil_rejected = True
        check(
            "Update archive extraction rejects path traversal",
            evil_rejected and not (tmpdir / "outside.txt").exists() and not evil_dest.exists(),
        )

    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    system_html = (APP / "templates" / "system.html").read_text(encoding="utf-8")
    app_js = (APP / "static" / "app.js").read_text(encoding="utf-8")
    check(
        "Root helper exposes update check/status/install/run with systemd-run job",
        "def update_check()" in root_py
        and "def update_status()" in root_py
        and "def update_install(" in root_py
        and "def update_run(" in root_py
        and 'action == "update-check"' in root_py
        and 'action == "update-status"' in root_py
        and 'action == "update-install"' in root_py
        and 'action == "update-run"' in root_py
        and '"--property=TimeoutStartSec=infinity"' in root_py
        and 'updatermod.download_and_extract(updatermod.SOURCE_DIR)' in root_py
        and '["bash", str(source / "provision" / "install.sh"), "--update"]' in root_py
        and 'hmac.compare_digest(str(status.get("token")' in root_py,
    )
    check(
        "Main routes check/install updates with admin/CSRF handling and background status",
        '@app.post("/system/update/check")' in main_py
        and '@app.post("/system/update/install")' in main_py
        and 'json_call, "update-install", expected, timeout=240' in main_py
        and 'json_call("update-status", timeout=20)' in main_py
        and '"system.update.check"' in main_py
        and '"system.update.install"' in main_py
        and '"update_info":' not in main_py
        and "update_info=update_info" in main_py,
    )
    check(
        "System GUI has Update tab with check/install forms, status and auto refresh",
        'data-sys-tab="update"' in system_html
        and 'data-sys-panel="update"' in system_html
        and 'action="/system/update/check"' in system_html
        and 'action="/system/update/install"' in system_html
        and 'name="version" value="{{ uc.get(\'latest\') }}"' in system_html
        and "data-update-running" in system_html
        and "Update-Log anzeigen" in system_html
        and "data-update-running" in app_js
        and "window.location.reload()" in app_js,
    )
    check(
        "Update UI texts and messages are translated and template keys complete",
        all(
            key in i18n_catalog.TEXT_EN
            for template in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        )
        and i18n_catalog.TEXT_EN.get("Software-Update") == "Software update"
        and i18n_catalog.TEXT_EN.get("Nach Updates suchen") == "Check for updates"
        and i18n_catalog.RUNTIME_EN.get("Update laeuft bereits") == "Update already running"
        and i18n.translate_runtime("Neue Version verfuegbar: 0.9.0 (installiert: 0.8.16)", "en")
        == "New version available: 0.9.0 (installed: 0.8.16)",
    )
    check("product version is 0.8.16", config.PRODUCT_VERSION == "0.8.16", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 56 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
