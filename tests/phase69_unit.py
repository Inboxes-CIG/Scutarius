"""Phase 69 unit tests: Ubuntu package updates under System -> Update."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import osupdate as osu  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


# ------------------------------------------------------------ parsing helpers
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
sample = """Listing...
libc6/resolute-updates,resolute-security 2.43-2ubuntu2.9 amd64 [upgradable from: 2.43-2ubuntu2.8]
apt/resolute-updates 3.2.2ubuntu0.1 amd64 [upgradable from: 3.2.1ubuntu0.1]
linux-image-generic/noble-updates 6.8.0-70.70 amd64 [upgradable from: 6.8.0-69.69]
WARNING: apt does not have a stable CLI interface. Use with caution in scripts.
"""
packages = osu.parse_upgradable(sample)
check(
    "apt list --upgradable parser extracts packages, versions and security flag",
    len(packages) == 3
    and [p["name"] for p in packages] == ["apt", "libc6", "linux-image-generic"]
    and packages[0]["old_version"] == "3.2.1ubuntu0.1"
    and packages[0]["new_version"] == "3.2.2ubuntu0.1"
    and packages[0]["arch"] == "amd64"
    and packages[0]["security"] is False
    and packages[1]["security"] is True
    and packages[1]["repos"] == "resolute-updates, resolute-security"
    and packages[2]["security"] is False,
    str(packages),
)
summary = osu.summarize(packages)
check(
    "summary counts packages and security updates",
    summary["count"] == 3
    and summary["security_count"] == 1
    and len(summary["packages"]) == 3
    and summary["truncated"] is False,
    str(summary),
)
many = [
    {
        "name": f"pkg{i}",
        "repos": "noble-updates",
        "security": i % 10 == 0,
        "new_version": "2",
        "old_version": "1",
        "arch": "amd64",
    }
    for i in range(osu.MAX_PACKAGES + 5)
]
many_summary = osu.summarize(many)
check(
    "summary caps stored/displayed package list",
    many_summary["count"] == osu.MAX_PACKAGES + 5
    and len(many_summary["packages"]) == osu.MAX_PACKAGES
    and many_summary["truncated"] is True,
)
check(
    "build_check stores timestamp, counts and error",
    osu.build_check(packages, now=1234)["checked_at"] == 1234
    and osu.build_check(packages, now=1234)["count"] == 3
    and osu.build_check([], now=1234, error="apt failed")["error"] == "apt failed"
    and osu.build_check([], now=1234, error="apt failed")["count"] == 0,
)
check(
    "auto-upgrades and os-release parsers work",
    osu.parse_auto_upgrades('APT::Periodic::Unattended-Upgrade "1";\n') is True
    and osu.parse_auto_upgrades('APT::Periodic::Unattended-Upgrade "0";\n') is False
    and osu.parse_auto_upgrades("") is False
    and osu.parse_os_release('NAME="Ubuntu"\nVERSION="26.04 LTS"\nPRETTY_NAME="Ubuntu 26.04 LTS"\n')
    == {"NAME": "Ubuntu", "VERSION": "26.04 LTS", "PRETTY_NAME": "Ubuntu 26.04 LTS"},
)
with tempfile.TemporaryDirectory() as tmp:
    tmp_path = Path(tmp)
    auto_file = tmp_path / "20auto-upgrades"
    auto_file.write_text('APT::Periodic::Unattended-Upgrade "1";\n', encoding="utf-8")
    os_file = tmp_path / "os-release"
    os_file.write_text('NAME="Ubuntu"\nVERSION="26.04 LTS"\n', encoding="utf-8")
    reboot_file = tmp_path / "reboot-required"
    check(
        "file helpers read auto-upgrades, pretty OS name and reboot marker",
        osu.auto_upgrades_enabled(auto_file) is True
        and osu.auto_upgrades_enabled(tmp_path / "missing") is False
        and osu.os_pretty_name(os_file) == "Ubuntu 26.04 LTS"
        and osu.os_pretty_name(tmp_path / "missing") == ""
        and osu.reboot_required(reboot_file) is False,
    )
    reboot_file.write_text("*** Reboot required\n", encoding="utf-8")
    check("reboot marker detected", osu.reboot_required(reboot_file) is True)

# ------------------------------------------------------------ roothelper wiring
root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
main_py = (APP / "main.py").read_text(encoding="utf-8")
system_html = (APP / "templates" / "system.html").read_text(encoding="utf-8")
app_js = (APP / "static" / "app.js").read_text(encoding="utf-8")
css = (APP / "static" / "style.css").read_text(encoding="utf-8")

check(
    "Root helper exposes OS update check/status/install/run with systemd-run job",
    "import osupdate as osumod" in root_py
    and "def os_update_status()" in root_py
    and "def os_update_check()" in root_py
    and "def os_update_install()" in root_py
    and "def os_update_run(" in root_py
    and 'action == "os-update-status"' in root_py
    and 'action == "os-update-check"' in root_py
    and 'action == "os-update-install"' in root_py
    and 'action == "os-update-run"' in root_py
    and 'f"scutarius-osupdate-{token[:10]}"' in root_py
    and '"os-update-run"' in root_py
    and '"--property=TimeoutStartSec=infinity"' in root_py,
)
check(
    "Root helper runs apt-get non-interactively and keeps local config files",
    'OS_UPDATE_ENV = [' in root_py
    and '"DEBIAN_FRONTEND=noninteractive"' in root_py
    and '"NEEDRESTART_MODE=l"' in root_py
    and '"apt-get"' in root_py
    and '"DPkg::Lock::Timeout=120"' in root_py
    and '"DPkg::Lock::Timeout=180"' in root_py
    and '"Dpkg::Options::=--force-confdef"' in root_py
    and '"Dpkg::Options::=--force-confold"' in root_py
    and '"dist-upgrade"' in root_py
    and 'osumod.LOG_FILE' in root_py
    and 'osumod.CHECK_FILE' in root_py
    and 'osumod.STATUS_FILE' in root_py
    and 'osumod.reboot_required()' in root_py
    and 'hmac.compare_digest(str(status.get("token")' in root_py,
)
check(
    "Root helper blocks concurrent Scutarius and Ubuntu update jobs",
    'return {"ok": False, "error": "Ubuntu-Update laeuft bereits"}' in root_py
    and 'return {"ok": False, "error": "Software-Update laeuft bereits"}' in root_py
    and '_update_job_active(osumod.STATUS_FILE)' in root_py
    and '_update_job_active(updatermod.STATUS_FILE)' in root_py,
)

check(
    "Main routes check/install OS updates with CSRF, audit and background status",
    '@app.post("/system/os-update/check")' in main_py
    and '@app.post("/system/os-update/install")' in main_py
    and 'json_call, "os-update-check", timeout=300' in main_py
    and 'json_call, "os-update-install", timeout=90' in main_py
    and 'json_call("os-update-status", timeout=20)' in main_py
    and '"system.os_update.check"' in main_py
    and '"system.os_update.install"' in main_py
    and "os_update_info=os_update_info" in main_py
    and "os_update_error=os_update_error" in main_py,
)

check(
    "System GUI Update tab shows Ubuntu updates, package list, log and auto refresh",
    'action="/system/os-update/check"' in system_html
    and 'action="/system/os-update/install"' in system_html
    and "Ubuntu-Systemupdates" in system_html
    and "Ubuntu-Update-Status" in system_html
    and "Nach Ubuntu-Updates suchen" in system_html
    and "Ubuntu-Updates installieren" in system_html
    and "Ubuntu-Paketliste anzeigen" in system_html
    and "Ubuntu-Update-Log anzeigen" in system_html
    and "data-os-update-running" in system_html
    and "unattended-upgrades" in system_html
    and "data-update-running], [data-os-update-running]" in app_js
    and "window.location.reload()" in app_js
    and ".os-update-packages" in css,
)

missing = sorted(
    {
        key
        for template in (APP / "templates").glob("*.html")
        for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        if key not in i18n_catalog.TEXT_EN
    }
)
check("All template keys are translated", not missing, str(missing[:5]))
check(
    "OS update messages/labels have English translations",
    i18n_catalog.TEXT_EN.get("Ubuntu-Systemupdates") == "Ubuntu system updates"
    and i18n_catalog.TEXT_EN.get("Ubuntu-Update-Log anzeigen") == "Show Ubuntu update log"
    and i18n_catalog.RUNTIME_EN.get("Ubuntu-Update laeuft bereits") == "Ubuntu update already running"
    and i18n_catalog.RUNTIME_EN.get("erforderlich") == "required"
    and i18n.translate_runtime(
        "Ubuntu-Updates verfuegbar: 70 Pakete (6 Sicherheitsupdates)", "en"
    )
    == "Ubuntu updates available: 70 packages (6 security updates)"
    and i18n.translate_runtime("Ubuntu ist aktuell (0 Updates verfuegbar)", "en")
    == "Ubuntu is up to date (0 updates available)",
)
check(
    "Template HTML/Jinja blocks stay balanced",
    system_html.count("<div") == system_html.count("</div>")
    and system_html.count("{% if") == system_html.count("{% endif %}")
    and system_html.count("{% for") == system_html.count("{% endfor %}"),
)
check("product version is 0.8.30", config.PRODUCT_VERSION == "0.8.30", config.PRODUCT_VERSION)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 69 unit tests passed.")
