"""Phase 29 unit tests: scheduled configuration backups and retention policy."""

from __future__ import annotations

import re
import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))
import configbackup as cfg  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def expect_error(name: str, fn) -> None:
    try:
        fn()
    except cfg.BackupError:
        check(name, True)
    except Exception as exc:  # noqa: BLE001
        check(name, False, f"{type(exc).__name__}: {exc}")
    else:
        check(name, False, "kein BackupError")


default = cfg.default_schedule()
check(
    "default schedule: disabled, daily, keep 10, system+secrets on",
    default
    == {
        "version": 1,
        "enabled": False,
        "interval_hours": 24,
        "retention_keep": 10,
        "include_system": True,
        "include_secrets": True,
        "last_run": 0,
        "last_backup": "",
        "last_error": "",
        "last_deleted": 0,
    },
    str(default),
)
normalized = cfg.normalize_schedule(
    {
        "enabled": "on",
        "interval_hours": "6",
        "retention_keep": "3",
        "include_system": "off",
        "include_secrets": "yes",
        "last_run": "1700000000",
        "last_backup": "scutarius-config-20261219-120000-ab12cd34.tar.gz",
        "last_error": "  old   error  ",
        "last_deleted": "2",
    }
)
check(
    "normalize_schedule parses strings, clamps status fields, preserves last_*",
    normalized["enabled"] is True
    and normalized["interval_hours"] == 6
    and normalized["retention_keep"] == 3
    and normalized["include_system"] is False
    and normalized["include_secrets"] is True
    and normalized["last_run"] == 1700000000
    and normalized["last_backup"] == "scutarius-config-20261219-120000-ab12cd34.tar.gz"
    and normalized["last_error"] == "old error"
    and normalized["last_deleted"] == 2,
    str(normalized),
)
check("normalize_schedule(None) returns defaults", cfg.normalize_schedule(None) == default)
check("normalize_schedule drops invalid last_backup", cfg.normalize_schedule({"last_backup": "../x"})["last_backup"] == "")
check("normalize_schedule keeps lowest bounds", cfg.normalize_schedule({"interval_hours": 1, "retention_keep": 1})["interval_hours"] == 1 and cfg.normalize_schedule({"retention_keep": 1})["retention_keep"] == 1)
check("normalize_schedule keeps highest bounds", cfg.normalize_schedule({"interval_hours": 168, "retention_keep": 1000})["interval_hours"] == 168 and cfg.normalize_schedule({"retention_keep": 1000})["retention_keep"] == 1000)

for bad in (0, 169, -1, "abc", True, "1.5", 24.0):
    expect_error(
        f"invalid interval {bad!r} rejected",
        lambda value=bad: cfg.normalize_schedule({"interval_hours": value}),
    )
for bad in (0, 1001, -5, "abc", False, "1.5"):
    expect_error(
        f"invalid retention {bad!r} rejected",
        lambda value=bad: cfg.normalize_schedule({"retention_keep": value}),
    )
for bad in ("maybe", 2, "onx"):
    expect_error(
        f"invalid enabled {bad!r} rejected",
        lambda value=bad: cfg.normalize_schedule({"enabled": value}),
    )
for bad in ("maybe", 3):
    expect_error(
        f"invalid include_system {bad!r} rejected",
        lambda value=bad: cfg.normalize_schedule({"include_system": value}),
    )
expect_error("non-dict schedule rejected", lambda: cfg.normalize_schedule([]))
expect_error("negative last_run rejected", lambda: cfg.normalize_schedule({"last_run": -1}))

units = cfg.render_schedule_units(normalized)
check(
    "rendered service runs root helper config-backup-run",
    "Type=oneshot" in units["service"]
    and "ExecStart=/usr/local/sbin/scutarius-root config-backup-run" in units["service"]
    and "TimeoutStartSec=600" in units["service"],
    units["service"],
)
check(
    "rendered timer uses interval hours and unit names",
    "OnActiveSec=6h" in units["timer"]
    and "OnUnitActiveSec=6h" in units["timer"]
    and "OnBootSec" not in units["timer"]
    and f"Unit={cfg.SCHEDULE_SERVICE_NAME}" in units["timer"]
    and "WantedBy=timers.target" in units["timer"],
    units["timer"],
)
check(
    "timer render bounds 1h and 168h",
    "OnUnitActiveSec=1h" in cfg.render_schedule_units({"interval_hours": 1})["timer"]
    and "OnUnitActiveSec=168h" in cfg.render_schedule_units({"interval_hours": 168})["timer"],
)
check(
    "backup schedule state is included in backup archive allowlist",
    "backup-schedule.json" in cfg.STATE_FILES
    and cfg.is_allowed_archive_path("state/backup-schedule.json")
    and cfg.is_restore_path("state/backup-schedule.json")
    and cfg.classify_sensitive("state/backup-schedule.json") is False,
)
check(
    "schedule file name/constant contract",
    cfg.SCHEDULE_SERVICE_NAME == "scutarius-config-backup.service"
    and cfg.SCHEDULE_TIMER_NAME == "scutarius-config-backup.timer"
    and cfg.SCHEDULE_MIN_INTERVAL_HOURS == 1
    and cfg.SCHEDULE_MAX_INTERVAL_HOURS == 168
    and cfg.SCHEDULE_MIN_RETENTION == 1
    and cfg.SCHEDULE_MAX_RETENTION == 1000,
)

main_text = (repo / "webgui" / "app" / "main.py").read_text(encoding="utf-8")
root_text = (repo / "webgui" / "app" / "roothelper.py").read_text(encoding="utf-8")
tpl_text = (repo / "webgui" / "app" / "templates" / "system.html").read_text(encoding="utf-8")
install_text = (repo / "provision" / "install.sh").read_text(encoding="utf-8")

check(
    "root helper has schedule load/save/status/apply/run and dispatch",
    all(
        needle in root_text
        for needle in (
            'SCHEDULE_FILE = STATE / "backup-schedule.json"',
            "def _load_backup_schedule()",
            "def _save_backup_schedule(",
            "def _backup_timer_status()",
            "def config_backup_status()",
            "def config_backup_apply(payload: str)",
            "def config_backup_run()",
            'action == "config-backup-status"',
            'action == "config-backup-apply"',
            'action == "config-backup-run"',
            "cfgmod.render_schedule_units(schedule)",
            "cfgmod.select_prune(_bak_list_items(), int(schedule[\"retention_keep\"]))",
        )
    ),
)
check(
    "main has schedule GET context, POST apply and POST run routes",
    'def _backup_schedule_context()' in main_text
    and '@app.post("/system/backup/schedule")' in main_text
    and '@app.post("/system/backup/schedule/run")' in main_text
    and 'json_call("config-backup-status"' in main_text
    and '"config-backup-apply"' in main_text
    and '"config-backup-run"' in main_text
    and '"system.backup.schedule"' in main_text
    and '"system.backup.schedule_run"' in main_text
    and "backup_schedule=backup_schedule" in main_text
    and "backup_timer=backup_timer" in main_text,
)
check(
    "system.html has schedule form, retention field, run button and timer status",
    'id="backup-schedule"' in tpl_text
    and 'action="/system/backup/schedule"' in tpl_text
    and 'action="/system/backup/schedule/run"' in tpl_text
    and 'name="interval_hours" type="number" min="1" max="168"' in tpl_text
    and 'name="retention_keep" type="number" min="1" max="1000"' in tpl_text
    and 'name="enabled"' in tpl_text
    and 'name="include_system"' in tpl_text
    and 'name="include_secrets"' in tpl_text
    and 'value="{{ backup_schedule.retention_keep }}"' in tpl_text
    and "backup_timer.active" in tpl_text
    and "Letzter Lauf" in tpl_text,
)
check(
    "system.html remains free of dialog tags and balanced",
    "<dialog" not in tpl_text
    and tpl_text.count("<form") == tpl_text.count("</form>")
    and tpl_text.count("<section") == tpl_text.count("</section>")
    and tpl_text.count("<div") == tpl_text.count("</div>")
    and tpl_text.count("<details") == tpl_text.count("</details>"),
)
check(
    "installer initializes schedule state and applies timer units",
    'import configbackup as _configbackup' in install_text
    and 'write_if_missing("backup-schedule.json"' in install_text
    and "config-backup-apply < /etc/scutarius/backup-schedule.json" in install_text
    and "Backup-Zeitplan-State" in install_text
    and "Backup-Timer-Units" in install_text,
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 29 unit tests passed.")
