"""Live test Phase 29: scheduled configuration backups and retention policy."""

from __future__ import annotations

import base64
import http.cookiejar
import io
import json
import os
import re
import ssl
import subprocess
import tarfile
import urllib.parse
import urllib.request

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")
STATE_DIR = "/etc/scutarius"
BACKUP_DIR = "/etc/scutarius/backups"
SCHEDULE_FILE = "/etc/scutarius/backup-schedule.json"
SERVICE_UNIT = "/etc/systemd/system/scutarius-config-backup.service"
TIMER_UNIT = "/etc/systemd/system/scutarius-config-backup.timer"
TIMER = "scutarius-config-backup.timer"
STASH_DIR = "/tmp/scutarius-p29-keep"
FAILURES: list[str] = []
INITIAL: dict = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(
    cmd: list[str],
    check_rc: bool = False,
    timeout: int = 180,
    input_text: str | None = None,
) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        input=input_text if input_text is not None else "",
    )
    if check_rc and proc.returncode != 0:
        raise RuntimeError(f"{cmd}: rc={proc.returncode} out={proc.stdout} err={proc.stderr}")
    return proc


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path], check_rc=True).stdout


def sudo_write(path: str, text: str, mode: str = "600", owner: str = "scutarius:scutarius") -> None:
    data = base64.b64encode(text.encode("utf-8")).decode("ascii")
    run(
        [
            "sudo", "-n", "bash", "-c",
            f"printf '%s' '{data}' | base64 -d > {path} && chown {owner} {path} && chmod {mode} {path}",
        ],
        check_rc=True,
    )


def file_exists(path: str) -> bool:
    return run(["sudo", "-n", "test", "-e", path]).returncode == 0


def file_mode(path: str) -> str:
    return run(["sudo", "-n", "stat", "-c", "%a %U:%G", path], check_rc=True).stdout.strip()


def helper(action: str, *args: str, timeout: int = 180, input_text: str | None = None) -> dict:
    proc = run(
        ["sudo", "-n", "/usr/local/sbin/scutarius-root", action, *args],
        timeout=timeout,
        input_text=input_text,
    )
    try:
        data = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON: {proc.stdout[:300]} {proc.stderr[:300]}") from exc
    if proc.returncode != 0 or data.get("ok") is False:
        raise RuntimeError(f"helper {action}: {data.get('error') or data}")
    return data


def helper_raw(action: str, *args: str, timeout: int = 180, input_text: str | None = None) -> tuple[int, dict]:
    proc = run(
        ["sudo", "-n", "/usr/local/sbin/scutarius-root", action, *args],
        timeout=timeout,
        input_text=input_text,
    )
    try:
        data = json.loads(proc.stdout or "{}")
    except ValueError:
        data = {"ok": False, "error": proc.stdout[:200] or proc.stderr[:200]}
    return proc.returncode, data


def backup_ids() -> list[str]:
    return [item["id"] for item in helper("config-backup-list", timeout=60).get("backups", [])]


def timer_active() -> str:
    return run(["systemctl", "is-active", TIMER]).stdout.strip()


def timer_enabled() -> str:
    return run(["systemctl", "is-enabled", TIMER]).stdout.strip()


def schedule_state() -> dict:
    return json.loads(sudo_read(SCHEDULE_FILE))


def control_payload(schedule: dict) -> dict:
    return {
        key: schedule.get(key)
        for key in ("enabled", "interval_hours", "retention_keep", "include_system", "include_secrets")
    }


class Gui:
    def __init__(self) -> None:
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
        )
        self.csrf = ""

    def get(self, path: str) -> tuple[str, str]:
        with self.opener.open(BASE + path, timeout=120) as resp:
            return resp.geturl(), resp.read().decode("utf-8")

    def post(self, path: str, data: list[tuple[str, str]], timeout: int = 240) -> tuple[str, dict, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(
            BASE + path,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(req, timeout=timeout) as resp:
            final = resp.geturl()
            return final, urllib.parse.parse_qs(urllib.parse.urlsplit(final).query), resp.read().decode("utf-8")

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", USER), ("password", PASSWORD)], timeout=60)
        assert "/login" not in final, f"login failed: {final}"
        _, html = self.get("/system?tab=backup")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str]) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()))


def cleanup() -> None:
    if not INITIAL:
        return
    if INITIAL.get("cleaned"):
        return
    try:
        if not INITIAL.get("stash_restored"):
            for ident in backup_ids():
                try:
                    helper("config-backup-delete", ident, timeout=30)
                except Exception:  # noqa: BLE001
                    pass
            for ident in INITIAL.get("stash", []):
                src = f"{STASH_DIR}/{ident}"
                dst = f"{BACKUP_DIR}/{ident}"
                if file_exists(src):
                    run(["sudo", "-n", "mv", src, dst], check_rc=True)
            if file_exists(STASH_DIR):
                run(["sudo", "-n", "rm", "-rf", STASH_DIR], check_rc=True)
            INITIAL["stash_restored"] = True
        if INITIAL.get("schedule_text"):
            initial_schedule = json.loads(INITIAL["schedule_text"])
            sudo_write(SCHEDULE_FILE, INITIAL["schedule_text"], "600", "scutarius:scutarius")
            helper(
                "config-backup-apply",
                input_text=json.dumps(control_payload(initial_schedule)),
                timeout=120,
            )
            sudo_write(SCHEDULE_FILE, INITIAL["schedule_text"], "600", "scutarius:scutarius")
        run(["sudo", "-n", "rm", "-f", "/tmp/scutarius-p29-write.tmp"])
        INITIAL["cleaned"] = True
        print("Restored initial Phase 29 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN cleanup failed: {exc}")


def main() -> int:
    INITIAL["schedule_text"] = sudo_read(SCHEDULE_FILE)
    initial_schedule = json.loads(INITIAL["schedule_text"])
    INITIAL["stash"] = []
    initial_items = helper("config-backup-list", timeout=60).get("backups", [])
    if initial_items:
        run(["sudo", "-n", "install", "-d", "-m", "0700", STASH_DIR], check_rc=True)
        for item in initial_items:
            ident = item["id"]
            run(["sudo", "-n", "mv", f"{BACKUP_DIR}/{ident}", f"{STASH_DIR}/{ident}"], check_rc=True)
            INITIAL["stash"].append(ident)
    initial_ids = list(INITIAL["stash"])

    gui = Gui()
    gui.login()
    try:
        check(
            "baseline: schedule state present and test backup area empty",
            isinstance(initial_schedule, dict)
            and all(key in initial_schedule for key in ("enabled", "interval_hours", "retention_keep"))
            and backup_ids() == [],
            f"stash={initial_ids} current={backup_ids()}",
        )

        # ---------------------------------------------------------- schedule page
        _, html = gui.get("/system?tab=backup")
        check(
            "backup page renders schedule form, timer status and retention prefill",
            'id="backup-schedule"' in html
            and 'action="/system/backup/schedule"' in html
            and 'name="interval_hours" type="number" min="1" max="168"' in html
            and 'name="retention_keep" type="number" min="1" max="1000"' in html
            and 'name="enabled"' in html
            and 'name="include_system"' in html
            and 'name="include_secrets"' in html
            and f'value="{initial_schedule["interval_hours"]}"' in html
            and f'value="{initial_schedule["retention_keep"]}"' in html
            and TIMER in html
            and "Zeitplan speichern" in html
            and "flash err" not in html,
        )

        # -------------------------------------------------- invalid schedule input
        before_text = sudo_read(SCHEDULE_FILE)
        for bad_fields, error_part in (
            ({"enabled": "on", "interval_hours": "0", "retention_keep": "2"}, "Intervall"),
            ({"enabled": "on", "interval_hours": "169", "retention_keep": "2"}, "Intervall"),
            ({"enabled": "on", "interval_hours": "6", "retention_keep": "0"}, "Aufbewahrung"),
            ({"enabled": "on", "interval_hours": "6", "retention_keep": "1001"}, "Aufbewahrung"),
        ):
            _, query, _ = gui.submit("/system/backup/schedule", bad_fields)
            check(
                f"invalid schedule rejected ({bad_fields})",
                bool(query.get("err"))
                and error_part in query.get("err", [""])[0]
                and sudo_read(SCHEDULE_FILE) == before_text,
                str(query)[:300],
            )

        # ------------------------------------------------------- enable schedule
        _, query, _ = gui.submit(
            "/system/backup/schedule",
            {"enabled": "on", "interval_hours": "6", "retention_keep": "2"},
        )
        state = schedule_state()
        service_text = sudo_read(SERVICE_UNIT)
        timer_text = sudo_read(TIMER_UNIT)
        status = helper("config-backup-status", timeout=60)
        check(
            "schedule enabled with interval 6h, retention 2, system/secrets off",
            bool(query.get("ok"))
            and state.get("enabled") is True
            and state.get("interval_hours") == 6
            and state.get("retention_keep") == 2
            and state.get("include_system") is False
            and state.get("include_secrets") is False
            and state.get("last_backup") == ""
            and state.get("last_run") == 0,
            f"{query} {state}",
        )
        check(
            "schedule state file is scutarius 0600",
            file_mode(SCHEDULE_FILE) == "600 scutarius:scutarius",
            file_mode(SCHEDULE_FILE),
        )
        check(
            "systemd service/timer units generated root 0644 with 6h timer",
            file_mode(SERVICE_UNIT) == "644 root:root"
            and file_mode(TIMER_UNIT) == "644 root:root"
            and "ExecStart=/usr/local/sbin/scutarius-root config-backup-run" in service_text
            and "OnUnitActiveSec=6h" in timer_text
            and "Unit=scutarius-config-backup.service" in timer_text,
            f"{file_mode(SERVICE_UNIT)} {file_mode(TIMER_UNIT)} timer={timer_text}",
        )
        check(
            "systemd timer enabled and active, status helper agrees",
            timer_enabled() == "enabled"
            and timer_active() == "active"
            and status.get("active") is True
            and status.get("enabled_state") == "enabled"
            and status.get("schedule") == state,
            f"active={timer_active()} enabled={timer_enabled()} status={status}",
        )

        # ------------------------------------------------------- scheduled runs
        run1 = helper("config-backup-run", timeout=180)
        first_id = str(run1.get("id") or "")
        state1 = schedule_state()
        check(
            "first scheduled run creates backup and records status",
            bool(run1.get("ok"))
            and first_id.startswith("scutarius-config-")
            and backup_ids() == [first_id]
            and state1.get("last_backup") == first_id
            and int(state1.get("last_run") or 0) > 0
            and state1.get("last_deleted") == 0
            and state1.get("last_error") == ""
            and run1.get("deleted") == [],
            f"{run1} {state1}",
        )
        archive_b64 = helper("config-backup-read", first_id, timeout=60)["content_b64"]
        archive_bytes = base64.b64decode(archive_b64)
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tar:
            member_names = tar.getnames()
        check(
            "scheduled backup archive includes schedule state and excludes secrets",
            "state/backup-schedule.json" in member_names
            and "state/config.json" in member_names
            and "state/users.json" not in member_names
            and "state/secret.key" not in member_names
            and not any(name.startswith("wireguard/") for name in member_names),
            str(member_names)[:500],
        )

        run2 = helper("config-backup-run", timeout=180)
        second_id = str(run2.get("id") or "")
        check(
            "second scheduled run keeps both backups (retention 2)",
            bool(run2.get("ok"))
            and second_id != first_id
            and set(backup_ids()) == {first_id, second_id}
            and schedule_state().get("last_deleted") == 0,
            f"{run2} {backup_ids()}",
        )

        _, query, _ = gui.submit("/system/backup/schedule/run", {})
        state3 = schedule_state()
        third_id = str(state3.get("last_backup") or "")
        ids_after = backup_ids()
        check(
            "third run via GUI prunes oldest backup according to retention 2",
            bool(query.get("ok"))
            and "Geplantes Backup erstellt" in query.get("ok", [""])[0]
            and third_id
            and third_id not in (first_id, second_id)
            and ids_after == [third_id, second_id]
            and first_id not in ids_after
            and state3.get("last_deleted") == 1
            and state3.get("last_error") == "",
            f"{query} {ids_after} state={state3}",
        )

        # ----------------------------------------- disable and update retention
        _, query, _ = gui.submit(
            "/system/backup/schedule",
            {"interval_hours": "12", "retention_keep": "3"},
        )
        state4 = schedule_state()
        timer_text4 = sudo_read(TIMER_UNIT)
        check(
            "disabling schedule updates interval/retention and stops timer",
            bool(query.get("ok"))
            and "deaktiviert" in query.get("ok", [""])[0]
            and state4.get("enabled") is False
            and state4.get("interval_hours") == 12
            and state4.get("retention_keep") == 3
            and state4.get("last_backup") == third_id
            and int(state4.get("last_run") or 0) >= int(state3.get("last_run") or 0)
            and "OnUnitActiveSec=12h" in timer_text4,
            f"{query} {state4}",
        )
        check(
            "timer disabled/stopped after deactivation; status helper agrees",
            timer_active() != "active"
            and timer_enabled() == "disabled"
            and helper("config-backup-status", timeout=60).get("active") is False,
            f"active={timer_active()} enabled={timer_enabled()}",
        )
        run_disabled = helper("config-backup-run", timeout=120)
        check(
            "run while disabled is skipped and creates no backup",
            run_disabled.get("skipped") is True
            and run_disabled.get("ok") is True
            and schedule_state().get("last_run") == state4.get("last_run")
            and backup_ids() == ids_after,
            str(run_disabled),
        )

        _, html2 = gui.get("/system?tab=backup")
        check(
            "backup page shows deactivated timer, interval/retention prefill and last run",
            "nicht aktiv" in html2
            and "deaktiviert" in html2
            and 'name="interval_hours" type="number" min="1" max="168" value="12"' in html2
            and 'name="retention_keep" type="number" min="1" max="1000" value="3"' in html2
            and 'name="keep" type="number" min="0" max="1000" value="3"' in html2
            and third_id in html2
            and "Jetzt ausführen" not in html2,
        )

        # direct helper invalid payload leaves state and units unchanged
        before_bad = sudo_read(SCHEDULE_FILE)
        before_timer = sudo_read(TIMER_UNIT)
        rc, bad_result = helper_raw(
            "config-backup-apply", input_text=json.dumps({"retention_keep": 0})
        )
        check(
            "direct helper rejects invalid retention without touching state/units",
            bad_result.get("ok") is False
            and "Aufbewahrung" in str(bad_result.get("error", ""))
            and sudo_read(SCHEDULE_FILE) == before_bad
            and sudo_read(TIMER_UNIT) == before_timer
            and timer_active() != "active",
            f"rc={rc} {bad_result}",
        )

        audit = sudo_read("/var/log/scutarius/audit.log")
        check(
            "audit log contains schedule update and scheduled run actions",
            "system.backup.schedule" in audit and "system.backup.schedule_run" in audit,
        )

        # ------------------------------------------------------------- cleanup
        cleanup()
        restored_ids = backup_ids()
        restored_schedule_text = sudo_read(SCHEDULE_FILE)
        restored_status = helper("config-backup-status", timeout=60)
        check(
            "cleanup restores initial backups and schedule state",
            restored_ids == initial_ids
            and restored_schedule_text == INITIAL["schedule_text"]
            and restored_status.get("schedule", {}).get("enabled") == bool(initial_schedule.get("enabled"))
            and restored_status.get("schedule", {}).get("interval_hours") == initial_schedule.get("interval_hours")
            and restored_status.get("schedule", {}).get("retention_keep") == initial_schedule.get("retention_keep")
            and restored_status.get("active") == bool(initial_schedule.get("enabled"))
            and f"OnUnitActiveSec={initial_schedule.get('interval_hours')}h" in sudo_read(TIMER_UNIT)
            and not file_exists(STASH_DIR),
            f"ids={restored_ids} initial={initial_ids} status={restored_status}",
        )
        check(
            "services remain healthy after tests",
            run(["systemctl", "is-active", "scutarius"]).stdout.strip() == "active"
            and run(["systemctl", "is-active", "nftables"]).stdout.strip() == "active",
        )
    finally:
        cleanup()

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 29 live tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
