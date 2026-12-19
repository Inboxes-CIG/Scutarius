"""Managed scripts, cron jobs and Netwatch monitors (Phase 7).

State files (validated in both the GUI and the root helper):
  * /etc/scutarius/scripts.json  - scripts + cron jobs
  * /etc/scutarius/netwatch.json - ping/TCP monitors with optional scripts

The root helper renders scripts to /usr/local/sbin/scutarius-script-<id>,
cron jobs to /etc/cron.d/scutarius-scripts and validates Netwatch script
references.
"""

from __future__ import annotations

import re
import uuid

import diagnostics

SCRIPTS_FILE = "/etc/scutarius/scripts.json"
NETWATCH_FILE = "/etc/scutarius/netwatch.json"
SCRIPT_PATH_PREFIX = "/usr/local/sbin/scutarius-script-"
CRON_FILE = "/etc/cron.d/scutarius-scripts"
SCRIPT_RUNTIME_FILE = "/run/scutarius-script-runtime.json"
SCRIPTS_LOG_FILE = "/var/log/scutarius/scripts.log"
NETWATCH_RUNTIME_FILE = "/run/scutarius-netwatch-state.json"
NETWATCH_LOG_FILE = "/var/log/scutarius/netwatch.log"

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{3,31}$")
MAX_SCRIPTS = 100
MAX_JOBS = 100
MAX_MONITORS = 50
MAX_SCRIPT_BYTES = 16384
MAX_TIMEOUT = 300
MAX_INTERVAL_S = 3600
MAX_TIMEOUT_MS = 5000

CRON_MACROS = {
    "@hourly": "0 * * * *",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@weekly": "0 0 * * 0",
    "@monthly": "0 0 1 * *",
}
CRON_FIELDS = (
    ("Minute", 0, 59),
    ("Stunde", 0, 23),
    ("Tag", 1, 31),
    ("Monat", 1, 12),
    ("Wochentag", 0, 7),
)


class AutomationError(ValueError):
    pass


def _bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "on", "yes", "ja")


def _int(
    value: object,
    what: str,
    default: int | None = None,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if value is None or (isinstance(value, str) and not value.strip()):
        if default is None:
            raise AutomationError(f"{what} fehlt")
        number = default
    else:
        if isinstance(value, bool):
            raise AutomationError(f"{what} ist ungueltig")
        text = str(value).strip()
        if not re.fullmatch(r"-?\d+", text):
            raise AutomationError(f"{what} ist ungueltig: {value!r}")
        number = int(text)
    if minimum is not None and number < minimum:
        raise AutomationError(f"{what} muss mindestens {minimum} sein")
    if maximum is not None and number > maximum:
        raise AutomationError(f"{what} darf hoechstens {maximum} sein")
    return number


def _ident(value: object) -> str:
    ident = str(value or "").strip().lower() or uuid.uuid4().hex[:12]
    if not ID_RE.fullmatch(ident):
        raise AutomationError(
            f"Ungueltige ID {value!r} (4-32 Zeichen: Kleinbuchstaben, Ziffern, _ -)"
        )
    return ident


def _text(value: object, what: str, max_len: int, required: bool = False) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if required and not text:
        raise AutomationError(f"{what} fehlt")
    if len(text) > max_len:
        raise AutomationError(f"{what} darf hoechstens {max_len} Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise AutomationError(f"{what} enthaelt Steuerzeichen")
    return text


# --------------------------------------------------------------------------
# scripts + cron jobs
# --------------------------------------------------------------------------
def default_scripts_state() -> dict:
    return {"version": 1, "scripts": [], "jobs": []}


def default_netwatch_state() -> dict:
    return {"version": 1, "monitors": []}


def normalize_script_body(value: object) -> str:
    text = str(value or "").replace("\r\n", "\n").replace("\r", "\n")
    if "\x00" in text:
        raise AutomationError("Skript enthaelt NUL-Zeichen")
    text = text.strip("\n")
    if not text.strip():
        raise AutomationError("Skript-Inhalt fehlt")
    rendered = text + "\n"
    if len(rendered.encode("utf-8")) > MAX_SCRIPT_BYTES:
        raise AutomationError(
            f"Skript ist zu gross (max. {MAX_SCRIPT_BYTES} Byte)"
        )
    return rendered


def normalize_script(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise AutomationError("Skript ist korrupt")
    ident = _ident(raw.get("id"))
    name = _text(raw.get("name"), "Skript-Name", 64, required=True)
    now = _int(raw.get("updated_at"), "Aktualisierungszeit", 0, 0, 4294967295)
    created = _int(raw.get("created_at"), "Erstellungszeit", now, 0, 4294967295)
    return {
        "id": ident,
        "name": name,
        "description": _text(raw.get("description"), "Beschreibung", 160),
        "body": normalize_script_body(raw.get("body")),
        "timeout_s": _int(raw.get("timeout_s"), "Timeout", 30, 1, MAX_TIMEOUT),
        "created_at": created,
        "updated_at": now,
    }


def _validate_cron_field(field: str, label: str, low: int, high: int) -> None:
    for item in field.split(","):
        if not item:
            raise AutomationError(f"Cron-Feld {label}: leerer Eintrag")
        match = re.fullmatch(r"(\*|\d+(?:-\d+)?)(?:/(\d+))?", item)
        if not match:
            raise AutomationError(
                f"Cron-Feld {label}: ungueltiger Ausdruck {item!r} (erlaubt: *, n, a-b, */n, Listen)"
            )
        base = match.group(1)
        step = int(match.group(2)) if match.group(2) else None
        if base == "*":
            pass
        elif "-" in base:
            left, right = base.split("-", 1)
            start, end = int(left), int(right)
            if start > end or start < low or end > high:
                raise AutomationError(
                    f"Cron-Feld {label}: Bereich {base} ausserhalb {low}-{high}"
                )
        else:
            number = int(base)
            if not low <= number <= high:
                raise AutomationError(
                    f"Cron-Feld {label}: Wert {number} ausserhalb {low}-{high}"
                )
        if step is not None and not 1 <= step <= high:
            raise AutomationError(
                f"Cron-Feld {label}: Schrittweite {step} ungueltig"
            )


def normalize_cron_schedule(value: object) -> str:
    text = " ".join(str(value or "").split())
    if not text:
        raise AutomationError("Cron-Zeitplan fehlt")
    low = text.lower()
    if low in CRON_MACROS:
        return CRON_MACROS[low]
    fields = text.split()
    if len(fields) != 5:
        raise AutomationError(
            "Cron-Zeitplan braucht 5 Felder (Minute Stunde Tag Monat Wochentag) "
            "oder @hourly/@daily/@weekly/@monthly"
        )
    for field, (label, low_bound, high_bound) in zip(fields, CRON_FIELDS):
        _validate_cron_field(field, label, low_bound, high_bound)
    return " ".join(fields)


def normalize_cron_job(raw: object, script_ids: set[str]) -> dict:
    if not isinstance(raw, dict):
        raise AutomationError("Cron-Job ist korrupt")
    ident = _ident(raw.get("id"))
    name = _text(raw.get("name"), "Job-Name", 64, required=True)
    script_id = str(raw.get("script_id") or "").strip().lower()
    if not ID_RE.fullmatch(script_id):
        raise AutomationError("Cron-Job: gueltiges Skript auswaehlen")
    if script_id not in script_ids:
        raise AutomationError(f"Cron-Job {name}: Skript {script_id} existiert nicht")
    return {
        "id": ident,
        "name": name,
        "description": _text(raw.get("description"), "Beschreibung", 160),
        "script_id": script_id,
        "schedule": normalize_cron_schedule(raw.get("schedule")),
        "enabled": _bool(raw.get("enabled"), True),
    }


def normalize_scripts_state(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise AutomationError("Skript-Zustand ist korrupt")
    raw_scripts = raw.get("scripts") or []
    raw_jobs = raw.get("jobs") or []
    if not isinstance(raw_scripts, list) or not isinstance(raw_jobs, list):
        raise AutomationError("scripts/jobs muessen Listen sein")
    if len(raw_scripts) > MAX_SCRIPTS:
        raise AutomationError(f"Hoechstens {MAX_SCRIPTS} Skripte erlaubt")
    if len(raw_jobs) > MAX_JOBS:
        raise AutomationError(f"Hoechstens {MAX_JOBS} Cron-Jobs erlaubt")
    scripts: list[dict] = []
    script_ids: set[str] = set()
    script_names: set[str] = set()
    for item in raw_scripts:
        script = normalize_script(item)
        if script["id"] in script_ids:
            raise AutomationError(f"Doppelte Skript-ID {script['id']}")
        key = script["name"].casefold()
        if key in script_names:
            raise AutomationError(f"Doppelter Skript-Name {script['name']!r}")
        script_ids.add(script["id"])
        script_names.add(key)
        scripts.append(script)
    jobs: list[dict] = []
    job_ids: set[str] = set()
    job_names: set[str] = set()
    for item in raw_jobs:
        job = normalize_cron_job(item, script_ids)
        if job["id"] in job_ids:
            raise AutomationError(f"Doppelte Job-ID {job['id']}")
        key = job["name"].casefold()
        if key in job_names:
            raise AutomationError(f"Doppelter Job-Name {job['name']!r}")
        job_ids.add(job["id"])
        job_names.add(key)
        jobs.append(job)
    return {"version": 1, "scripts": scripts, "jobs": jobs}


def render_script_file(script: dict) -> str:
    header = [
        "#!/bin/bash",
        f"# scutarius managed script {script['id']}: {script['name']}",
        "# GENERATED by scutarius - manual edits are overwritten.",
        "",
    ]
    return "\n".join(header) + script["body"].strip("\n") + "\n"


def script_path(script_id: str) -> str:
    return f"{SCRIPT_PATH_PREFIX}{script_id}"


def render_cron_file(state: dict) -> str:
    scripts = {item["id"]: item for item in state.get("scripts") or []}
    lines = [
        "# ============================================================================",
        "# /etc/cron.d/scutarius-scripts - GENERATED by scutarius (Scripts/Cron)",
        "# Manual edits are overwritten. Jobs run as root via scutarius-root.",
        "# ============================================================================",
        "SHELL=/bin/bash",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "MAILTO=\"\"",
        "",
    ]
    enabled = [
        job for job in state.get("jobs") or [] if job.get("enabled", True)
    ]
    if not enabled:
        lines.append("# (keine aktiven Cron-Jobs)")
    for job in enabled:
        script = scripts.get(job["script_id"])
        if script is None:
            continue
        lines.append(f"# {job['name']} -> {script['name']} ({job['script_id']})")
        lines.append(
            f"{job['schedule']} root /usr/local/sbin/scutarius-root script-run "
            f"{job['script_id']} cron >/dev/null 2>&1"
        )
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Netwatch
# --------------------------------------------------------------------------
def normalize_monitor(raw: object, script_ids: set[str] | None = None) -> dict:
    if not isinstance(raw, dict):
        raise AutomationError("Netwatch-Monitor ist korrupt")
    ident = _ident(raw.get("id"))
    name = _text(raw.get("name"), "Monitor-Name", 64, required=True)
    host_raw = str(raw.get("host") or "").strip()
    try:
        host = diagnostics.clean_host(host_raw, "Host")
    except diagnostics.DiagnosticsError as exc:
        raise AutomationError(str(exc)) from exc
    probe = str(raw.get("probe") or "icmp").strip().lower()
    if probe not in ("icmp", "tcp"):
        raise AutomationError("Netwatch-Probe muss icmp oder tcp sein")
    if probe == "tcp":
        port = _int(raw.get("port"), "TCP-Port", None, 1, 65535)
    else:
        port = 0
    interval_s = _int(raw.get("interval_s"), "Intervall", 30, 5, MAX_INTERVAL_S)
    timeout_ms = _int(raw.get("timeout_ms"), "Timeout", 1000, 100, MAX_TIMEOUT_MS)
    up_script = str(raw.get("up_script_id") or "").strip().lower()
    down_script = str(raw.get("down_script_id") or "").strip().lower()
    for label, value in (("Up-Skript", up_script), ("Down-Skript", down_script)):
        if value:
            if not ID_RE.fullmatch(value):
                raise AutomationError(f"{label}: ungueltige Skript-ID {value!r}")
            if script_ids is not None and value not in script_ids:
                raise AutomationError(f"{label} {value} existiert nicht")
    return {
        "id": ident,
        "name": name,
        "description": _text(raw.get("description"), "Beschreibung", 160),
        "host": host,
        "probe": probe,
        "port": port,
        "interval_s": interval_s,
        "timeout_ms": timeout_ms,
        "enabled": _bool(raw.get("enabled"), True),
        "up_script_id": up_script,
        "down_script_id": down_script,
    }


def normalize_netwatch_state(raw: object, script_ids: set[str] | None = None) -> dict:
    if not isinstance(raw, dict):
        raise AutomationError("Netwatch-Zustand ist korrupt")
    raw_monitors = raw.get("monitors") or []
    if not isinstance(raw_monitors, list):
        raise AutomationError("monitors muss eine Liste sein")
    if len(raw_monitors) > MAX_MONITORS:
        raise AutomationError(f"Hoechstens {MAX_MONITORS} Netwatch-Monitore erlaubt")
    monitors: list[dict] = []
    ids: set[str] = set()
    names: set[str] = set()
    for item in raw_monitors:
        monitor = normalize_monitor(item, script_ids)
        if monitor["id"] in ids:
            raise AutomationError(f"Doppelte Monitor-ID {monitor['id']}")
        key = monitor["name"].casefold()
        if key in names:
            raise AutomationError(f"Doppelter Monitor-Name {monitor['name']!r}")
        ids.add(monitor["id"])
        names.add(key)
        monitors.append(monitor)
    return {"version": 1, "monitors": monitors}
