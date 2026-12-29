"""Read optional system telemetry such as CPU temperature from sysfs."""

from __future__ import annotations

import re
from pathlib import Path

_TEMP_INPUT_RE = re.compile(r"temp(\d+)_input$")


class TemperatureError(ValueError):
    pass


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _parse_millidegree(raw: object) -> float | None:
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    celsius = value / 1000.0
    if celsius < -40.0 or celsius > 150.0:
        return None
    return round(celsius, 1)


def _hwmon_score(name: str, label: str) -> int:
    device = name.strip().lower()
    sensor = label.strip().lower()
    if device in ("coretemp", "k10temp", "zenpower", "cpu_thermal", "cpu-thermal"):
        base = 100
    elif device in ("soc_thermal", "soc-thermal", "x86_pkg_temp"):
        base = 80
    elif device in ("acpitz", "acpi"):
        base = 20
    else:
        base = 10
    score = base
    if sensor in ("package id 0", "package id 1"):
        score += 50
    elif sensor in ("tctl", "tdie"):
        score += 45
    elif sensor.startswith("package"):
        score += 40
    elif sensor.startswith("tccd"):
        score += 25
    elif sensor.startswith("core"):
        score += 5
    elif not sensor:
        score += 15
    if device == "coretemp" and sensor.startswith("core"):
        score -= 30
    if device in ("acpitz", "acpi"):
        score -= 20
    return score


def _thermal_score(kind: str) -> int:
    value = kind.strip().lower()
    if value in ("x86_pkg_temp", "cpu-thermal", "cpu_thermal"):
        return 110
    if value in ("soc_thermal", "soc-thermal", "soc_thermal_zone"):
        return 85
    if value in ("acpitz",):
        return 15
    if "cpu" in value:
        return 90
    if "pkg" in value:
        return 95
    return 0


def read_cpu_temperature(sys_root: Path | str = "/sys") -> dict | None:
    """Return the best available CPU temperature as {celsius, label} or None.

    Sources are /sys/class/hwmon (coretemp, k10temp, cpu_thermal, ...) and
    /sys/class/thermal thermal zones. Only plausible readings between -40 and
    150 degrees Celsius are accepted; if no sensor is present None is returned.
    """
    root = Path(sys_root)
    candidates: list[tuple[int, str, float, str]] = []

    hwmon_dir = root / "class" / "hwmon"
    try:
        hwmon_entries = sorted(hwmon_dir.iterdir(), key=lambda item: item.name)
    except OSError:
        hwmon_entries = []
    for entry in hwmon_entries:
        if not entry.is_dir():
            continue
        name = _read_text(entry / "name")
        try:
            files = sorted(entry.iterdir(), key=lambda item: item.name)
        except OSError:
            files = []
        for path in files:
            match = _TEMP_INPUT_RE.search(path.name)
            if not match or not path.is_file():
                continue
            index = match.group(1)
            label = _read_text(entry / f"temp{index}_label")
            celsius = _parse_millidegree(_read_text(path))
            if celsius is None:
                continue
            score = _hwmon_score(name, label)
            display = label or name or "CPU"
            candidates.append((score, str(entry), celsius, display))

    thermal_dir = root / "class" / "thermal"
    try:
        thermal_entries = sorted(thermal_dir.iterdir(), key=lambda item: item.name)
    except OSError:
        thermal_entries = []
    for entry in thermal_entries:
        if not entry.is_dir() or not entry.name.startswith("thermal_zone"):
            continue
        kind = _read_text(entry / "type")
        if not kind:
            continue
        score = _thermal_score(kind)
        if score <= 0:
            continue
        celsius = _parse_millidegree(_read_text(entry / "temp"))
        if celsius is None:
            continue
        candidates.append((score, str(entry), celsius, kind))

    if not candidates:
        return None
    # Highest score first; deterministic tie-break by path then label.
    candidates.sort(key=lambda item: (-item[0], item[1], item[3]))
    _score, _source, celsius, label = candidates[0]
    return {"celsius": celsius, "label": label[:64] or "CPU"}
