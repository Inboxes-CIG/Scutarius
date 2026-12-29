"""Phase 74 unit tests: optional CPU temperature on the dashboard."""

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
import sysinfo  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp) / "sys"
    check("No sensors returns None", sysinfo.read_cpu_temperature(root) is None)

    hwmon0 = root / "class" / "hwmon" / "hwmon0"
    write(hwmon0 / "name", "coretemp\n")
    write(hwmon0 / "temp1_input", "42000\n")
    write(hwmon0 / "temp1_label", "Core 0\n")
    write(hwmon0 / "temp2_input", "45500\n")
    write(hwmon0 / "temp2_label", "Package id 0\n")
    write(hwmon0 / "temp3_input", "999000\n")
    write(hwmon0 / "temp3_label", "Bogus\n")
    hwmon1 = root / "class" / "hwmon" / "hwmon1"
    write(hwmon1 / "name", "AC\n")
    write(hwmon1 / "temp1_input", "30500\n")
    reading = sysinfo.read_cpu_temperature(root)
    check(
        "coretemp picks Package id 0 and ignores implausible values",
        reading == {"celsius": 45.5, "label": "Package id 0"},
        str(reading),
    )

    tz0 = root / "class" / "thermal" / "thermal_zone0"
    write(tz0 / "type", "acpitz\n")
    write(tz0 / "temp", "30000\n")
    tz1 = root / "class" / "thermal" / "thermal_zone1"
    write(tz1 / "type", "x86_pkg_temp\n")
    write(tz1 / "temp", "51250\n")
    reading = sysinfo.read_cpu_temperature(root)
    check(
        "Explicit coretemp hwmon sensor outranks thermal zone fallback",
        reading == {"celsius": 45.5, "label": "Package id 0"},
        str(reading),
    )

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp) / "sys"
    zone = root / "class" / "thermal" / "thermal_zone0"
    write(zone / "type", "acpitz\n")
    write(zone / "temp", "30000\n")
    zone2 = root / "class" / "thermal" / "thermal_zone1"
    write(zone2 / "type", "x86_pkg_temp\n")
    write(zone2 / "temp", "51250\n")
    reading = sysinfo.read_cpu_temperature(root)
    check(
        "Thermal zone x86_pkg_temp is preferred over acpitz",
        reading == {"celsius": 51.2, "label": "x86_pkg_temp"} or reading == {"celsius": 51.3, "label": "x86_pkg_temp"},
        str(reading),
    )

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp) / "sys"
    k10 = root / "class" / "hwmon" / "hwmon0"
    write(k10 / "name", "k10temp\n")
    write(k10 / "temp1_input", "40000\n")
    write(k10 / "temp1_label", "Tctl\n")
    reading = sysinfo.read_cpu_temperature(root)
    check(
        "k10temp Tctl is detected as CPU temperature",
        reading == {"celsius": 40.0, "label": "Tctl"},
        str(reading),
    )
    write(k10 / "temp1_input", "200000\n")
    check(
        "Out-of-range thermal reading is ignored",
        sysinfo.read_cpu_temperature(root) is None,
        str(sysinfo.read_cpu_temperature(root)),
    )

roothelper = (APP / "roothelper.py").read_text(encoding="utf-8")
main_py = (APP / "main.py").read_text(encoding="utf-8")
dashboard = (APP / "templates" / "dashboard.html").read_text(encoding="utf-8")
app_js = (APP / "static" / "app.js").read_text(encoding="utf-8")
check(
    "Root helper reads CPU temperature and exposes it in dashboard data",
    "import sysinfo" in roothelper
    and '"cpu_temp": sysinfo.read_cpu_temperature()' in roothelper,
)
check(
    "Dashboard API validates and forwards optional cpu_temp",
    'raw_temp = raw.get("cpu_temp")' in main_py
    and '-40.0 <= temp_c <= 150.0' in main_py
    and '"cpu_temp": cpu_temp' in main_py
    and '"label": str(raw_temp.get("label") or "CPU")[:64]' in main_py,
)
check(
    "Dashboard hides temperature row until a sensor reading exists",
    'data-cpu-temp-row' in dashboard
    and "telemetry.cpu_temp" in dashboard
    and "CPU-Temperatur:" in dashboard
    and 'if (tempRow)' in app_js
    and 'setDash("cpu-temp"' in app_js
    and "tempRow.hidden = true" in app_js,
)
missing = [
    key
    for key in i18n.extract_template_keys(dashboard)
    if key and key not in i18n_catalog.TEXT_EN
]
check("Dashboard temperature strings are translated", not missing, str(missing[:5]))
check(
    "English labels for CPU temperature exist",
    i18n_catalog.TEXT_EN.get("CPU-Temperatur:") == "CPU temperature:",
)
check("product version is 0.8.44", config.PRODUCT_VERSION == "0.8.44", config.PRODUCT_VERSION)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 74 unit tests passed.")
