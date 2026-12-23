"""Phase 50 unit tests: Suricata readiness timeout on slow CPUs."""

from __future__ import annotations

import importlib.util
import sys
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


def main() -> int:
    config = load("config")
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")

    check(
        "Suricata ready timeout defaults to 300s and is env-configurable/clamped",
        "def _suricata_ready_timeout(raw: object = None) -> int:" in root_py
        and 'os.environ.get("SCUTARIUS_SURICATA_READY_TIMEOUT", "")' in root_py
        and "value = int(str(raw).strip()) if str(raw).strip() else 300" in root_py
        and "def suricata_apply(ready_timeout: object = None) -> dict:" in root_py
        and 'result = suricata_apply(args[0] if args else "")' in root_py
        and "return max(30, min(value, 1800))" in root_py,
    )
    check(
        "wait/restart use configurable timeout and seek-based log tail",
        "def _suricata_log_tail(max_bytes: int = 400000) -> str:" in root_py
        and "handle.seek(max(0, size - max_bytes))" in root_py
        and "def _wait_suricata_ready(timeout: int | None = None) -> bool:" in root_py
        and "def _restart_suricata_ready(timeout: int | None = None) -> tuple[bool, str]:" in root_py
        and "wait_timeout = _suricata_ready_timeout() if timeout is None else max(1, int(timeout))" in root_py
        and 'run(["systemctl", "restart", "suricata"], timeout=120)' in root_py
        and 'f"Suricata nicht bereit nach {wait_timeout}s: "' in root_py,
    )
    check(
        "Suricata helper timeouts raised for slow CPUs",
        "proc = run(update_cmd, timeout=1200)" in root_py
        and 'run(["suricatasc", "-c", "reload-rules"], timeout=300)' in root_py
        and 'run(["systemctl", "reload", "suricata"], timeout=120)' in root_py
        and "            timeout=300,\n        )" in root_py
        and root_py.count("timeout=120") >= 2,
    )
    check(
        "WebGUI and installer timeouts match the longer Suricata load time",
        'os.environ.get("SCUTARIUS_SURICATA_READY_TIMEOUT", "")' in main_py
        and 'apply_timeout = max(900, ready_value + 300)' in main_py
        and 'await run_in_threadpool(json_call, "suricata-apply", *apply_args, timeout=apply_timeout)' in main_py
        and 'await run_in_threadpool(json_call, "suricata-update", timeout=1560)' in main_py
        and 'timeout 900 suricata -T -c "$SURI_YAML"' in install_sh,
    )
    check("product version is 0.8.23", config.PRODUCT_VERSION == "0.8.23", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 50 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
