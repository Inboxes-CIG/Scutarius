"""Live test Phase 25: first-run installer wizard routes and safe rendering."""

from __future__ import annotations

import http.cookiejar
import json
import os
import re
import ssl
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")
INTERFACES_FILE = "/etc/scutarius/interfaces.json"
BACKUP_FILE = "/etc/scutarius/.interfaces.phase25-test.bak"
FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(cmd: list[str], check_rc: bool = True, input_text: str | None = None, timeout: int = 120) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True, input=input_text, timeout=timeout)
    if check_rc and proc.returncode != 0:
        raise RuntimeError(f"{cmd}: rc={proc.returncode} out={proc.stdout} err={proc.stderr}")
    return proc


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path]).stdout


def sudo_checksum(path: str) -> str:
    return run(["sudo", "-n", "sha256sum", path]).stdout.split()[0]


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

    def post(self, path: str, data: list[tuple[str, str]]) -> tuple[str, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(
            BASE + path,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(req, timeout=120) as resp:
            return resp.geturl(), resp.read().decode("utf-8")

    def login(self) -> None:
        final, _ = self.post("/login", [("username", USER), ("password", PASSWORD)])
        assert "/login" not in final, f"login failed: {final}"
        _, html = self.get("/")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)


def main() -> int:
    gui = Gui()
    gui.login()

    # ---------------------------------------------------- adopted installation
    final, html = gui.get("/installer")
    check("adopted: /installer redirects to /interfaces", final.endswith("/interfaces") and "Schnittstellen" in html, final)
    final_dash, dash = gui.get("/")
    check("adopted: dashboard is reachable and shows FQDN", final_dash.rstrip("/") == BASE and "<dt>FQDN</dt>" in dash and "fw01.lan" in dash, dash[:500])
    check("adopted: sidebar has no Einrichtung link", 'href="/installer"' not in dash)
    _, js = gui.get("/static/app.js")
    _, css = gui.get("/static/style.css")
    check(
        "adopted: GUI wizard JS assets removed",
        'querySelector("[data-wizard]")' not in js
        and "data-add-member" not in js
        and "data-detect-link" not in js,
    )
    installed = Path("/opt/scutarius/app/templates/installer.html")
    check("adopted: installed installer template removed", not installed.exists())
    plan = run(["sudo", "-n", "/usr/local/sbin/scutarius-root", "installer-plan"], check_rc=False, input_text="{}")
    try:
        plan_data = json.loads(plan.stdout)
    except ValueError:
        plan_data = {}
    check(
        "adopted: root helper refuses installer-plan after adoption",
        plan_data.get("ok") is False and "bereits uebernommen" in str(plan_data.get("error", "")),
        plan.stdout[:300],
    )

    # ------------------------------------------- temporary unadopted rendering
    before_checksum = sudo_checksum(INTERFACES_FILE)
    run(["sudo", "-n", "rm", "-f", BACKUP_FILE])
    run(["sudo", "-n", "mv", INTERFACES_FILE, BACKUP_FILE])
    try:
        final, unadopted = gui.get("/installer")
        check(
            "first run: /installer redirects to /interfaces without wizard",
            final.endswith("/interfaces")
            and 'name="hostname"' not in unadopted
            and 'formaction="/installer/apply"' not in unadopted,
            final,
        )
        final_dash, _unadopted_dash = gui.get("/")
        check(
            "first run: dashboard redirects to /interfaces",
            final_dash.endswith("/interfaces"),
            final_dash,
        )
        check("first run: no interface state was written by GET requests", not Path(INTERFACES_FILE).exists())
    finally:
        backup_exists = run(["sudo", "-n", "test", "-f", BACKUP_FILE], check_rc=False).returncode == 0
        if backup_exists:
            run(["sudo", "-n", "rm", "-f", INTERFACES_FILE], check_rc=False)
            run(["sudo", "-n", "mv", BACKUP_FILE, INTERFACES_FILE])

    after_checksum = sudo_checksum(INTERFACES_FILE)
    check("state restored byte-identical after first-run test", before_checksum == after_checksum)
    final, dash3 = gui.get("/")
    check("adopted again: dashboard reachable after restore", final.rstrip("/") == BASE and "Dienste" in dash3)
    final, interfaces_html = gui.get("/interfaces")
    check("adopted again: /interfaces renders add panels", 'id="add-iface-panel"' in interfaces_html and "/interfaces/add" in interfaces_html)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 25 live tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
