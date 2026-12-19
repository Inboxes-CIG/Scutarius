"""Live test Phase 31: OpenConnect provisioning creates no default user."""

from __future__ import annotations

import base64
import http.cookiejar
import json
import os
import re
import ssl
import subprocess
import urllib.request

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")
OCPASSWD = "/etc/ocserv/ocpasswd"
EXTRAUSERS = "/var/lib/extrausers/passwd"
BACKUP_TMP = "/tmp/p31-ocpasswd-backup"
FAILURES: list[str] = []
INITIAL: dict = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(cmd: list[str], check_rc: bool = False, timeout: int = 120) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check_rc and proc.returncode != 0:
        raise RuntimeError(f"{cmd}: rc={proc.returncode} out={proc.stdout} err={proc.stderr}")
    return proc


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path], check_rc=True).stdout


def sudo_write(path: str, text: str, mode: str = "640", owner: str = "root:ocserv") -> None:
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


def helper(action: str, timeout: int = 180) -> dict:
    proc = run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action], timeout=timeout)
    try:
        data = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON: {proc.stdout[:300]} {proc.stderr[:300]}") from exc
    if proc.returncode != 0 or data.get("ok") is False:
        raise RuntimeError(f"helper {action}: {data.get('error') or data}")
    return data


def oc_users() -> list[str]:
    return list(helper("ocserv-status", timeout=30).get("users") or [])


class Gui:
    def __init__(self) -> None:
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
        )

    def get(self, path: str) -> tuple[str, str]:
        with self.opener.open(BASE + path, timeout=120) as resp:
            return resp.geturl(), resp.read().decode("utf-8")

    def post(self, path: str, data: list[tuple[str, str]], timeout: int = 120) -> tuple[str, dict, str]:
        import urllib.parse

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


def cleanup() -> None:
    if not INITIAL:
        return
    try:
        run(["sudo", "-n", "rm", "-f", BACKUP_TMP])
        if INITIAL.get("ocpasswd_text") is not None:
            sudo_write(OCPASSWD, INITIAL["ocpasswd_text"], "640", "root:ocserv")
        helper("ocserv-apply", timeout=120)
        print("Restored initial Phase 31 OpenConnect state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN cleanup failed: {exc}")


def main() -> int:
    INITIAL["ocpasswd_text"] = sudo_read(OCPASSWD) if file_exists(OCPASSWD) else None
    INITIAL["extrausers"] = sudo_read(EXTRAUSERS)
    initial_users = oc_users()
    initial_text = INITIAL["ocpasswd_text"] or ""
    gui = Gui()
    gui.login()
    try:
        _, html = gui.get("/openconnect?tab=server")
        check(
            "OpenConnect user tab documents no default user",
            "kein Standard-Benutzer" in html
            and "Standardbenutzer nach dem Provisioning" not in html
            and "flash err" not in html,
        )
        check(
            "current ocpasswd state captured cleanly",
            file_exists(OCPASSWD)
            and file_mode(OCPASSWD) == "640 root:ocserv"
            and oc_users() == initial_users,
            f"mode={file_mode(OCPASSWD)} users={oc_users()}",
        )

        # ------------------------------------------------ empty existing file
        sudo_write(OCPASSWD, "", "640", "root:ocserv")
        helper("ocserv-apply", timeout=180)
        extra_after_empty = sudo_read(EXTRAUSERS)
        check(
            "apply with empty ocpasswd creates no default user",
            sudo_read(OCPASSWD) == ""
            and oc_users() == []
            and ":" not in sudo_read(OCPASSWD)
            and "vpnuser" not in extra_after_empty
            and "p31" not in extra_after_empty
            and run(["systemctl", "is-active", "ocserv"]).stdout.strip() == "active",
            f"passwd={sudo_read(OCPASSWD)!r} users={oc_users()} extra={extra_after_empty!r}",
        )

        # ------------------------------------------------ missing file gets empty
        run(["sudo", "-n", "rm", "-f", OCPASSWD], check_rc=True)
        helper("ocserv-apply", timeout=180)
        created_text = sudo_read(OCPASSWD)
        extra_after_missing = sudo_read(EXTRAUSERS)
        check(
            "missing ocpasswd is created empty (0640 root:ocserv), no user auto-created",
            file_exists(OCPASSWD)
            and file_mode(OCPASSWD) == "640 root:ocserv"
            and created_text == ""
            and oc_users() == []
            and "vpnuser" not in extra_after_missing
            and "p31" not in extra_after_missing,
            f"mode={file_mode(OCPASSWD)} text={created_text!r} users={oc_users()} extra={extra_after_missing!r}",
        )

        # -------------------------------------------------------- restore users
        sudo_write(OCPASSWD, initial_text, "640", "root:ocserv")
        helper("ocserv-apply", timeout=180)
        check(
            "existing local users restored unchanged",
            sudo_read(OCPASSWD) == initial_text
            and oc_users() == initial_users
            and sudo_read(EXTRAUSERS) == INITIAL["extrausers"]
            and file_mode(OCPASSWD) == "640 root:ocserv"
            and run(["systemctl", "is-active", "ocserv"]).stdout.strip() == "active",
            f"text={sudo_read(OCPASSWD)[:200]!r} users={oc_users()} initial={initial_users} extra={sudo_read(EXTRAUSERS)!r}",
        )
        _, html_after = gui.get("/openconnect?tab=server")
        check(
            "OpenConnect page works after restore",
            "Benutzer" in html_after and "flash err" not in html_after,
        )
    finally:
        cleanup()

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 31 live tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
