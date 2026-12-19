"""Live test for Suricata SID disable management (Phase 6 extension).

Runs on fw01 against https://192.168.56.10:8443. Disables a real active base
ruleset SID via the GUI, verifies disable.conf + regenerated base rules
(rule commented, active count -1), search/browse display, rejects invalid
requests, re-enables the SID and verifies full restoration.

    python3 tests/phase6_sid_live.py
"""

from __future__ import annotations

import base64
import http.cookiejar
import os
import json
import re
import ssl
import subprocess
import urllib.parse
import urllib.request

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")
STATE_DIR = "/etc/scutarius"
DISABLE_CONF = "/etc/suricata/disable.conf"
RULES = "/var/lib/suricata/rules/suricata.rules"
FAILURES: list[str] = []
INITIAL: dict[str, object] = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(cmd: list[str], check_rc: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check_rc and proc.returncode != 0:
        raise RuntimeError(f"{cmd}: rc={proc.returncode} out={proc.stdout} err={proc.stderr}")
    return proc


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path]).stdout


def sudo_write(path: str, text: str, mode: str | None = None, owner: str | None = None) -> None:
    data = base64.b64encode(text.encode("utf-8")).decode("ascii")
    cmd = f"printf '%s' '{data}' | base64 -d > {path}"
    if owner:
        cmd += f" && chown {owner} {path}"
    if mode:
        cmd += f" && chmod {mode} {path}"
    run(["sudo", "-n", "bash", "-c", cmd])


def state() -> dict:
    return json.loads(sudo_read(f"{STATE_DIR}/suricata.json"))


def helper(action: str) -> dict:
    return json.loads(run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action]).stdout)


def active_rule_count() -> int:
    proc = run(["sudo", "-n", "grep", "-cE", r"^(alert|drop|reject|pass) ", RULES], check_rc=False)
    return int(proc.stdout.strip() or 0)


def active_line_for(sid: int) -> str:
    proc = run(
        [
            "sudo", "-n", "grep", "-E",
            rf"^(alert|drop|reject|pass) .*sid:{sid};", RULES,
        ],
        check_rc=False,
    )
    return proc.stdout.strip()


def all_lines_for(sid: int) -> list[str]:
    proc = run(["sudo", "-n", "grep", "-F", f"sid:{sid};", RULES], check_rc=False)
    return [line for line in proc.stdout.splitlines() if line.strip()]


def pick_test_sid() -> tuple[int, str]:
    preferred = 2260000
    line = active_line_for(preferred)
    if not line:
        proc = run(
            [
                "sudo", "-n", "grep", "-m1", "-E",
                r"^(alert|drop|reject|pass) .*sid:[0-9]+;", RULES,
            ],
            check_rc=False,
        )
        line = proc.stdout.strip()
    match = re.search(r"sid:(\d+);", line)
    assert match, "keine aktive Basisregel gefunden"
    msg_match = re.search(r'msg:"((?:\\.|[^"\\])*)"', line)
    msg = msg_match.group(1)[:60] if msg_match else ""
    return int(match.group(1)), msg


class Gui:
    def __init__(self) -> None:
        self.jar = http.cookiejar.CookieJar()
        context = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(self.jar),
        )
        self.csrf = ""

    def get(self, path: str) -> tuple[str, str]:
        with self.opener.open(BASE + path, timeout=40) as resp:
            return resp.geturl(), resp.read().decode("utf-8")

    def post(self, path: str, data: list[tuple[str, str]]) -> tuple[str, dict, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(
            BASE + path,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(req, timeout=200) as resp:
            final = resp.geturl()
            html = resp.read().decode("utf-8")
        return final, urllib.parse.parse_qs(urllib.parse.urlsplit(final).query), html

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", USER), ("password", PASSWORD)])
        assert "/login" not in final, f"login failed: {final}"
        _, html = self.get("/ids")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def action(self, path: str, fields: dict[str, str], expect_ok: bool = True, label: str = "") -> tuple[str, dict, str]:
        data = [("csrf", self.csrf)] + [(k, v) for k, v in fields.items()]
        final, query, html = self.post(path, data)
        name = label or path
        if expect_ok:
            check(f"{name}: ok", bool(query.get("ok")) and not query.get("err"), final)
        else:
            check(f"{name}: abgelehnt", bool(query.get("err")) and not query.get("ok"), final)
        return final, query, html


def force_restore() -> None:
    if not INITIAL:
        return
    try:
        sudo_write(
            f"{STATE_DIR}/suricata.json",
            json.dumps(INITIAL["state"], indent=2, ensure_ascii=False) + "\n",
            mode="600",
            owner="scutarius:scutarius",
        )
        result = helper("suricata-apply")
        print(f"Restored initial Suricata state: {json.dumps(result)[:240]}")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN force_restore failed: {exc}")


def main() -> int:
    initial_state = state()
    initial_disable = sudo_read(DISABLE_CONF)
    INITIAL.update(state=initial_state, disable=initial_disable)
    test_sid, test_msg = pick_test_sid()
    initial_active_count = active_rule_count()
    initial_line = active_line_for(test_sid)
    check(
        "Ausgangszustand: SID aktiv, keine deaktivierten SIDs",
        bool(initial_line)
        and initial_state["version"] == 2
        and initial_state["disabled_sids"] == []
        and "(keine deaktivierten SIDs)" in initial_disable,
        f"sid={test_sid} msg={test_msg}",
    )

    gui = Gui()
    gui.login()
    print(f"Phase 6 SID-disable live test: SID {test_sid} ({test_msg})")
    try:
        _, html = gui.get("/ids")
        check(
            "IDS-Seite rendert SID-Deaktivierung + Suche",
            "SID-Deaktivierung (Basissatz)" in html
            and 'name="sid_q"' in html
            and 'action="/ids/sids/disable"' in html
            and "Keine SIDs deaktiviert" in html
            and "flash err" not in html,
        )
        _, html = gui.get(f"/ids?sid_q={test_sid}")
        check(
            "Basissatz-Suche nach SID findet aktive Regel",
            f"<code>{test_sid}</code>" in html
            and "Deaktivieren" in html
            and "Treffer" in html,
        )

        before = state()
        gui.action("/ids/sids/disable", {"sid": "abc", "note": ""}, expect_ok=False, label="SID nicht numerisch")
        gui.action("/ids/sids/disable", {"sid": "42424242", "note": ""}, expect_ok=False, label="SID nicht im Basissatz")
        gui.action(
            "/ids/sids/disable",
            {"sid": str(test_sid), "note": "bad\nnote"},
            expect_ok=False,
            label="Notiz mit Steuerzeichen",
        )
        check("Ungueltige Disable-Anfragen aendern State nicht", state() == before)
        check("disable.conf nach Fehlern unveraendert", sudo_read(DISABLE_CONF) == initial_disable)

        gui.action(
            "/ids/sids/disable",
            {"sid": str(test_sid), "note": "P6 SID Test"},
            label=f"SID {test_sid} deaktivieren",
        )
        st = state()
        entry = next((e for e in st["disabled_sids"] if e["sid"] == test_sid), None)
        check("SID im State disabled_sids mit Notiz", bool(entry) and entry["note"] == "P6 SID Test" and entry["created_at"] > 0)
        conf = sudo_read(DISABLE_CONF)
        check(
            "disable.conf enthaelt SID + Notiz",
            f"# {test_sid}: P6 SID Test" in conf
            and "\n" + str(test_sid) + "\n" in conf
            and "GENERATED by scutarius" in conf,
            conf,
        )
        check("SID ist im Basissatz nicht mehr aktiv", active_line_for(test_sid) == "")
        check(
            "SID-Zeile im Basissatz auskommentiert vorhanden",
            any(line.lstrip().startswith("#") for line in all_lines_for(test_sid)),
        )
        check(
            "aktive Basisregeln um 1 reduziert",
            active_rule_count() == initial_active_count - 1,
            f"before={initial_active_count} after={active_rule_count()}",
        )
        check("Suricata nach Deaktivierung aktiv", run(["systemctl", "is-active", "suricata"]).stdout.strip() == "active")

        _, html = gui.get("/ids")
        check(
            "IDS-Seite zeigt deaktivierte SID + Aktivieren",
            f"<code>{test_sid}</code>" in html
            and "P6 SID Test" in html
            and f'action="/ids/sids/enable"' in html
            and "deaktiviert" in html,
        )
        _, html = gui.get(f"/ids?sid_q={test_sid}")
        check(
            "Suche zeigt verwaltete Deaktivierung",
            f"<code>{test_sid}</code>" in html
            and "deaktiviert (scutarius)" in html
            and "Aktivieren" in html,
        )
        before = state()
        gui.action(
            "/ids/sids/disable",
            {"sid": str(test_sid), "note": "doppelt"},
            expect_ok=False,
            label="Bereits deaktivierte SID",
        )
        check("Doppelte Deaktivierung aendert State nicht", state() == before)

        gui.action(
            "/ids/sids/enable",
            {"sid": str(test_sid)},
            label=f"SID {test_sid} wieder aktivieren",
        )
        check("State nach Aktivierung wie initial", state() == initial_state)
        check("disable.conf nach Aktivierung wie initial", sudo_read(DISABLE_CONF) == initial_disable)
        check(
            "SID im Basissatz wieder aktiv",
            active_line_for(test_sid) == initial_line and active_rule_count() == initial_active_count,
        )
        check("Suricata nach Aktivierung aktiv", run(["systemctl", "is-active", "suricata"]).stdout.strip() == "active")
        _, html = gui.get("/ids")
        check("IDS-Seite zeigt keine deaktivierten SIDs", "Keine SIDs deaktiviert" in html and "flash err" not in html)
        check("Custom-Regeln/Modus unveraendert", state()["rules"] == initial_state["rules"] and state()["mode"] == initial_state["mode"])

        print()
        if FAILURES:
            force_restore()
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All SID-disable live tests passed.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        force_restore()
        FAILURES.append(f"FATAL {exc}")
        raise SystemExit(1)


if __name__ == "__main__":
    raise SystemExit(main())
