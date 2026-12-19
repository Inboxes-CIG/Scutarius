"""Live test for Phase 7: diagnostics, Torch, scripts/cron, Netwatch, roles.

Runs on fw01 against https://192.168.56.10:8443 (admin; password via SCUTARIUS_ADMIN_PASSWORD).
Exercises the GUI + root helper, validates generated files and runtime
behaviour, tests role restrictions, and cleans up all created data.

    python3 tests/phase7_live.py
"""

from __future__ import annotations

import base64
import http.cookiejar
import os
import json
import re
import socket
import ssl
import subprocess
import threading
import time
import urllib.parse
import urllib.request

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")
STATE_DIR = "/etc/scutarius"
SCRIPTS_FILE = f"{STATE_DIR}/scripts.json"
NETWATCH_FILE = f"{STATE_DIR}/netwatch.json"
USERS_FILE = f"{STATE_DIR}/users.json"
CRON_FILE = "/etc/cron.d/scutarius-scripts"
MARKER = "/run/scutarius-p7-netwatch-marker"
FAILURES: list[str] = []
INITIAL: dict[str, object] = {}

TEMP_USER_PASS = "P7Temp!Pass99"


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(cmd: list[str], check_rc: bool = True, timeout: int = 120, input_text: str | None = None) -> subprocess.CompletedProcess:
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
    return run(["sudo", "-n", "cat", path]).stdout


def sudo_write(path: str, text: str, mode: str | None = None, owner: str | None = None) -> None:
    data = base64.b64encode(text.encode("utf-8")).decode("ascii")
    cmd = f"printf '%s' '{data}' | base64 -d > {path}"
    if owner:
        cmd += f" && chown {owner} {path}"
    if mode:
        cmd += f" && chmod {mode} {path}"
    run(["sudo", "-n", "bash", "-c", cmd])


def helper(action: str, *args: str, input_text: str | None = None) -> dict:
    proc = run(
        ["sudo", "-n", "/usr/local/sbin/scutarius-root", action, *args],
        input_text=input_text,
        timeout=120,
    )
    try:
        return json.loads(proc.stdout)
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON: {proc.stdout[:200]} {proc.stderr[:200]}") from exc


def scripts_state() -> dict:
    return json.loads(sudo_read(SCRIPTS_FILE))


def netwatch_state() -> dict:
    return json.loads(sudo_read(NETWATCH_FILE))


def systemctl_state(unit: str) -> str:
    return run(["systemctl", "is-active", unit], check_rc=False).stdout.strip()


def stop_timer() -> None:
    run(["sudo", "-n", "systemctl", "stop", "scutarius-netwatch.timer"], check_rc=False)


def start_timer() -> None:
    run(["sudo", "-n", "systemctl", "start", "scutarius-netwatch.timer"], check_rc=False)


class Gui:
    def __init__(self, username: str = USER, password: str = PASSWORD) -> None:
        self.username = username
        self.password = password
        self.jar = http.cookiejar.CookieJar()
        context = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(self.jar),
        )
        self.csrf = ""

    def get(self, path: str, timeout: int = 60) -> tuple[str, str]:
        with self.opener.open(BASE + path, timeout=timeout) as resp:
            return resp.geturl(), resp.read().decode("utf-8")

    def post(self, path: str, data: list[tuple[str, str]], timeout: int = 120) -> tuple[str, dict, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(
            BASE + path,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(req, timeout=timeout) as resp:
            final = resp.geturl()
            html = resp.read().decode("utf-8")
        return final, urllib.parse.parse_qs(urllib.parse.urlsplit(final).query), html

    def login(self) -> None:
        final, _, _ = self.post(
            "/login",
            [("username", self.username), ("password", self.password)],
        )
        assert "/login" not in final, f"login failed for {self.username}: {final}"
        _, html = self.get("/diagnose")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def action(self, path: str, fields: dict[str, str], expect_ok: bool = True, label: str = "", timeout: int = 120) -> tuple[str, dict, str]:
        data = [("csrf", self.csrf)] + [(k, v) for k, v in fields.items()]
        final, query, html = self.post(path, data, timeout=timeout)
        name = label or path
        if expect_ok:
            check(f"{name}: ok", bool(query.get("ok")) and not query.get("err"), f"{final} {str(query)[:200]}")
        else:
            check(f"{name}: abgelehnt", bool(query.get("err")) and not query.get("ok"), f"{final} {str(query)[:200]}")
        return final, query, html

    def submit(self, path: str, fields: dict[str, str], timeout: int = 120) -> tuple[str, dict, str]:
        data = [("csrf", self.csrf)] + [(k, v) for k, v in fields.items()]
        return self.post(path, data, timeout=timeout)


class ProbeServer:
    def __init__(self) -> None:
        self.port = 0
        self.sock: socket.socket | None = None
        self.thread: threading.Thread | None = None
        self.stop_flag = threading.Event()

    def start(self, port: int = 0) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", port))
        sock.listen(16)
        sock.settimeout(0.2)
        self.port = sock.getsockname()[1]
        self.sock = sock
        self.stop_flag.clear()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self) -> None:
        while not self.stop_flag.is_set():
            assert self.sock is not None
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.close()
            except OSError:
                pass

    def stop_server(self) -> None:
        self.stop_flag.set()
        if self.thread is not None:
            self.thread.join(timeout=1.0)
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


def force_restore() -> None:
    if not INITIAL:
        return
    try:
        if "scripts" in INITIAL:
            sudo_write(SCRIPTS_FILE, json.dumps(INITIAL["scripts"], indent=2) + "\n", mode="600", owner="scutarius:scutarius")
        if "netwatch" in INITIAL:
            sudo_write(NETWATCH_FILE, json.dumps(INITIAL["netwatch"], indent=2) + "\n", mode="600", owner="scutarius:scutarius")
        if "users" in INITIAL:
            sudo_write(USERS_FILE, str(INITIAL["users"]), mode="600", owner="scutarius:scutarius")
        helper("scripts-apply")
        helper("netwatch-apply")
        run(["sudo", "-n", "rm", "-f", MARKER], check_rc=False)
        if INITIAL.get("timer_active") == "active":
            start_timer()
        else:
            stop_timer()
        print("Restored initial Phase 7 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN force_restore failed: {exc}")


def main() -> int:
    INITIAL["scripts"] = scripts_state()
    INITIAL["netwatch"] = netwatch_state()
    INITIAL["users"] = sudo_read(USERS_FILE)
    INITIAL["cron"] = sudo_read(CRON_FILE)
    INITIAL["timer_active"] = systemctl_state("scutarius-netwatch.timer")
    check(
        "Ausgangszustand: States v1, Timer aktiv",
        INITIAL["scripts"].get("version") == 1
        and INITIAL["netwatch"].get("version") == 1
        and INITIAL["timer_active"] == "active",
        f"{INITIAL['timer_active']}",
    )
    stop_timer()
    run(["sudo", "-n", "rm", "-f", MARKER], check_rc=False)

    gui = Gui()
    gui.login()
    created_users: list[str] = []
    job_ids: list[str] = []
    script_ids: list[str] = []
    monitor_ids: list[str] = []
    probe = ProbeServer()

    try:
        # ------------------------------------------------------------- pages
        _, html = gui.get("/diagnose")
        check(
            "Diagnose-Seite rendert alle 4 Tabs",
            "Diagnose-Terminal (Allowlist)" in html
            and "IP-Scan (nmap)" in html
            and "Packet Capture (tcpdump)" in html
            and "Torch" in html
            and "Netwatch-Monitore" in html
            and 'data-torch-root' in html
            and 'action="/diagnose/terminal"' in html,
        )
        _, html_scripts = gui.get("/scripts")
        check(
            "Skripte-Seite rendert Skripte, Cron und Protokoll",
            "Skripte" in html_scripts
            and "Cron-Jobs" in html_scripts
            and "Skript-Ausf" in html_scripts
            and "flash err" not in html_scripts,
        )
        check(
            "Navigation enthaelt Diagnose + Skripte + Phase 7",
            'href="/diagnose"' in html and 'href="/scripts"' in html and "Phase 7" in html,
        )

        # ---------------------------------------------------------- terminal
        _, _, html = gui.submit("/diagnose/terminal", {"kind": "ping", "target": "127.0.0.1", "count": "2"})
        check(
            "Terminal Ping localhost liefert Ausgabe",
            "/usr/bin/ping -n -c 2 127.0.0.1" in html and "2 packets transmitted, 2 received" in html and "Exit 0" in html,
        )
        _, _, html = gui.submit("/diagnose/terminal", {"kind": "routes", "family": "v4"})
        check("Terminal Routen liefert Ausgabe", "/usr/bin/ip route show" in html and "Exit 0" in html, html[:300])
        _, _, html = gui.submit("/diagnose/terminal", {"kind": "interfaces"})
        check("Terminal Interfaces zeigt lan0/wan0", "/usr/bin/ip -br addr show" in html and "lan0" in html and "wan0" in html)
        _, _, html = gui.submit("/diagnose/terminal", {"kind": "journal", "unit": "scutarius", "lines": "10"})
        check("Terminal journalctl scutarius erlaubt", "/usr/bin/journalctl -u scutarius -n 10" in html and "Exit 0" in html)
        _, query, _ = gui.submit("/diagnose/terminal", {"kind": "shell", "target": "id"})
        check("Terminal unbekannter Befehl abgelehnt", bool(query.get("err")) and "nicht erlaubt" in query.get("err", [""])[0])
        _, query, _ = gui.submit("/diagnose/terminal", {"kind": "ping", "target": "127.0.0.1;id", "count": "1"})
        check("Terminal Injektion im Ziel abgelehnt", bool(query.get("err")) and "gueltiger Hostname" in query.get("err", [""])[0])
        _, query, _ = gui.submit("/diagnose/terminal", {"kind": "journal", "unit": "evil.service", "lines": "10"})
        check("Terminal journalctl unerlaubter Dienst abgelehnt", bool(query.get("err")) and "nicht erlaubt" in query.get("err", [""])[0])

        # -------------------------------------------------------------- scan
        _, _, html = gui.submit("/diagnose/scan", {"target": "192.168.56.10/32", "profile": "ports", "ports": "8443,22"})
        check(
            "IP-Scan Portscan findet 22 + 8443",
            "/usr/bin/nmap" in html
            and bool(re.search(r"8443/tcp\s+open", html))
            and bool(re.search(r"22/tcp\s+open", html))
            and "Exit 0" in html,
        )
        _, query, _ = gui.submit("/diagnose/scan", {"target": "192.168.0.0/16", "profile": "discovery"})
        check("IP-Scan zu grosses Netz abgelehnt", bool(query.get("err")) and "zu gross" in query.get("err", [""])[0])
        _, query, _ = gui.submit("/diagnose/scan", {"target": "192.168.56.10", "profile": "ports", "ports": "22;id"})
        check("IP-Scan Port-Injektion abgelehnt", bool(query.get("err")) and "Port" in query.get("err", [""])[0])

        # ----------------------------------------------------------- capture
        ping_timer = threading.Timer(0.8, lambda: run(["ping", "-n", "-c", "3", "127.0.0.1"], check_rc=False))
        ping_timer.start()
        try:
            _, _, html = gui.submit(
                "/diagnose/capture",
                {"iface": "lo", "proto": "icmp", "host": "127.0.0.1", "port": "", "count": "2", "timeout_s": "5"},
            )
        finally:
            ping_timer.cancel()
        check(
            "Packet Capture auf lo sieht ICMP-Pakete",
            "/usr/bin/tcpdump" in html
            and "ICMP echo request" in html
            and "127.0.0.1" in html
            and "0 packets captured" not in html,
            html[-600:],
        )
        _, query, _ = gui.submit("/diagnose/capture", {"iface": "eth9", "proto": "any", "count": "1", "timeout_s": "3"})
        check("Capture unerlaubtes Interface abgelehnt", bool(query.get("err")) and "nicht verfuegbar" in query.get("err", [""])[0])
        _, query, _ = gui.submit("/diagnose/capture", {"iface": "lo", "proto": "any", "host": "example.com", "count": "1", "timeout_s": "3"})
        check("Capture Hostname als Host abgelehnt", bool(query.get("err")) and "Adresse" in query.get("err", [""])[0])

        # ------------------------------------------------------------- Torch
        with gui.opener.open(BASE + "/api/torch", timeout=40) as resp:
            torch_raw = resp.read().decode("utf-8")
            torch_ctype = resp.headers.get("Content-Type", "")
        torch_data = json.loads(torch_raw)
        check(
            "Torch-API liefert Interfaces + Conntrack-Flows",
            torch_data.get("ok") is True
            and "lan0" in torch_data.get("interfaces", {})
            and "rx_bytes" in torch_data["interfaces"]["lan0"]
            and isinstance(torch_data.get("flows"), list)
            and len(torch_data["flows"]) >= 1
            and not torch_data.get("flows_error"),
            f"flows={len(torch_data.get('flows', []))} err={torch_data.get('flows_error')}",
        )

        # ----------------------------------------------------------- scripts
        body_ok = "#!/bin/bash\necho \"P7-OK line\"\necho \"P7-ERR line\" >&2\nexit 0\n"
        _, query, _ = gui.submit(
            "/scripts/script/add",
            {"name": "P7 Live Script", "description": "Phase7 Test", "timeout_s": "10", "body": body_ok},
        )
        check("Skript anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:200])
        st = scripts_state()
        script = next((s for s in st["scripts"] if s["name"] == "P7 Live Script"), None)
        check("Skript im State + ID", bool(script) and len(st["scripts"]) == 1, str(st)[:300])
        assert script is not None
        sid = script["id"]
        script_ids.append(sid)
        script_file = f"/usr/local/sbin/scutarius-script-{sid}"
        perms = run(["sudo", "-n", "stat", "-c", "%a %U", script_file]).stdout.strip()
        check("Generierte Skriptdatei 0700 root + Inhalt", perms == "700 root" and "P7-OK line" in sudo_read(script_file), perms)
        check("Skript bash -n gueltig", run(["sudo", "-n", "bash", "-n", script_file], check_rc=False).returncode == 0)
        cron_perms = run(["sudo", "-n", "stat", "-c", "%a %U", CRON_FILE]).stdout.strip()
        check("Cron-Datei 0644 root vorhanden", cron_perms == "644 root", cron_perms)

        before = scripts_state()
        _, query, _ = gui.submit(
            "/scripts/script/add",
            {"name": "P7 Broken", "description": "", "timeout_s": "10", "body": "if [ 1 ]; then echo broken"},
        )
        check("Skript mit Syntaxfehler abgelehnt", bool(query.get("err")) and "Syntaxfehler" in query.get("err", [""])[0], str(query)[:300])
        check("Syntaxfehler aendert State nicht", scripts_state() == before)
        _, query, _ = gui.submit(
            "/scripts/script/add",
            {"name": "P7 Live Script", "description": "", "timeout_s": "10", "body": "echo dup"},
        )
        check("Doppelter Skriptname abgelehnt", bool(query.get("err")) and not query.get("ok"))
        _, query, _ = gui.submit(
            "/scripts/script/add",
            {"name": "P7 Timeout Bad", "description": "", "timeout_s": "0", "body": "echo x"},
        )
        check("Skript Timeout 0 abgelehnt", bool(query.get("err")))

        _, _, html = gui.submit("/scripts/run", {"id": sid})
        check(
            "Skript manuell ausfuehren: Erfolg + Stdout/Stderr",
            "P7-OK line" in html and "P7-ERR line" in html and "Exit 0" in html and "Erfolg" in html,
        )
        runtime = helper("scripts-runtime")
        rt = runtime.get("runtime", {}).get(sid, {})
        check(
            "Skript-Runtime protokolliert Erfolg",
            rt.get("success") is True
            and rt.get("source") == "manual"
            and rt.get("exit_code") == 0
            and rt.get("duration_ms", 999999) < 10000,
            str(rt)[:300],
        )
        check(
            "Skript-Log enthaelt Ausfuehrung",
            f"source=manual script={sid}" in sudo_read("/var/log/scutarius/scripts.log"),
        )

        # Update version + syntax error rollback + timeout behaviour
        updated_body = "#!/bin/bash\necho \"P7-UPDATED\"\nexit 3\n"
        _, query, _ = gui.submit(
            "/scripts/script/update",
            {"id": sid, "name": "P7 Live Script", "description": "updated", "timeout_s": "10", "body": updated_body},
        )
        check("Skript aktualisieren ok", bool(query.get("ok")) and not query.get("err"))
        before = scripts_state()
        _, query, _ = gui.submit(
            "/scripts/script/update",
            {"id": sid, "name": "P7 Live Script", "description": "broken", "timeout_s": "10", "body": "for x in 1 2; do echo oops"},
        )
        check("Skript-Update mit Syntaxfehler abgelehnt", bool(query.get("err")) and "Syntaxfehler" in query.get("err", [""])[0])
        check("Fehlerhaftes Update laesst State + Datei unveraendert", scripts_state() == before and "P7-UPDATED" in sudo_read(script_file))
        _, _, html = gui.submit("/scripts/run", {"id": sid})
        check("Skript mit Exit 3 meldet Fehlschlag", "Fehlgeschlagen" in html and "Exit 3" in html and "P7-UPDATED" in html)

        _, query, _ = gui.submit(
            "/scripts/script/update",
            {"id": sid, "name": "P7 Live Script", "description": "timeout", "timeout_s": "1", "body": "#!/bin/bash\nsleep 5\necho never"},
        )
        check("Skript Timeout-Update gespeichert", bool(query.get("ok")))
        t0 = time.time()
        _, _, html = gui.submit("/scripts/run", {"id": sid}, timeout=30)
        elapsed = time.time() - t0
        check(
            "Skript-Timeout greift (1s, Exit 124)",
            "Timeout" in html and "Exit 124" in html and "Fehlgeschlagen" in html and elapsed < 5.0,
            f"elapsed={elapsed:.1f}",
        )
        runtime = helper("scripts-runtime")
        rt = runtime.get("runtime", {}).get(sid, {})
        check("Timeout im Runtime-State vermerkt", rt.get("timed_out") is True and rt.get("success") is False and rt.get("exit_code") == 124, str(rt)[:200])

        # marker script for Netwatch triggers
        marker_body = f"#!/bin/bash\necho \"$(date +%s)\" >> {MARKER}\nexit 0\n"
        _, query, _ = gui.submit(
            "/scripts/script/update",
            {"id": sid, "name": "P7 Live Script", "description": "netwatch trigger", "timeout_s": "10", "body": marker_body},
        )
        check("Skript fuer Netwatch-Trigger gespeichert", bool(query.get("ok")))

        # ---------------------------------------------------------- cron jobs
        _, query, _ = gui.submit(
            "/scripts/job/add",
            {"name": "P7 Live Job", "description": "cron test", "script_id": sid, "schedule": "*/5 * * * *", "enabled": "on"},
        )
        check("Cron-Job anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:200])
        js = scripts_state()
        job = next((j for j in js["jobs"] if j["name"] == "P7 Live Job"), None)
        check("Cron-Job im State", bool(job) and job["script_id"] == sid and job["schedule"] == "*/5 * * * *" and job["enabled"] is True)
        assert job is not None
        jid = job["id"]
        job_ids.append(jid)
        cron_text = sudo_read(CRON_FILE)
        check(
            "Cron-Datei enthaelt aktiven Job",
            f"*/5 * * * * root /usr/local/sbin/scutarius-root script-run {sid} cron >/dev/null 2>&1" in cron_text
            and "P7 Live Job" in cron_text,
            cron_text,
        )
        _, query, _ = gui.submit(
            "/scripts/job/update",
            {"id": jid, "name": "P7 Live Job", "description": "cron test", "script_id": sid, "schedule": "@daily", "enabled": "on"},
        )
        check("Cron-Makro @daily gespeichert", bool(query.get("ok")))
        js = scripts_state()
        job = next(j for j in js["jobs"] if j["id"] == jid)
        check("Cron-Makro in 5 Felder uebersetzt", job["schedule"] == "0 0 * * *" and "0 0 * * * root" in sudo_read(CRON_FILE))
        before = scripts_state()
        _, query, _ = gui.submit(
            "/scripts/job/update",
            {"id": jid, "name": "P7 Live Job", "description": "", "script_id": sid, "schedule": "* * * *", "enabled": "on"},
        )
        check("Cron-Job ungueltiger Zeitplan abgelehnt", bool(query.get("err")) and scripts_state() == before)
        _, query, _ = gui.submit(
            "/scripts/job/add",
            {"name": "P7 Bad Script Job", "description": "", "script_id": "does-not-exist", "schedule": "0 * * * *", "enabled": "on"},
        )
        check("Cron-Job mit unbekanntem Skript abgelehnt", bool(query.get("err")))
        _, query, _ = gui.submit(
            "/scripts/job/add",
            {"name": "P7 Inject Job", "description": "", "script_id": sid, "schedule": "*/5 * * * *; id", "enabled": "on"},
        )
        check("Cron-Job mit Zeitplan-Injektion abgelehnt", bool(query.get("err")))

        _, query, _ = gui.submit("/scripts/job/toggle", {"id": jid})
        check("Cron-Job deaktivieren ok", bool(query.get("ok")))
        js = scripts_state()
        check("Deaktivierter Job nicht in Cron-Datei", next(j for j in js["jobs"] if j["id"] == jid)["enabled"] is False and "script-run" not in sudo_read(CRON_FILE))
        _, query, _ = gui.submit("/scripts/job/toggle", {"id": jid})
        check("Cron-Job wieder aktivieren ok", bool(query.get("ok")))
        check("Reaktivierter Job wieder in Cron-Datei", f"script-run {sid} cron" in sudo_read(CRON_FILE))

        _, query, _ = gui.submit("/scripts/script/delete", {"id": sid})
        check("Skript-Loeschung bei Cron-Job blockiert", bool(query.get("err")) and "Cron-Job" in query.get("err", [""])[0])
        check("Skript nach blockierter Loeschung vorhanden", any(s["id"] == sid for s in scripts_state()["scripts"]))

        cron_run = helper("script-run", sid, "cron")
        check(
            "Cron-Ausfuehrung ueber Root-Helfer erfolgreich",
            cron_run.get("ok") is True and cron_run.get("success") is True and cron_run.get("source") == "cron" and cron_run.get("exit_code") == 0,
            str(cron_run)[:200],
        )
        check("Cron-Marker durch Helfer-Ausfuehrung geschrieben", len(sudo_read(MARKER).strip().splitlines()) == 1)
        run(["sudo", "-n", "rm", "-f", MARKER], check_rc=False)

        _, query, _ = gui.submit("/scripts/job/delete", {"id": jid})
        check("Cron-Job loeschen ok", bool(query.get("ok")))
        job_ids.remove(jid)
        check("Cron-Datei nach Job-Loeschung ohne Job", "script-run" not in sudo_read(CRON_FILE))

        # --------------------------------------------------------- Netwatch
        probe.start()
        _, query, _ = gui.submit(
            "/diagnose/netwatch/add",
            {
                "name": "P7 Live TCP",
                "description": "phase7 netwatch",
                "host": "127.0.0.1",
                "probe": "tcp",
                "port": str(probe.port),
                "interval_s": "3600",
                "timeout_ms": "500",
                "up_script_id": sid,
                "down_script_id": sid,
                "enabled": "on",
            },
        )
        check("Netwatch-Monitor anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        stop_timer()
        ns = netwatch_state()
        mon = next((m for m in ns["monitors"] if m["name"] == "P7 Live TCP"), None)
        check(
            "Netwatch-Monitor im State",
            bool(mon)
            and mon["host"] == "127.0.0.1"
            and mon["probe"] == "tcp"
            and mon["port"] == probe.port
            and mon["interval_s"] == 3600
            and mon["up_script_id"] == sid
            and mon["down_script_id"] == sid,
            str(ns)[:400],
        )
        assert mon is not None
        mid = mon["id"]
        monitor_ids.append(mid)

        before = netwatch_state()
        _, query, _ = gui.submit(
            "/diagnose/netwatch/add",
            {
                "name": "P7 Bad Host",
                "description": "",
                "host": "127.0.0.1;id",
                "probe": "icmp",
                "port": "",
                "interval_s": "30",
                "timeout_ms": "1000",
                "up_script_id": "",
                "down_script_id": "",
                "enabled": "on",
            },
        )
        check("Netwatch ungueltiger Host abgelehnt", bool(query.get("err")) and netwatch_state() == before)
        _, query, _ = gui.submit(
            "/diagnose/netwatch/add",
            {
                "name": "P7 Bad Ref",
                "description": "",
                "host": "127.0.0.1",
                "probe": "icmp",
                "port": "",
                "interval_s": "30",
                "timeout_ms": "1000",
                "up_script_id": "nope",
                "down_script_id": "",
                "enabled": "on",
            },
        )
        check("Netwatch unbekanntes Trigger-Skript abgelehnt", bool(query.get("err")) and netwatch_state() == before)
        _, query, _ = gui.submit(
            "/diagnose/netwatch/add",
            {
                "name": "P7 Missing Port",
                "description": "",
                "host": "127.0.0.1",
                "probe": "tcp",
                "port": "",
                "interval_s": "30",
                "timeout_ms": "1000",
                "up_script_id": "",
                "down_script_id": "",
                "enabled": "on",
            },
        )
        check("Netwatch TCP ohne Port abgelehnt", bool(query.get("err")) and netwatch_state() == before)

        _, query, _ = gui.submit(
            "/diagnose/netwatch/update",
            {
                "id": mid,
                "name": "P7 Live TCP",
                "description": "updated description",
                "host": "127.0.0.1",
                "probe": "tcp",
                "port": str(probe.port),
                "interval_s": "3600",
                "timeout_ms": "800",
                "up_script_id": sid,
                "down_script_id": sid,
                "enabled": "on",
            },
        )
        check("Netwatch-Monitor aktualisieren ok", bool(query.get("ok")))
        stop_timer()
        mon = next(m for m in netwatch_state()["monitors"] if m["id"] == mid)
        check("Netwatch-Update im State", mon["description"] == "updated description" and mon["timeout_ms"] == 800)

        _, query, _ = gui.submit("/diagnose/netwatch/toggle", {"id": mid})
        check("Netwatch deaktivieren ok", bool(query.get("ok")))
        stop_timer()
        check("Netwatch enabled=false", next(m for m in netwatch_state()["monitors"] if m["id"] == mid)["enabled"] is False)
        _, query, _ = gui.submit("/diagnose/netwatch/toggle", {"id": mid})
        check("Netwatch wieder aktivieren ok", bool(query.get("ok")))
        stop_timer()
        check("Netwatch enabled=true", next(m for m in netwatch_state()["monitors"] if m["id"] == mid)["enabled"] is True)

        _, query, _ = gui.submit("/scripts/script/delete", {"id": sid})
        check("Skript-Loeschung bei Netwatch-Referenz blockiert", bool(query.get("err")) and "Netwatch" in query.get("err", [""])[0])

        # initial check -> up, no trigger
        _, query, _ = gui.submit("/diagnose/netwatch/check", {}, timeout=60)
        check("Netwatch Sofortpruefung ok", bool(query.get("ok")) and not query.get("err"), str(query)[:200])
        rt = helper("netwatch-status")["runtime"]["monitors"].get(mid, {})
        check(
            "Netwatch Initialstatus UP ohne Trigger",
            rt.get("status") == "up"
            and rt.get("latency_ms") is not None
            and "last_trigger" not in rt
            and not rt.get("last_error"),
            str(rt)[:300],
        )
        check("Initialer UP-Status loest kein Skript aus", run(["sudo", "-n", "test", "-e", MARKER], check_rc=False).returncode != 0)
        _, html = gui.get("/diagnose?tab=netwatch")
        check("Netwatch-Seite zeigt Monitor + UP", "P7 Live TCP" in html and "UP" in html and "updated description" in html)

        # down transition triggers down script
        probe.stop_server()
        _, query, _ = gui.submit("/diagnose/netwatch/check", {}, timeout=60)
        check("Netwatch Pruefung (down) ok", bool(query.get("ok")))
        rt = helper("netwatch-status")["runtime"]["monitors"].get(mid, {})
        tr = rt.get("last_trigger") or {}
        check(
            "Netwatch DOWN-Transition + Down-Skript-Trigger",
            rt.get("status") == "down"
            and bool(rt.get("last_error"))
            and tr.get("direction") == "down"
            and tr.get("from") == "up"
            and tr.get("to") == "down"
            and tr.get("script_id") == sid
            and tr.get("success") is True
            and tr.get("exit_code") == 0,
            str(rt)[:400],
        )
        lines = [ln for ln in sudo_read(MARKER).splitlines() if ln.strip()]
        check("Down-Trigger hat Skript ausgefuehrt (Marker 1 Zeile)", len(lines) == 1, str(lines))
        check(
            "Netwatch-Log enthaelt up->down",
            f"monitor={mid}" in sudo_read("/var/log/scutarius/netwatch.log")
            and "up->down" in sudo_read("/var/log/scutarius/netwatch.log")
            and f"script={sid}" in sudo_read("/var/log/scutarius/netwatch.log"),
        )
        _, html = gui.get("/diagnose?tab=netwatch")
        check("Netwatch-Seite zeigt DOWN + Trigger", "DOWN" in html and "DOWN (" in html and "Skript" in html)

        # up transition triggers up script
        probe.start(probe.port)
        _, query, _ = gui.submit("/diagnose/netwatch/check", {}, timeout=60)
        check("Netwatch Pruefung (wieder up) ok", bool(query.get("ok")))
        rt = helper("netwatch-status")["runtime"]["monitors"].get(mid, {})
        tr = rt.get("last_trigger") or {}
        check(
            "Netwatch UP-Transition + Up-Skript-Trigger",
            rt.get("status") == "up"
            and rt.get("latency_ms") is not None
            and not rt.get("last_error")
            and tr.get("direction") == "up"
            and tr.get("from") == "down"
            and tr.get("to") == "up"
            and tr.get("script_id") == sid
            and tr.get("success") is True,
            str(rt)[:400],
        )
        lines = [ln for ln in sudo_read(MARKER).splitlines() if ln.strip()]
        check("Up-Trigger hat Skript ausgefuehrt (Marker 2 Zeilen)", len(lines) == 2, str(lines))
        check("Netwatch-Log enthaelt down->up", "down->up" in sudo_read("/var/log/scutarius/netwatch.log"))

        # same state -> no re-trigger
        trigger_time = tr.get("time")
        _, query, _ = gui.submit("/diagnose/netwatch/check", {}, timeout=60)
        rt = helper("netwatch-status")["runtime"]["monitors"].get(mid, {})
        tr2 = rt.get("last_trigger") or {}
        lines = [ln for ln in sudo_read(MARKER).splitlines() if ln.strip()]
        check(
            "Erneute UP-Pruefung loest keinen Trigger aus",
            rt.get("status") == "up" and tr2.get("time") == trigger_time and len(lines) == 2,
            f"t1={trigger_time} t2={tr2.get('time')} lines={len(lines)}",
        )

        # ------------------------------------------------------------- roles
        for uname, role in (("p7ops", "operator"), ("p7ro", "readonly")):
            _, query, _ = gui.submit(
                "/system/users/add",
                {"username": uname, "role": role, "password": TEMP_USER_PASS, "password_confirm": TEMP_USER_PASS},
            )
            check(f"Temporaerer Benutzer {uname} ({role}) angelegt", bool(query.get("ok")), str(query)[:200])
            created_users.append(uname)

        ops = Gui("p7ops", TEMP_USER_PASS)
        ops.login()
        _, ops_diag = ops.get("/diagnose")
        check(
            "Operator: Diagnose sichtbar, Skripte-Link + Netwatch-Formulare verborgen",
            "Diagnose-Terminal (Allowlist)" in ops_diag
            and 'href="/scripts"' not in ops_diag
            and 'action="/diagnose/netwatch/add"' not in ops_diag
            and "nur Ansicht" in ops_diag,
        )
        final, ops_scripts = ops.get("/scripts")
        ops_scripts_q = urllib.parse.parse_qs(urllib.parse.urlsplit(final).query)
        check(
            "Operator: GET /scripts blockiert (Admin-only)",
            bool(ops_scripts_q.get("err")) and "Keine Berechtigung" in ops_scripts_q.get("err", [""])[0],
            final,
        )
        final, query, ops_html = ops.post("/scripts/script/add", [("csrf", ops.csrf), ("name", "Hack"), ("description", ""), ("timeout_s", "5"), ("body", "echo hack")])
        check(
            "Operator: POST /scripts blockiert (Admin-only)",
            bool(query.get("err")) and "Keine Berechtigung" in query.get("err", [""])[0],
            str(query)[:200],
        )
        check("Operator: kein Skript angelegt", all(s["name"] != "Hack" for s in scripts_state()["scripts"]))
        final, query, _ = ops.post("/diagnose/netwatch/check", [("csrf", ops.csrf)])
        check("Operator: Netwatch-Aktion blockiert (Admin-only)", bool(query.get("err")) and "Keine Berechtigung" in query.get("err", [""])[0], str(query)[:200])
        _, _, ops_html = ops.submit("/diagnose/terminal", {"kind": "ping", "target": "127.0.0.1", "count": "1"})
        check("Operator: Diagnose-Terminal erlaubt", "/usr/bin/ping -n -c 1 127.0.0.1" in ops_html and "1 packets transmitted, 1 received" in ops_html)

        with ops.opener.open(BASE + "/api/torch", timeout=40) as resp:
            ops_torch = json.loads(resp.read().decode("utf-8"))
        check("Operator: Torch-API lesbar", ops_torch.get("ok") is True and "lan0" in ops_torch.get("interfaces", {}))

        ro = Gui("p7ro", TEMP_USER_PASS)
        ro.login()
        _, ro_diag = ro.get("/diagnose")
        check("Readonly: Diagnose-Seite sichtbar ohne Admin-Formulare", "Diagnose-Terminal (Allowlist)" in ro_diag and 'action="/diagnose/netwatch/add"' not in ro_diag)
        final, query, _ = ro.post("/scripts", [("csrf", ro.csrf)])
        check("Readonly: /scripts gesperrt", bool(query.get("err")) and "Keine Berechtigung" in query.get("err", [""])[0], str(query)[:200])
        final, query, _ = ro.post("/diagnose/terminal", [("csrf", ro.csrf), ("kind", "ping"), ("target", "127.0.0.1"), ("count", "1")])
        check("Readonly: POST /diagnose/terminal blockiert", bool(query.get("err")) and "Read-only" in query.get("err", [""])[0], str(query)[:200])
        final, query, _ = ro.post("/diagnose/netwatch/check", [("csrf", ro.csrf)])
        check(
            "Readonly: POST /diagnose/netwatch/check blockiert",
            bool(query.get("err"))
            and any(word in query.get("err", [""])[0] for word in ("Read-only", "Keine Berechtigung")),
            str(query)[:200],
        )
        with ro.opener.open(BASE + "/api/torch", timeout=40) as resp:
            ro_torch = json.loads(resp.read().decode("utf-8"))
        check("Readonly: Torch-API lesbar", ro_torch.get("ok") is True)

        # audit log entries
        audit = sudo_read("/var/log/scutarius/audit.log")
        for needle in (
            "diagnose.terminal",
            "diagnose.scan",
            "diagnose.capture",
            "diagnose.netwatch.add",
            "diagnose.netwatch.check",
            "scripts.script.add",
            "scripts.run",
            "scripts.job.add",
            "scripts.job.delete",
            "access.denied",
        ):
            check(f"Audit-Log enthaelt {needle}", needle in audit)

        # ---------------------------------------------------------- cleanup
        _, query, _ = gui.submit("/diagnose/netwatch/delete", {"id": mid})
        check("Netwatch-Monitor loeschen ok", bool(query.get("ok")) and not query.get("err"))
        monitor_ids.remove(mid)
        check("Netwatch-State nach Loeschen ohne Testmonitor", all(m["id"] != mid for m in netwatch_state()["monitors"]))
        check("Netwatch-Runtime nach Loeschen bereinigt", mid not in helper("netwatch-status")["runtime"]["monitors"].keys())

        _, query, _ = gui.submit("/scripts/script/delete", {"id": sid})
        check("Skript nach Entfernen aller Referenzen loeschbar", bool(query.get("ok")) and not query.get("err"))
        script_ids.remove(sid)
        check("Generierte Skriptdatei entfernt", run(["sudo", "-n", "test", "-e", script_file], check_rc=False).returncode != 0)
        check("States nach Cleanup wie initial", scripts_state() == INITIAL["scripts"] and netwatch_state() == INITIAL["netwatch"])
        check("Cron-Datei nach Cleanup wie initial", sudo_read(CRON_FILE) == INITIAL["cron"])

        for uname in list(created_users):
            _, query, _ = gui.submit("/system/users/delete", {"username": uname})
            check(f"Temporaerer Benutzer {uname} geloescht", bool(query.get("ok")))
            created_users.remove(uname)
        users_after = json.loads(sudo_read(USERS_FILE))
        check("Keine Testbenutzer mehr in users.json", "p7ops" not in users_after and "p7ro" not in users_after)

        probe.stop_server()
        start_timer()
        time.sleep(0.3)
        check("Netwatch-Timer am Ende aktiv", systemctl_state("scutarius-netwatch.timer") == "active")
        _, html = gui.get("/diagnose?tab=netwatch")
        check("Diagnose-Seite nach Cleanup fehlerfrei", "flash err" not in html and "Noch keine Netwatch-Monitore" in html)
        _, html = gui.get("/scripts")
        check("Skripte-Seite nach Cleanup fehlerfrei", "flash err" not in html and "Noch keine Skripte angelegt" in html)

        run(["sudo", "-n", "rm", "-f", MARKER], check_rc=False)

        print()
        if FAILURES:
            force_restore()
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 7 live tests passed.")
        return 0
    except Exception as exc:  # noqa: BLE001
        probe.stop_server()
        print(f"FATAL: {type(exc).__name__}: {exc}")
        force_restore()
        FAILURES.append(f"FATAL {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
