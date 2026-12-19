"""Live test for Phase 9: SNMP, remote syslog, webhook alerts (GUI + helper).

Runs on fw01 against https://192.168.56.10:8443. Uses local HTTP/TCP/UDP
receivers, real snmpd/snmpget, real rsyslog forwarding and webhook events
from script failures and Netwatch transitions; restores initial state.

    python3 tests/phase9_live.py
"""

from __future__ import annotations

import base64
import http.cookiejar
import http.server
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
MON_FILE = f"{STATE_DIR}/monitoring.json"
SCRIPTS_FILE = f"{STATE_DIR}/scripts.json"
NETWATCH_FILE = f"{STATE_DIR}/netwatch.json"
USERS_FILE = f"{STATE_DIR}/users.json"
SNMP_CONF = "/etc/snmp/snmpd.conf"
SYSLOG_CONF = "/etc/rsyslog.d/60-scutarius-remote.conf"
NFT_CONF = "/etc/nftables.conf"
TEMP_USER_PASS = "P9Temp!Pass99"
MARKER_RE = re.compile(r"P9-(?:UDP|TCP)-SYSLOG-TEST")
FAILURES: list[str] = []
INITIAL: dict[str, object] = {}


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


def helper(action: str, *args: str, input_text: str | None = None, timeout: int = 120) -> dict:
    proc = run(
        ["sudo", "-n", "/usr/local/sbin/scutarius-root", action, *args],
        input_text=input_text,
        timeout=timeout,
    )
    try:
        return json.loads(proc.stdout)
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON: {proc.stdout[:200]} {proc.stderr[:200]}") from exc


def json_state(path: str) -> dict:
    return json.loads(sudo_read(path))


def file_exists(path: str) -> bool:
    return run(["sudo", "-n", "test", "-e", path], check_rc=False).returncode == 0


def file_text(path: str) -> str | None:
    if not file_exists(path):
        return None
    return sudo_read(path)


def nft_ruleset() -> str:
    return run(["sudo", "-n", "nft", "list", "ruleset"]).stdout


def wait_until(predicate, timeout: float = 8.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if predicate():
            return True
        time.sleep(0.12)
    return False


class HookHandler(http.server.BaseHTTPRequestHandler):
    requests: list[dict] = []
    lock = threading.Lock()

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length > 0 else b""
        record = {
            "path": self.path,
            "headers": {key: value for key, value in self.headers.items()},
            "body": raw.decode("utf-8", "replace"),
        }
        with self.lock:
            self.requests.append(record)
        if self.path.split("?")[0] == "/fail":
            status, body = 500, b'{"ok":false}\n'
        else:
            status, body = 200, b'{"received":true}\n'
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        return


class HookServer:
    def __init__(self) -> None:
        self.httpd: http.server.ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self.port = 0

    def start(self) -> None:
        HookHandler.requests = []
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), HookHandler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None
        if self.thread is not None:
            self.thread.join(timeout=2)
            self.thread = None

    def clear(self) -> None:
        with HookHandler.lock:
            HookHandler.requests = []

    def requests(self) -> list[dict]:
        with HookHandler.lock:
            return list(HookHandler.requests)

    def wait_event(self, event: str, timeout: float = 8.0) -> dict | None:
        found: dict | None = None

        def search() -> bool:
            nonlocal found
            for item in self.requests():
                try:
                    data = json.loads(item["body"])
                except ValueError:
                    continue
                if data.get("event") == event:
                    found = {**item, "json": data}
                    return True
            return False

        wait_until(search, timeout)
        return found


class UdpReceiver:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.buffers: list[str] = []
        self.stop_flag = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self) -> None:
        while not self.stop_flag.is_set():
            try:
                data, _ = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self.buffers.append(data.decode("utf-8", "replace"))

    def text(self) -> str:
        return "\n".join(self.buffers)

    def wait_text(self, needle: str, timeout: float = 8.0) -> bool:
        return wait_until(lambda: needle in self.text(), timeout)

    def stop(self) -> None:
        self.stop_flag.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=1)


class TcpReceiver:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.buffers: list[str] = []
        self.stop_flag = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self) -> None:
        conns: list[socket.socket] = []
        conns_lock = threading.Lock()

        def reader(conn: socket.socket) -> None:
            conn.settimeout(0.3)
            while not self.stop_flag.is_set():
                try:
                    data = conn.recv(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not data:
                    break
                self.buffers.append(data.decode("utf-8", "replace"))
            try:
                conn.close()
            except OSError:
                pass
            with conns_lock:
                if conn in conns:
                    conns.remove(conn)

        while not self.stop_flag.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conns_lock:
                conns.append(conn)
            threading.Thread(target=reader, args=(conn,), daemon=True).start()
        with conns_lock:
            for conn in list(conns):
                try:
                    conn.close()
                except OSError:
                    pass

    def text(self) -> str:
        return "\n".join(self.buffers)

    def wait_text(self, needle: str, timeout: float = 8.0) -> bool:
        return wait_until(lambda: needle in self.text(), timeout)

    def stop(self) -> None:
        self.stop_flag.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=1)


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
        sock.listen(8)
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

    def stop(self) -> None:
        self.stop_flag.set()
        if self.thread is not None:
            self.thread.join(timeout=1)
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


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
        final, _, _ = self.post("/login", [("username", self.username), ("password", self.password)])
        assert "/login" not in final, f"login failed for {self.username}: {final}"
        _, html = self.get("/system?tab=monitoring")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str], timeout: int = 120) -> tuple[str, dict, str]:
        data = [("csrf", self.csrf)] + [(k, v) for k, v in fields.items()]
        return self.post(path, data, timeout=timeout)


def force_restore() -> None:
    if not INITIAL:
        return
    try:
        for name, path in (
            ("monitoring", MON_FILE),
            ("scripts", SCRIPTS_FILE),
            ("netwatch", NETWATCH_FILE),
        ):
            if name in INITIAL:
                sudo_write(path, json.dumps(INITIAL[name], indent=2, ensure_ascii=False) + "\n", mode="600", owner="scutarius:scutarius")
        helper("scripts-apply")
        helper("netwatch-apply")
        helper(
            "monitoring-apply",
            input_text=json.dumps({"previous": INITIAL.get("monitoring")}),
            timeout=60,
        )
        if "users" in INITIAL:
            sudo_write(USERS_FILE, str(INITIAL["users"]), mode="600", owner="scutarius:scutarius")
        if INITIAL.get("timer_active") == "active":
            run(["sudo", "-n", "systemctl", "start", "scutarius-netwatch.timer"], check_rc=False)
        else:
            run(["sudo", "-n", "systemctl", "stop", "scutarius-netwatch.timer"], check_rc=False)
        print("Restored initial Phase 9 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN force_restore failed: {exc}")


def main() -> int:
    INITIAL["monitoring"] = json_state(MON_FILE)
    INITIAL["scripts"] = json_state(SCRIPTS_FILE)
    INITIAL["netwatch"] = json_state(NETWATCH_FILE)
    INITIAL["users"] = sudo_read(USERS_FILE)
    INITIAL["snmp_conf"] = file_text(SNMP_CONF)
    INITIAL["syslog_conf"] = file_text(SYSLOG_CONF)
    INITIAL["timer_active"] = run(["systemctl", "is-active", "scutarius-netwatch.timer"], check_rc=False).stdout.strip()
    mon = INITIAL["monitoring"]
    check(
        "Ausgangszustand: monitoring v1, alle Funktionen deaktiviert",
        mon.get("version") == 1
        and mon["snmp"]["enabled"] is False
        and mon["syslog"]["enabled"] is False
        and mon["webhook"]["enabled"] is False,
        str(mon)[:300],
    )
    check("Ausgangszustand: SNMP-Konfiguration deaktiviert, Syslog-Drop-in fehlt", "SNMP deaktiviert" in str(INITIAL["snmp_conf"]) and INITIAL["syslog_conf"] is None)
    check("Ausgangszustand: snmpd nicht aktiv, rsyslog aktiv", run(["systemctl", "is-active", "snmpd"], check_rc=False).stdout.strip() != "active" and run(["systemctl", "is-active", "rsyslog"], check_rc=False).stdout.strip() == "active")
    check("Ausgangszustand: keine SNMP-nft-Regel", "dport 161 accept" not in nft_ruleset())

    hooks = HookServer()
    hooks.start()
    udp_rx = UdpReceiver()
    tcp_rx = TcpReceiver()
    probe = ProbeServer()
    gui = Gui()
    gui.login()
    created_users: list[str] = []
    created_scripts: list[str] = []
    created_monitors: list[str] = []
    hook_url = f"http://127.0.0.1:{hooks.port}/hook"

    try:
        # ------------------------------------------------------------- page
        _, html = gui.get("/system?tab=monitoring")
        check(
            "System-Tab Überwachung rendert alle Karten",
            "SNMP-Agent (read-only, v2c)" in html
            and "Remote-Syslog (rsyslog)" in html
            and "Webhook-Alarme" in html
            and 'action="/system/monitoring/snmp"' in html
            and 'action="/system/monitoring/syslog"' in html
            and 'action="/system/monitoring/webhook"' in html
            and 'action="/system/monitoring/webhook/test"' in html
            and "Phase 9" in html,
        )

        # ---------------------------------------------------------- webhook
        _, query, _ = gui.submit(
            "/system/monitoring/webhook",
            {
                "enabled": "on",
                "url": hook_url,
                "secret": "P9Secret",
                "event_netwatch": "on",
                "event_scripts": "on",
            },
        )
        check("Webhook aktivieren ok", bool(query.get("ok")) and not query.get("err"), str(query)[:200])
        wh = json_state(MON_FILE)["webhook"]
        check(
            "Webhook-State gesetzt",
            wh["enabled"] is True
            and wh["url"] == hook_url
            and wh["secret"] == "P9Secret"
            and wh["events"] == {"netwatch": True, "scripts": True},
            str(wh),
        )
        _, html = gui.get("/system?tab=monitoring")
        check("Webhook-Secret wird nicht im HTML angezeigt", "P9Secret" not in html and "gesetzt" in html)

        hooks.clear()
        _, query, _ = gui.submit("/system/monitoring/webhook/test", {})
        check("Webhook-Test ok", bool(query.get("ok")) and "HTTP 200" in query.get("ok", [""])[0], str(query)[:200])
        req = hooks.wait_event("test")
        check(
            "Webhook-Test Request mit Secret-Header + JSON",
            bool(req)
            and req["path"] == "/hook"
            and req["headers"].get("X-Scutarius-Secret") == "P9Secret"
            and req["json"].get("host") == "fw01"
            and req["json"].get("message") == "scutarius Webhook-Test"
            and isinstance(req["json"].get("time"), int),
            str(req)[:400],
        )
        check("Webhook-Test im Monitoring-Log", "webhook event=test ok=1" in sudo_read("/var/log/scutarius/monitoring.log"))

        # secret blank keeps value
        _, query, _ = gui.submit(
            "/system/monitoring/webhook",
            {"enabled": "on", "url": hook_url, "secret": "", "event_netwatch": "on"},
        )
        check("Webhook-Update mit leerem Secret ok", bool(query.get("ok")))
        wh = json_state(MON_FILE)["webhook"]
        check(
            "Leeres Secret lässt gespeichertes Secret unverändert + Events aktualisiert",
            wh["secret"] == "P9Secret" and wh["events"] == {"netwatch": True, "scripts": False},
            str(wh),
        )

        # failure path
        fail_url = f"http://127.0.0.1:{hooks.port}/fail"
        _, query, _ = gui.submit(
            "/system/monitoring/webhook",
            {"enabled": "on", "url": fail_url, "secret": "", "event_netwatch": "on", "event_scripts": "on"},
        )
        check("Webhook auf /fail umstellen ok", bool(query.get("ok")))
        _, query, _ = gui.submit("/system/monitoring/webhook/test", {})
        check("Webhook-Test bei HTTP 500 meldet Fehler", bool(query.get("err")) and "HTTP 500" in query.get("err", [""])[0], str(query)[:200])

        # clear secret
        _, query, _ = gui.submit(
            "/system/monitoring/webhook",
            {"enabled": "on", "url": hook_url, "secret": "", "clear_secret": "on", "event_netwatch": "on", "event_scripts": "on"},
        )
        check("Webhook Secret löschen ok", bool(query.get("ok")) and json_state(MON_FILE)["webhook"]["secret"] == "")
        hooks.clear()
        _, query, _ = gui.submit("/system/monitoring/webhook/test", {})
        req = hooks.wait_event("test")
        check("Webhook ohne Secret sendet keinen Secret-Header", bool(query.get("ok")) and bool(req) and "X-Scutarius-Secret" not in req["headers"], str(req)[:300])

        # restore secret + enabled for hook tests
        _, query, _ = gui.submit(
            "/system/monitoring/webhook",
            {"enabled": "on", "url": hook_url, "secret": "P9Secret", "event_netwatch": "on", "event_scripts": "on"},
        )
        check("Webhook mit Secret wiederhergestellt", bool(query.get("ok")) and json_state(MON_FILE)["webhook"]["secret"] == "P9Secret")

        before = json_state(MON_FILE)
        _, query, _ = gui.submit(
            "/system/monitoring/webhook",
            {"enabled": "on", "url": "file:///etc/passwd", "secret": "", "event_netwatch": "on", "event_scripts": "on"},
        )
        check("Webhook mit file://-URL abgelehnt", bool(query.get("err")) and json_state(MON_FILE) == before)
        _, query, _ = gui.submit(
            "/system/monitoring/webhook",
            {"enabled": "on", "url": hook_url, "secret": "", "event_netwatch": "", "event_scripts": ""},
        )
        check("Webhook aktiv ohne Events abgelehnt", bool(query.get("err")) and json_state(MON_FILE) == before)

        # ----------------------------------------------------------- syslog
        _, query, _ = gui.submit(
            "/system/monitoring/syslog",
            {"enabled": "on", "host": "127.0.0.1", "port": str(udp_rx.port), "proto": "udp"},
        )
        check("Remote-Syslog UDP aktivieren ok", bool(query.get("ok")) and not query.get("err"), str(query)[:200])
        sl = json_state(MON_FILE)["syslog"]
        conf = sudo_read(SYSLOG_CONF)
        perms = run(["sudo", "-n", "stat", "-c", "%a %U", SYSLOG_CONF]).stdout.strip()
        check(
            "Syslog-State + Drop-in (0644 root) für UDP",
            sl == {"enabled": True, "host": "127.0.0.1", "port": udp_rx.port, "proto": "udp"}
            and f'target="127.0.0.1" port="{udp_rx.port}" protocol="udp"' in conf
            and perms == "644 root",
            f"{sl} {perms}",
        )
        run(["logger", "-t", "scutarius-p9", "P9-UDP-SYSLOG-TEST"], check_rc=False)
        check("UDP-Syslog: Nachricht kommt beim Empfänger an", udp_rx.wait_text("P9-UDP-SYSLOG-TEST", 8.0), udp_rx.text()[:300])

        _, query, _ = gui.submit(
            "/system/monitoring/syslog",
            {"enabled": "on", "host": "127.0.0.1", "port": str(tcp_rx.port), "proto": "tcp"},
        )
        check("Remote-Syslog TCP umstellen ok", bool(query.get("ok")) and not query.get("err"))
        conf = sudo_read(SYSLOG_CONF)
        check(
            "Syslog-Drop-in auf TCP aktualisiert",
            f'target="127.0.0.1" port="{tcp_rx.port}" protocol="tcp"' in conf
            and json_state(MON_FILE)["syslog"]["proto"] == "tcp",
            conf,
        )
        run(["logger", "-t", "scutarius-p9", "P9-TCP-SYSLOG-TEST"], check_rc=False)
        check("TCP-Syslog: Nachricht kommt beim Empfänger an", tcp_rx.wait_text("P9-TCP-SYSLOG-TEST", 8.0), tcp_rx.text()[:300])

        before = json_state(MON_FILE)
        _, query, _ = gui.submit("/system/monitoring/syslog", {"enabled": "on", "host": "", "port": "514", "proto": "udp"})
        check("Syslog aktiv ohne Host abgelehnt", bool(query.get("err")) and json_state(MON_FILE) == before)
        _, query, _ = gui.submit("/system/monitoring/syslog", {"enabled": "on", "host": "bad host", "port": "514", "proto": "udp"})
        check("Syslog mit ungültigem Host abgelehnt", bool(query.get("err")) and json_state(MON_FILE) == before)
        _, query, _ = gui.submit("/system/monitoring/syslog", {"enabled": "on", "host": "127.0.0.1", "port": "70000", "proto": "udp"})
        check("Syslog mit ungültigem Port abgelehnt", bool(query.get("err")) and json_state(MON_FILE) == before)

        _, query, _ = gui.submit("/system/monitoring/syslog", {"enabled": "", "host": "", "port": "514", "proto": "udp"})
        check("Remote-Syslog deaktivieren ok", bool(query.get("ok")))
        check(
            "Syslog deaktiviert: State + Drop-in entfernt + rsyslog aktiv",
            json_state(MON_FILE)["syslog"] == {"enabled": False, "host": "", "port": 514, "proto": "udp"}
            and not file_exists(SYSLOG_CONF)
            and run(["systemctl", "is-active", "rsyslog"], check_rc=False).stdout.strip() == "active",
        )

        # -------------------------------------------------------------- SNMP
        _, query, _ = gui.submit(
            "/system/monitoring/snmp",
            {
                "enabled": "on",
                "community": "p9ro",
                "allowed": "192.168.56.0/24\nfd00:88::/64",
                "contact": "netops@example.org",
                "location": "Lab Rack 9",
            },
        )
        check("SNMP aktivieren ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        snmp = json_state(MON_FILE)["snmp"]
        snmp_conf = sudo_read(SNMP_CONF)
        perms = run(["sudo", "-n", "stat", "-c", "%a %U:%G", SNMP_CONF]).stdout.strip()
        check(
            "SNMP-State/Config/Rechte (0640 root:Debian-snmp)",
            snmp["enabled"] is True
            and snmp["community"] == "p9ro"
            and snmp["allowed_networks"] == ["192.168.56.0/24", "fd00:88::/64"]
            and "agentAddress udp:161,udp6:161" in snmp_conf
            and "rocommunity p9ro 192.168.56.0/24" in snmp_conf
            and "rocommunity6 p9ro fd00:88::/64" in snmp_conf
            and 'sysLocation "Lab Rack 9"' in snmp_conf
            and 'sysContact "netops@example.org"' in snmp_conf
            and perms == "640 root:Debian-snmp",
            f"{snmp} {perms}",
        )
        check("snmpd-Dienst aktiv", run(["systemctl", "is-active", "snmpd"], check_rc=False).stdout.strip() == "active")
        ruleset = nft_ruleset()
        nft_conf = sudo_read(NFT_CONF)
        check(
            "nftables enthält SNMP-Freigaben IPv4 + IPv6",
            'ip saddr 192.168.56.0/24 udp dport 161 accept comment "snmp"' in ruleset
            and 'ip6 saddr fd00:88::/64 udp dport 161 accept comment "snmp"' in ruleset
            and 'udp dport 161 accept comment "snmp"' in nft_conf,
        )
        get1 = run(["snmpget", "-v2c", "-c", "p9ro", "-On", "-t", "3", "-r", "1", "192.168.56.10", "1.3.6.1.2.1.1.1.0"], check_rc=False)
        check("snmpget sysDescr über 192.168.56.10 erfolgreich", get1.returncode == 0 and "STRING:" in get1.stdout and "Linux fw01" in get1.stdout, get1.stdout + get1.stderr)
        get_name = run(["snmpget", "-v2c", "-c", "p9ro", "-On", "-t", "3", "-r", "1", "192.168.56.10", "1.3.6.1.2.1.1.5.0"], check_rc=False)
        check("snmpget sysName = fw01", get_name.returncode == 0 and 'STRING: "fw01"' in get_name.stdout, get_name.stdout + get_name.stderr)
        get_loc = run(["snmpget", "-v2c", "-c", "p9ro", "-On", "-t", "3", "-r", "1", "192.168.56.10", "1.3.6.1.2.1.1.6.0"], check_rc=False)
        check("snmpget sysLocation = Lab Rack 9", get_loc.returncode == 0 and "Lab Rack 9" in get_loc.stdout, get_loc.stdout + get_loc.stderr)
        walk = run(["snmpwalk", "-v2c", "-c", "p9ro", "-On", "-t", "3", "-r", "1", "192.168.56.10", "1.3.6.1.2.1.2.2.1.2"], check_rc=False)
        check("snmpwalk ifDescr liefert Interfaces (lan0/wan0)", walk.returncode == 0 and "lan0" in walk.stdout and "wan0" in walk.stdout, walk.stdout[:400] + walk.stderr[:200])
        bad = run(["snmpget", "-v2c", "-c", "wrongcommunity", "-On", "-t", "1", "-r", "1", "192.168.56.10", "1.3.6.1.2.1.1.1.0"], check_rc=False, timeout=15)
        check("snmpget mit falscher Community schlägt fehl", bad.returncode != 0 and "STRING:" not in bad.stdout, bad.stdout[:200])

        before = json_state(MON_FILE)
        _, query, _ = gui.submit(
            "/system/monitoring/snmp",
            {"enabled": "on", "community": "p9ro", "allowed": "", "contact": "", "location": ""},
        )
        check("SNMP aktiv ohne erlaubte Netze abgelehnt", bool(query.get("err")) and json_state(MON_FILE) == before)
        _, query, _ = gui.submit(
            "/system/monitoring/snmp",
            {"enabled": "on", "community": "p9ro", "allowed": "0.0.0.0/0", "contact": "", "location": ""},
        )
        check("SNMP mit 0.0.0.0/0 abgelehnt", bool(query.get("err")) and "0.0.0.0/0" in query.get("err", [""])[0] and json_state(MON_FILE) == before)
        _, query, _ = gui.submit(
            "/system/monitoring/snmp",
            {"enabled": "on", "community": "bad;community", "allowed": "192.168.56.0/24", "contact": "", "location": ""},
        )
        check("SNMP mit ungültiger Community abgelehnt", bool(query.get("err")) and json_state(MON_FILE) == before)

        status = helper("monitoring-status")
        check(
            "Helper monitoring-status liefert Dienste + Summary",
            status.get("ok") is True
            and status.get("services", {}).get("snmpd") == "active"
            and status.get("services", {}).get("rsyslog") == "active"
            and status.get("summary", {}).get("snmp_enabled") is True
            and status.get("summary", {}).get("snmp_networks") == 2
            and status.get("summary", {}).get("webhook_enabled") is True,
            str(status)[:400],
        )

        # --------------------------------------------- webhook: script failure
        _, query, _ = gui.submit(
            "/scripts/script/add",
            {"name": "P9 Fail Script", "description": "webhook test", "timeout_s": "5", "body": "#!/bin/bash\nexit 7\n"},
        )
        check("Test-Skript anlegen ok", bool(query.get("ok")) and not query.get("err"))
        script = next((s for s in json_state(SCRIPTS_FILE)["scripts"] if s["name"] == "P9 Fail Script"), None)
        assert script is not None
        sid = script["id"]
        created_scripts.append(sid)
        hooks.clear()
        _, _, html = gui.submit("/scripts/run", {"id": sid})
        check("Test-Skript läuft mit Exit 7 (Fehlschlag)", "Fehlgeschlagen" in html and "Exit 7" in html)
        event = hooks.wait_event("scripts")
        check(
            "Webhook-Event scripts bei Skript-Fehler",
            bool(event)
            and event["headers"].get("X-Scutarius-Secret") == "P9Secret"
            and event["json"].get("script_id") == sid
            and event["json"].get("name") == "P9 Fail Script"
            and event["json"].get("source") == "manual"
            and event["json"].get("exit_code") == 7
            and event["json"].get("timed_out") is False,
            str(event)[:500],
        )
        _, query, _ = gui.submit("/scripts/script/delete", {"id": sid})
        check("Test-Skript löschen ok", bool(query.get("ok")))
        created_scripts.remove(sid)

        # ------------------------------------------ webhook: netwatch change
        run(["sudo", "-n", "systemctl", "stop", "scutarius-netwatch.timer"], check_rc=False)
        probe.start()
        _, query, _ = gui.submit(
            "/diagnose/netwatch/add",
            {
                "name": "P9 Hook Monitor",
                "description": "phase9 webhook",
                "host": "127.0.0.1",
                "probe": "tcp",
                "port": str(probe.port),
                "interval_s": "3600",
                "timeout_ms": "500",
                "up_script_id": "",
                "down_script_id": "",
                "enabled": "on",
            },
        )
        check("Netwatch-Monitor anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:200])
        run(["sudo", "-n", "systemctl", "stop", "scutarius-netwatch.timer"], check_rc=False)
        monitor = next((m for m in json_state(NETWATCH_FILE)["monitors"] if m["name"] == "P9 Hook Monitor"), None)
        assert monitor is not None
        mid = monitor["id"]
        created_monitors.append(mid)

        hooks.clear()
        _, query, _ = gui.submit("/diagnose/netwatch/check", {}, timeout=30)
        check("Netwatch Initialprüfung ok", bool(query.get("ok")))
        time.sleep(0.4)
        check("Initialer UP-Status sendet kein Webhook-Event", hooks.wait_event("netwatch", 0.5) is None)

        hooks.clear()
        probe.stop()
        _, query, _ = gui.submit("/diagnose/netwatch/check", {}, timeout=30)
        event = hooks.wait_event("netwatch")
        check(
            "Webhook-Event netwatch bei UP→DOWN",
            bool(event)
            and event["json"].get("monitor_id") == mid
            and event["json"].get("name") == "P9 Hook Monitor"
            and event["json"].get("host") == "127.0.0.1"
            and event["json"].get("status") == "down"
            and event["json"].get("direction") == "down"
            and event["json"].get("previous") == "up"
            and event["headers"].get("X-Scutarius-Secret") == "P9Secret",
            str(event)[:500],
        )

        hooks.clear()
        probe.start(probe.port)
        _, query, _ = gui.submit("/diagnose/netwatch/check", {}, timeout=30)
        event = hooks.wait_event("netwatch")
        check(
            "Webhook-Event netwatch bei DOWN→UP",
            bool(event)
            and event["json"].get("monitor_id") == mid
            and event["json"].get("status") == "up"
            and event["json"].get("direction") == "up"
            and event["json"].get("previous") == "down",
            str(event)[:500],
        )
        probe.stop()
        _, query, _ = gui.submit("/diagnose/netwatch/delete", {"id": mid})
        check("Netwatch-Monitor löschen ok", bool(query.get("ok")))
        created_monitors.remove(mid)
        run(["sudo", "-n", "systemctl", "start", "scutarius-netwatch.timer"], check_rc=False)
        log_text = sudo_read("/var/log/scutarius/monitoring.log")
        check(
            "Monitoring-Log enthält Webhook-Events (scripts/netwatch)",
            "webhook event=scripts ok=1" in log_text
            and "webhook event=netwatch ok=1" in log_text
            and "webhook event=test ok=1" in log_text,
            log_text[-500:],
        )

        # ------------------------------------------------------------ roles
        _, query, _ = gui.submit(
            "/system/users/add",
            {"username": "p9ops", "role": "operator", "password": TEMP_USER_PASS, "password_confirm": TEMP_USER_PASS},
        )
        check("Temporärer Operator p9ops angelegt", bool(query.get("ok")))
        created_users.append("p9ops")
        ops = Gui("p9ops", TEMP_USER_PASS)
        ops.login()
        final, ops_html = ops.get("/system?tab=monitoring")
        ops_q = urllib.parse.parse_qs(urllib.parse.urlsplit(final).query)
        check(
            "Operator: /system?tab=monitoring blockiert (Admin-only)",
            bool(ops_q.get("err")) and "Keine Berechtigung" in ops_q.get("err", [""])[0],
            final,
        )
        before = json_state(MON_FILE)
        final, query, _ = ops.submit(
            "/system/monitoring/snmp",
            {"enabled": "", "community": "public", "allowed": "192.168.56.0/24", "contact": "", "location": ""},
        )
        check("Operator: POST /system/monitoring/snmp blockiert", bool(query.get("err")) and "Keine Berechtigung" in query.get("err", [""])[0] and json_state(MON_FILE) == before)

        audit = sudo_read("/var/log/scutarius/audit.log")
        for needle in (
            "system.monitoring.snmp",
            "system.monitoring.syslog",
            "system.monitoring.webhook",
            "system.monitoring.webhook.test",
            "scripts.run",
            "diagnose.netwatch.check",
            "access.denied",
        ):
            check(f"Audit-Log enthält {needle}", needle in audit)

        # ---------------------------------------------------------- cleanup
        init_snmp = INITIAL["monitoring"]["snmp"]
        _, query, _ = gui.submit(
            "/system/monitoring/snmp",
            {
                "enabled": "",
                "community": init_snmp["community"],
                "allowed": "\n".join(init_snmp["allowed_networks"]),
                "contact": init_snmp["contact"],
                "location": init_snmp["location"],
            },
        )
        check("Cleanup: SNMP deaktivieren + Ausgangswerte", bool(query.get("ok")) and json_state(MON_FILE)["snmp"] == init_snmp)
        check("Cleanup: SNMP-Konfiguration wie initial", file_text(SNMP_CONF) == INITIAL["snmp_conf"])
        check("Cleanup: snmpd gestoppt", run(["systemctl", "is-active", "snmpd"], check_rc=False).stdout.strip() != "active")
        check(
            "Cleanup: SNMP-nft-Regeln entfernt",
            "dport 161 accept comment \"snmp\"" not in nft_ruleset()
            and "dport 161 accept comment \"snmp\"" not in sudo_read(NFT_CONF),
        )
        init_wh = INITIAL["monitoring"]["webhook"]
        _, query, _ = gui.submit(
            "/system/monitoring/webhook",
            {
                "enabled": "on" if init_wh["enabled"] else "",
                "url": init_wh["url"],
                "secret": "",
                "clear_secret": "on" if not init_wh["secret"] else "",
                "event_netwatch": "on" if init_wh["events"]["netwatch"] else "",
                "event_scripts": "on" if init_wh["events"]["scripts"] else "",
            },
        )
        check("Cleanup: Webhook auf Ausgangswerte", bool(query.get("ok")))
        check("Monitoring-State nach Cleanup wie initial", json_state(MON_FILE) == INITIAL["monitoring"], str(json_state(MON_FILE))[:400])
        check("Syslog-Drop-in nach Cleanup weiterhin entfernt", file_text(SYSLOG_CONF) == INITIAL["syslog_conf"])

        for uname in list(created_users):
            _, query, _ = gui.submit("/system/users/delete", {"username": uname})
            check(f"Temporärer Benutzer {uname} gelöscht", bool(query.get("ok")))
            created_users.remove(uname)
        users_after = json.loads(sudo_read(USERS_FILE))
        check("Keine Testbenutzer mehr in users.json", "p9ops" not in users_after)
        check("Test-Skript/Monitor aufgeräumt", not any(s["id"] == sid for s in json_state(SCRIPTS_FILE)["scripts"]) and not any(m["id"] == mid for m in json_state(NETWATCH_FILE)["monitors"]))
        if INITIAL["timer_active"] == "active":
            run(["sudo", "-n", "systemctl", "start", "scutarius-netwatch.timer"], check_rc=False)
        check("Netwatch-Timer am Ende aktiv", run(["systemctl", "is-active", "scutarius-netwatch.timer"], check_rc=False).stdout.strip() == "active")
        check("Dienste am Ende: rsyslog + scutarius aktiv", run(["systemctl", "is-active", "rsyslog"], check_rc=False).stdout.strip() == "active" and run(["systemctl", "is-active", "scutarius"], check_rc=False).stdout.strip() == "active")
        _, html = gui.get("/system?tab=monitoring")
        check("Überwachungsseite nach Cleanup fehlerfrei", "flash err" not in html and "SNMP-Agent (read-only, v2c)" in html)

        print()
        if FAILURES:
            force_restore()
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 9 live tests passed.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        force_restore()
        FAILURES.append(f"FATAL {exc}")
        return 1
    finally:
        hooks.stop()
        udp_rx.stop()
        tcp_rx.stop()
        probe.stop()


if __name__ == "__main__":
    raise SystemExit(main())
