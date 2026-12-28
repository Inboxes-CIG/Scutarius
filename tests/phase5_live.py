"""Live Phase 5 test for OpenConnect RADIUS + TOTP through the WebGUI/PAM helper.

Runs on fw01 against https://192.168.56.10:8443. Starts a local fake RADIUS
server (independent RFC 2865 request decoder/response signer), exercises GUI
CRUD for RADIUS/TOTP/group profiles, calls the real PAM helper
(/usr/local/sbin/scutarius-vpn-auth) for login decisions and cleans up all test
data via the GUI (force-restoring initial state on failure).

    python3 tests/phase5_live.py
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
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
AUTH_JSON = "/etc/ocserv/auth.json"
OCPASSWD = "/etc/ocserv/ocpasswd"
FAILURES: list[str] = []
INITIAL: dict[str, object] = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(cmd: list[str], check_rc: bool = True, timeout: int = 90, input_text: str | None = None) -> str:
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, input=input_text
    )
    if check_rc and proc.returncode != 0:
        raise RuntimeError(f"{cmd}: rc={proc.returncode} out={proc.stdout} err={proc.stderr}")
    return (proc.stdout or "") + (proc.stderr or "")


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path])


def sudo_write(path: str, text: str, mode: str | None = None, owner: str | None = None) -> None:
    data = base64.b64encode(text.encode("utf-8")).decode("ascii")
    cmd = f"printf '%s' '{data}' | base64 -d > {path}"
    if owner:
        cmd += f" && chown {owner} {path}"
    if mode:
        cmd += f" && chmod {mode} {path}"
    run(["sudo", "-n", "bash", "-c", cmd])


def state(name: str) -> dict:
    return json.loads(sudo_read(f"{STATE_DIR}/{name}.json"))


def auth_json() -> dict:
    return json.loads(sudo_read(AUTH_JSON))


def helper(action: str) -> dict:
    return json.loads(run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action]))


def totp_code(secret: str, timestamp: float | None = None) -> str:
    text = secret.upper()
    padded = text + "=" * ((8 - len(text) % 8) % 8)
    raw = base64.b32decode(padded)
    stamp = time.time() if timestamp is None else timestamp
    counter = int(stamp // 30)
    digest = hmac.new(raw, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 1_000_000).zfill(6)


def valid_codes(secret: str) -> set[str]:
    now = time.time()
    return {totp_code(secret, now + delta) for delta in (-30, 0, 30)}


def pam_login(username: str, password: str) -> int:
    proc = subprocess.run(
        ["sudo", "-n", "env", f"PAM_USER={username}", "/usr/local/sbin/scutarius-vpn-auth"],
        input=password + "\n",
        capture_output=True,
        text=True,
        timeout=40,
    )
    return proc.returncode


def getent_gid(name: str, is_user: bool) -> str:
    if is_user:
        proc = subprocess.run(["getent", "passwd", name], capture_output=True, text=True)
        if proc.returncode != 0 or not proc.stdout.strip():
            return ""
        parts = proc.stdout.strip().split(":")
        return parts[3] if len(parts) >= 4 else ""
    proc = subprocess.run(["getent", "group", name], capture_output=True, text=True)
    if proc.returncode != 0 or not proc.stdout.strip():
        return ""
    parts = proc.stdout.strip().split(":")
    return parts[2] if len(parts) >= 3 else ""


# --------------------------------------------------------------------------
# Fake RADIUS server (independent implementation for wire verification)
# --------------------------------------------------------------------------
class FakeRadiusServer:
    SECRET = b"p5radiussecret"

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.2)
        self.requests: list[dict] = []
        self.accepted: list[str] = []
        self.rejected: list[str] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._lock = threading.Lock()
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)

    def _decode_password(self, encoded: bytes, request_auth: bytes) -> str:
        out = b""
        prev = request_auth
        for idx in range(0, len(encoded), 16):
            block = encoded[idx : idx + 16]
            digest = hashlib.md5(self.SECRET + prev).digest()
            out += bytes(a ^ b for a, b in zip(block, digest))
            prev = block
        return out.rstrip(b"\x00").decode("utf-8", "replace")

    def _serve(self) -> None:
        users = {
            "radiususer": ("Radius!Pass2026", "filter"),
            "radiusclass": ("Class!Pass2026", "class"),
            "radiusmapped": ("Mapped!Pass2026", None),
            "radiusnomap": ("NoMap!Pass2026", None),
            "raddefault": ("Default!Pass2026", None),
        }
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                if len(data) < 20:
                    continue
                code, ident, length = struct.unpack(">BBH", data[:4])
                if code != 1 or length != len(data):
                    continue
                request_auth = data[4:20]
                pos = 20
                attrs: dict[int, list[bytes]] = {}
                while pos + 2 <= len(data):
                    typ = data[pos]
                    alen = data[pos + 1]
                    if alen < 2 or pos + alen > len(data):
                        break
                    attrs.setdefault(typ, []).append(data[pos + 2 : pos + alen])
                    pos += alen
                username = (attrs.get(1) or [b""])[0].decode("utf-8", "replace")
                password = self._decode_password((attrs.get(2) or [b""])[0], request_auth)
                with self._lock:
                    self.requests.append(
                        {"username": username, "password": password, "attrs": sorted(attrs)}
                    )
                expected = users.get(username)
                accept = bool(expected and password == expected[0])
                if username == "scutarius-radius-test":
                    accept = False
                resp_attrs = b""
                if accept:
                    kind = expected[1]
                    if kind == "filter":
                        resp_attrs += bytes([11, len(b"vpn-p5radius") + 2]) + b"vpn-p5radius"
                    elif kind == "class":
                        resp_attrs += bytes([25, len(b"vpn-p5radius") + 2]) + b"vpn-p5radius"
                    with self._lock:
                        self.accepted.append(username)
                else:
                    with self._lock:
                        self.rejected.append(username)
                rcode = 2 if accept else 3
                rlen = 20 + len(resp_attrs)
                header = struct.pack(">BBH", rcode, ident, rlen)
                auth = hashlib.md5(
                    header + request_auth + resp_attrs + self.SECRET
                ).digest()
                self.sock.sendto(header + auth + resp_attrs, addr)
            except Exception:  # noqa: BLE001
                continue

    def last_request(self, username: str) -> dict | None:
        with self._lock:
            for item in reversed(self.requests):
                if item["username"] == username:
                    return item
        return None

    def count(self, username: str) -> int:
        with self._lock:
            return sum(1 for item in self.requests if item["username"] == username)


# --------------------------------------------------------------------------
# GUI client
# --------------------------------------------------------------------------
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
        with self.opener.open(BASE + path, timeout=30) as resp:
            return resp.geturl(), resp.read().decode("utf-8")

    def post(self, path: str, data: list[tuple[str, str]]) -> tuple[str, dict, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(
            BASE + path,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(req, timeout=180) as resp:
            final = resp.geturl()
            html = resp.read().decode("utf-8")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(final).query)
        return final, query, html

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", USER), ("password", PASSWORD)])
        assert "/login" not in final, f"login failed: {final}"
        _, html = self.get("/openconnect")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def action(
        self,
        path: str,
        fields: dict[str, str | list[str]],
        expect_ok: bool = True,
        label: str = "",
    ) -> tuple[str, dict, str]:
        data: list[tuple[str, str]] = [("csrf", self.csrf)]
        for key, value in fields.items():
            if value is None:
                continue
            if isinstance(value, list):
                for item in value:
                    data.append((key, item))
            else:
                data.append((key, value))
        final, query, html = self.post(path, data)
        name = label or path
        if expect_ok:
            check(f"{name}: ok", bool(query.get("ok")) and not query.get("err"), final)
        else:
            check(
                f"{name}: abgelehnt mit Fehlermeldung",
                bool(query.get("err")) and not query.get("ok"),
                final,
            )
        return final, query, html


def group_form_fields(group: dict, **overrides) -> dict:
    fields: dict[str, str | list[str]] = {
        "id": group["id"],
        "label": group["label"],
        "description": group.get("description", ""),
        "network": group["network"],
        "routes": ", ".join(group.get("routes") or []),
        "no_routes": ", ".join(group.get("no_routes") or []),
        "dns": ", ".join(group.get("dns") or []),
        "filter_default": group.get("filter_default", "allow"),
        "ldap_groups": "\n".join(group.get("ldap_groups") or []),
        "radius_groups": "\n".join(group.get("radius_groups") or []),
    }
    if group.get("full_tunnel", True):
        fields["full_tunnel"] = "on"
    if group.get("totp_required"):
        fields["totp_required"] = "on"
    fields.update(overrides)
    return fields


def force_restore() -> None:
    if not INITIAL:
        return
    try:
        for name in (
            "openconnect.json",
            "openconnect-groups.json",
            "openconnect-ldap.json",
            "openconnect-radius.json",
            "openconnect-totp.json",
        ):
            sudo_write(
                f"{STATE_DIR}/{name}",
                json.dumps(INITIAL[name], indent=2, ensure_ascii=False) + "\n",
                mode="600",
                owner="scutarius:scutarius",
            )
        sudo_write(OCPASSWD, str(INITIAL["ocpasswd"]), mode="640", owner="root:ocserv")
        helper("ocserv-apply")
        print("Restored initial OpenConnect state.")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN force_restore failed: {exc}")


def main() -> int:
    initial_openconnect = state("openconnect")
    initial_groups = state("openconnect-groups")
    initial_ldap = state("openconnect-ldap")
    initial_radius = state("openconnect-radius")
    initial_totp = state("openconnect-totp")
    initial_passwd = sudo_read(OCPASSWD)
    initial_frr = sudo_read("/etc/frr/frr.conf")
    INITIAL.update(
        {
            "openconnect.json": initial_openconnect,
            "openconnect-groups.json": initial_groups,
            "openconnect-ldap.json": initial_ldap,
            "openconnect-radius.json": initial_radius,
            "openconnect-totp.json": initial_totp,
            "ocpasswd": initial_passwd,
        }
    )
    default_initial = next(g for g in initial_groups["groups"] if g["id"] == "default")

    gui = Gui()
    gui.login()
    server = FakeRadiusServer()
    print(f"Phase 5 live test: OpenConnect RADIUS + TOTP (fake RADIUS 127.0.0.1:{server.port})")

    try:
        # ------------------------------------------------------------ page smoke
        _, html = gui.get("/openconnect?tab=auth")
        check(
            "OpenConnect Auth-Tab rendert RADIUS + TOTP",
            "RADIUS-Client" in html
            and "TOTP als zweiter Faktor" in html
            and "RADIUS-Benutzerzuordnungen" in html
            and "flash err" not in html,
        )
        _, html = gui.get("/openconnect?tab=groups&edit_group=default")
        check(
            "Gruppen-Formular bietet TOTP/RADIUS-Profilfelder",
            'name="totp_required"' in html and 'name="radius_groups"' in html,
        )

        # ----------------------------------------------------------- test group
        gui.action(
            "/openconnect/groups/add",
            {
                "id": "p5radius",
                "label": "P5 RADIUS",
                "description": "Phase5 Testgruppe",
                "network": "",
                "full_tunnel": "on",
                "routes": "",
                "no_routes": "",
                "dns": "",
                "filter_default": "allow",
                "ldap_groups": "",
                "radius_groups": "vpn-p5radius",
            },
            label="Testgruppe p5radius anlegen (Auto-Pool)",
        )
        groups_now = state("openconnect-groups")
        p5group = next((g for g in groups_now["groups"] if g["id"] == "p5radius"), None)
        check("Testgruppe mit RADIUS-Wert gespeichert", bool(p5group) and p5group["radius_groups"] == ["vpn-p5radius"])
        check(
            "config-per-group/vpn-p5radius erzeugt",
            "vpn-p5radius" in run(["sudo", "-n", "ls", "/etc/ocserv/config-per-group"]),
        )
        check(
            "auth.json Gruppe enthaelt radius_groups/totp_required",
            auth_json()["groups"]["vpn-p5radius"]["radius_groups"] == ["vpn-p5radius"]
            and auth_json()["groups"]["vpn-p5radius"]["totp_required"] is False,
        )

        # ------------------------------------------------------- local user + TOTP
        local_pw = "P5Local!Pass2026"
        gui.action(
            "/openconnect/users",
            {
                "username": "p5vpn",
                "group": "default",
                "password": local_pw,
                "password_confirm": local_pw,
            },
            label="Lokalen Testbenutzer p5vpn anlegen",
        )
        check("p5vpn in ocpasswd/extrausers", "p5vpn:vpn-default:" in sudo_read(OCPASSWD) and bool(getent_gid("p5vpn", True)))
        check("PAM lokaler Login ohne TOTP erlaubt", pam_login("p5vpn", local_pw) == 0)
        check("PAM lokaler Login falsches Passwort abgelehnt", pam_login("p5vpn", "wrong-password") != 0)

        gui.action(
            "/openconnect/totp/add",
            {"username": "p5vpn", "secret": "", "desc": "P5 Local"},
            label="TOTP fuer p5vpn anlegen (auto Secret)",
        )
        totp_now = state("openconnect-totp")
        entry = next((e for e in totp_now["entries"] if e["username"] == "p5vpn"), None)
        check(
            "TOTP-Eintrag mit 32-Zeichen-Secret",
            bool(entry) and len(entry["secret"]) == 32 and bool(re.fullmatch(r"[A-Z2-7]{32}", entry["secret"])),
        )
        secret_vpn = entry["secret"]
        check("TOTP-Secret in auth.json (casefold)", auth_json()["totp"]["secrets"].get("p5vpn") == secret_vpn)
        _, html = gui.get("/openconnect?tab=auth")
        check(
            "TOTP-Seite zeigt Secret, otpauth-URI und QR",
            secret_vpn in html
            and "otpauth://totp/" in html
            and "data:image/png;base64," in html,
        )
        before_totp = state("openconnect-totp")
        gui.action(
            "/openconnect/totp/add",
            {"username": "bad user!", "secret": "", "desc": ""},
            expect_ok=False,
            label="TOTP ungueltiger Benutzername",
        )
        gui.action(
            "/openconnect/totp/add",
            {"username": "p5bad", "secret": "NOT-BASE32-0189", "desc": ""},
            expect_ok=False,
            label="TOTP ungueltiges Secret",
        )
        gui.action(
            "/openconnect/totp/add",
            {"username": "P5VPN", "secret": "", "desc": ""},
            expect_ok=False,
            label="TOTP doppelter Benutzer (casefold)",
        )
        check("Ungueltige TOTP-Aktionen aendern State nicht", state("openconnect-totp") == before_totp)
        # Manual secret entry + delete
        rfc_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        gui.action(
            "/openconnect/totp/add",
            {"username": "p5manual", "secret": rfc_secret.lower(), "desc": "manual"},
            label="TOTP manuelles Secret anlegen",
        )
        manual_entry = next(
            (e for e in state("openconnect-totp")["entries"] if e["username"] == "p5manual"), None
        )
        check("Manuelles TOTP-Secret normalisiert", bool(manual_entry) and manual_entry["secret"] == rfc_secret)
        gui.action(
            "/openconnect/totp/delete",
            {"username": "p5manual"},
            label="TOTP manuellen Eintrag entfernen",
        )
        check("TOTP-State nach manuellem Test wie zuvor", state("openconnect-totp") == before_totp)
        # Regenerate
        gui.action("/openconnect/totp/regenerate", {"username": "p5vpn"}, label="TOTP-Secret p5vpn neu erzeugen")
        secret_vpn2 = next(
            e["secret"] for e in state("openconnect-totp")["entries"] if e["username"] == "p5vpn"
        )
        check("TOTP-Secret nach Neu-Erzeugen geaendert", secret_vpn2 != secret_vpn)
        secret_vpn = secret_vpn2

        # Enable TOTP for default group
        gui.action(
            "/openconnect/groups/update",
            group_form_fields(default_initial, totp_required="on"),
            label="TOTP-Pflicht fuer Gruppe default aktivieren",
        )
        check(
            "auth.json default totp_required=true",
            auth_json()["groups"]["vpn-default"]["totp_required"] is True,
        )
        check("PAM: default-TOTP-Pflicht lehnt Passwort ohne Code ab", pam_login("p5vpn", local_pw) != 0)
        bad_code = next(c for c in ("000000", "111111", "222222") if c not in valid_codes(secret_vpn))
        check(
            "PAM: default-TOTP-Pflicht lehnt falschen Code ab",
            pam_login("p5vpn", local_pw + bad_code) != 0,
        )
        check(
            "PAM: default-TOTP-Pflicht akzeptiert Passwort+Code",
            pam_login("p5vpn", local_pw + totp_code(secret_vpn)) == 0,
        )
        check(
            "extrausers p5vpn primäre Gruppe vpn-default",
            getent_gid("p5vpn", True) == getent_gid("vpn-default", False)
            and bool(getent_gid("vpn-default", False)),
        )
        # restore default group and remove p5vpn TOTP
        gui.action(
            "/openconnect/groups/update",
            group_form_fields(default_initial),
            label="TOTP-Pflicht default wieder deaktivieren",
        )
        check(
            "PAM: Gruppenpflicht aus, vorhandenes Secret erzwingt weiterhin 2FA",
            pam_login("p5vpn", local_pw) != 0
            and pam_login("p5vpn", local_pw + totp_code(secret_vpn)) == 0,
        )
        gui.action("/openconnect/totp/delete", {"username": "p5vpn"}, label="TOTP p5vpn entfernen")
        check("TOTP-State leer nach Entfernen", state("openconnect-totp") == initial_totp)
        check("PAM: lokaler Login nach Entfernen des Secrets wieder erlaubt", pam_login("p5vpn", local_pw) == 0)

        # --------------------------------------------------------------- RADIUS
        secret = FakeRadiusServer.SECRET.decode()
        gui.action(
            "/openconnect/radius",
            {
                "enabled": "on",
                "server": "127.0.0.1",
                "port": str(server.port),
                "secret": secret,
                "timeout": "2",
                "retries": "1",
                "nas_id": "fw01-p5",
                "default_group": "",
            },
            label="RADIUS aktivieren",
        )
        rad_now = state("openconnect-radius")
        check(
            "RADIUS-State gespeichert",
            rad_now["enabled"] is True
            and rad_now["server"] == "127.0.0.1"
            and rad_now["port"] == server.port
            and rad_now["secret"] == secret
            and rad_now["nas_id"] == "fw01-p5",
        )
        aj = auth_json()
        check(
            "auth.json RADIUS aktiv mit Secret und NAS-ID",
            aj["radius"]["enabled"] is True
            and aj["radius"]["secret"] == secret
            and aj["radius"]["nas_id"] == "fw01-p5"
            and aj["radius"]["port"] == server.port,
        )
        _, html = gui.get("/openconnect?tab=auth")
        check("RADIUS-Secret erscheint nicht im HTML", secret not in html)
        gui.action("/openconnect/radius/test", {}, label="RADIUS-Test (Fake-Server erreichbar)")
        check(
            "RADIUS-Test sendet Testbenutzer",
            server.count("scutarius-radius-test") >= 1
            and server.last_request("scutarius-radius-test")["password"] != "",
        )
        # wrong secret must fail
        gui.action(
            "/openconnect/radius",
            {
                "enabled": "on",
                "server": "127.0.0.1",
                "port": str(server.port),
                "secret": "wrong-secret",
                "timeout": "1",
                "retries": "1",
                "nas_id": "fw01-p5",
                "default_group": "",
            },
            label="RADIUS mit falschem Secret speichern",
        )
        gui.action(
            "/openconnect/radius/test",
            {},
            expect_ok=False,
            label="RADIUS-Test mit falschem Secret",
        )
        # restore correct secret via blank secret field (preserve would keep wrong; send correct)
        gui.action(
            "/openconnect/radius",
            {
                "enabled": "on",
                "server": "127.0.0.1",
                "port": str(server.port),
                "secret": secret,
                "timeout": "2",
                "retries": "1",
                "nas_id": "fw01-p5",
                "default_group": "",
            },
            label="RADIUS korrektes Secret wiederherstellen",
        )
        # blank secret preserves stored secret
        gui.action(
            "/openconnect/radius",
            {
                "enabled": "on",
                "server": "127.0.0.1",
                "port": str(server.port),
                "secret": "",
                "timeout": "2",
                "retries": "1",
                "nas_id": "fw01-p5",
                "default_group": "",
            },
            label="RADIUS leeres Secret behaelt gespeichertes",
        )
        check("RADIUS Secret bleibt bei leerem Feld", state("openconnect-radius")["secret"] == secret)

        # File readonly check in auth.json
        check(
            "auth.json Rechte 0600 root",
            run(["sudo", "-n", "stat", "-c", "%a %U", AUTH_JSON]).strip() == "600 root",
        )
        # RADIUS auth via Filter-Id
        check(
            "RADIUS-Login radiususer akzeptiert (Filter-Id vpn-p5radius)",
            pam_login("radiususer", "Radius!Pass2026") == 0,
        )
        reql = server.last_request("radiususer")
        check(
            "RADIUS-Server erhielt korrektes User-Password/NAS-Id",
            bool(reql)
            and reql["password"] == "Radius!Pass2026"
            and 32 in reql["attrs"],  # NAS-Identifier
        )
        check(
            "extrausers radiususer primaere Gruppe vpn-p5radius",
            getent_gid("radiususer", True) == getent_gid("vpn-p5radius", False)
            and bool(getent_gid("vpn-p5radius", False)),
        )
        check("RADIUS-Login radiususer falsches Passwort abgelehnt", pam_login("radiususer", "Wrong!Pass2026") != 0)
        check(
            "RADIUS-Login radiusnomap abgelehnt (Accept ohne Gruppe)",
            pam_login("radiusnomap", "NoMap!Pass2026") != 0
            and "radiusnomap" in server.accepted,
        )
        check(
            "RADIUS-Login radiusclass akzeptiert (Class vpn-p5radius)",
            pam_login("radiusclass", "Class!Pass2026") == 0,
        )
        # explicit mapping
        gui.action(
            "/openconnect/radius/users/add",
            {"username": "radiusmapped", "group": "p5radius"},
            label="RADIUS-Benutzer radiusmapped zuordnen",
        )
        check(
            "RADIUS user_groups in State/auth.json",
            state("openconnect-radius")["user_groups"] == {"radiusmapped": "p5radius"}
            and auth_json()["radius"]["user_groups"].get("radiusmapped") == "vpn-p5radius",
        )
        check(
            "RADIUS-Login radiusmapped akzeptiert (explizite Zuordnung)",
            pam_login("radiusmapped", "Mapped!Pass2026") == 0
            and server.last_request("radiusmapped")["password"] == "Mapped!Pass2026",
        )
        gui.action(
            "/openconnect/groups/delete",
            {"id": "p5radius"},
            expect_ok=False,
            label="Gruppe p5radius in RADIUS-Benutzung loeschen",
        )
        # default group fallback
        gui.action(
            "/openconnect/radius",
            {
                "enabled": "on",
                "server": "127.0.0.1",
                "port": str(server.port),
                "secret": "",
                "timeout": "2",
                "retries": "1",
                "nas_id": "fw01-p5",
                "default_group": "p5radius",
            },
            label="RADIUS-Standardgruppe p5radius setzen",
        )
        check(
            "RADIUS default_group gesetzt, Secret erhalten",
            state("openconnect-radius")["default_group"] == "p5radius"
            and state("openconnect-radius")["secret"] == secret
            and auth_json()["radius"]["default_group"] == "vpn-p5radius",
        )
        check(
            "RADIUS-Login raddefault akzeptiert (Standardgruppe)",
            pam_login("raddefault", "Default!Pass2026") == 0,
        )
        gui.action(
            "/openconnect/radius",
            {
                "enabled": "on",
                "server": "127.0.0.1",
                "port": str(server.port),
                "secret": "",
                "timeout": "2",
                "retries": "1",
                "nas_id": "fw01-p5",
                "default_group": "",
            },
            label="RADIUS-Standardgruppe zuruecksetzen",
        )

        # RADIUS + TOTP combined
        p5group_now = next(g for g in state("openconnect-groups")["groups"] if g["id"] == "p5radius")
        gui.action(
            "/openconnect/groups/update",
            group_form_fields(p5group_now, totp_required="on"),
            label="TOTP-Pflicht fuer Gruppe p5radius aktivieren",
        )
        gui.action(
            "/openconnect/totp/add",
            {"username": "radiususer", "secret": "", "desc": "RADIUS+2FA"},
            label="TOTP fuer radiususer anlegen",
        )
        secret_rad = next(
            e["secret"] for e in state("openconnect-totp")["entries"] if e["username"] == "radiususer"
        )
        check(
            "PAM: RADIUS+TOTP lehnt Passwort ohne Code ab",
            pam_login("radiususer", "Radius!Pass2026") != 0,
        )
        check(
            "PAM: RADIUS+TOTP akzeptiert Passwort+Code",
            pam_login("radiususer", "Radius!Pass2026" + totp_code(secret_rad)) == 0,
        )
        check(
            "RADIUS erhielt Basis-Passwort ohne TOTP-Code",
            server.last_request("radiususer")["password"] == "Radius!Pass2026",
        )
        bad_rad_code = next(c for c in ("000000", "111111", "222222") if c not in valid_codes(secret_rad))
        check(
            "PAM: RADIUS+TOTP lehnt falschen Code ab",
            pam_login("radiususer", "Radius!Pass2026" + bad_rad_code) != 0,
        )
        p5group_now = next(g for g in state("openconnect-groups")["groups"] if g["id"] == "p5radius")
        gui.action(
            "/openconnect/groups/update",
            group_form_fields(p5group_now),
            label="TOTP-Pflicht Gruppe p5radius deaktivieren",
        )
        gui.action("/openconnect/totp/delete", {"username": "radiususer"}, label="TOTP radiususer entfernen")

        # remove explicit mapping before restoring RADIUS defaults
        gui.action(
            "/openconnect/radius/users/delete",
            {"username": "radiusmapped"},
            label="RADIUS-Zuordnung radiusmapped entfernen",
        )
        # disable RADIUS via restore defaults -> radiususer must fail without LDAP
        gui.action(
            "/openconnect/radius",
            {
                "server": "",
                "port": str(initial_radius["port"]),
                "secret": "",
                "clear_secret": "on",
                "timeout": str(initial_radius["timeout"]),
                "retries": str(initial_radius["retries"]),
                "nas_id": initial_radius["nas_id"],
                "default_group": initial_radius["default_group"],
            },
            label="RADIUS deaktivieren und Grundeinstellungen wiederherstellen",
        )
        check(
            "RADIUS-State nach Deaktivierung wie initial",
            state("openconnect-radius") == initial_radius,
        )
        check(
            "PAM: radiususer ohne RADIUS/LDAP abgelehnt",
            pam_login("radiususer", "Radius!Pass2026") != 0,
        )

        # --------------------------------------------------------------- cleanup
        for username in list(state("openconnect-radius")["user_groups"].keys()):
            gui.action(
                "/openconnect/radius/users/delete",
                {"username": username},
                label=f"RADIUS-Zuordnung {username} entfernen",
            )
        gui.action("/openconnect/groups/delete", {"id": "p5radius"}, label="Testgruppe p5radius entfernen")
        gui.action(
            "/openconnect/groups/update",
            group_form_fields(default_initial),
            label="Gruppe default auf Ausgangszustand zuruecksetzen",
        )
        gui.action("/openconnect/users/delete", {"username": "p5vpn"}, label="Testbenutzer p5vpn entfernen")

        # --------------------------------------------------------------- verify
        check("OpenConnect-State unveraendert", state("openconnect") == initial_openconnect)
        check("Gruppen-State wie initial", state("openconnect-groups") == initial_groups)
        check("LDAP-State wie initial", state("openconnect-ldap") == initial_ldap)
        check("RADIUS-State wie initial", state("openconnect-radius") == initial_radius)
        check("TOTP-State wie initial", state("openconnect-totp") == initial_totp)
        check("ocpasswd wie initial", sudo_read(OCPASSWD) == initial_passwd)
        groups_files = sorted(run(["sudo", "-n", "ls", "/etc/ocserv/config-per-group"]).split())
        expected_group_files = sorted(f"vpn-{g['id']}" for g in initial_groups["groups"])
        check(
            "config-per-group wie initial",
            groups_files == expected_group_files,
            f"{groups_files} != {expected_group_files}",
        )
        extra = sudo_read("/var/lib/extrausers/passwd")
        check(
            "keine Testbenutzer in extrausers",
            all(name not in extra for name in ("p5vpn", "radiususer", "radiusmapped", "raddefault", "radiusnomap", "radiusclass")),
        )
        aj = auth_json()
        expected_auth_groups = {f"vpn-{g['id']}" for g in initial_groups["groups"]}
        check(
            "auth.json ohne Testdaten",
            set(aj["groups"].keys()) == expected_auth_groups
            and aj["groups"]["vpn-default"]["totp_required"] is False
            and aj["groups"]["vpn-default"]["radius_groups"] == []
            and aj["radius"]["enabled"] is False
            and aj["radius"]["user_groups"] == {}
            and aj["totp"]["secrets"] == {},
        )
        check("ocserv aktiv", helper("ocserv-status").get("service", {}).get("state") == "active")
        check("FRR unveraendert", sudo_read("/etc/frr/frr.conf") == initial_frr)

        print()
        if FAILURES:
            force_restore()
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 5 live tests passed.")
        return 0
    finally:
        server.stop()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        force_restore()
        FAILURES.append(f"FATAL {exc}")
        raise SystemExit(1)
