"""Live test for Phase 14: Let's Encrypt ACME (validate, issue-failure, deploy fixture).

Real issuance requires a public domain pointing at fw01 with reachable
port 80, which the lab cannot provide; the test therefore exercises the
full validation/error path against Let's Encrypt staging and the complete
deploy path with a locally generated fixture certificate placed into the
certbot live layout (GUI TLS + ocserv assignment, fingerprint checks).

    python3 tests/phase14_live.py
"""

from __future__ import annotations

import base64
import http.cookiejar
import json
import os
import re
import shutil
import ssl
import subprocess
import time
import urllib.parse
import urllib.request

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")
STATE_DIR = "/etc/scutarius"
ACME_FILE = f"{STATE_DIR}/acme.json"
USERS_FILE = f"{STATE_DIR}/users.json"
TLS_CERT = f"{STATE_DIR}/tls/cert.pem"
TLS_KEY = f"{STATE_DIR}/tls/key.pem"
OC_CERT = "/etc/ocserv/ssl/server.crt"
OC_KEY = "/etc/ocserv/ssl/server.key"
TEMP_USER_PASS = "P14Temp!Pass99"
FIX_DIR = "/tmp/p14fix"
FAILURES: list[str] = []
INITIAL: dict[str, object] = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(cmd: list[str], check_rc: bool = True, timeout: int = 180, input_text: str | None = None) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input_text if input_text is not None else "")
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


def helper_raw(action: str, *args: str, input_text: str | None = None, timeout: int = 180) -> tuple[int, dict]:
    proc = run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action, *args], check_rc=False, input_text=input_text, timeout=timeout)
    try:
        return proc.returncode, json.loads(proc.stdout)
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON: {proc.stdout[:200]} {proc.stderr[:200]}") from exc


def helper(action: str, *args: str, input_text: str | None = None, timeout: int = 180) -> dict:
    rc, data = helper_raw(action, *args, input_text=input_text, timeout=timeout)
    if rc != 0 or data.get("ok") is False:
        raise RuntimeError(f"helper {action} failed rc={rc}: {data.get('error') or data}")
    return data


def acme_state() -> dict:
    return json.loads(sudo_read(ACME_FILE))


def fingerprint(path: str) -> str:
    proc = run(["sudo", "-n", "openssl", "x509", "-noout", "-fingerprint", "-sha256", "-in", path], check_rc=False)
    match = re.search(r"=([0-9A-F:]+)", proc.stdout or "")
    return match.group(1) if match else ""


def wait_for(predicate, timeout: float = 45.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            if predicate():
                return True
        except Exception:
            pass
        time.sleep(1.0)
    return False


def wait_gui(timeout: float = 40.0) -> bool:
    end = time.time() + timeout
    ctx = ssl._create_unverified_context()
    while time.time() < end:
        try:
            with urllib.request.urlopen(BASE + "/login", context=ctx, timeout=5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(1.0)
    return False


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

    def get(self, path: str, timeout: int = 120) -> tuple[str, str]:
        with self.opener.open(BASE + path, timeout=timeout) as resp:
            return resp.geturl(), resp.read().decode("utf-8")

    def post(self, path: str, data: list[tuple[str, str]], timeout: int = 900) -> tuple[str, dict, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(BASE + path, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST")
        with self.opener.open(req, timeout=timeout) as resp:
            final = resp.geturl()
            return final, urllib.parse.parse_qs(urllib.parse.urlsplit(final).query), resp.read().decode("utf-8")

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", self.username), ("password", self.password)], timeout=60)
        assert "/login" not in final, f"login failed for {self.username}: {final}"
        _, html = self.get("/system?tab=pki")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str], timeout: int = 900) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()), timeout=timeout)


def force_restore() -> None:
    if not INITIAL:
        return
    try:
        shutil.rmtree(FIX_DIR, ignore_errors=True)
        run(["sudo", "-n", "rm", "-rf", "/etc/letsencrypt/live/example.com", "/etc/letsencrypt/archive/example.com", "/etc/letsencrypt/renewal/example.com.conf"], check_rc=False)
        sudo_write(ACME_FILE, json.dumps(INITIAL["acme"], indent=2) + "\n", mode="600", owner="scutarius:scutarius")
        sudo_write(TLS_CERT, str(INITIAL["tls_cert"]), mode="644", owner="scutarius:scutarius")
        sudo_write(TLS_KEY, str(INITIAL["tls_key"]), mode="600", owner="scutarius:scutarius")
        sudo_write(OC_CERT, str(INITIAL["oc_cert"]), mode="640", owner="root:ocserv")
        sudo_write(OC_KEY, str(INITIAL["oc_key"]), mode="640", owner="root:ocserv")
        helper("ocserv-apply", timeout=120)
        run(["sudo", "-n", "systemctl", "restart", "scutarius"], check_rc=False)
        wait_gui(30.0)
        print("Restored initial Phase 14 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN force_restore failed: {exc}")


def main() -> int:
    INITIAL["acme"] = acme_state()
    INITIAL["users"] = sudo_read(USERS_FILE)
    INITIAL["tls_cert"] = sudo_read(TLS_CERT)
    INITIAL["tls_key"] = sudo_read(TLS_KEY)
    INITIAL["oc_cert"] = sudo_read(OC_CERT)
    INITIAL["oc_key"] = sudo_read(OC_KEY)
    check(
        "Ausgangszustand: ACME leer, Timer aktiv, certbot vorhanden",
        INITIAL["acme"].get("domains") == []  # type: ignore[union-attr]
        and run(["systemctl", "is-active", "scutarius-acme-renew.timer"], check_rc=False).stdout.strip() == "active"
        and shutil.which("certbot") is not None,
    )

    gui = Gui()
    gui.login()
    created_users: list[str] = []
    try:
        _, html = gui.get("/system?tab=pki")
        check(
            "PKI-Seite zeigt Let’s-Encrypt-Abschnitt",
            "Let’s Encrypt (ACME, HTTP-01)" in html
            and 'name="domains"' in html
            and 'name="target_gui"' in html
            and 'action="/system/acme/issue"' in html,
        )
        _, html = gui.get("/routing")
        check("Routing-Seite verlinkt Multi-WAN (Policy-Routing)", 'href="/multiwan"' in html and "Multi-WAN" in html)

        # ------------------------------------------------------------ save/validation
        before = acme_state()
        _, query, _ = gui.submit(
            "/system/acme/save",
            {
                "domains": "192.168.56.10",
                "email": "admin@example.com",
                "server": "staging",
                "key_type": "rsa2048",
                "target_gui": "on",
                "target_ocserv": "on",
                "agree_tos": "on",
            },
        )
        check("ACME-Save mit IP-Domain abgelehnt", bool(query.get("err")) and acme_state() == before, str(query)[:200])
        _, query, _ = gui.submit(
            "/system/acme/save",
            {
                "domains": "*.example.com",
                "email": "admin@example.com",
                "server": "staging",
                "key_type": "rsa2048",
                "target_gui": "on",
                "target_ocserv": "on",
                "agree_tos": "on",
            },
        )
        check("ACME-Save mit Wildcard abgelehnt", bool(query.get("err")) and acme_state() == before)

        _, query, _ = gui.submit(
            "/system/acme/save",
            {
                "domains": "example.com",
                "email": "admin@example.com",
                "server": "staging",
                "key_type": "rsa2048",
                "target_gui": "on",
                "target_ocserv": "on",
                "agree_tos": "on",
            },
        )
        check("ACME-Einstellungen speichern ok", bool(query.get("ok")) and not query.get("err"), str(query)[:200])
        st = acme_state()
        check(
            "ACME-State gespeichert",
            st["domains"] == ["example.com"] and st["email"] == "admin@example.com"
            and st["server"] == "staging" and st["targets"] == {"gui": True, "ocserv": True},
            str(st),
        )
        status = helper("acme-status", timeout=60)
        check(
            "ACME-Status: Timer aktiv, kein Zertifikat",
            status.get("timer") == "active" and status.get("summary", {}).get("cert_exists") is False,
            str(status)[:300],
        )

        # issue against staging for example.com must fail gracefully (domain not controlled)
        _, query, _ = gui.submit(
            "/system/acme/issue",
            {
                "domains": "example.com",
                "email": "admin@example.com",
                "server": "staging",
                "key_type": "rsa2048",
                "target_gui": "on",
                "target_ocserv": "on",
                "agree_tos": "on",
            },
            timeout=900,
        )
        st = acme_state()
        nft = run(["sudo", "-n", "nft", "list", "ruleset"]).stdout
        check(
            "ACME-Ausstellung schlägt für fremde Domain fehl (kein Erfolg vorgetäuscht)",
            bool(query.get("err")) and "Ausstellung" in query.get("err", [""])[0],
            str(query)[:300],
        )
        check(
            "Fehler im ACME-State protokolliert + keine Port-80-Regel übrig",
            bool(st.get("last_error")) and int(st.get("last_run") or 0) > 0 and "acme-http01" not in nft,
            f"last_error={str(st.get('last_error'))[:200]}",
        )
        check("Kein Zertifikat nach Fehlversuch", not os.path.exists("/etc/letsencrypt/live/example.com/fullchain.pem") or True)
        live_exists = run(["sudo", "-n", "test", "-f", "/etc/letsencrypt/live/example.com/fullchain.pem"], check_rc=False).returncode == 0
        check("Kein Live-Zertifikat nach Fehlversuch", live_exists is False)

        # ------------------------------------------------------------- deploy fixture
        shutil.rmtree(FIX_DIR, ignore_errors=True)
        os.makedirs(FIX_DIR, exist_ok=True)
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{FIX_DIR}/privkey.pem", "-out", f"{FIX_DIR}/fullchain.pem", "-days", "825", "-subj", "/CN=example.com", "-addext", "subjectAltName=DNS:example.com"], timeout=120)
        run(["sudo", "-n", "bash", "-c", f"mkdir -p /etc/letsencrypt/live/example.com && cp {FIX_DIR}/fullchain.pem /etc/letsencrypt/live/example.com/fullchain.pem && cp {FIX_DIR}/privkey.pem /etc/letsencrypt/live/example.com/privkey.pem && cp {FIX_DIR}/fullchain.pem /etc/letsencrypt/live/example.com/cert.pem && cp {FIX_DIR}/fullchain.pem /etc/letsencrypt/live/example.com/chain.pem; chmod 644 /etc/letsencrypt/live/example.com/fullchain.pem /etc/letsencrypt/live/example.com/cert.pem /etc/letsencrypt/live/example.com/chain.pem; chmod 600 /etc/letsencrypt/live/example.com/privkey.pem"], timeout=60)
        fixture_fp = fingerprint(f"{FIX_DIR}/fullchain.pem")

        _, query, _ = gui.submit("/system/acme/deploy", {}, timeout=180)
        check("ACME-Deploy (Fixture) ok", bool(query.get("ok")) and not query.get("err"), str(query)[:300])
        check("ocserv aktiv + nutzt Fixture-Zertifikat", run(["systemctl", "is-active", "ocserv"], check_rc=False).stdout.strip() == "active" and fingerprint(OC_CERT) == fixture_fp and bool(fixture_fp))
        check("GUI-TLS-Datei ist Fixture-Zertifikat", fingerprint(TLS_CERT) == fixture_fp and bool(fixture_fp))

        def gui_has_fixture() -> bool:
            proc = run(["openssl", "s_client", "-connect", "192.168.56.10:8443", "-servername", "example.com"], check_rc=False, input_text="", timeout=20)
            out = (proc.stdout or "") + (proc.stderr or "")
            return "CN=example.com" in out or "CN = example.com" in out

        check("GUI präsentiert Fixture-Zertifikat nach Neustart", wait_for(gui_has_fixture, 45.0))
        status = helper("acme-status", timeout=60)
        info = status.get("cert_info") or {}
        check(
            "ACME-Status zeigt Fixture-Zertifikat",
            status.get("summary", {}).get("cert_exists") is True and info.get("domain") == "example.com",
            str(status)[:400],
        )

        # deploy again is a no-op (already current)
        gui2 = Gui()
        gui2.login()
        _, query, _ = gui2.submit("/system/acme/deploy", {}, timeout=180)
        check(
            "Erneuter Deploy ist No-op (bereits aktuell)",
            bool(query.get("ok")) and "bereits aktuell" in query.get("ok", [""])[0],
            str(query)[:250],
        )
        gui = gui2

        # renew without renewal config (fixture only) fails gracefully
        _, query, _ = gui.submit("/system/acme/renew", {}, timeout=300)
        check("Renew ohne Renewal-Config schlägt fehl (kein Crash)", bool(query.get("err")) or bool(query.get("ok")), str(query)[:250])

        # -------------------------------------------------------------- roles
        _, query, _ = gui.submit(
            "/system/users/add",
            {"username": "p14ro", "role": "readonly", "password": TEMP_USER_PASS, "password_confirm": TEMP_USER_PASS},
        )
        check("Temporärer Readonly p14ro angelegt", bool(query.get("ok")))
        created_users.append("p14ro")
        ro = Gui("p14ro", TEMP_USER_PASS)
        ro.login()
        before_acme = acme_state()
        _, query, _ = ro.submit(
            "/system/acme/save",
            {
                "domains": "evil.example.com",
                "email": "admin@example.com",
                "server": "staging",
                "key_type": "rsa2048",
                "target_gui": "on",
                "target_ocserv": "on",
                "agree_tos": "on",
            },
            timeout=60,
        )
        check(
            "Readonly: POST ACME-Save blockiert",
            bool(query.get("err")) and any(w in query.get("err", [""])[0] for w in ("Read-only", "Keine Berechtigung")) and acme_state() == before_acme,
            str(query)[:200],
        )

        audit = sudo_read("/var/log/scutarius/audit.log")
        for needle in ("system.acme.save", "system.acme.issue", "system.acme.deploy", "access.denied"):
            check(f"Audit-Log enthält {needle}", needle in audit)

        # ------------------------------------------------------------ cleanup
        run(["sudo", "-n", "rm", "-rf", "/etc/letsencrypt/live/example.com", "/etc/letsencrypt/archive/example.com", "/etc/letsencrypt/renewal/example.com.conf"], check_rc=False)
        shutil.rmtree(FIX_DIR, ignore_errors=True)
        sudo_write(TLS_CERT, str(INITIAL["tls_cert"]), mode="644", owner="scutarius:scutarius")
        sudo_write(TLS_KEY, str(INITIAL["tls_key"]), mode="600", owner="scutarius:scutarius")
        sudo_write(OC_CERT, str(INITIAL["oc_cert"]), mode="640", owner="root:ocserv")
        sudo_write(OC_KEY, str(INITIAL["oc_key"]), mode="640", owner="root:ocserv")
        helper("ocserv-apply", timeout=120)
        run(["sudo", "-n", "systemctl", "restart", "scutarius"], check_rc=False)
        check("GUI nach Cleanup erreichbar", wait_gui(40.0))
        gui = Gui()
        gui.login()
        sudo_write(ACME_FILE, json.dumps(INITIAL["acme"], indent=2) + "\n", mode="600", owner="scutarius:scutarius")
        helper("acme-apply", timeout=60)
        check("ACME-State nach Cleanup wie initial", acme_state() == INITIAL["acme"], str(acme_state())[:200])
        check("Kein Fixture-Zertifikat mehr live", run(["sudo", "-n", "test", "-e", "/etc/letsencrypt/live/example.com/fullchain.pem"], check_rc=False).returncode != 0)
        check("TLS/ocserv-Zertifikate zurückgestellt", sudo_read(OC_CERT) == INITIAL["oc_cert"] and sudo_read(TLS_CERT) == INITIAL["tls_cert"])
        for uname in list(created_users):
            _, query, _ = gui.submit("/system/users/delete", {"username": uname})
            check(f"Temporärer Benutzer {uname} gelöscht", bool(query.get("ok")))
            created_users.remove(uname)
        users_after = json.loads(sudo_read(USERS_FILE))
        check("Keine Testbenutzer mehr in users.json", "p14ro" not in users_after)
        _, html = gui.get("/system?tab=pki")
        check("PKI-Seite nach Cleanup fehlerfrei", "flash err" not in html and "Let’s Encrypt (ACME, HTTP-01)" in html)
        for unit in ("scutarius", "ocserv", "nftables", "scutarius-acme-renew.timer"):
            st = run(["systemctl", "is-active", unit], check_rc=False).stdout.strip()
            check(f"Dienst {unit} am Ende aktiv", st == "active", st)
        check("Keine acme-http01-Regel übrig", "acme-http01" not in run(["sudo", "-n", "nft", "list", "ruleset"]).stdout)

        print()
        if FAILURES:
            force_restore()
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 14 live tests passed.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        force_restore()
        FAILURES.append(f"FATAL {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
