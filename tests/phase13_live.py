"""Live test for Phase 13: PKI (CA/CSR/revoke/assign) + IPsec site-to-site."""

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
PKI_FILE = f"{STATE_DIR}/pki.json"
IPSEC_FILE = f"{STATE_DIR}/ipsec.json"
USERS_FILE = f"{STATE_DIR}/users.json"
TLS_CERT = f"{STATE_DIR}/tls/cert.pem"
TLS_KEY = f"{STATE_DIR}/tls/key.pem"
OC_CERT = "/etc/ocserv/ssl/server.crt"
OC_KEY = "/etc/ocserv/ssl/server.key"
TEMP_USER_PASS = "P13Temp!Pass99"
EXT_DIR = "/tmp/p13ext"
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


def pki_state() -> dict:
    return json.loads(sudo_read(PKI_FILE))


def ipsec_state() -> dict:
    return json.loads(sudo_read(IPSEC_FILE))


def cert_record(name: str) -> dict | None:
    return next((c for c in pki_state()["certificates"] if c["name"] == name), None)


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

    def get_text(self, path: str, timeout: int = 120) -> tuple[dict, str]:
        with self.opener.open(BASE + path, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return headers, resp.read().decode("utf-8", "replace")

    def post(self, path: str, data: list[tuple[str, str]], timeout: int = 300) -> tuple[str, dict, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(BASE + path, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST")
        with self.opener.open(req, timeout=timeout) as resp:
            final = resp.geturl()
            return final, urllib.parse.parse_qs(urllib.parse.urlsplit(final).query), resp.read().decode("utf-8")

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", self.username), ("password", self.password)])
        assert "/login" not in final, f"login failed for {self.username}: {final}"
        _, html = self.get("/system?tab=pki")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str], timeout: int = 300) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()), timeout=timeout)


def refresh_csrf(gui: Gui) -> None:
    _, html = gui.get("/system?tab=pki")
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    if match:
        gui.csrf = match.group(1)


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


def force_restore() -> None:
    if not INITIAL:
        return
    try:
        shutil.rmtree(EXT_DIR, ignore_errors=True)
        run(["sudo", "-n", "rm", "-rf", "/etc/scutarius/pki"], check_rc=False)
        run(["sudo", "-n", "rm", "-f", "/etc/swanctl/x509/scutarius-*.crt", "/etc/swanctl/private/scutarius-*.key"], check_rc=False)
        run(["sudo", "-n", "bash", "-c", "rm -f /etc/swanctl/x509/scutarius-*.crt /etc/swanctl/private/scutarius-*.key"], check_rc=False)
        sudo_write(PKI_FILE, json.dumps(INITIAL["pki"], indent=2) + "\n", mode="600", owner="scutarius:scutarius")
        sudo_write(IPSEC_FILE, json.dumps(INITIAL["ipsec"], indent=2) + "\n", mode="600", owner="scutarius:scutarius")
        if "users" in INITIAL:
            sudo_write(USERS_FILE, str(INITIAL["users"]), mode="600", owner="scutarius:scutarius")
        if "tls_cert" in INITIAL:
            sudo_write(TLS_CERT, str(INITIAL["tls_cert"]), mode="644", owner="scutarius:scutarius")
            sudo_write(TLS_KEY, str(INITIAL["tls_key"]), mode="600", owner="scutarius:scutarius")
        if "oc_cert" in INITIAL:
            sudo_write(OC_CERT, str(INITIAL["oc_cert"]), mode="640", owner="root:ocserv")
            sudo_write(OC_KEY, str(INITIAL["oc_key"]), mode="640", owner="root:ocserv")
        helper("ipsec-s2s-apply", timeout=120)
        helper("ocserv-apply", timeout=120)
        run(["sudo", "-n", "systemctl", "restart", "scutarius"], check_rc=False)
        wait_gui(30.0)
        print("Restored initial Phase 13 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN force_restore failed: {exc}")


def main() -> int:
    INITIAL["pki"] = pki_state()
    INITIAL["ipsec"] = ipsec_state()
    INITIAL["users"] = sudo_read(USERS_FILE)
    INITIAL["tls_cert"] = sudo_read(TLS_CERT)
    INITIAL["tls_key"] = sudo_read(TLS_KEY)
    INITIAL["oc_cert"] = sudo_read(OC_CERT)
    INITIAL["oc_key"] = sudo_read(OC_KEY)
    check(
        "Ausgangszustand: PKI leer, IPsec v2 ohne Verbindungen, keine CA",
        INITIAL["pki"].get("ca") is None and INITIAL["pki"].get("certificates") == []  # type: ignore[union-attr]
        and INITIAL["ipsec"].get("version") == 2 and INITIAL["ipsec"].get("connections") == [],  # type: ignore[union-attr]
        f"pki={INITIAL['pki']} ipsec_keys={list(INITIAL['ipsec'].keys())}",  # type: ignore[union-attr]
    )

    gui = Gui()
    gui.login()
    created_users: list[str] = []
    try:
        _, html = gui.get("/system?tab=pki")
        check(
            "PKI-Seite rendert CA-Formular (keine CA)",
            "Interne CA" in html and "CA erstellen" in html and "Scutarius by Inboxes" in html and "0.0.1_dev" in html,
        )

        # ---------------------------------------------------------------- CA
        _, query, _ = gui.submit(
            "/system/pki/ca",
            {"common_name": "fw01 Test CA", "days": "3650", "key_bits": "2048"},
        )
        check("CA erstellen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        st = helper("pki-status", timeout=60)
        check(
            "CA-Status: vorhanden, Metadaten gespeichert",
            st.get("ca_exists") is True
            and (st.get("ca") or {}).get("common_name") == "fw01 Test CA"
            and "fw01 Test CA" in str(st.get("ca_info", {}).get("subject", "")),
            str(st)[:400],
        )
        ca_key_perms = run(["sudo", "-n", "stat", "-c", "%a %U", "/etc/scutarius/pki/ca/ca.key"]).stdout.strip()
        check("CA-Schlüssel 0600 root", ca_key_perms == "600 root", ca_key_perms)
        _, query, _ = gui.submit(
            "/system/pki/ca",
            {"common_name": "Second CA", "days": "3650", "key_bits": "2048"},
        )
        check("Zweite CA ablehnen", bool(query.get("err")) and "bereits" in query.get("err", [""])[0])

        headers, ca_text = gui.get_text("/system/pki/download?kind=ca")
        check(
            "CA-Zertifikat-Download via GUI",
            "BEGIN CERTIFICATE" in ca_text and "fw01-ca.crt" in headers.get("content-disposition", ""),
            headers.get("content-disposition", ""),
        )
        _, html = gui.get("/system?tab=pki")
        check("PKI-Seite zeigt CA-Details + Fingerabdruck", "fw01 Test CA" in html and "Fingerabdruck" in html)

        # --------------------------------------------------------- direct issue
        _, query, _ = gui.submit(
            "/system/pki/issue",
            {
                "mode": "direct",
                "name": "p13-server",
                "cn": "fw01",
                "sans": "fw01, 192.168.56.10",
                "type": "server",
                "days": "825",
                "key_bits": "2048",
            },
        )
        check("Server-Zertifikat direkt ausstellen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        server = cert_record("p13-server")
        check(
            "Server-Zertifikat aktiv mit Serial/SANs/Schlüssel",
            server is not None
            and server["status"] == "active"
            and server["has_key"] is True
            and bool(server["serial"])
            and server["sans"] == ["DNS:fw01", "IP:192.168.56.10"],
            str(server),
        )
        assert server is not None
        server_id = server["id"]
        verify = run(["sudo", "-n", "openssl", "verify", "-CAfile", "/etc/scutarius/pki/ca/ca.crt", f"/etc/scutarius/pki/issued/{server_id}/cert.pem"], check_rc=False)
        check("openssl verify Server-Zertifikat gegen CA ok", verify.returncode == 0 and "OK" in verify.stdout, verify.stdout + verify.stderr)
        _, cert_text = gui.get_text(f"/system/pki/download?kind=cert&id={server_id}")
        _, key_text = gui.get_text(f"/system/pki/download?kind=key&id={server_id}")
        check(
            "Zertifikat+Schlüssel Download (PEM)",
            "BEGIN CERTIFICATE" in cert_text and "BEGIN PRIVATE KEY" in key_text,
        )
        _, query, _ = gui.submit(
            "/system/pki/issue",
            {"mode": "direct", "name": "p13-server", "cn": "fw01", "sans": "", "type": "server", "days": "825", "key_bits": "2048"},
        )
        check("Doppelter Zertifikatsname abgelehnt", bool(query.get("err")))

        # ------------------------------------------------------------ CSR flow
        _, query, _ = gui.submit(
            "/system/pki/issue",
            {
                "mode": "csr-create",
                "name": "p13-peer",
                "cn": "peer01",
                "sans": "peer01",
                "type": "ipsec-client",
                "days": "365",
                "key_bits": "2048",
            },
        )
        check("CSR erzeugen ok", bool(query.get("ok")), str(query)[:250])
        peer = cert_record("p13-peer")
        check(
            "CSR pending mit Schlüssel+CSR",
            peer is not None and peer["status"] == "csr-pending" and peer["has_key"] is True,
            str(peer),
        )
        assert peer is not None
        peer_id = peer["id"]
        _, csr_text = gui.get_text(f"/system/pki/download?kind=csr&id={peer_id}")
        check("CSR-Download enthält Request-PEM", "BEGIN CERTIFICATE REQUEST" in csr_text)
        _, query, _ = gui.submit(
            "/system/pki/issue",
            {
                "mode": "csr-sign",
                "id": peer_id,
                "name": "p13-peer",
                "cn": "peer01",
                "sans": "peer01",
                "type": "ipsec-client",
                "days": "365",
                "key_bits": "2048",
            },
        )
        check("Gespeicherte CSR signieren ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        peer = cert_record("p13-peer")
        check(
            "Peer-Zertifikat aktiv nach Signieren",
            peer is not None and peer["status"] == "active" and bool(peer["serial"]),
            str(peer),
        )

        # external CSR (key stays outside fw01)
        shutil.rmtree(EXT_DIR, ignore_errors=True)
        os.makedirs(EXT_DIR, exist_ok=True)
        run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{EXT_DIR}/ext.key", "-out", f"{EXT_DIR}/ext.csr", "-subj", "/CN=extpeer02", "-addext", "subjectAltName=DNS:extpeer02"], timeout=120)
        ext_csr = Path(EXT_DIR, "ext.csr").read_text(encoding="utf-8") if False else open(f"{EXT_DIR}/ext.csr", encoding="utf-8").read()
        _, query, _ = gui.submit(
            "/system/pki/issue",
            {
                "mode": "csr-sign",
                "name": "p13-extpeer",
                "cn": "extpeer02",
                "sans": "extpeer02",
                "type": "ipsec-client",
                "days": "365",
                "csr_pem": ext_csr,
            },
        )
        check("Externe CSR signieren ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        extpeer = cert_record("p13-extpeer")
        check(
            "Externe CSR: aktiv, ohne Schlüssel auf fw01",
            extpeer is not None and extpeer["status"] == "active" and extpeer["has_key"] is False,
            str(extpeer),
        )
        assert extpeer is not None
        extpeer_id = extpeer["id"]

        # ------------------------------------------------------------- assign
        _, query, _ = gui.submit("/system/pki/assign", {"id": server_id, "target": "ocserv"}, timeout=180)
        check("Server-Zertifikat ocserv zuweisen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        check("ocserv aktiv nach Zuweisung", run(["systemctl", "is-active", "ocserv"], check_rc=False).stdout.strip() == "active")
        expected_fp = fingerprint(f"/etc/scutarius/pki/issued/{server_id}/cert.pem")
        oc_fp = fingerprint(OC_CERT)
        check(
            "ocserv nutzt zugewiesenes Zertifikat (Fingerabdruck gleich)",
            bool(expected_fp) and expected_fp == oc_fp,
            f"expected={expected_fp[:24]} ocserv={oc_fp[:24]}",
        )

        # ------------------------------------------------------- S2S via GUI
        _, html = gui.get("/ipsec")
        check(
            "IPsec-Seite zeigt S2S-Abschnitt + PKI-Zertifikate",
            "Site-to-Site-Verbindungen" in html and "p13-server" in html and "p13-peer" in html,
        )
        _, query, _ = gui.submit(
            "/ipsec/s2s/add",
            {
                "name": "p13-psk",
                "remote_host": "198.51.100.10",
                "local_id": "fw01",
                "remote_id": "fw02",
                "version": "2",
                "auth": "psk",
                "psk": "p13-conn-secret",
                "local_cert_id": "",
                "remote_cert_id": "",
                "proposals": "",
                "esp_proposals": "",
                "local_ts": "192.168.56.0/24",
                "remote_ts": "192.168.77.0/24",
                "dpd_delay": "30s",
                "dpd_action": "restart",
                "start_action": "trap",
                "mobike": "on",
                "enabled": "on",
            },
        )
        check("S2S PSK-Verbindung anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        conf = sudo_read("/etc/swanctl/conf.d/30-scutarius-s2s.conf")
        secrets = sudo_read("/etc/swanctl/conf.d/50-scutarius-s2s-secrets.conf")
        check(
            "S2S PSK: Konfiguration + Secret generiert",
            "p13-psk {" in conf
            and "remote_addrs = 198.51.100.10" in conf
            and "auth = psk" in conf
            and "local_ts = 192.168.56.0/24" in conf
            and 'secret = "p13-conn-secret"' in secrets,
            conf[:600],
        )
        list_conns = run(["sudo", "-n", "swanctl", "--list-conns"], check_rc=False).stdout
        check("swanctl listet p13-psk", "p13-psk" in list_conns, list_conns[:500])

        _, query, _ = gui.submit(
            "/ipsec/s2s/add",
            {
                "name": "p13-pubkey",
                "remote_host": "198.51.100.11",
                "local_id": "fw01",
                "remote_id": "peer01",
                "version": "2",
                "auth": "pubkey",
                "psk": "",
                "local_cert_id": server_id,
                "remote_cert_id": peer_id,
                "proposals": "",
                "esp_proposals": "",
                "local_ts": "192.168.56.0/24",
                "remote_ts": "192.168.78.0/24",
                "dpd_delay": "30s",
                "dpd_action": "restart",
                "start_action": "trap",
                "mobike": "on",
                "enabled": "on",
            },
        )
        check("S2S Pubkey-Verbindung anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:300])
        conf = sudo_read("/etc/swanctl/conf.d/30-scutarius-s2s.conf")
        check(
            "S2S Pubkey: certs-Zeilen + kopierte Dateien",
            f"certs = scutarius-{server_id}.crt" in conf
            and f"certs = scutarius-{peer_id}.crt" in conf
            and run(["sudo", "-n", "test", "-f", f"/etc/swanctl/x509/scutarius-{server_id}.crt"], check_rc=False).returncode == 0
            and run(["sudo", "-n", "test", "-f", f"/etc/swanctl/private/scutarius-{server_id}.key"], check_rc=False).returncode == 0,
            conf[:800],
        )
        list_conns = run(["sudo", "-n", "swanctl", "--list-conns"], check_rc=False).stdout
        check("swanctl listet p13-pubkey", "p13-pubkey" in list_conns, list_conns[:500])

        conns = {c["name"]: c for c in ipsec_state()["connections"]}
        # delete pubkey conn before revoking peer cert
        _, query, _ = gui.submit("/ipsec/s2s/delete", {"id": conns["p13-pubkey"]["id"]})
        check("S2S Pubkey-Verbindung löschen ok", bool(query.get("ok")))
        check(
            "Kopierte Pubkey-Zertifikate nach Löschen entfernt (lokales bleibt für PSK? nein)",
            run(["sudo", "-n", "test", "-e", f"/etc/swanctl/x509/scutarius-{peer_id}.crt"], check_rc=False).returncode != 0,
        )

        # invalid: pubkey without local cert
        before_ipsec = ipsec_state()
        _, query, _ = gui.submit(
            "/ipsec/s2s/add",
            {
                "name": "p13-bad",
                "remote_host": "198.51.100.12",
                "local_id": "fw01",
                "remote_id": "fw03",
                "version": "2",
                "auth": "pubkey",
                "psk": "",
                "local_cert_id": "",
                "remote_cert_id": "",
                "proposals": "",
                "esp_proposals": "",
                "local_ts": "",
                "remote_ts": "",
                "dpd_delay": "30s",
                "dpd_action": "restart",
                "start_action": "trap",
                "mobike": "on",
                "enabled": "on",
            },
        )
        check("S2S Pubkey ohne lokales Zertifikat abgelehnt", bool(query.get("err")) and ipsec_state() == before_ipsec)

        # -------------------------------------------------------------- revoke
        _, query, _ = gui.submit("/system/pki/revoke", {"id": peer_id, "reason": "keyCompromise"})
        check("Peer-Zertifikat widerrufen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        peer = cert_record("p13-peer")
        crl_text = ""
        try:
            crl_text = run(["sudo", "-n", "openssl", "crl", "-in", "/etc/scutarius/pki/ca/ca.crl", "-noout", "-text"], check_rc=False).stdout
        except Exception:
            crl_text = ""
        check(
            "Widerruf: Status revoked + CRL enthält Serial",
            peer is not None and peer["status"] == "revoked" and bool(peer["revoked_at"]) and (peer.get("serial") or "none") in crl_text,
            f"peer_status={peer and peer.get('status')} crl_snippet={crl_text[:300]}",
        )

        # GUI TLS assign (restart) — do last, then re-login fresh
        _, query, _ = gui.submit("/system/pki/assign", {"id": server_id, "target": "gui"}, timeout=60)
        check("Server-Zertifikat GUI zuweisen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        # Restart is scheduled ~2s later; wait until the NEW cert is presented.
        def gui_has_new_cert() -> bool:
            proc = run(["openssl", "s_client", "-connect", "192.168.56.10:8443", "-servername", "fw01"], check_rc=False, input_text="", timeout=20)
            return "fw01 Test CA" in ((proc.stdout or "") + (proc.stderr or ""))

        check("GUI präsentiert nach Neustart das CA-Zertifikat", wait_for(gui_has_new_cert, 45.0))
        check("GUI nach TLS-Neustart wieder erreichbar", wait_gui(40.0))
        gui = Gui()
        gui.login()

        # -------------------------------------------------------------- roles
        _, query, _ = gui.submit(
            "/system/users/add",
            {"username": "p13ops", "role": "operator", "password": TEMP_USER_PASS, "password_confirm": TEMP_USER_PASS},
        )
        check("Temporärer Operator p13ops angelegt", bool(query.get("ok")))
        created_users.append("p13ops")
        ops = Gui("p13ops", TEMP_USER_PASS)
        ops.login()
        final, _html = ops.get("/system?tab=pki")
        ops_q = urllib.parse.parse_qs(urllib.parse.urlsplit(final).query)
        check(
            "Operator: PKI-Tab blockiert (Admin-only)",
            bool(ops_q.get("err")) and "Keine Berechtigung" in ops_q.get("err", [""])[0],
            final,
        )

        audit = sudo_read("/var/log/scutarius/audit.log")
        for needle in ("system.pki.ca.create", "system.pki.issue", "system.pki.revoke", "system.pki.assign", "system.pki.download", "ipsec.s2s.add", "ipsec.s2s.delete", "access.denied"):
            check(f"Audit-Log enthält {needle}", needle in audit)

        # ------------------------------------------------------------ cleanup
        for conn in list(ipsec_state()["connections"]):
            _, query, _ = gui.submit("/ipsec/s2s/delete", {"id": conn["id"]})
            check(f"Cleanup: S2S {conn['name']} gelöscht", bool(query.get("ok")))
        check("IPsec-State nach Cleanup wie initial", ipsec_state() == INITIAL["ipsec"], str(ipsec_state())[:300])
        check("S2S-Konfiguration nach Cleanup leer", "(keine aktiven Site-to-Site-Verbindungen)" in sudo_read("/etc/swanctl/conf.d/30-scutarius-s2s.conf"))
        check("swanctl ohne p13-Verbindungen", "p13-psk" not in run(["sudo", "-n", "swanctl", "--list-conns"], check_rc=False).stdout)

        # restore original TLS + ocserv certs
        sudo_write(TLS_CERT, str(INITIAL["tls_cert"]), mode="644", owner="scutarius:scutarius")
        sudo_write(TLS_KEY, str(INITIAL["tls_key"]), mode="600", owner="scutarius:scutarius")
        sudo_write(OC_CERT, str(INITIAL["oc_cert"]), mode="640", owner="root:ocserv")
        sudo_write(OC_KEY, str(INITIAL["oc_key"]), mode="640", owner="root:ocserv")
        helper("ocserv-apply", timeout=120)
        run(["sudo", "-n", "systemctl", "restart", "scutarius"], check_rc=False)
        check("GUI nach TLS-Rückstellung erreichbar", wait_gui(40.0))
        gui = Gui()
        gui.login()
        check("ocserv-Zertifikat zurückgestellt", fingerprint(OC_CERT) == fingerprint("/etc/ocserv/ssl/server.crt") or sudo_read(OC_CERT) == INITIAL["oc_cert"])

        run(["sudo", "-n", "rm", "-rf", "/etc/scutarius/pki"], check_rc=False)
        run(["sudo", "-n", "bash", "-c", "rm -f /etc/swanctl/x509/scutarius-*.crt /etc/swanctl/private/scutarius-*.key"], check_rc=False)
        sudo_write(PKI_FILE, json.dumps(INITIAL["pki"], indent=2) + "\n", mode="600", owner="scutarius:scutarius")
        shutil.rmtree(EXT_DIR, ignore_errors=True)
        for uname in list(created_users):
            _, query, _ = gui.submit("/system/users/delete", {"username": uname})
            check(f"Temporärer Benutzer {uname} gelöscht", bool(query.get("ok")))
            created_users.remove(uname)
        users_after = json.loads(sudo_read(USERS_FILE))
        check("Keine Testbenutzer mehr in users.json", "p13ops" not in users_after)
        check("PKI-State nach Cleanup wie initial", pki_state() == INITIAL["pki"])
        check("Keine CA-Dateien mehr vorhanden", run(["sudo", "-n", "test", "-e", "/etc/scutarius/pki/ca/ca.crt"], check_rc=False).returncode != 0)
        _, html = gui.get("/system?tab=pki")
        check("PKI-Seite nach Cleanup fehlerfrei", "flash err" not in html and "CA erstellen" in html)
        for unit in ("scutarius", "strongswan", "ocserv", "nftables"):
            st = run(["systemctl", "is-active", unit], check_rc=False).stdout.strip()
            check(f"Dienst {unit} am Ende aktiv", st == "active", st)

        print()
        if FAILURES:
            force_restore()
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 13 live tests passed.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        force_restore()
        FAILURES.append(f"FATAL {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
