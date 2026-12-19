"""Live test Phase 16: System-Tab-Struktur + Zertifikatsliste/Import (CSR/Key/Cert/Intermediate)."""

from __future__ import annotations

import http.cookiejar
import os
import json
import re
import shutil
import ssl
import subprocess
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")
STORE_DIR = "/etc/scutarius/certificates"
WORK = Path("/tmp/p16certs")
FAILURES: list[str] = []
CREATED_NAMES = {"p16-own", "p16-self"}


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


def helper(action: str, *args: str, timeout: int = 120) -> dict:
    proc = run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action, *args], check_rc=False, timeout=timeout)
    try:
        data = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON: {proc.stdout[:300]} {proc.stderr[:300]}") from exc
    if proc.returncode != 0 or data.get("ok") is False:
        raise RuntimeError(f"helper {action} failed rc={proc.returncode}: {data.get('error') or data}")
    return data


def cert_list() -> list[dict]:
    return helper("cert-list").get("certificates") or []


def by_name(name: str) -> dict | None:
    return next((c for c in cert_list() if c.get("name") == name), None)


class Gui:
    def __init__(self) -> None:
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
            return final, urllib.parse.parse_qs(urllib.parse.urlsplit(final).query), resp.read().decode("utf-8")

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", USER), ("password", PASSWORD)])
        assert "/login" not in final, f"login failed: {final}"
        _, html = self.get("/system?tab=certs")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str]) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()))


VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
}


class SystemPageParser(HTMLParser):
    """Prüft Panel-Sichtbarkeit, Verschachtelung und den ACME-Standort."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, dict]] = []
        self.panels: dict[str, list[bool]] = {}
        self.nested_panels: list[str] = []
        self.acme_panels: list[str | None] = []
        self._h2: str | None = None
        self._h2_panels: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = {key: (value or "") for key, value in attrs}
        if tag == "div" and "data-sys-panel" in data:
            name = data["data-sys-panel"]
            self.panels.setdefault(name, []).append("hidden" in data)
            if any("data-sys-panel" in a for _, a in self.stack):
                self.nested_panels.append(name)
        if tag == "h2":
            self._h2 = ""
            self._h2_panels = [
                a.get("data-sys-panel", "") for _, a in self.stack if "data-sys-panel" in a
            ]
        if tag not in VOID_TAGS:
            self.stack.append((tag, data))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # self-closing tags do not stay on the stack
        return

    def handle_data(self, data: str) -> None:
        if self._h2 is not None:
            self._h2 += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "h2" and self._h2 is not None:
            if "Encrypt (ACME, HTTP-01)" in self._h2:
                self.acme_panels.append(self._h2_panels[-1] if self._h2_panels else None)
            self._h2 = None
            self._h2_panels = []
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                del self.stack[index:]
                break


def write_work(name: str, text: str) -> Path:
    path = WORK / name
    path.write_text(text, encoding="utf-8")
    return path


def generate_fixtures() -> dict[str, str]:
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(mode=0o700)
    run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "30",
         "-keyout", str(WORK / "root.key"), "-out", str(WORK / "root.crt"),
         "-subj", "/CN=P16 Test Root",
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
    run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-sha256",
         "-keyout", str(WORK / "int.key"), "-out", str(WORK / "int.csr"),
         "-subj", "/CN=P16 Test Intermediate"])
    write_work(
        "int.ext",
        "basicConstraints=critical,CA:TRUE,pathlen:0\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n",
    )
    run(["openssl", "x509", "-req", "-sha256", "-days", "30",
         "-in", str(WORK / "int.csr"), "-CA", str(WORK / "root.crt"), "-CAkey", str(WORK / "root.key"),
         "-CAcreateserial", "-out", str(WORK / "int.crt"), "-extfile", str(WORK / "int.ext")])
    run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-sha256",
         "-keyout", str(WORK / "leaf.key"), "-out", str(WORK / "leaf.csr"),
         "-subj", "/CN=p16.example.test"])
    write_work(
        "leaf.ext",
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:p16.example.test,DNS:www.p16.example.test\n",
    )
    run(["openssl", "x509", "-req", "-sha256", "-days", "30",
         "-in", str(WORK / "leaf.csr"), "-CA", str(WORK / "int.crt"), "-CAkey", str(WORK / "int.key"),
         "-CAcreateserial", "-out", str(WORK / "leaf.crt"), "-extfile", str(WORK / "leaf.ext")])
    run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-sha256",
         "-keyout", str(WORK / "other.key"), "-out", str(WORK / "other.csr"),
         "-subj", "/CN=other.example.test"])
    names = ("root.crt", "int.crt", "int.key", "leaf.crt", "leaf.key", "leaf.csr", "other.csr")
    return {name: (WORK / name).read_text(encoding="utf-8") for name in names}


def cleanup() -> None:
    try:
        for cert in cert_list():
            if cert.get("name") in CREATED_NAMES or str(cert.get("name", "")).startswith("p16-"):
                run(["sudo", "-n", "/usr/local/sbin/scutarius-root", "cert-delete", cert["id"]], check_rc=False)
    except Exception:
        pass
    shutil.rmtree(WORK, ignore_errors=True)


def main() -> int:
    gui = Gui()
    gui.login()
    expected_panels = {"users", "ntp", "monitoring", "backup", "pki", "certs", "control"}
    try:
        # ------------------------------------------------------ System-Struktur
        for tab in ("users", "ntp", "monitoring", "backup", "pki", "certs", "control"):
            _, html = gui.get(f"/system?tab={tab}")
            parser = SystemPageParser()
            parser.feed(html)
            parser.close()
            check(
                f"Tab {tab}: 7 Panels, keine verschachtelten Panels",
                set(parser.panels) == expected_panels
                and all(len(flags) == 1 for flags in parser.panels.values())
                and not parser.nested_panels,
                f"panels={parser.panels} nested={parser.nested_panels}",
            )
            check(
                f"Tab {tab}: nur aktives Panel sichtbar",
                all(flags[0] == (name != tab) for name, flags in parser.panels.items()),
                str(parser.panels),
            )
            check(
                f"Tab {tab}: Let's Encrypt ausschließlich im PKI-Panel",
                parser.acme_panels == ["pki"],
                f"acme_panels={parser.acme_panels}",
            )
            check(
                f"Tab {tab}: div-Struktur ausgeglichen",
                html.count("<div") == html.count("</div>"),
                f"{html.count('<div')} / {html.count('</div>')}",
            )
            check(f"Tab {tab}: kein Fehler-Flash", "flash err" not in html)

        # ------------------------------------------------------ Zertifikate-UI
        _, certs_html = gui.get("/system?tab=certs")
        check(
            "Zertifikate: einheitlicher Hinzufügen-Button + Typauswahl im Add-Panel",
            '<details class="add-rule" id="add-cert-panel">' in certs_html
            and '<summary class="btn primary">+ Hinzufügen</summary>' in certs_html
            and '+ Selbstsigniert hinzufügen' in certs_html
            and "+ Eigenes Zertifikat hinzufügen" in certs_html
            and 'data-cert-open="selfsigned"' in certs_html
            and 'data-cert-open="own"' in certs_html
            and '<dialog id="add-cert-dialog"' not in certs_html,
        )
        for field in ('name="csr_pem"', 'name="key_pem"', 'name="cert_pem"', 'name="chain_pem"'):
            check(f"Eigenes-Zertifikat-Formular enthält {field}", field in certs_html)
        check(
            "Zertifikate: alte Dauer-Formulare nicht mehr sichtbar",
            'action="/system/certificates/import" data-confirm' not in certs_html
            and "Zertifikat + Private-Key importieren" not in certs_html,
        )

        # ----------------------------------------------- Fixture + Import-Fehler
        pem = generate_fixtures()
        before_ids = {c["id"] for c in cert_list()}

        valid_fields = {
            "name": "p16-own",
            "csr_pem": pem["leaf.csr"],
            "key_pem": pem["leaf.key"],
            "cert_pem": pem["leaf.crt"],
            "chain_pem": pem["int.crt"],
        }
        _, query, _ = gui.submit(
            "/system/certificates/import",
            {**valid_fields, "key_pem": pem["int.key"]},
        )
        check(
            "Import mit falschem Key abgelehnt",
            bool(query.get("err")) and "passen nicht zusammen" in query.get("err", [""])[0],
            str(query)[:250],
        )
        _, query, _ = gui.submit(
            "/system/certificates/import",
            {**valid_fields, "csr_pem": pem["other.csr"]},
        )
        check(
            "Import mit falschem CSR abgelehnt",
            bool(query.get("err")) and "CSR und Private-Key" in query.get("err", [""])[0],
            str(query)[:250],
        )
        _, query, _ = gui.submit(
            "/system/certificates/import",
            {**valid_fields, "chain_pem": pem["root.crt"]},
        )
        check(
            "Import mit falschem Intermediate abgelehnt",
            bool(query.get("err")) and "Intermediate-Zertifikat" in query.get("err", [""])[0],
            str(query)[:250],
        )
        _, query, _ = gui.submit(
            "/system/certificates/import",
            {**valid_fields, "csr_pem": ""},
        )
        check(
            "Import ohne CSR abgelehnt",
            bool(query.get("err")) and "CSR (PEM) fehlt" in query.get("err", [""])[0],
            str(query)[:250],
        )
        _, query, _ = gui.submit(
            "/system/certificates/import",
            {**valid_fields, "chain_pem": ""},
        )
        check(
            "Import ohne Intermediate abgelehnt",
            bool(query.get("err")) and "Intermediate-Zertifikat (PEM) fehlt" in query.get("err", [""])[0],
            str(query)[:250],
        )
        check(
            "Fehlgeschlagene Importe legen keine Zertifikate an",
            {c["id"] for c in cert_list()} == before_ids,
        )

        # ---------------------------------------------------------- Import ok
        _, query, _ = gui.submit("/system/certificates/import", valid_fields)
        check(
            "Eigenes Zertifikat importieren ok",
            bool(query.get("ok")) and not query.get("err"),
            str(query)[:250],
        )
        own = by_name("p16-own")
        check(
            "Eigenes Zertifikat: Quelle, CSR, Chain, Fingerprint",
            own is not None
            and own.get("source") == "imported"
            and own.get("has_csr") is True
            and own.get("has_chain") is True
            and own.get("chain_count") == 1
            and bool(own.get("fingerprint_sha256"))
            and "p16.example.test" in str(own.get("san", ""))
            and "P16 Test Intermediate" in str(own.get("issuer", "")),
            str(own)[:500],
        )
        assert own is not None
        own_id = own["id"]
        for filename in ("cert.pem", "key.pem", "req.csr", "chain.pem", "meta.json"):
            perms = run(["sudo", "-n", "stat", "-c", "%a %U:%G", f"{STORE_DIR}/{own_id}/{filename}"]).stdout.strip()
            check(f"Datei {filename} 0600 root", perms == "600 root:root", perms)
        dir_perms = run(["sudo", "-n", "stat", "-c", "%a %U:%G", f"{STORE_DIR}/{own_id}"]).stdout.strip()
        check("Zertifikatsverzeichnis 0700 root", dir_perms == "700 root:root", dir_perms)

        _, html = gui.get("/system?tab=certs")
        check(
            "Liste zeigt eigenes Zertifikat mit CSR + Intermediate",
            "p16-own" in html
            and "Eigenes Zertifikat" in html
            and "CSR gespeichert" in html
            and "Intermediate (1)" in html,
        )

        # ---------------------------------------------------- Selbstsigniert ok
        _, query, _ = gui.submit(
            "/system/certificates/generate",
            {
                "name": "p16-self",
                "cn": "p16-self.local",
                "sans": "p16-self.local, 192.0.2.16",
                "days": "30",
            },
        )
        check(
            "Selbstsigniertes Zertifikat erzeugen ok",
            bool(query.get("ok")) and not query.get("err"),
            str(query)[:250],
        )
        own_self = by_name("p16-self")
        check(
            "Selbstsigniertes Zertifikat ohne CSR/Chain",
            own_self is not None
            and own_self.get("source") == "generated"
            and own_self.get("has_csr") is False
            and own_self.get("has_chain") is False
            and "192.0.2.16" in str(own_self.get("san", "")),
            str(own_self)[:400],
        )
        assert own_self is not None
        _, html = gui.get("/system?tab=certs")
        check(
            "Liste zeigt selbstsigniertes Zertifikat",
            "p16-self" in html and "Selbstsigniert" in html and "p16-own" in html,
        )

        # ------------------------------------------------------------- Löschen
        _, query, _ = gui.submit("/system/certificates/delete", {"id": own_self["id"]})
        check("Selbstsigniertes Zertifikat löschen ok", bool(query.get("ok")) and by_name("p16-self") is None)
        _, query, _ = gui.submit("/system/certificates/delete", {"id": own_id})
        check("Eigenes Zertifikat löschen ok", bool(query.get("ok")) and by_name("p16-own") is None)
        check(
            "Zertifikatsspeicher nach Cleanup wie vorher",
            {c["id"] for c in cert_list()} == before_ids,
        )
        _, html = gui.get("/system?tab=certs")
        check("Zertifikate-Seite nach Cleanup fehlerfrei", "flash err" not in html and "+ Eigenes Zertifikat hinzufügen" in html)

        print()
        if FAILURES:
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 16 live tests passed.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        FAILURES.append(f"FATAL {exc}")
        return 1
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
