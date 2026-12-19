"""Live test for Phase 10: configuration backups (create/download/restore).

Runs on fw01 against https://192.168.56.10:8443. Creates real backups via
GUI + helper, downloads them, mutates state, restores (including
restore-without-secrets and a rollback case with an invalid restored state),
tests inspection/prune/roles/audit and cleans up all test data.

    python3 tests/phase10_live.py
"""

from __future__ import annotations

import base64
import hashlib
import http.cookiejar
import io
import os
import json
import re
import ssl
import subprocess
import tarfile
import time
import urllib.parse
import urllib.request
import uuid

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")
STATE_DIR = "/etc/scutarius"
TEMP_USER_PASS = "P10Temp!Pass99"
FAILURES: list[str] = []
INITIAL: dict[str, object] = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(cmd: list[str], check_rc: bool = True, timeout: int = 180, input_text: str | None = None) -> subprocess.CompletedProcess:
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


def helper_raw(action: str, *args: str, input_text: str | None = None, timeout: int = 180) -> tuple[int, dict]:
    proc = run(
        ["sudo", "-n", "/usr/local/sbin/scutarius-root", action, *args],
        check_rc=False,
        input_text=input_text,
        timeout=timeout,
    )
    try:
        return proc.returncode, json.loads(proc.stdout)
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON: {proc.stdout[:200]} {proc.stderr[:200]}") from exc


def helper(action: str, *args: str, input_text: str | None = None, timeout: int = 180) -> dict:
    rc, data = helper_raw(action, *args, input_text=input_text, timeout=timeout)
    if rc != 0 or data.get("ok") is False:
        raise RuntimeError(f"helper {action} failed rc={rc}: {data.get('error') or data}")
    return data


def jstate(name: str) -> dict:
    return json.loads(sudo_read(f"{STATE_DIR}/{name}.json"))


def backup_list() -> list[dict]:
    return helper("config-backup-list", timeout=60)["backups"]


def rebuild_tar(files: dict[str, bytes], schema_version: int = 11) -> bytes:
    entries = [
        {
            "path": path,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "category": "state" if path.startswith("state/") else "system",
            "sensitive": False,
        }
        for path, data in sorted(files.items())
    ]
    manifest = {
        "format_version": 1,
        "created_at": 1797000000,
        "hostname": "fw01",
        "schema_version": schema_version,
        "include_system": True,
        "include_secrets": True,
        "files": entries,
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        body = (json.dumps(manifest) + "\n").encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
        for path, data in sorted(files.items()):
            info = tarfile.TarInfo(path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def unpack_tar(data: bytes) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member in tar.getmembers():
            if member.isfile() and member.name != "manifest.json":
                handle = tar.extractfile(member)
                files[member.name] = handle.read() if handle else b""
    return files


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

    def get_bytes(self, path: str, timeout: int = 120) -> tuple[dict, bytes]:
        with self.opener.open(BASE + path, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return headers, resp.read()

    def post(self, path: str, data: list[tuple[str, str]], timeout: int = 180) -> tuple[str, dict, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(
            BASE + path,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(req, timeout=timeout) as resp:
            return resp.geturl(), urllib.parse.parse_qs(urllib.parse.urlsplit(resp.geturl()).query), resp.read().decode("utf-8")

    def post_multipart(self, path: str, fields: dict[str, str], file_field: str, filename: str, data: bytes, timeout: int = 300) -> tuple[str, dict, str]:
        boundary = "----scutarius-p10-" + uuid.uuid4().hex
        chunks: list[bytes] = []
        for key, value in fields.items():
            chunks.append(f"--{boundary}\r\n".encode())
            chunks.append(f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode())
            chunks.append(f"{value}\r\n".encode())
        chunks.append(f"--{boundary}\r\n".encode())
        chunks.append(
            f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"\r\n'.encode()
        )
        chunks.append(b"Content-Type: application/gzip\r\n\r\n")
        chunks.append(data)
        chunks.append(f"\r\n--{boundary}--\r\n".encode())
        body = b"".join(chunks)
        req = urllib.request.Request(
            BASE + path,
            data=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method="POST",
        )
        with self.opener.open(req, timeout=timeout) as resp:
            final = resp.geturl()
            return final, urllib.parse.parse_qs(urllib.parse.urlsplit(final).query), resp.read().decode("utf-8")

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", self.username), ("password", self.password)])
        assert "/login" not in final, f"login failed for {self.username}: {final}"
        _, html = self.get("/system?tab=backup")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str], timeout: int = 180) -> tuple[str, dict, str]:
        data = [("csrf", self.csrf)] + [(k, v) for k, v in fields.items()]
        return self.post(path, data, timeout=timeout)


def force_restore() -> None:
    if not INITIAL:
        return
    try:
        for name in ("dns-filter", "monitoring", "scripts", "netwatch"):
            if name in INITIAL:
                sudo_write(
                    f"{STATE_DIR}/{name}.json",
                    json.dumps(INITIAL[name], indent=2, ensure_ascii=False) + "\n",
                    mode="600",
                    owner="scutarius:scutarius",
                )
        if "users" in INITIAL:
            sudo_write(f"{STATE_DIR}/users.json", str(INITIAL["users"]), mode="600", owner="scutarius:scutarius")
        helper("scripts-apply")
        helper("dns-filter-apply")
        helper("monitoring-apply", input_text="{}")
        helper("netwatch-apply")
        helper("firewall-apply")
        for item in backup_list():
            helper("config-backup-delete", item["id"], timeout=30)
        print("Restored initial Phase 10 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN force_restore failed: {exc}")


def main() -> int:
    for name in ("dns-filter", "monitoring", "scripts", "netwatch"):
        INITIAL[name] = jstate(name)
    INITIAL["users"] = sudo_read(f"{STATE_DIR}/users.json")
    INITIAL["dns_conf"] = sudo_read("/etc/dnsmasq.d/scutarius-filter.conf")
    initial_backups = backup_list()
    check(
        "Ausgangszustand: Schema vorhanden, keine/keine neuen Backups",
        len(initial_backups) == 0,
        f"count={len(initial_backups)}",
    )
    check(
        "Ausgangszustand: DNS-Filter + Monitoring deaktiviert",
        INITIAL["dns-filter"]["enabled"] is False  # type: ignore[index]
        and INITIAL["monitoring"]["snmp"]["enabled"] is False  # type: ignore[index]
        and INITIAL["monitoring"]["webhook"]["enabled"] is False,  # type: ignore[index]
    )

    gui = Gui()
    gui.login()
    created_users: list[str] = []

    try:
        _, html = gui.get("/system?tab=backup")
        check(
            "Backup-Seite rendert Erstellen/Liste/Prüfen/Restore",
            "Konfigurations-Backup erstellen" in html
            and "Gespeicherte Backups" in html
            and "Archiv nur prüfen" in html
            and "Wiederherstellen" in html
            and "Backup &amp; Restore" in html
            and "Zeitgesteuerte Backups &amp; Aufbewahrung" in html
            and "Noch keine Konfigurations-Backups gespeichert" in html,
        )

        # ------------------------------------------------------------ create
        _, query, _ = gui.submit(
            "/system/backup/create",
            {"include_system": "on", "include_secrets": "on"},
        )
        check("Backup via GUI erstellen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        items = backup_list()
        check("Ein Backup ist gelistet + gültig", len(items) == 1 and items[0]["valid"] is True and items[0]["size"] > 1000, str(items)[:300])
        backup_a = items[0]["id"]
        summary_a = items[0].get("summary") or {}
        check(
            "Backup A: Manifest-Summary (Dateien/Kategorien/Schema)",
            summary_a.get("files", 0) >= 20
            and summary_a.get("schema_version", 0) >= 11
            and summary_a.get("categories", {}).get("state", 0) >= 20
            and summary_a.get("sensitive_files", 0) >= 5
            and summary_a.get("restore_files", 0) >= 20,
            str(summary_a)[:400],
        )
        perms = run(["sudo", "-n", "stat", "-c", "%a %U", f"/etc/scutarius/backups/{backup_a}"]).stdout.strip()
        check("Backup-Datei 0600 root", perms == "600 root", perms)

        # download via GUI + helper consistency
        headers, downloaded = gui.get_bytes(f"/system/backup/download?id={urllib.parse.quote(backup_a)}")
        check(
            "Download via GUI liefert .tar.gz mit Disposition",
            downloaded.startswith(b"\x1f\x8b")
            and backup_a in headers.get("content-disposition", "")
            and len(downloaded) > 1000,
            f"len={len(downloaded)} disp={headers.get('content-disposition')}",
        )
        read_res = helper("config-backup-read", backup_a, timeout=60)
        helper_bytes = base64.b64decode(read_res["content_b64"])
        check("Download-Bytes identisch zu Helper-Read (SHA-256)", hashlib.sha256(downloaded).hexdigest() == hashlib.sha256(helper_bytes).hexdigest())
        files_a = unpack_tar(downloaded)
        check(
            "Archiv enthält Kern-State/Systemdateien",
            "state/config.json" in files_a
            and "state/monitoring.json" in files_a
            and "state/dns-filter.json" in files_a
            and "nftables.conf" in files_a
            and "netplan/60-scutarius.yaml" in files_a
            and "tls/key.pem" in files_a,
            ", ".join(sorted(files_a)[:12]),
        )

        # backup without secrets/system
        tiny = helper(
            "config-backup-create",
            input_text=json.dumps({"include_system": False, "include_secrets": False}),
            timeout=60,
        )
        backup_b = tiny["id"]
        check(
            "Backup ohne System/Geheimnisse: keine sensiblen Dateien",
            tiny["summary"]["sensitive_files"] == 0
            and "state/users.json" not in unpack_tar(base64.b64decode(helper("config-backup-read", backup_b)["content_b64"])),
            str(tiny["summary"])[:300],
        )
        _, _, html = gui.submit("/system/backup/delete", {"id": backup_b})
        check("Backup B via GUI löschen ok", not any(i["id"] == backup_b for i in backup_list()))

        # ------------------------------------------------------------ inspect
        _, _, html = gui.post_multipart(
            "/system/backup/inspect",
            {"csrf": gui.csrf},
            "archive",
            backup_a,
            downloaded,
            timeout=120,
        )
        check(
            "GUI-Prüfung zeigt SHA + Summary",
            "Archivprüfung" in html
            and hashlib.sha256(downloaded).hexdigest() in html
            and "wiederherstellbar" in html
            and "Geheimnisse" in html,
        )

        tampered = dict(files_a)
        original_cfg = tampered["state/config.json"]
        evil_cfg = b'{"site_name":"evil"}'
        tampered["state/config.json"] = evil_cfg + b" " * (len(original_cfg) - len(evil_cfg))
        buf = io.BytesIO()
        good_manifest_entries = [
            {"path": p, "size": len(d), "sha256": hashlib.sha256(files_a[p]).hexdigest(), "category": "state", "sensitive": False}
            for p, d in sorted(files_a.items())
        ]
        manifest_bad = {"format_version": 1, "created_at": 1797000000, "hostname": "fw01", "schema_version": 11, "files": good_manifest_entries}
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            body = (json.dumps(manifest_bad) + "\n").encode()
            info = tarfile.TarInfo("manifest.json"); info.size = len(body); tar.addfile(info, io.BytesIO(body))
            for path, data in sorted(tampered.items()):
                info = tarfile.TarInfo(path); info.size = len(data); tar.addfile(info, io.BytesIO(data))
        rc, bad_inspect = helper_raw(
            "config-backup-inspect",
            input_text=json.dumps({"content_b64": base64.b64encode(buf.getvalue()).decode()}),
            timeout=60,
        )
        check(
            "Helper lehnt manipulierte Prüfsumme ab",
            bad_inspect.get("ok") is False and "Pruefsumme" in bad_inspect.get("error", ""),
            str(bad_inspect)[:250],
        )

        trav_files = dict(files_a)
        trav_entries = [
            {"path": "../evil", "size": 3, "sha256": hashlib.sha256(b"bad").hexdigest(), "category": "other", "sensitive": False}
        ] + good_manifest_entries
        trav_manifest = {"format_version": 1, "created_at": 1797000000, "hostname": "fw01", "schema_version": 11, "files": trav_entries}
        buf2 = io.BytesIO()
        with tarfile.open(fileobj=buf2, mode="w:gz") as tar:
            body = (json.dumps(trav_manifest) + "\n").encode()
            info = tarfile.TarInfo("manifest.json"); info.size = len(body); tar.addfile(info, io.BytesIO(body))
            info = tarfile.TarInfo("../evil"); info.size = 3; tar.addfile(info, io.BytesIO(b"bad"))
            for path, data in sorted(trav_files.items()):
                info = tarfile.TarInfo(path); info.size = len(data); tar.addfile(info, io.BytesIO(data))
        rc, trav_inspect = helper_raw(
            "config-backup-inspect",
            input_text=json.dumps({"content_b64": base64.b64encode(buf2.getvalue()).decode()}),
            timeout=60,
        )
        check(
            "Helper lehnt Traversal-Pfad im Archiv ab",
            trav_inspect.get("ok") is False and "nicht erlaubt" in trav_inspect.get("error", ""),
            str(trav_inspect)[:250],
        )

        # ------------------------------------------------------------ mutate
        _, query, _ = gui.submit("/dnsfilter/custom/add", {"kind": "block", "domains": "ads.p10.test"})
        check("Mutation: DNS-Custom-Block hinzugefügt", bool(query.get("ok")))
        mon = jstate("monitoring")
        _, query, _ = gui.submit(
            "/system/monitoring/snmp",
            {
                "enabled": "",
                "community": "mutated9",
                "allowed": "\n".join(mon["snmp"]["allowed_networks"]),
                "contact": mon["snmp"]["contact"],
                "location": mon["snmp"]["location"],
            },
        )
        check("Mutation: SNMP-Community geändert", bool(query.get("ok")))
        check(
            "Mutationen aktiv",
            "ads.p10.test" in jstate("dns-filter")["custom_block"]
            and jstate("monitoring")["snmp"]["community"] == "mutated9",
        )

        # restore without confirm (GUI) must fail
        dns_before = jstate("dns-filter")
        _, query, _ = gui.post_multipart(
            "/system/backup/restore",
            {"csrf": gui.csrf, "restore_secrets": "on"},
            "archive",
            backup_a,
            downloaded,
            timeout=120,
        )
        check("GUI-Restore ohne Bestätigung abgelehnt", bool(query.get("err")) and "nicht bestätigt" in query.get("err", [""])[0])
        check("State nach abgelehntem Restore unverändert", jstate("dns-filter") == dns_before)

        # restore without secrets: dns (non-sensitive) reverts, monitoring (sensitive) stays mutated
        restore_ns = helper(
            "config-backup-restore",
            input_text=json.dumps(
                {
                    "content_b64": base64.b64encode(downloaded).decode(),
                    "confirm": True,
                    "restore_secrets": False,
                }
            ),
            timeout=600,
        )
        check(
            "Restore ohne Geheimnisse ok + Pre-Backup erstellt",
            restore_ns.get("ok") is True
            and bool(restore_ns.get("pre_backup"))
            and restore_ns.get("pre_backup") != backup_a
            and any(i["id"] == restore_ns["pre_backup"] for i in backup_list()),
            str(restore_ns)[:350],
        )
        check(
            "Restore ohne Geheimnisse: DNS revertiert, Monitoring-Community bleibt mutiert",
            "ads.p10.test" not in jstate("dns-filter")["custom_block"]
            and jstate("monitoring")["snmp"]["community"] == "mutated9",
            f"dns={jstate('dns-filter')['custom_block']} comm={jstate('monitoring')['snmp']['community']}",
        )
        check(
            "Restore ohne Geheimnisse meldet übersprungene sensitive Dateien",
            "state/monitoring.json" in restore_ns.get("skipped_sensitive", []),
            str(restore_ns.get("skipped_sensitive"))[:250],
        )

        # full restore via GUI (also covers the GUI restore path + audit)
        _, query, _ = gui.post_multipart(
            "/system/backup/restore",
            {"csrf": gui.csrf, "confirm": "on", "restore_secrets": "on"},
            "archive",
            backup_a,
            downloaded,
            timeout=600,
        )
        check(
            "Vollrestore via GUI ok",
            bool(query.get("ok")) and "Wiederherstellung abgeschlossen" in query.get("ok", [""])[0],
            str(query)[:300],
        )
        check(
            "Nach Vollrestore: States wie initial (DNS + Monitoring)",
            jstate("dns-filter") == INITIAL["dns-filter"] and jstate("monitoring") == INITIAL["monitoring"],
            f"dns={jstate('dns-filter')} mon_snmp={jstate('monitoring')['snmp']}",
        )
        check(
            "Nach Vollrestore: DNS-Drop-in wie initial",
            sudo_read("/etc/dnsmasq.d/scutarius-filter.conf") == INITIAL["dns_conf"],
        )
        restore_full = {"warnings": []}

        # ------------------------------------------------------------- rollback
        _, query, _ = gui.submit("/dnsfilter/custom/add", {"kind": "block", "domains": "rollback.p10.test"})
        check("Rollback-Vorbereitung: DNS-Mutation", bool(query.get("ok")))
        mutated_dns = jstate("dns-filter")
        broken_files = dict(files_a)
        broken_state = json.loads(broken_files["state/dns-filter.json"].decode())
        broken_state["mode"] = "drop"
        broken_files["state/dns-filter.json"] = (json.dumps(broken_state) + "\n").encode()
        broken_bytes = rebuild_tar(broken_files, schema_version=11)
        rc, broken_res = helper_raw(
            "config-backup-restore",
            input_text=json.dumps(
                {"content_b64": base64.b64encode(broken_bytes).decode(), "confirm": True, "restore_secrets": True}
            ),
            timeout=600,
        )
        check(
            "Restore mit ungültigem State schlägt fehl",
            broken_res.get("ok") is False and "Restore fehlgeschlagen" in broken_res.get("error", ""),
            str(broken_res)[:400],
        )
        check(
            "Rollback stellt mutierten Ausgangszustand wieder her",
            jstate("dns-filter") == mutated_dns,
            f"now={jstate('dns-filter')} expected={mutated_dns}",
        )
        # clean the mutation back via a good restore through the helper
        gui.post_multipart(
            "/system/backup/restore",
            {"csrf": gui.csrf, "confirm": "on", "restore_secrets": "on"},
            "archive",
            backup_a,
            downloaded,
            timeout=600,
        )
        check("Erneuter GUI-Vollrestore nach Rollback ok + State initial", jstate("dns-filter") == INITIAL["dns-filter"])

        # ------------------------------------------------------------ roles
        _, query, _ = gui.submit(
            "/system/users/add",
            {"username": "p10ops", "role": "operator", "password": TEMP_USER_PASS, "password_confirm": TEMP_USER_PASS},
        )
        check("Temporärer Operator p10ops angelegt", bool(query.get("ok")))
        created_users.append("p10ops")
        ops = Gui("p10ops", TEMP_USER_PASS)
        ops.login()
        final, ops_html = ops.get("/system?tab=backup")
        ops_q = urllib.parse.parse_qs(urllib.parse.urlsplit(final).query)
        check(
            "Operator: /system Backup blockiert (Admin-only)",
            bool(ops_q.get("err")) and "Keine Berechtigung" in ops_q.get("err", [""])[0],
            final,
        )
        before_count = len(backup_list())
        final, query, _ = ops.submit("/system/backup/create", {"include_system": "on", "include_secrets": "on"})
        check(
            "Operator: POST Backup-Erstellung blockiert",
            bool(query.get("err")) and "Keine Berechtigung" in query.get("err", [""])[0] and len(backup_list()) == before_count,
            str(query)[:200],
        )

        _, query, _ = gui.submit(
            "/system/users/add",
            {"username": "p10ro", "role": "readonly", "password": TEMP_USER_PASS, "password_confirm": TEMP_USER_PASS},
        )
        check("Temporärer Readonly p10ro angelegt", bool(query.get("ok")))
        created_users.append("p10ro")
        ro = Gui("p10ro", TEMP_USER_PASS)
        ro.login()
        final, query, _ = ro.submit("/system/backup/create", {"include_system": "on", "include_secrets": "on"})
        check(
            "Readonly: POST Backup-Erstellung blockiert",
            bool(query.get("err")) and any(w in query.get("err", [""])[0] for w in ("Read-only", "Keine Berechtigung")),
            str(query)[:200],
        )

        audit = sudo_read("/var/log/scutarius/audit.log")
        for needle in (
            "system.backup.create",
            "system.backup.download",
            "system.backup.delete",
            "system.backup.inspect",
            "system.backup.restore",
            "access.denied",
        ):
            check(f"Audit-Log enthält {needle}", needle in audit)

        # ------------------------------------------------------------- prune
        for _i in range(3):
            helper(
                "config-backup-create",
                input_text=json.dumps({"include_system": False, "include_secrets": False}),
                timeout=60,
            )
        count_before_prune = len(backup_list())
        check("Vor Prune mehrere Backups vorhanden", count_before_prune >= 5, f"count={count_before_prune}")
        _, query, _ = gui.submit("/system/backup/prune", {"keep": "3"})
        check("GUI-Prune ok", bool(query.get("ok")) and "alte(s) Backup(s) gelöscht" in query.get("ok", [""])[0], str(query)[:250])
        after_prune = backup_list()
        check("Nach Prune genau 3 Backups übrig", len(after_prune) == 3, f"count={len(after_prune)}")
        _, query, _ = gui.submit("/system/backup/prune", {"keep": "abc"})
        check("Prune mit ungültiger Zahl abgelehnt", bool(query.get("err")))

        # ------------------------------------------------------------ cleanup
        for item in list(backup_list()):
            helper("config-backup-delete", item["id"], timeout=30)
        check("Alle Test-Backups gelöscht (Liste leer)", backup_list() == [])
        check(
            "States nach Cleanup wie initial",
            jstate("dns-filter") == INITIAL["dns-filter"]
            and jstate("monitoring") == INITIAL["monitoring"]
            and jstate("scripts") == INITIAL["scripts"]
            and jstate("netwatch") == INITIAL["netwatch"],
        )
        for uname in list(created_users):
            _, query, _ = gui.submit("/system/users/delete", {"username": uname})
            check(f"Temporärer Benutzer {uname} gelöscht", bool(query.get("ok")))
            created_users.remove(uname)
        users_after = json.loads(sudo_read(f"{STATE_DIR}/users.json"))
        check("Keine Testbenutzer mehr in users.json", "p10ops" not in users_after and "p10ro" not in users_after)
        for unit in ("scutarius", "nftables", "suricata", "dnsmasq", "rsyslog", "ocserv", "strongswan", "wg-quick@wg0", "cron", "scutarius-netwatch.timer"):
            state = run(["systemctl", "is-active", unit], check_rc=False).stdout.strip()
            check(f"Dienst {unit} am Ende aktiv", state == "active", state)
        _, html = gui.get("/system?tab=backup")
        check("Backup-Seite nach Cleanup fehlerfrei", "flash err" not in html and "Noch keine Konfigurations-Backups gespeichert" in html)

        print()
        if FAILURES:
            force_restore()
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 10 live tests passed.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        force_restore()
        FAILURES.append(f"FATAL {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
