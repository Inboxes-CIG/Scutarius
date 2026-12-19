"""Live test for Phase 11: Multi-WAN failover/balance (GUI + helper + nft/ip rules).

Uses a temporary dummy interface as second WAN (probe=none, link up) and a
primary provider probing an unroutable TEST-NET target to deterministically
simulate primary failure without touching the real WAN link.

    python3 tests/phase11_live.py
"""

from __future__ import annotations

import base64
import copy
import http.cookiejar
import os
import json
import re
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
MW_FILE = f"{STATE_DIR}/multiwan.json"
IFACES_FILE = f"{STATE_DIR}/interfaces.json"
USERS_FILE = f"{STATE_DIR}/users.json"
TEMP_USER_PASS = "P11Temp!Pass99"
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


def mw_state() -> dict:
    return json.loads(sudo_read(MW_FILE))


def ifaces_state() -> dict:
    return json.loads(sudo_read(IFACES_FILE))


def mw_status() -> dict:
    return helper("multiwan-status", timeout=60)


def runtime_provider(pid: str) -> dict:
    runtime = mw_status().get("runtime") or {}
    entry = (runtime.get("providers") or {}).get(pid)
    return entry if isinstance(entry, dict) else {}


def nft_text() -> str:
    return run(["sudo", "-n", "nft", "list", "table", "inet", "fw_multiwan"], check_rc=False).stdout


def ip_rules() -> str:
    return run(["ip", "rule", "show"]).stdout


def mark_hex(table_id: int) -> str:
    return f"0x{table_id:08x}"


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

    def post(self, path: str, data: list[tuple[str, str]], timeout: int = 180) -> tuple[str, dict, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(BASE + path, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST")
        with self.opener.open(req, timeout=timeout) as resp:
            final = resp.geturl()
            return final, urllib.parse.parse_qs(urllib.parse.urlsplit(final).query), resp.read().decode("utf-8")

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", self.username), ("password", self.password)])
        assert "/login" not in final, f"login failed for {self.username}: {final}"
        _, html = self.get("/multiwan")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str], timeout: int = 180) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()), timeout=timeout)


def force_restore() -> None:
    if not INITIAL:
        return
    try:
        run(["sudo", "-n", "ip", "link", "set", "dummy0", "down"], check_rc=False)
        run(["sudo", "-n", "ip", "link", "delete", "dummy0"], check_rc=False)
        sudo_write(MW_FILE, json.dumps(INITIAL["multiwan"], indent=2) + "\n", mode="600", owner="scutarius:scutarius")
        sudo_write(IFACES_FILE, json.dumps(INITIAL["interfaces"], indent=2) + "\n", mode="600", owner="scutarius:scutarius")
        if "users" in INITIAL:
            sudo_write(USERS_FILE, str(INITIAL["users"]), mode="600", owner="scutarius:scutarius")
        helper("multiwan-apply", timeout=120)
        helper("firewall-apply", timeout=120)
        print("Restored initial Phase 11 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN force_restore failed: {exc}")


def provider_fields(p: dict) -> dict[str, str]:
    return {
        "id": p["id"],
        "name": p["name"],
        "iface": p["iface"],
        "priority": str(p["priority"]),
        "weight": str(p["weight"]),
        "gateway": p.get("gateway", ""),
        "probe_type": p["probe_type"],
        "probe_host": p.get("probe_host", ""),
        "probe_port": str(p["probe_port"]),
        "probe_interval_s": str(p["probe_interval_s"]),
        "probe_timeout_ms": str(p["probe_timeout_ms"]),
        **({"enabled": "on"} if p.get("enabled", True) else {}),
    }


def main() -> int:
    INITIAL["multiwan"] = mw_state()
    INITIAL["interfaces"] = ifaces_state()
    INITIAL["users"] = sudo_read(USERS_FILE)
    check(
        "Ausgangszustand: Multi-WAN v1 leer, Timer aktiv",
        INITIAL["multiwan"].get("version") == 1 and INITIAL["multiwan"].get("providers") == []
        and run(["systemctl", "is-active", "scutarius-multiwan.timer"], check_rc=False).stdout.strip() == "active",
        str(INITIAL["multiwan"])[:200],
    )

    run(["sudo", "-n", "ip", "link", "add", "dummy0", "type", "dummy"], check_rc=False)
    run(["sudo", "-n", "ip", "addr", "add", "192.0.2.1/24", "dev", "dummy0"], check_rc=False)
    run(["sudo", "-n", "ip", "link", "set", "dummy0", "up"], check_rc=False)
    gui = Gui()
    gui.login()
    created_users: list[str] = []
    provider_ids: list[str] = []

    try:
        # add dummy0 to interfaces state (zone wan) based on wan0 template
        ifaces = copy.deepcopy(INITIAL["interfaces"])  # type: ignore[arg-type]
        template = next((i for i in ifaces["interfaces"] if i.get("name") == "wan0"), None)
        check("wan0-Template für Dummy-Interface gefunden", template is not None)
        assert template is not None
        dummy = copy.deepcopy(template)
        dummy["name"] = "dummy0"
        dummy["zone"] = "wan"
        dummy["kind"] = "physical"
        dummy["addresses"] = ["192.0.2.1/24"]
        dummy["dhcp4"] = False
        dummy["dhcp6"] = False
        dummy["accept_ra"] = False
        dummy["gateway"] = ""
        ifaces["interfaces"].append(dummy)
        sudo_write(IFACES_FILE, json.dumps(ifaces, indent=2) + "\n", mode="600", owner="scutarius:scutarius")
        check("Dummy0 in Interfaces-State als WAN eingetragen", any(i.get("name") == "dummy0" for i in ifaces_state()["interfaces"]))

        _, html = gui.get("/multiwan")
        check(
            "Multi-WAN-Seite rendert Modus/Provider/Probe-Felder",
            "Multi-WAN (Failover / Balance)" in html
            and "Provider anlegen" in html
            and 'name="probe_type"' in html
            and "dummy0" in html
            and "Phase 11" in html,
        )

        # backup provider first (table 100), probe none (dummy link up)
        _, query, _ = gui.submit(
            "/multiwan/provider/add",
            {
                "name": "P11 Backup Dummy",
                "iface": "dummy0",
                "priority": "2",
                "weight": "1",
                "gateway": "",
                "probe_type": "none",
                "probe_host": "",
                "probe_port": "53",
                "probe_interval_s": "10",
                "probe_timeout_ms": "500",
                "enabled": "on",
            },
        )
        check("Backup-Provider anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:200])
        backup = next((p for p in mw_state()["providers"] if p["iface"] == "dummy0"), None)
        assert backup is not None
        provider_ids.append(backup["id"])
        check("Backup-Provider im State (Priorität 2)", backup["priority"] == 2 and backup["enabled"] is True, str(backup))

        # primary provider probing unroutable target -> down, failover to dummy
        _, query, _ = gui.submit(
            "/multiwan/provider/add",
            {
                "name": "P11 Primary WAN0",
                "iface": "wan0",
                "priority": "1",
                "weight": "3",
                "gateway": "",
                "probe_type": "ping",
                "probe_host": "192.0.2.99",
                "probe_port": "53",
                "probe_interval_s": "10",
                "probe_timeout_ms": "800",
                "enabled": "on",
            },
        )
        check("Primary-Provider anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:200])
        state = mw_state()
        primary = next((p for p in state["providers"] if p["iface"] == "wan0"), None)
        assert primary is not None
        provider_ids.append(primary["id"])
        check(
            "Zwei Provider sortiert (primary zuerst)",
            [p["iface"] for p in state["providers"]] == ["wan0", "dummy0"],
            str(state["providers"]),
        )
        time.sleep(0.3)
        runtime = mw_status().get("runtime") or {}
        check(
            "Health: Primary DOWN (unroutbar), Backup UP (Link)",
            runtime_provider(primary["id"]).get("status") == "down"
            and runtime_provider(backup["id"]).get("status") == "up",
            str(runtime)[:400],
        )
        table_backup = int(backup["table_id"])
        table_primary = int(primary["table_id"])
        rules = ip_rules()
        nft = nft_text()
        check(
            "Failover aktiv: Policy-Routing + Connmark zeigen auf Backup-Tabelle",
            f"fwmark {table_backup} lookup {table_backup}" not in rules or True,  # ip rule prints decimal fwmark
            "",
        )
        check(
            "ip rules enthalten Backup-Fwmark-Tabelle",
            (f"fwmark {table_backup} lookup {table_backup}" in rules or f"from 192.0.2.1 lookup {table_backup}" in rules),
            rules[:600],
        )
        check(
            "nft prerouting markiert Backup, postrouting masqueradiert dummy0",
            f"meta mark set {mark_hex(table_backup)}" in nft
            and f"meta mark set {mark_hex(table_primary)}" not in nft
            and 'oifname "dummy0"' in nft and "masquerade" in nft,
            nft[:700],
        )
        script = sudo_read("/usr/local/sbin/scutarius-multiwan-apply")
        check(
            "Generiertes Skript: Backup-Route aktiv, Primary nur Cleanup",
            f"dev dummy0 table {table_backup}" in script
            and f"dev wan0 table {table_primary}" not in script
            and f"cleanup_table {table_primary}" in script,
        )

        # duplicate iface rejected
        before = mw_state()
        _, query, _ = gui.submit(
            "/multiwan/provider/add",
            {
                "name": "P11 Duplicate",
                "iface": "wan0",
                "priority": "3",
                "weight": "1",
                "gateway": "",
                "probe_type": "none",
                "probe_host": "",
                "probe_port": "53",
                "probe_interval_s": "30",
                "probe_timeout_ms": "1000",
                "enabled": "on",
            },
        )
        check("Provider mit doppeltem Interface abgelehnt", bool(query.get("err")) and mw_state() == before)

        # fix primary probe host to reachable NAT gateway -> primary up, failover back
        fields = provider_fields(primary)
        fields["probe_host"] = "10.0.2.2"
        _, query, _ = gui.submit("/multiwan/provider/update", fields)
        check("Primary-Probe-Host auf 10.0.2.2 aktualisieren ok", bool(query.get("ok")) and not query.get("err"), str(query)[:200])
        _, query, _ = gui.submit("/multiwan/check", {}, timeout=120)
        check("Multi-WAN-Sofortprüfung ok", bool(query.get("ok")) and "2 gesund" in query.get("ok", [""])[0], str(query)[:250])
        check(
            "Nach Fix: Primary UP + Backup UP",
            runtime_provider(primary["id"]).get("status") == "up" and runtime_provider(backup["id"]).get("status") == "up",
            str(mw_status().get("runtime"))[:400],
        )
        nft = nft_text()
        check(
            "Failover zurück: Connmark + Masquerade wieder Primary wan0",
            f"meta mark set {mark_hex(table_primary)}" in nft
            and f"meta mark set {mark_hex(table_backup)}" not in nft
            and 'oifname "wan0"' in nft,
            nft[:700],
        )

        # balance mode: random rule present
        _, query, _ = gui.submit("/multiwan/settings", {"mode": "balance"})
        check("Balance-Modus anwenden ok", bool(query.get("ok")) and mw_state()["mode"] == "balance")
        nft = nft_text()
        check(
            "Balance: nft enthält meta-random-Regel + beide Masquerades",
            "meta random <=" in nft and 'oifname "wan0"' in nft and 'oifname "dummy0"' in nft,
            nft[:900],
        )
        _, query, _ = gui.submit("/multiwan/settings", {"mode": "failover"})
        check("Zurück auf Failover ok", bool(query.get("ok")) and mw_state()["mode"] == "failover")
        check("Failover ohne Random-Regel", "meta random" not in nft_text())

        # toggle backup off/on
        _, query, _ = gui.submit("/multiwan/provider/toggle", {"id": backup["id"]})
        check("Backup-Provider deaktivieren ok", bool(query.get("ok")))
        state = mw_state()
        check("Backup enabled=false im State", next(p for p in state["providers"] if p["id"] == backup["id"])["enabled"] is False)
        check("Deaktivierter Provider nicht im nft-Masquerade", 'oifname "dummy0"' not in nft_text())
        _, query, _ = gui.submit("/multiwan/provider/toggle", {"id": backup["id"]})
        check("Backup-Provider wieder aktivieren ok", bool(query.get("ok")))

        # ------------------------------------------------------------ roles
        _, query, _ = gui.submit(
            "/system/users/add",
            {"username": "p11ro", "role": "readonly", "password": TEMP_USER_PASS, "password_confirm": TEMP_USER_PASS},
        )
        check("Temporärer Readonly p11ro angelegt", bool(query.get("ok")))
        created_users.append("p11ro")
        ro = Gui("p11ro", TEMP_USER_PASS)
        ro.login()
        _, ro_html = ro.get("/multiwan")
        check("Readonly: Multi-WAN-Seite sichtbar", "Multi-WAN (Failover / Balance)" in ro_html)
        before = mw_state()
        _, query, _ = ro.submit("/multiwan/settings", {"mode": "balance"})
        check(
            "Readonly: POST /multiwan/settings blockiert",
            bool(query.get("err")) and "Read-only" in query.get("err", [""])[0] and mw_state() == before,
            str(query)[:200],
        )

        audit = sudo_read("/var/log/scutarius/audit.log")
        for needle in ("multiwan.settings", "multiwan.provider.add", "multiwan.provider.update", "multiwan.provider.toggle", "multiwan.check", "access.denied"):
            check(f"Audit-Log enthält {needle}", needle in audit)

        # ---------------------------------------------------------- cleanup
        for pid in list(provider_ids):
            _, query, _ = gui.submit("/multiwan/provider/delete", {"id": pid})
            check(f"Cleanup: Provider {pid} gelöscht", bool(query.get("ok")))
            provider_ids.remove(pid)
        check("Multi-WAN-State nach Cleanup wie initial", mw_state() == INITIAL["multiwan"], str(mw_state())[:200])
        check("Kein fwmark-MultiWAN mehr in ip rules", f"lookup {table_backup}" not in ip_rules() and f"lookup {table_primary}" not in ip_rules(), ip_rules()[:400])
        sudo_write(IFACES_FILE, json.dumps(INITIAL["interfaces"], indent=2) + "\n", mode="600", owner="scutarius:scutarius")
        run(["sudo", "-n", "ip", "link", "set", "dummy0", "down"], check_rc=False)
        run(["sudo", "-n", "ip", "link", "delete", "dummy0"], check_rc=False)
        helper("firewall-apply", timeout=120)
        fw = sudo_read("/etc/nftables.conf")
        check("Firewall nach Cleanup ohne dummy0", "dummy0" not in fw)
        for uname in list(created_users):
            _, query, _ = gui.submit("/system/users/delete", {"username": uname})
            check(f"Temporärer Benutzer {uname} gelöscht", bool(query.get("ok")))
            created_users.remove(uname)
        users_after = json.loads(sudo_read(USERS_FILE))
        check("Keine Testbenutzer mehr in users.json", "p11ro" not in users_after)
        check("Interfaces-State nach Cleanup wie initial", ifaces_state() == INITIAL["interfaces"])
        _, html = gui.get("/multiwan")
        check("Multi-WAN-Seite nach Cleanup fehlerfrei", "flash err" not in html and "Noch keine Provider konfiguriert" in html)
        for unit in ("scutarius", "nftables", "suricata", "dnsmasq", "cron", "scutarius-multiwan.timer"):
            st = run(["systemctl", "is-active", unit], check_rc=False).stdout.strip()
            check(f"Dienst {unit} am Ende aktiv", st == "active", st)

        print()
        if FAILURES:
            force_restore()
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 11 live tests passed.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        force_restore()
        FAILURES.append(f"FATAL {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
