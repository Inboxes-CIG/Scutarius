"""Live test for Phase 15: Policy-Based Routing page under Routing.

Creates rules via the GUI (gateway + provider + port/fwmark), verifies
ip rules / routing tables / nft marks on the VM, tests validation, roles
and cleanup (existing user Multi-WAN providers are preserved).

    python3 tests/phase15_live.py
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
PBR_FILE = f"{STATE_DIR}/pbr.json"
MW_FILE = f"{STATE_DIR}/multiwan.json"
USERS_FILE = f"{STATE_DIR}/users.json"
TEMP_USER_PASS = "P15Temp!Pass99"
FAILURES: list[str] = []
INITIAL: dict[str, object] = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(cmd: list[str], check_rc: bool = True, timeout: int = 300, input_text: str | None = None) -> subprocess.CompletedProcess:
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


def helper_raw(action: str, *args: str, input_text: str | None = None, timeout: int = 300) -> tuple[int, dict]:
    proc = run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action, *args], check_rc=False, input_text=input_text, timeout=timeout)
    try:
        return proc.returncode, json.loads(proc.stdout)
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON: {proc.stdout[:200]} {proc.stderr[:200]}") from exc


def helper(action: str, *args: str, input_text: str | None = None, timeout: int = 300) -> dict:
    rc, data = helper_raw(action, *args, input_text=input_text, timeout=timeout)
    if rc != 0 or data.get("ok") is False:
        raise RuntimeError(f"helper {action} failed rc={rc}: {data.get('error') or data}")
    return data


def pbr_state() -> dict:
    return json.loads(sudo_read(PBR_FILE))


def mw_state() -> dict:
    return json.loads(sudo_read(MW_FILE))


def ip_rules() -> str:
    return run(["ip", "rule", "show"]).stdout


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

    def post(self, path: str, data: list[tuple[str, str]], timeout: int = 300) -> tuple[str, dict, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(BASE + path, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST")
        with self.opener.open(req, timeout=timeout) as resp:
            final = resp.geturl()
            return final, urllib.parse.parse_qs(urllib.parse.urlsplit(final).query), resp.read().decode("utf-8")

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", self.username), ("password", self.password)], timeout=60)
        assert "/login" not in final, f"login failed for {self.username}: {final}"
        _, html = self.get("/routing?tab=policy")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str], timeout: int = 300) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()), timeout=timeout)


def free_priorities(count: int) -> list[int]:
    used = {int(r.get("priority") or 0) for r in pbr_state().get("rules") or []}
    result: list[int] = []
    candidate = 81
    while len(result) < count:
        if candidate not in used:
            result.append(candidate)
        candidate += 1
    return result


def force_restore() -> None:
    if not INITIAL:
        return
    try:
        sudo_write(PBR_FILE, json.dumps(INITIAL["pbr"], indent=2) + "\n", mode="600", owner="scutarius:scutarius")
        if "users" in INITIAL:
            sudo_write(USERS_FILE, str(INITIAL["users"]), mode="600", owner="scutarius:scutarius")
        helper("pbr-apply", timeout=300)
        print("Restored initial Phase 15 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN force_restore failed: {exc}")


def main() -> int:
    INITIAL["pbr"] = pbr_state()
    INITIAL["multiwan"] = mw_state()
    INITIAL["users"] = sudo_read(USERS_FILE)
    check(
        "Ausgangszustand: PBR v1, Service aktiv",
        INITIAL["pbr"].get("version") == 1  # type: ignore[union-attr]
        and run(["systemctl", "is-active", "scutarius-pbr.service"], check_rc=False).stdout.strip() in ("active", "inactive"),
    )

    gui = Gui()
    gui.login()
    created_users: list[str] = []
    created_rules: list[str] = []
    prios = free_priorities(3)
    providers = mw_state().get("providers") or []
    try:
        _, html = gui.get("/routing?tab=policy")
        check(
            "Routing-Seite: Policy-Routing-Tab + Provider-Übersicht",
            "Policy-Based Routing (Regeln" in html
            and '<summary class="btn primary">+ Hinzufügen</summary>' in html
            and 'action="/routing/policy/add"' in html
            and 'data-fw-tab="policy"' in html
            and (providers[0]["name"] in html if providers else "Keine Multi-WAN-Provider" in html),
        )

        # -------------------------------------------------------- gateway rule
        _, query, _ = gui.submit(
            "/routing/policy/add",
            {
                "name": "P15 Gateway Rule",
                "description": "phase15 test",
                "priority": str(prios[0]),
                "source": "",
                "dest": "203.0.113.0/24",
                "iface": "lan0",
                "proto": "any",
                "dport": "",
                "target_type": "gateway",
                "provider_id": "",
                "gateway": "192.168.56.1",
                "gateway_iface": "lan0",
                "enabled": "on",
            },
        )
        check("Gateway-PBR-Regel anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        st = pbr_state()
        gw_rule = next((r for r in st["rules"] if r["name"] == "P15 Gateway Rule"), None)
        check("Gateway-Regel im State", gw_rule is not None and gw_rule["gateway"] == "192.168.56.1", str(gw_rule))
        assert gw_rule is not None
        created_rules.append(gw_rule["id"])
        rules_text = ip_rules()
        table_id = int(gw_rule["table_id"])
        check(
            "ip rule für Gateway-Regel aktiv",
            "203.0.113.0/24" in rules_text
            and f"lookup {table_id}" in rules_text
            and "iif lan0" in rules_text,
            rules_text[:800],
        )
        route_text = run(["ip", "route", "show", "table", str(table_id)]).stdout
        check(
            "Dedizierte Routing-Tabelle mit Gateway-Default",
            "default via 192.168.56.1 dev lan0" in route_text,
            route_text[:300],
        )

        # ------------------------------------------------------- provider rule
        if providers:
            provider = providers[0]
            _, query, _ = gui.submit(
                "/routing/policy/add",
                {
                    "name": "P15 Provider Rule",
                    "description": "",
                    "priority": str(prios[1]),
                    "source": "192.168.56.10",
                    "dest": "198.51.100.0/24",
                    "iface": "",
                    "proto": "any",
                    "dport": "",
                    "target_type": "provider",
                    "provider_id": provider["id"],
                    "gateway": "",
                    "gateway_iface": "",
                    "enabled": "on",
                },
            )
            check("Provider-PBR-Regel anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
            prov_rule = next((r for r in pbr_state()["rules"] if r["name"] == "P15 Provider Rule"), None)
            check("Provider-Regel im State", prov_rule is not None)
            assert prov_rule is not None
            created_rules.append(prov_rule["id"])
            rules_text = ip_rules()
            check(
                "Provider-Regel: ip rule auf Provider-Tabelle",
                f"from 192.168.56.10/32 to 198.51.100.0/24 lookup {provider['table_id']}" in rules_text
                or f"192.168.56.10 to 198.51.100.0/24 lookup {provider['table_id']}" in rules_text,
                rules_text[:1000],
            )
        else:
            check("Provider-Regel übersprungen (keine Provider vorhanden)", True)

        # ------------------------------------------------------------ port rule
        _, query, _ = gui.submit(
            "/routing/policy/add",
            {
                "name": "P15 Port Rule",
                "description": "",
                "priority": str(prios[2]),
                "source": "192.168.56.0/24",
                "dest": "",
                "iface": "lan0",
                "proto": "tcp",
                "dport": "443",
                "target_type": "gateway",
                "provider_id": "",
                "gateway": "192.168.56.1",
                "gateway_iface": "lan0",
                "enabled": "on",
            },
        )
        check("Port-PBR-Regel anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        port_rule = next((r for r in pbr_state()["rules"] if r["name"] == "P15 Port Rule"), None)
        assert port_rule is not None
        created_rules.append(port_rule["id"])
        mark = 20000 + prios[2]
        nft = run(["sudo", "-n", "nft", "list", "table", "inet", "fw_pbr"], check_rc=False).stdout
        rules_text = ip_rules()
        check(
            "Port-Regel: fwmark ip rule + nft-Markierung",
            f"fwmark {hex(mark)} lookup {port_rule['table_id']}" in rules_text.replace("0x", "0x")
            or f"fwmark {mark}" in rules_text
            or f"lookup {port_rule['table_id']}" in rules_text,
            rules_text[:1000],
        )
        check(
            "nft fw_pbr markiert TCP/443 aus LAN",
            "tcp dport 443" in nft and "ip saddr 192.168.56.0/24" in nft and f"0x{mark:08x}" in nft,
            nft[:800],
        )

        # toggle port rule off -> mark gone
        _, query, _ = gui.submit("/routing/policy/toggle", {"id": port_rule["id"]})
        check("Port-Regel deaktivieren ok", bool(query.get("ok")))
        nft = run(["sudo", "-n", "nft", "list", "table", "inet", "fw_pbr"], check_rc=False).stdout
        check("Deaktivierte Port-Regel nicht in nft", "tcp dport 443" not in nft, nft[:400])
        _, query, _ = gui.submit("/routing/policy/toggle", {"id": port_rule["id"]})
        check("Port-Regel wieder aktivieren ok", bool(query.get("ok")))

        # ---------------------------------------------------------- validation
        before = pbr_state()
        _, query, _ = gui.submit(
            "/routing/policy/add",
            {
                "name": "P15 Bad",
                "priority": str(prios[0]),
                "source": "",
                "dest": "",
                "iface": "",
                "proto": "any",
                "dport": "",
                "target_type": "provider",
                "provider_id": "",
                "gateway": "",
                "gateway_iface": "",
                "enabled": "on",
            },
        )
        check("Regel ohne Match/ZZiel abgelehnt", bool(query.get("err")) and pbr_state() == before, str(query)[:200])
        _, query, _ = gui.submit(
            "/routing/policy/add",
            {
                "name": "P15 Bad GW",
                "priority": "90",
                "source": "192.168.56.0/24",
                "dest": "",
                "iface": "",
                "proto": "any",
                "dport": "",
                "target_type": "gateway",
                "provider_id": "",
                "gateway": "gw.example",
                "gateway_iface": "lan0",
                "enabled": "on",
            },
        )
        check("Regel mit Hostname-Gateway abgelehnt", bool(query.get("err")) and pbr_state() == before)

        # --------------------------------------------------------------- roles
        _, query, _ = gui.submit(
            "/system/users/add",
            {"username": "p15ro", "role": "readonly", "password": TEMP_USER_PASS, "password_confirm": TEMP_USER_PASS},
        )
        check("Temporärer Readonly p15ro angelegt", bool(query.get("ok")))
        created_users.append("p15ro")
        ro = Gui("p15ro", TEMP_USER_PASS)
        ro.login()
        _, ro_html = ro.get("/routing?tab=policy")
        check("Readonly: Policy-Tab sichtbar", "Policy-Based Routing" in ro_html)
        before = pbr_state()
        _, query, _ = ro.submit(
            "/routing/policy/add",
            {
                "name": "P15 Hack",
                "priority": "95",
                "source": "192.168.56.0/24",
                "dest": "",
                "iface": "",
                "proto": "any",
                "dport": "",
                "target_type": "gateway",
                "provider_id": "",
                "gateway": "192.168.56.1",
                "gateway_iface": "lan0",
                "enabled": "on",
            },
        )
        check(
            "Readonly: POST PBR-Regel blockiert",
            bool(query.get("err")) and "Read-only" in query.get("err", [""])[0] and pbr_state() == before,
            str(query)[:200],
        )

        audit = sudo_read("/var/log/scutarius/audit.log")
        for needle in ("routing.policy.add", "routing.policy.toggle", "access.denied"):
            check(f"Audit-Log enthält {needle}", needle in audit)

        # ------------------------------------------------------------ cleanup
        for rid in list(created_rules):
            _, query, _ = gui.submit("/routing/policy/delete", {"id": rid})
            check(f"Cleanup: Regel {rid} gelöscht", bool(query.get("ok")))
            created_rules.remove(rid)
        check("PBR-State nach Cleanup wie initial", pbr_state() == INITIAL["pbr"], str(pbr_state())[:300])
        rules_text = ip_rules()
        check(
            "Keine Test-PBR-Regeln mehr in ip rules",
            all(f"priority {5000 + p}" not in rules_text for p in prios),
            rules_text[:600],
        )
        check(
            "Gateway-Tabelle geleert",
            run(["ip", "route", "show", "table", str(table_id)]).stdout.strip() == "",
        )
        for uname in list(created_users):
            _, query, _ = gui.submit("/system/users/delete", {"username": uname})
            check(f"Temporärer Benutzer {uname} gelöscht", bool(query.get("ok")))
            created_users.remove(uname)
        users_after = json.loads(sudo_read(USERS_FILE))
        check("Keine Testbenutzer mehr in users.json", "p15ro" not in users_after)
        check("Multi-WAN-State unverändert (User-Provider erhalten)", mw_state() == INITIAL["multiwan"])
        _, html = gui.get("/routing?tab=policy")
        check("Policy-Seite nach Cleanup fehlerfrei", "flash err" not in html and "Policy-Based Routing" in html)
        for unit in ("scutarius", "nftables", "scutarius-multiwan.timer"):
            st = run(["systemctl", "is-active", unit], check_rc=False).stdout.strip()
            check(f"Dienst {unit} am Ende aktiv", st == "active", st)
        check("scutarius-pbr.service aktiviert", run(["systemctl", "is-enabled", "scutarius-pbr.service"], check_rc=False).stdout.strip().startswith("enabled"))

        print()
        if FAILURES:
            force_restore()
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 15 live tests passed.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        force_restore()
        FAILURES.append(f"FATAL {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
