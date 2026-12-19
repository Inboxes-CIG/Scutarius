"""Live Phase 6 test: Suricata IDS/IPS mode switch + custom rule management.

Runs on fw01 against https://192.168.56.10:8443. Verifies GUI CRUD, rule
validation/rollback, generated custom rules, systemd override, nftables
NFQUEUE presence/absence and real traffic via a test network namespace
(alert allowed in IPS, drop blocked in IPS, alert-only in IDS mode).

    python3 tests/phase6_live.py
"""

from __future__ import annotations

import base64
import http.cookiejar
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")
STATE_DIR = "/etc/scutarius"
EVENT_FILE = "/var/log/suricata/eve.json"
CUSTOM_RULES = "/etc/suricata/rules/scutarius-custom.rules"
SUR_YAML = "/etc/suricata/suricata.yaml"
OVERRIDE = "/etc/systemd/system/suricata.service.d/override.conf"
NS = "p6test"
VETH_HOST = "p6v0"
VETH_CLIENT = "p6v1"
CLIENT_IP = "10.99.0.2"
HOST_IP = "10.99.0.1"
BASE_URL = "http://1.1.1.1/"
FAILURES: list[str] = []
INITIAL: dict[str, object] = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(
    cmd: list[str],
    check_rc: bool = True,
    timeout: int = 120,
    input_text: str | None = None,
) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, input=input_text
    )
    if check_rc and proc.returncode != 0:
        raise RuntimeError(
            f"{cmd}: rc={proc.returncode} out={proc.stdout} err={proc.stderr}"
        )
    return proc


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path]).stdout


def sudo_write(
    path: str, text: str, mode: str | None = None, owner: str | None = None
) -> None:
    data = base64.b64encode(text.encode("utf-8")).decode("ascii")
    cmd = f"printf '%s' '{data}' | base64 -d > {path}"
    if owner:
        cmd += f" && chown {owner} {path}"
    if mode:
        cmd += f" && chmod {mode} {path}"
    run(["sudo", "-n", "bash", "-c", cmd])


def state(name: str = "suricata") -> dict:
    return json.loads(sudo_read(f"{STATE_DIR}/{name}.json"))


def helper(action: str) -> dict:
    return json.loads(run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action]).stdout)


def nft_ruleset() -> str:
    return run(["sudo", "-n", "nft", "list", "ruleset"]).stdout


def cleanup_netns() -> None:
    run(["sudo", "-n", "ip", "netns", "del", NS], check_rc=False, timeout=20)
    run(["sudo", "-n", "ip", "link", "del", VETH_HOST], check_rc=False, timeout=20)


def setup_netns() -> None:
    cleanup_netns()
    run(["sudo", "-n", "ip", "netns", "add", NS])
    run(["sudo", "-n", "ip", "link", "add", VETH_HOST, "type", "veth", "peer", "name", VETH_CLIENT])
    run(["sudo", "-n", "ip", "link", "set", VETH_CLIENT, "netns", NS])
    run(["sudo", "-n", "ip", "addr", "add", f"{HOST_IP}/24", "dev", VETH_HOST])
    run(["sudo", "-n", "ip", "link", "set", VETH_HOST, "up"])
    run(["sudo", "-n", "ip", "netns", "exec", NS, "ip", "link", "set", "lo", "up"])
    run(["sudo", "-n", "ip", "netns", "exec", NS, "ip", "addr", "add", f"{CLIENT_IP}/24", "dev", VETH_CLIENT])
    run(["sudo", "-n", "ip", "netns", "exec", NS, "ip", "link", "set", VETH_CLIENT, "up"])
    run(["sudo", "-n", "ip", "netns", "exec", NS, "ip", "route", "add", "default", "via", HOST_IP])


def add_test_nft() -> None:
    # Insert before the pre-existing user forward drop rule in both directions.
    run(
        [
            "sudo", "-n", "nft", "insert", "rule", "inet", "fw", "forward",
            "iifname", f'"{VETH_HOST}"', "oifname", '"wan0"', "accept",
        ]
    )
    run(
        [
            "sudo", "-n", "nft", "insert", "rule", "inet", "fw", "forward",
            "iifname", '"wan0"', "oifname", f'"{VETH_HOST}"', "accept",
        ]
    )


def netns_curl(path: str = "", timeout: int = 8) -> tuple[int, str]:
    url = BASE_URL + path
    proc = run(
        [
            "sudo", "-n", "ip", "netns", "exec", NS,
            "curl", "-s", "-o", "/dev/null", "-m", str(timeout),
            "-w", "%{http_code}", url,
        ],
        check_rc=False,
        timeout=timeout + 8,
    )
    return proc.returncode, (proc.stdout or "").strip()


def eve_alerts(signature: str) -> list[dict]:
    proc = run(
        ["sudo", "-n", "grep", "-F", f'"signature":"{signature}"', EVENT_FILE],
        check_rc=False,
        timeout=20,
    )
    events: list[dict] = []
    for line in proc.stdout.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get("event_type") == "alert" and event.get("alert", {}).get("signature") == signature:
            events.append(event)
    return events


def wait_new_alert(signature: str, expected_action: str, before: int, timeout: float = 12.0):
    deadline = time.time() + timeout
    events = eve_alerts(signature)
    while time.time() < deadline:
        events = eve_alerts(signature)
        if len(events) > before:
            latest = events[-1]
            return latest, latest.get("alert", {}).get("action") == expected_action
        time.sleep(0.5)
    return (events[-1] if events else None), False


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
        with self.opener.open(req, timeout=200) as resp:
            final = resp.geturl()
            html = resp.read().decode("utf-8")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(final).query)
        return final, query, html

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", USER), ("password", PASSWORD)])
        assert "/login" not in final, f"login failed: {final}"
        _, html = self.get("/ids")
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


def rule_fields(sid: int, msg: str, *, action: str = "alert", options: str = "", enabled: bool = True) -> dict:
    fields: dict[str, str | list[str]] = {
        "action": action,
        "proto": "ip",
        "src": "any",
        "sport": "any",
        "direction": "->",
        "dst": "any",
        "dport": "any",
        "msg": msg,
        "options": options,
        "sid": str(sid),
        "rev": "1",
    }
    if enabled:
        fields["enabled"] = "on"
    return fields


def force_restore() -> None:
    if not INITIAL:
        return
    try:
        cleanup_netns()
        sudo_write(
            f"{STATE_DIR}/suricata.json",
            json.dumps(INITIAL["state"], indent=2, ensure_ascii=False) + "\n",
            mode="600",
            owner="scutarius:scutarius",
        )
        sudo_write(CUSTOM_RULES, str(INITIAL["custom"]), mode="644", owner="root:root")
        sudo_write(SUR_YAML, str(INITIAL["yaml"]), mode="644", owner="root:root")
        sudo_write(OVERRIDE, str(INITIAL["override"]), mode="644", owner="root:root")
        run(["sudo", "-n", "systemctl", "daemon-reload"], check_rc=False)
        helper("suricata-apply")
        print("Restored initial Suricata state.")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN force_restore failed: {exc}")


def main() -> int:
    initial_state = state()
    initial_custom = sudo_read(CUSTOM_RULES)
    initial_yaml = sudo_read(SUR_YAML)
    initial_override = sudo_read(OVERRIDE)
    INITIAL.update(
        state=initial_state,
        custom=initial_custom,
        yaml=initial_yaml,
        override=initial_override,
    )

    gui = Gui()
    gui.login()
    print("Phase 6 live test: Suricata IDS/IPS mode + custom rule management")
    try:
        # ----------------------------------------------------------- page smoke
        _, html = gui.get("/ids")
        check(
            "IDS-Seite rendert Modus, Custom-Regeln und Alerts",
            "Betriebsmodus" in html
            and "Custom-Regeln" in html
            and "Letzte Alerts" in html
            and "flash err" not in html,
        )
        check(
            "Ausgangszustand IPS/wan0/keine Custom-Regeln",
            initial_state["mode"] == "ips"
            and initial_state["rules"] == []
            and "ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml -q 0" in initial_override,
        )

        # -------------------------------------------------- validation failures
        before = state()
        gui.action(
            "/ids/rules/add",
            rule_fields(1000000, "Bad Action", action="allow"),
            expect_ok=False,
            label="Ungueltige Aktion",
        )
        gui.action(
            "/ids/rules/add",
            rule_fields(999999, "Bad SID"),
            expect_ok=False,
            label="SID ausserhalb lokalem Bereich",
        )
        gui.action(
            "/ids/rules/add",
            rule_fields(1000000, "Bad Options", options='content:"X"; sid:2000000;'),
            expect_ok=False,
            label="Optionen mit eigenem sid",
        )
        gui.action(
            "/ids/rules/add",
            rule_fields(1000000, "Invalid Suricata Syntax", options="bogus_keyword:1;"),
            expect_ok=False,
            label="Suricata-Syntaxpruefung (bogus_keyword)",
        )
        check("Fehlgeschlagene Regelpruefungen aendern State nicht", state() == before)
        check("Custom-Regeldatei nach Fehlern unveraendert", sudo_read(CUSTOM_RULES) == initial_custom)
        check(
            "Suricata nach Fehlern aktiv",
            run(["systemctl", "is-active", "suricata"]).stdout.strip() == "active",
        )

        # --------------------------------------------------------- valid rules
        msg_alert = "SCUTARIUS P6 ALERT EDIT"
        gui.action(
            "/ids/rules/add",
            rule_fields(1000001, "SCUTARIUS P6 ALERT", options='content:"SCUTARIUS-P6-ALERT";'),
            label="Custom-Alert-Regel anlegen",
        )
        state1 = state()
        alert_rule = next((r for r in state1["rules"] if r["sid"] == 1000001), None)
        check("Alert-Regel im State", bool(alert_rule) and alert_rule["msg"] == "SCUTARIUS P6 ALERT")
        custom1 = sudo_read(CUSTOM_RULES)
        check(
            "Custom-Regeldatei enthaelt gerenderte Alert-Regel",
            'alert ip any any -> any any (msg:"SCUTARIUS P6 ALERT"; content:"SCUTARIUS-P6-ALERT"; sid:1000001; rev:1;)'
            in custom1,
        )
        check(
            "suricata.yaml bindet Custom-Regeldatei ein",
            "/etc/suricata/rules/scutarius-custom.rules" in sudo_read(SUR_YAML),
        )
        check(
            "IPS-Modus aktiv: Override -q 0 + nft queue",
            "ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml -q 0" in sudo_read(OVERRIDE)
            and "queue flags bypass to 0" in nft_ruleset(),
        )
        gui.action(
            "/ids/rules/add",
            rule_fields(1000002, "SCUTARIUS P6 DROP", action="drop", options='content:"SCUTARIUS-P6-DROP";'),
            label="Custom-Drop-Regel anlegen",
        )
        state2 = state()
        drop_rule = next((r for r in state2["rules"] if r["sid"] == 1000002), None)
        check("Drop-Regel im State", bool(drop_rule) and drop_rule["action"] == "drop")
        check(
            "Custom-Regeldatei enthaelt Drop-Regel",
            'drop ip any any -> any any (msg:"SCUTARIUS P6 DROP"; content:"SCUTARIUS-P6-DROP"; sid:1000002; rev:1;)'
            in sudo_read(CUSTOM_RULES),
        )
        # edit page smoke
        _, edit_html = gui.get(f"/ids?edit_rule={alert_rule['id']}")
        check(
            "Regel-Edit-Seite zeigt Formular + Vorschau",
            "Custom-Regel SID 1000001 bearbeiten" in edit_html
            and 'sid:1000001' in edit_html
            and "bogus" not in edit_html,
        )
        # toggle disable -> rule omitted
        gui.action("/ids/rules/toggle", {"id": alert_rule["id"]}, label="Alert-Regel deaktivieren")
        check(
            "Deaktivierte Regel fehlt in Custom-Datei",
            "SCUTARIUS P6 ALERT" not in sudo_read(CUSTOM_RULES)
            and "SCUTARIUS P6 DROP" in sudo_read(CUSTOM_RULES)
            and next(r for r in state()["rules"] if r["sid"] == 1000001)["enabled"] is False,
        )
        # update: edit message/options and re-enable
        edit_fields = rule_fields(
            1000001,
            msg_alert,
            options='content:"SCUTARIUS-P6-ALERT"; nocase;',
            enabled=True,
        )
        edit_fields["id"] = alert_rule["id"]
        gui.action("/ids/rules/update", edit_fields, label="Alert-Regel bearbeiten und aktivieren")
        custom2 = sudo_read(CUSTOM_RULES)
        check(
            "Bearbeitete Regel in Custom-Datei, alte Meldung weg",
            f'(msg:"{msg_alert}"; content:"SCUTARIUS-P6-ALERT"; nocase; sid:1000001; rev:1;)' in custom2
            and "SCUTARIUS P6 ALERT\"" not in custom2
            and "SCUTARIUS P6 DROP" in custom2,
        )

        # ---------------------------------------------------------- IPS traffic
        setup_netns()
        add_test_nft()
        rc_base, code_base = netns_curl("", timeout=10)
        check("Netns-Baseline HTTP ueber fw01", rc_base == 0 and code_base != "000", f"rc={rc_base} code={code_base}")

        # Alert rule: allowed in IPS + EVE alert
        sig_alert = msg_alert
        before_alert = len(eve_alerts(sig_alert))
        rc_a, code_a = netns_curl("SCUTARIUS-P6-ALERT", timeout=8)
        check("IPS Alert-Regel blockiert nicht", rc_a == 0 and code_a != "000", f"rc={rc_a} code={code_a}")
        event, ok_action = wait_new_alert(sig_alert, "allowed", before_alert)
        check(
            "IPS Alert-Regel erzeugt EVE-Alert (action=allowed)",
            bool(event) and ok_action,
            json.dumps(event)[:400] if event else "kein Alert",
        )
        # Drop rule: blocked in IPS + EVE alert
        before_drop = len(eve_alerts("SCUTARIUS P6 DROP"))
        rc_d, code_d = netns_curl("SCUTARIUS-P6-DROP", timeout=6)
        check("IPS Drop-Regel blockiert Traffic", rc_d in (28, 52, 56), f"rc={rc_d} code={code_d}")
        event, ok_action = wait_new_alert("SCUTARIUS P6 DROP", "blocked", before_drop)
        check(
            "IPS Drop-Regel erzeugt EVE-Alert (action=blocked)",
            bool(event) and ok_action,
            json.dumps(event)[:400] if event else "kein Alert",
        )

        # invalid interface rejected without changing mode
        before_mode = state()
        gui.action(
            "/ids/mode",
            {"mode": "ids", "ids_interface": "nosuch0"},
            expect_ok=False,
            label="Unbekanntes IDS-Interface",
        )
        check("Ungueltiges IDS-Interface aendert State nicht", state() == before_mode)

        # ----------------------------------------------------------- IDS mode
        gui.action(
            "/ids/mode",
            {"mode": "ids", "ids_interface": "wan0"},
            label="Auf IDS-Modus (AF_PACKET wan0) umschalten",
        )
        state_ids = state()
        override_ids = sudo_read(OVERRIDE)
        ruleset_ids = nft_ruleset()
        args_ids = run(["systemctl", "show", "-p", "ExecStart", "--value", "suricata"]).stdout
        check(
            "IDS-State/Override aktiv",
            state_ids["mode"] == "ids"
            and state_ids["ids_interface"] == "wan0"
            and "ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --af-packet=wan0" in override_ids
            and "--af-packet=wan0" in args_ids,
        )
        check("IDS-Modus entfernt NFQUEUE-Chain aus nftables", "queue flags bypass to 0" not in ruleset_ids and "chain ips" not in ruleset_ids)
        check("Suricata im IDS-Modus aktiv", run(["systemctl", "is-active", "suricata"]).stdout.strip() == "active")

        # re-add temp nft accept rules (mode apply rebuilt nftables)
        add_test_nft()
        rc_base_ids, code_base_ids = netns_curl("", timeout=10)
        check("IDS-Baseline Traffic erlaubt", rc_base_ids == 0 and code_base_ids != "000", f"rc={rc_base_ids} code={code_base_ids}")
        before_alert = len(eve_alerts(sig_alert))
        rc_a, code_a = netns_curl("SCUTARIUS-P6-ALERT", timeout=8)
        check("IDS Alert-Traffic erlaubt", rc_a == 0 and code_a != "000", f"rc={rc_a} code={code_a}")
        event, ok_action = wait_new_alert(sig_alert, "allowed", before_alert)
        check(
            "IDS AF_PACKET erzeugt Alert (action=allowed)",
            bool(event) and event.get("in_iface") == "wan0" and ok_action,
            json.dumps(event)[:400] if event else "kein Alert",
        )
        before_drop = len(eve_alerts("SCUTARIUS P6 DROP"))
        rc_d, code_d = netns_curl("SCUTARIUS-P6-DROP", timeout=8)
        check("IDS Drop-Regel blockiert Traffic NICHT", rc_d == 0 and code_d != "000", f"rc={rc_d} code={code_d}")
        event, ok_action = wait_new_alert("SCUTARIUS P6 DROP", "allowed", before_drop)
        check(
            "IDS Drop-Regel erzeugt Alert (action=allowed)",
            bool(event) and ok_action,
            json.dumps(event)[:400] if event else "kein Alert",
        )

        # ------------------------------------------------------- back to IPS
        gui.action(
            "/ids/mode",
            {"mode": "ips", "ids_interface": "wan0"},
            label="Zurueck auf IPS-Modus (NFQUEUE 0)",
        )
        check(
            "IPS-State/Override wiederhergestellt",
            state()["mode"] == "ips"
            and "ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml -q 0" in sudo_read(OVERRIDE)
            and "queue flags bypass to 0" in nft_ruleset(),
        )
        add_test_nft()
        before_drop = len(eve_alerts("SCUTARIUS P6 DROP"))
        rc_d, code_d = netns_curl("SCUTARIUS-P6-DROP", timeout=6)
        check("IPS Drop-Regel blockiert nach Rueckwechsel wieder", rc_d in (28, 52, 56), f"rc={rc_d} code={code_d}")
        event, ok_action = wait_new_alert("SCUTARIUS P6 DROP", "blocked", before_drop)
        check(
            "EVE-Alert blocked nach Rueckwechsel",
            bool(event) and ok_action,
            json.dumps(event)[:400] if event else "kein Alert",
        )

        # --------------------------------------------------------------- cleanup
        cleanup_netns()
        current_rules = state()["rules"]
        for rule in list(current_rules):
            gui.action(
                "/ids/rules/delete",
                {"id": rule["id"]},
                label=f"Custom-Regel SID {rule['sid']} loeschen",
            )
        # state mode already ips; ensure ids_interface initial
        if state()["ids_interface"] != initial_state["ids_interface"]:
            gui.action(
                "/ids/mode",
                {"mode": initial_state["mode"], "ids_interface": initial_state["ids_interface"]},
                label="Suricata-Modus auf Ausgangszustand setzen",
            )
        check("Suricata-State wie initial", state() == initial_state)
        check("Custom-Regeldatei wie initial", sudo_read(CUSTOM_RULES) == initial_custom)
        check("suricata.yaml wie initial", sudo_read(SUR_YAML) == initial_yaml)
        check("Systemd-Override wie initial", sudo_read(OVERRIDE) == initial_override)
        check("Suricata aktiv nach Cleanup", run(["systemctl", "is-active", "suricata"]).stdout.strip() == "active")
        final_ruleset = nft_ruleset()
        check(
            "nftables nach Cleanup: IPS-Queue vorhanden, keine Testregeln",
            "queue flags bypass to 0" in final_ruleset
            and VETH_HOST not in final_ruleset,
        )
        check(
            "Test-Namespace/Veth entfernt",
            run(["sudo", "-n", "ip", "link", "show", VETH_HOST], check_rc=False).returncode != 0,
        )

        print()
        if FAILURES:
            force_restore()
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 6 live tests passed.")
        return 0
    finally:
        cleanup_netns()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        force_restore()
        FAILURES.append(f"FATAL {exc}")
        raise SystemExit(1)
