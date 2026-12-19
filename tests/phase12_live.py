"""Live test for Phase 12: IPv6 server (radvd SLAAC + Kea DHCPv6) via GUI."""

from __future__ import annotations

import base64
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
IFACES_FILE = f"{STATE_DIR}/interfaces.json"
USERS_FILE = f"{STATE_DIR}/users.json"
TEMP_USER_PASS = "P12Temp!Pass99"
NS = "p12ns"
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


def ifaces_state() -> dict:
    return json.loads(sudo_read(IFACES_FILE))


def iface(name: str) -> dict:
    found = next((i for i in ifaces_state().get("interfaces", []) if i.get("name") == name), None)
    assert found is not None, name
    return found


def pending_token() -> str:
    try:
        data = json.loads(sudo_read(f"{STATE_DIR}/pending.json"))
        return str(data.get("token") or "")
    except Exception:
        return ""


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

    def post(self, path: str, data: list[tuple[str, str]], timeout: int = 300) -> tuple[str, dict, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(BASE + path, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST")
        with self.opener.open(req, timeout=timeout) as resp:
            final = resp.geturl()
            return final, urllib.parse.parse_qs(urllib.parse.urlsplit(final).query), resp.read().decode("utf-8")

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", self.username), ("password", self.password)])
        assert "/login" not in final, f"login failed for {self.username}: {final}"
        _, html = self.get("/interfaces?tab=dns")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str], timeout: int = 300) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()), timeout=timeout)


def confirm_pending(gui: Gui) -> bool:
    token = pending_token()
    if not token:
        return False
    _, query, _ = gui.submit("/interfaces/confirm", {"token": token})
    return bool(query.get("ok"))


def cleanup_netns() -> None:
    run(["sudo", "-n", "ip", "netns", "delete", NS], check_rc=False)
    run(["sudo", "-n", "ip", "link", "delete", "p12v0"], check_rc=False)
    run(["sudo", "-n", "ip", "link", "delete", "p12c0"], check_rc=False)


def force_restore() -> None:
    if not INITIAL:
        return
    try:
        cleanup_netns()
        existing_token = pending_token()
        if existing_token:
            helper_raw("interfaces-confirm", existing_token, timeout=60)
        sudo_write(IFACES_FILE, json.dumps(INITIAL["interfaces"], indent=2) + "\n", mode="600", owner="scutarius:scutarius")
        if "users" in INITIAL:
            sudo_write(USERS_FILE, str(INITIAL["users"]), mode="600", owner="scutarius:scutarius")
        rc, data = helper_raw("interfaces-apply", timeout=300)
        if data.get("ok"):
            token = pending_token()
            if token:
                helper("interfaces-confirm", token, timeout=60)
        print("Restored initial Phase 12 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN force_restore failed: {exc}")


def main() -> int:
    INITIAL["interfaces"] = ifaces_state()
    INITIAL["users"] = sudo_read(USERS_FILE)
    br0 = iface("br0")
    check(
        "Ausgangszustand: br0 mit fd00:88::1/64, IPv6-Server deaktiviert",
        any(a.startswith("fd00:88::") for a in br0.get("addresses") or [])
        and br0.get("ipv6_server", {}).get("enabled") is False,
        str(br0.get("ipv6_server")),
    )

    gui = Gui()
    gui.login()
    created_users: list[str] = []
    try:
        # Provisioning may leave a network change pending confirmation.
        pre_token = pending_token()
        if pre_token:
            rc, _data = helper_raw("interfaces-confirm", pre_token, timeout=60)
            check("Vorhandene Pending-Bestätigung aus Provisioning bestätigt", rc == 0 and not pending_token())
        _, html = gui.get("/interfaces?tab=dns")
        check(
            "Interfaces-Seite zeigt IPv6-Server-Karte für br0",
            "IPv6-Server (SLAAC / DHCPv6)" in html
            and 'name="iface" value="br0"' in html
            and 'action="/interfaces/ipv6-server"' in html
            and "slaac-dhcpv6" in html,
        )

        # ------------------------------------------------------------ SLAAC
        _, query, _ = gui.submit(
            "/interfaces/ipv6-server",
            {
                "iface": "br0",
                "enabled": "on",
                "mode": "slaac",
                "dns_servers": "fd00:88::1",
                "lease_time_s": "7200",
                "ra_interval_s": "30",
                "router_lifetime_s": "1800",
                "pool_start": "",
                "pool_end": "",
            },
        )
        check("SLAAC-Server speichern ok (pending)", bool(query.get("ok")) and "Bestätigung" in query.get("ok", [""])[0], str(query)[:250])
        check("Pending-Token vorhanden", bool(pending_token()))
        check("Pending-Bestätigung ok", confirm_pending(gui))
        radvd_conf = sudo_read("/etc/radvd.conf")
        check(
            "radvd aktiv + Konfiguration für br0 (autonomous, RDNSS)",
            run(["systemctl", "is-active", "radvd"], check_rc=False).stdout.strip() == "active"
            and "interface br0" in radvd_conf
            and "prefix fd00:88::/64" in radvd_conf
            and "AdvAutonomous on;" in radvd_conf
            and "RDNSS fd00:88::1" in radvd_conf
            and run(["radvd", "-c", "-C", "/etc/radvd.conf"], check_rc=False).returncode == 0,
            radvd_conf[:500],
        )
        check("Kein Kea bei SLAAC-only", run(["systemctl", "is-active", "kea-dhcp6-server"], check_rc=False).stdout.strip() != "active")
        nft = run(["sudo", "-n", "nft", "list", "ruleset"]).stdout
        check("Firewall: UDP 547 auf br0 freigegeben", 'iifname "br0" udp dport 547 accept' in nft)

        # netns client on br0 should get SLAAC address
        run(["sudo", "-n", "ip", "netns", "delete", NS], check_rc=False)
        run(["sudo", "-n", "ip", "link", "delete", "p12v0"], check_rc=False)
        run(["sudo", "-n", "ip", "link", "add", "p12c0", "type", "veth", "peer", "name", "p12v0"], check_rc=False)
        run(["sudo", "-n", "ip", "link", "set", "p12v0", "master", "br0"], check_rc=False)
        run(["sudo", "-n", "ip", "link", "set", "p12v0", "up"], check_rc=False)
        run(["sudo", "-n", "ip", "netns", "add", NS], check_rc=False)
        run(["sudo", "-n", "ip", "link", "set", "p12c0", "netns", NS], check_rc=False)
        run(["sudo", "-n", "ip", "netns", "exec", NS, "ip", "link", "set", "lo", "up"], check_rc=False)
        run(["sudo", "-n", "ip", "netns", "exec", NS, "ip", "link", "set", "p12c0", "up"], check_rc=False)
        run(["sudo", "-n", "ip", "netns", "exec", NS, "sysctl", "-w", "net.ipv6.conf.all.accept_ra=2"], check_rc=False)
        run(["sudo", "-n", "ip", "netns", "exec", NS, "sysctl", "-w", "net.ipv6.conf.p12c0.accept_ra=2"], check_rc=False)
        run(["sudo", "-n", "ip", "netns", "exec", NS, "sysctl", "-w", "net.ipv6.conf.p12c0.autoconf=1"], check_rc=False)

        def slaac_addr() -> bool:
            proc = run(["sudo", "-n", "ip", "netns", "exec", NS, "ip", "-6", "-o", "addr", "show", "dev", "p12c0"], check_rc=False)
            return bool(re.search(r"fd00:88:[0-9a-f:]+/\d+\s+scope global", proc.stdout)) and "::1/" not in proc.stdout

        check("SLAAC-Client erhält globale fd00:88::-Adresse", wait_for(slaac_addr, 45.0))

        # ---------------------------------------------------------- DHCPv6
        _, query, _ = gui.submit(
            "/interfaces/ipv6-server",
            {
                "iface": "br0",
                "enabled": "on",
                "mode": "slaac-dhcpv6",
                "dns_servers": "fd00:88::1",
                "lease_time_s": "7200",
                "ra_interval_s": "30",
                "router_lifetime_s": "1800",
                "pool_start": "",
                "pool_end": "",
            },
        )
        check("SLAAC+DHCPv6 speichern ok (pending)", bool(query.get("ok")))
        check("Pending-Bestätigung DHCPv6 ok", confirm_pending(gui))
        kea_conf_text = sudo_read("/etc/kea/kea-dhcp6.conf")
        kea = json.loads(kea_conf_text)
        subnet = (kea.get("Dhcp6", {}).get("subnet6") or [{}])[0]
        check(
            "Kea aktiv + Subnetz/Pool für br0",
            run(["systemctl", "is-active", "kea-dhcp6-server"], check_rc=False).stdout.strip() == "active"
            and subnet.get("subnet") == "fd00:88::/64"
            and subnet.get("interface") == "br0"
            and subnet.get("pools") == [{"pool": "fd00:88::64 - fd00:88::c8"}]
            and run(["sudo", "-n", "runuser", "-u", "_kea", "--", "kea-dhcp6", "-t", "/etc/kea/kea-dhcp6.conf"], check_rc=False).returncode == 0,
            kea_conf_text[:600],
        )

        def dhcp6_addr() -> bool:
            proc = run(["sudo", "-n", "ip", "netns", "exec", NS, "ip", "-6", "-o", "addr", "show", "dev", "p12c0"], check_rc=False)
            return bool(re.search(r"fd00:88::(?:6[4-9a-f]|7[0-9a-f]|8[0-9a-f]|9[0-9a-f]|a[0-9a-f]|b[0-9a-f]|c[0-8])/\d+", proc.stdout))

        dhcp_proc = run(
            ["sudo", "-n", "ip", "netns", "exec", NS, "timeout", "25", "dhclient", "-6", "-N", "-v", "p12c0"],
            check_rc=False,
            timeout=40,
        )
        dhcp_out = (dhcp_proc.stdout or "") + (dhcp_proc.stderr or "")
        got_lease = wait_for(dhcp6_addr, 10.0)
        check(
            "DHCPv6-Client erhält Adresse aus Pool (Kea)",
            got_lease or "fd00:88::" in dhcp_out,
            dhcp_out[-600:],
        )
        leases = ""
        try:
            leases = sudo_read("/var/lib/kea/kea-leases6.csv")
        except Exception:
            leases = ""
        check("Kea-Lease-Datei enthält Client-Adresse", "fd00:88::" in leases, leases[:300])

        # invalid: wan zone rejected by GUI route (net_save error)
        before = ifaces_state()
        _, query, _ = gui.submit(
            "/interfaces/ipv6-server",
            {
                "iface": "wan0",
                "enabled": "on",
                "mode": "slaac",
                "dns_servers": "",
                "lease_time_s": "3600",
                "ra_interval_s": "30",
                "router_lifetime_s": "1800",
                "pool_start": "",
                "pool_end": "",
            },
        )
        check("IPv6-Server auf WAN abgelehnt", bool(query.get("err")) and ifaces_state() == before, str(query)[:200])

        # ------------------------------------------------------------- roles
        _, query, _ = gui.submit(
            "/system/users/add",
            {"username": "p12ro", "role": "readonly", "password": TEMP_USER_PASS, "password_confirm": TEMP_USER_PASS},
        )
        check("Temporärer Readonly p12ro angelegt", bool(query.get("ok")))
        created_users.append("p12ro")
        ro = Gui("p12ro", TEMP_USER_PASS)
        ro.login()
        _, query, _ = ro.submit(
            "/interfaces/ipv6-server",
            {
                "iface": "br0",
                "enabled": "",
                "mode": "slaac",
                "dns_servers": "",
                "lease_time_s": "3600",
                "ra_interval_s": "30",
                "router_lifetime_s": "1800",
                "pool_start": "",
                "pool_end": "",
            },
        )
        check(
            "Readonly: POST IPv6-Server blockiert",
            bool(query.get("err")) and "Read-only" in query.get("err", [""])[0],
            str(query)[:200],
        )
        audit = sudo_read("/var/log/scutarius/audit.log")
        check("Audit-Log enthält interfaces.ipv6_server", "interfaces.ipv6_server" in audit)

        # ---------------------------------------------------------- disable
        _, query, _ = gui.submit(
            "/interfaces/ipv6-server",
            {
                "iface": "br0",
                "enabled": "",
                "mode": "slaac",
                "dns_servers": "",
                "lease_time_s": "3600",
                "ra_interval_s": "30",
                "router_lifetime_s": "1800",
                "pool_start": "",
                "pool_end": "",
            },
        )
        check("IPv6-Server deaktivieren ok (pending)", bool(query.get("ok")))
        check("Pending-Bestätigung Deaktivierung ok", confirm_pending(gui))
        check(
            "Nach Deaktivierung: Dienste gestoppt, Konfigurationen entfernt, kein 547",
            run(["systemctl", "is-active", "radvd"], check_rc=False).stdout.strip() != "active"
            and run(["systemctl", "is-active", "kea-dhcp6-server"], check_rc=False).stdout.strip() != "active"
            and run(["sudo", "-n", "test", "-e", "/etc/radvd.conf"], check_rc=False).returncode != 0
            and run(["sudo", "-n", "test", "-e", "/etc/kea/kea-dhcp6.conf"], check_rc=False).returncode != 0
            and "dport 547" not in run(["sudo", "-n", "nft", "list", "ruleset"]).stdout,
        )
        check("br0 ipv6_server zurück auf Defaults", iface("br0").get("ipv6_server") == (INITIAL["interfaces"]["interfaces"][next(i for i, x in enumerate(INITIAL["interfaces"]["interfaces"]) if x.get("name") == "br0")].get("ipv6_server")))

        cleanup_netns()
        for uname in list(created_users):
            _, query, _ = gui.submit("/system/users/delete", {"username": uname})
            check(f"Temporärer Benutzer {uname} gelöscht", bool(query.get("ok")))
            created_users.remove(uname)
        users_after = json.loads(sudo_read(USERS_FILE))
        check("Keine Testbenutzer mehr in users.json", "p12ro" not in users_after)
        check("Interfaces-State nach Cleanup wie initial", ifaces_state() == INITIAL["interfaces"])
        _, html = gui.get("/interfaces?tab=dns")
        check("Interfaces-Seite nach Cleanup fehlerfrei", "flash err" not in html and "IPv6-Server (SLAAC / DHCPv6)" in html)
        for unit in ("scutarius", "nftables", "suricata", "dnsmasq", "cron"):
            st = run(["systemctl", "is-active", unit], check_rc=False).stdout.strip()
            check(f"Dienst {unit} am Ende aktiv", st == "active", st)

        print()
        if FAILURES:
            force_restore()
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 12 live tests passed.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        force_restore()
        FAILURES.append(f"FATAL {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
