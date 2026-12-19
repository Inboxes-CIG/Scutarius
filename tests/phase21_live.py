"""Live test Phase 21: WireGuard split networks/DNS + multiple interfaces."""

from __future__ import annotations

import base64
import http.cookiejar
import ipaddress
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
WG_FILE = "/etc/scutarius/wireguard.json"
CONFIG_FILE = "/etc/scutarius/config.json"
FAILURES: list[str] = []
INITIAL: dict = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(cmd: list[str], check_rc: bool = False, timeout: int = 120) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check_rc and proc.returncode != 0:
        raise RuntimeError(f"{cmd}: rc={proc.returncode} out={proc.stdout} err={proc.stderr}")
    return proc


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path], check_rc=True).stdout


def sudo_write(path: str, text: str, mode: str = "600", owner: str = "scutarius:scutarius") -> None:
    data = base64.b64encode(text.encode("utf-8")).decode("ascii")
    run(
        [
            "sudo", "-n", "bash", "-c",
            f"printf '%s' '{data}' | base64 -d > {path} && chown {owner} {path} && chmod {mode} {path}",
        ],
        check_rc=True,
    )


def helper(action: str, timeout: int = 120) -> dict:
    proc = run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action], timeout=timeout)
    try:
        data = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON: {proc.stdout[:300]} {proc.stderr[:300]}") from exc
    if proc.returncode != 0 or data.get("ok") is False:
        raise RuntimeError(f"helper {action}: {data.get('error') or data}")
    return data


def wg_state() -> dict:
    return json.loads(sudo_read(WG_FILE))


def find_peer(pred) -> dict | None:
    return next((p for p in wg_state().get("peers", []) if pred(p)), None)


def file_exists(path: str) -> bool:
    return run(["sudo", "-n", "test", "-e", path]).returncode == 0


def file_mode(path: str) -> str:
    return run(["sudo", "-n", "stat", "-c", "%a %U:%G", path], check_rc=True).stdout.strip()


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

    def post(self, path: str, data: list[tuple[str, str]], timeout: int = 240) -> tuple[str, dict, str]:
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
        final, _, _ = self.post("/login", [("username", USER), ("password", PASSWORD)], timeout=60)
        assert "/login" not in final, f"login failed: {final}"
        _, html = self.get("/wireguard")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str]) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()))


def cleanup() -> None:
    if not INITIAL:
        return
    try:
        sudo_write(WG_FILE, INITIAL["wg_text"], "600", "scutarius:scutarius")
        helper("wg-apply")
        helper("firewall-apply")
        for path in (
            f"/etc/wireguard/{INITIAL['new_iface']}.conf",
            f"/etc/wireguard/.scutarius-{INITIAL['new_iface']}.conf",
            f"/etc/wireguard/{INITIAL['new_iface']}.key",
            f"/etc/scutarius/wg-{INITIAL['new_iface']}.pub",
        ):
            run(["sudo", "-n", "rm", "-f", path])
        run(["sudo", "-n", "systemctl", "disable", "--now", f"wg-quick@{INITIAL['new_iface']}"])
        print("Restored initial Phase 21 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN cleanup failed: {exc}")


def main() -> int:
    INITIAL["wg_text"] = sudo_read(WG_FILE)
    initial = json.loads(INITIAL["wg_text"])
    iface_names = {i["name"] for i in initial["interfaces"]}
    number = 1
    while f"wg{number}" in iface_names:
        number += 1
    NEW = f"wg{number}"
    used_ports = {int(i["port"]) for i in initial["interfaces"]}
    port = int(json.loads(sudo_read(CONFIG_FILE)).get("wg_port", 51820)) + 1
    while port in used_ports and port < 65535:
        port += 1
    used_nets = [ipaddress.ip_network(i["network"]) for i in initial["interfaces"]]
    cfg_raw = json.loads(sudo_read(CONFIG_FILE))
    for key in ("lan_net", "ipsec_pool"):
        if cfg_raw.get(key):
            used_nets.append(ipaddress.ip_network(str(cfg_raw[key]), strict=False))
    network = None
    for step in range(1, 200):
        raw = int(ipaddress.ip_network("10.10.0.0/24").network_address) + step * 256
        net = ipaddress.ip_network((raw, 24), strict=False)
        if not any(net.overlaps(other) for other in used_nets if other.version == 4):
            network = str(net)
            break
    assert network is not None
    INITIAL["new_iface"] = NEW
    existing_pubkeys = [p.get("pubkey") for p in initial["peers"]]
    existing_names = [p.get("name") for p in initial["peers"]]

    gui = Gui()
    gui.login()
    try:
        # ---------------------------------------------------------- initial page
        _, html = gui.get("/wireguard")
        check(
            "WireGuard-Seite: Interfaces + Split-Felder + Peers rendern",
            "WireGuard-Interfaces" in html and "Standard-Endpoint" in html
            and '<summary class="btn primary">+ Hinzufügen</summary>' in html
            and 'data-wg-peer-form' in html
            and 'name="allowed_ips"' in html and 'name="dns"' in html
            and 'name="full_tunnel"' in html and 'name="interface"' in html
            and "data-wg-split" in html and "flash err" not in html,
        )
        check("Bestehende Peers/Interfaces erhalten", all(n in html for n in existing_names) and "wg0" in html, str(existing_names))
        if existing_names:
            existing_peer = initial["peers"][0]
            _, peer_html = gui.get(f"/wireguard/peer/{existing_peer['id']}")
            check(
                "Bestehender Peer: Konfiguration zeigt Interface/AllowedIPs/DNS",
                "AllowedIPs" in peer_html and "DNS" in peer_html and "wg0" in peer_html and "flash err" not in peer_html,
            )

        before_count = len(wg_state()["peers"])
        _, query, _ = gui.submit(
            "/wireguard/add",
            {"name": "p21-bad", "interface": "wg0", "allowed_ips": "0.0.0.0/0", "dns": "1.1.1.1", "use_psk": "on"},
        )
        check(
            "Split-Tunnel-Default-Netz abgelehnt",
            bool(query.get("err")) and "Default-Route" in query.get("err", [""])[0]
            and len(wg_state()["peers"]) == before_count,
            str(query)[:250],
        )
        _, query, _ = gui.submit(
            "/wireguard/add",
            {"name": "p21-bad", "interface": "wg0", "allowed_ips": "192.168.56.0/24", "dns": "kein-dns", "use_psk": "on"},
        )
        check(
            "Ungueltiger DNS-Server abgelehnt",
            bool(query.get("err")) and "DNS-Server" in query.get("err", [""])[0]
            and len(wg_state()["peers"]) == before_count,
            str(query)[:250],
        )

        # ------------------------------------------------------ split peer wg0
        _, query, _ = gui.submit(
            "/wireguard/add",
            {
                "name": "p21-split", "interface": "wg0",
                "allowed_ips": "192.168.56.0/24, 172.16.0.0/12",
                "dns": "192.168.56.10, 1.1.1.1", "use_psk": "on",
            },
        )
        peer_split = find_peer(lambda p: p.get("name") == "p21-split")
        check(
            "Split-Peer anlegen ok + manuelle Netze/DNS gespeichert",
            bool(query.get("ok")) and peer_split is not None
            and peer_split.get("full_tunnel") is False
            and peer_split.get("allowed_ips") == ["192.168.56.0/24", "172.16.0.0/12", "10.10.0.0/24"]
            and peer_split.get("dns") == ["192.168.56.10", "1.1.1.1"],
            f"{query} {peer_split}",
        )
        assert peer_split is not None
        split_id = peer_split["id"]
        server_pub = sudo_read("/etc/scutarius/wg-wg0.pub").strip()
        _, peer_html = gui.get(f"/wireguard/peer/{split_id}")
        check(
            "Split-Peer-Clientconfig: manuelle Netze + VPN-Netz + DNS + Endpoint",
            "AllowedIPs = 192.168.56.0/24, 172.16.0.0/12, 10.10.0.0/24" in peer_html
            and "DNS = 192.168.56.10, 1.1.1.1" in peer_html
            and "Endpoint = 192.168.56.10:51820" in peer_html
            and f"PublicKey = {server_pub}" in peer_html,
            peer_html[-500:],
        )
        _, dl = gui.get(f"/wireguard/peer/{split_id}/config")
        check("Clientconfig-Download enthält Split-Netze/DNS", "AllowedIPs = 192.168.56.0/24, 172.16.0.0/12, 10.10.0.0/24" in dl and "DNS = 192.168.56.10, 1.1.1.1" in dl)
        conf0 = sudo_read("/etc/wireguard/wg0.conf")
        dump0 = run(["sudo", "-n", "wg", "show", "wg0", "dump"], check_rc=True).stdout
        check(
            "wg0-Serverconfig + wg0 enthält Split-Peer",
            f"PublicKey = {peer_split['pubkey']}" in conf0 and peer_split["pubkey"] in dump0,
        )
        check("Bestehende Peers auf wg0 erhalten", all(pk in dump0 for pk in existing_pubkeys), str(existing_pubkeys))

        # ------------------------------------------------------- full peer wg0
        _, query, _ = gui.submit(
            "/wireguard/add",
            {
                "name": "p21-full", "interface": "wg0", "full_tunnel": "on",
                "allowed_ips": "172.16.0.0/12", "dns": "8.8.8.8", "use_psk": "on",
            },
        )
        peer_full = find_peer(lambda p: p.get("name") == "p21-full")
        check(
            "Full-Tunnel-Peer ignorieren manuelle Split-Felder",
            bool(query.get("ok")) and peer_full is not None
            and peer_full.get("full_tunnel") is True
            and peer_full.get("allowed_ips") == []
            and peer_full.get("dns") == [],
            f"{query} {peer_full}",
        )
        assert peer_full is not None
        full_id = peer_full["id"]
        _, peer_html = gui.get(f"/wireguard/peer/{full_id}")
        check(
            "Full-Tunnel-Clientconfig: Default-AllowedIPs + DNS 1.1.1.1",
            "AllowedIPs = 0.0.0.0/0, ::/0" in peer_html and "DNS = 1.1.1.1" in peer_html,
        )

        # ------------------------------------------------------ Interface wgN
        _, query, _ = gui.submit(
            "/wireguard/interface/add",
            {"name": NEW, "port": str(port), "network": network, "endpoint": "vpn.p21.example", "enabled": "on"},
        )
        state = wg_state()
        iface = next((i for i in state["interfaces"] if i["name"] == NEW), None)
        check(
            "Zweites WireGuard-Interface anlegen ok",
            bool(query.get("ok")) and iface is not None
            and iface.get("port") == port and iface.get("network") == network
            and iface.get("endpoint") == "vpn.p21.example" and iface.get("enabled") is True,
            f"{query} {iface}",
        )
        assert iface is not None
        check("Interface-Konfig + Key root 0600", file_mode(f"/etc/wireguard/{NEW}.conf") == "600 root:root" and file_mode(f"/etc/wireguard/{NEW}.key") == "600 root:root")
        new_conf = sudo_read(f"/etc/wireguard/{NEW}.conf")
        new_server_ip = str(next(ipaddress.ip_network(network).hosts()))
        check(
            "Interface-Konfig: Serveradresse, Port, PrivateKey",
            f"Address = {new_server_ip}/{ipaddress.ip_network(network).prefixlen}" in new_conf
            and f"ListenPort = {port}" in new_conf
            and "PrivateKey =" in new_conf,
            new_conf,
        )
        check("wg-quick@NEW aktiv + Port", run(["systemctl", "is-active", f"wg-quick@{NEW}"]).stdout.strip() == "active"
              and run(["sudo", "-n", "wg", "show", NEW, "listen-port"], check_rc=True).stdout.strip() == str(port))
        fw_rules = run(["sudo", "-n", "nft", "list", "ruleset"], check_rc=True).stdout
        check(
            "Firewall/NAT für neues Interface automatisch aktualisiert",
            f'iifname "{NEW}"' in fw_rules and f"udp dport {port} accept" in fw_rules,
            f"wg1_rule={f'\"{NEW}\"' in fw_rules} port_rule={f'udp dport {port} accept' in fw_rules}",
        )
        before = wg_state()
        _, query, _ = gui.submit(
            "/wireguard/interface/add",
            {"name": f"wg{number + 1}", "port": str(port), "network": "10.250.250.0/24",
             "endpoint": "x.example", "enabled": "on"},
        )
        check(
            "Doppelter Listen-Port abgelehnt",
            bool(query.get("err")) and "bereits belegt" in query.get("err", [""])[0] and wg_state() == before,
            str(query)[:250],
        )

        # ------------------------------------------------ peer auf neuem Interface
        _, query, _ = gui.submit(
            "/wireguard/add",
            {"name": "p21-wg1", "interface": NEW, "allowed_ips": "", "dns": "192.168.56.10", "use_psk": "on"},
        )
        peer_new = find_peer(lambda p: p.get("name") == "p21-wg1")
        check(
            "Peer auf zweitem Interface: eigene Adresse + Default-Splitnetze",
            bool(query.get("ok")) and peer_new is not None
            and peer_new.get("interface") == NEW
            and ipaddress.ip_address(peer_new["address"].split("/")[0]) in ipaddress.ip_network(network)
            and peer_new.get("allowed_ips") == ["192.168.56.0/24", network]
            and peer_new.get("dns") == ["192.168.56.10"],
            f"{query} {peer_new}",
        )
        assert peer_new is not None
        new_peer_id = peer_new["id"]
        _, peer_html = gui.get(f"/wireguard/peer/{new_peer_id}")
        check(
            "Peer auf neuem Interface: Endpoint/Netze/DNS",
            f"Endpoint = vpn.p21.example:{port}" in peer_html
            and f"AllowedIPs = 192.168.56.0/24, {network}" in peer_html
            and "DNS = 192.168.56.10" in peer_html,
            peer_html[:600],
        )
        new_dump = run(["sudo", "-n", "wg", "show", NEW, "dump"], check_rc=True).stdout
        check("wg show NEW listet Peer", peer_new["pubkey"] in new_dump, new_dump[:500])

        # ---------------------------------------------- Interface bearbeiten
        _, query, _ = gui.submit(
            "/wireguard/interface/update",
            {"name": NEW, "port": str(port), "network": network, "endpoint": "vpn2.p21.example", "enabled": "on"},
        )
        iface = next(i for i in wg_state()["interfaces"] if i["name"] == NEW)
        check("Interface-Endpoint bearbeiten ok", bool(query.get("ok")) and iface["endpoint"] == "vpn2.p21.example", str(query)[:250])
        _, peer_html = gui.get(f"/wireguard/peer/{new_peer_id}")
        check("Clientconfig nutzt neuen Interface-Endpoint", f"Endpoint = vpn2.p21.example:{port}" in peer_html)
        before = wg_state()
        _, query, _ = gui.submit(
            "/wireguard/interface/update",
            {"name": NEW, "port": str(port), "network": "10.250.250.0/24", "endpoint": "vpn2.p21.example", "enabled": "on"},
        )
        check(
            "Netzaenderung mit zugeordneten Peers abgelehnt",
            bool(query.get("err")) and "Netz kann nicht geaendert werden" in query.get("err", [""])[0]
            and wg_state() == before,
            str(query)[:250],
        )

        # ------------------------------------------------------- Toggle aus/an
        _, query, _ = gui.submit("/wireguard/interface/toggle", {"name": NEW})
        check(
            "Interface deaktivieren stoppt Dienst + entfernt Konfig",
            bool(query.get("ok")) and next(i for i in wg_state()["interfaces"] if i["name"] == NEW)["enabled"] is False
            and run(["systemctl", "is-active", f"wg-quick@{NEW}"]).stdout.strip() != "active"
            and not file_exists(f"/etc/wireguard/{NEW}.conf"),
            str(query)[:250],
        )
        before = wg_state()
        _, query, _ = gui.submit(
            "/wireguard/add",
            {"name": "p21-disabled", "interface": NEW, "allowed_ips": "", "dns": "1.1.1.1", "use_psk": "on"},
        )
        check("Peer auf deaktiviertem Interface abgelehnt", bool(query.get("err")) and "deaktiviert" in query.get("err", [""])[0] and wg_state() == before, str(query)[:250])
        _, query, _ = gui.submit("/wireguard/interface/toggle", {"name": NEW})
        new_dump = run(["sudo", "-n", "wg", "show", NEW, "dump"], check_rc=True).stdout
        check(
            "Interface reaktivieren startet Dienst + Peer wieder da",
            bool(query.get("ok")) and next(i for i in wg_state()["interfaces"] if i["name"] == NEW)["enabled"] is True
            and run(["systemctl", "is-active", f"wg-quick@{NEW}"]).stdout.strip() == "active"
            and peer_new["pubkey"] in new_dump,
            str(query)[:250],
        )

        # -------------------------------------------------------------- Löschen
        before = wg_state()
        _, query, _ = gui.submit("/wireguard/interface/delete", {"name": NEW})
        check(
            "Interface mit Peers nicht loeschbar",
            bool(query.get("err")) and "Peer" in query.get("err", [""])[0] and wg_state() == before,
            str(query)[:250],
        )
        for pid, label in ((new_peer_id, "Peer neues Interface"), (split_id, "Split-Peer"), (full_id, "Full-Peer")):
            _, query, _ = gui.submit("/wireguard/delete", {"id": pid})
            check(f"{label} loeschen ok", bool(query.get("ok")) and find_peer(lambda p, i=pid: p["id"] == i) is None, str(query)[:250])
        check(
            "Bestehende Peers nach Test-Loeschungen unveraendert",
            all(find_peer(lambda p, n=n: p.get("name") == n) is not None for n in existing_names)
            and len(wg_state()["peers"]) == len(existing_names),
        )
        _, query, _ = gui.submit("/wireguard/interface/delete", {"name": NEW})
        check(
            "Zweites Interface nach Peer-Loeschung loeschen ok",
            bool(query.get("ok")) and all(i["name"] != NEW for i in wg_state()["interfaces"]),
            str(query)[:250],
        )
        check(
            "Interface-Dateien + Dienst nach Loeschen weg",
            not file_exists(f"/etc/wireguard/{NEW}.conf")
            and not file_exists(f"/etc/wireguard/{NEW}.key")
            and not file_exists(f"/etc/scutarius/wg-{NEW}.pub")
            and run(["systemctl", "is-active", f"wg-quick@{NEW}"]).stdout.strip() != "active",
        )
        fw_rules = run(["sudo", "-n", "nft", "list", "ruleset"], check_rc=True).stdout
        check("Firewall nach Interface-Loeschung bereinigt", f'iifname "{NEW}"' not in fw_rules and f"udp dport {port} accept" not in fw_rules)
        dump0 = run(["sudo", "-n", "wg", "show", "wg0", "dump"], check_rc=True).stdout
        check("wg0 nach Cleanup: bestehende Peers intakt", all(pk in dump0 for pk in existing_pubkeys))
        check("WireGuard-State nach Cleanup wie initial", wg_state() == initial, str(wg_state())[:500])

        audit = sudo_read("/var/log/scutarius/audit.log")
        for needle in (
            "wireguard.interface.add", "wireguard.interface.update", "wireguard.interface.toggle",
            "wireguard.interface.delete", "wireguard.peer.add", "wireguard.peer.delete",
        ):
            check(f"Audit-Log enthaelt {needle}", needle in audit)
        _, html = gui.get("/wireguard")
        check(
            "WireGuard-Seite nach Cleanup fehlerfrei",
            "flash err" not in html and "p21-" not in html
            and "WireGuard-Interfaces" in html and NEW not in {i["name"] for i in wg_state()["interfaces"]},
            html[:300],
        )

        print()
        if FAILURES:
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 21 live tests passed.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        FAILURES.append(f"FATAL {exc}")
        return 1
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
