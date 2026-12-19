"""Live test Phase 24: WireGuard keys/peer edit + OpenConnect user edit."""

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
STATE_DIR = "/etc/scutarius"
OCPASSWD = "/etc/ocserv/ocpasswd"
OC_STATE_FILES = (
    "openconnect.json",
    "openconnect-groups.json",
    "openconnect-ldap.json",
    "openconnect-radius.json",
    "openconnect-totp.json",
)
NEW_PEER = "p24-peer"
TEMP_USER = "p24user"
TEMP_GROUP = "p24grp"
PASSWORD_OLD = "P24Old!Pass2026"
PASSWORD_NEW = "P24New!Pass2026"
FAILURES: list[str] = []
INITIAL: dict = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(
    cmd: list[str],
    check_rc: bool = False,
    timeout: int = 180,
    input_text: str | None = None,
) -> subprocess.CompletedProcess:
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


def helper(action: str, *args: str, timeout: int = 180, input_text: str | None = None) -> dict:
    proc = run(
        ["sudo", "-n", "/usr/local/sbin/scutarius-root", action, *args],
        check_rc=False,
        timeout=timeout,
        input_text=input_text,
    )
    try:
        data = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON: {proc.stdout[:300]} {proc.stderr[:300]}") from exc
    if proc.returncode != 0 or data.get("ok") is False:
        raise RuntimeError(f"helper {action}: {data.get('error') or data}")
    return data


def wg_state() -> dict:
    return json.loads(sudo_read(WG_FILE))


def file_exists(path: str) -> bool:
    return run(["sudo", "-n", "test", "-e", path]).returncode == 0


def file_mode(path: str) -> str:
    return run(["sudo", "-n", "stat", "-c", "%a %U:%G", path], check_rc=True).stdout.strip()


def wg_genkey() -> str:
    return run(["wg", "genkey"], check_rc=True).stdout.strip()


def wg_pubkey(private: str) -> str:
    return run(["wg", "pubkey"], check_rc=True, input_text=private + "\n").stdout.strip()


def wg_dump_first(iface: str) -> list[str]:
    proc = run(["sudo", "-n", "wg", "show", iface, "dump"], check_rc=True)
    lines = (proc.stdout or "").splitlines()
    return lines[0].split("\t") if lines else []


def pam_login(username: str, password: str) -> int:
    return run(
        ["sudo", "-n", "env", f"PAM_USER={username}", "/usr/local/sbin/scutarius-vpn-auth"],
        check_rc=False,
        timeout=30,
        input_text=password + "\n",
    ).returncode


def oc_user(username: str) -> dict | None:
    status = helper("ocserv-status", timeout=30)
    return next((u for u in status.get("users") or [] if u.get("username") == username), None)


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

    def post(self, path: str, data: list[tuple[str, str]], timeout: int = 300) -> tuple[str, dict, str]:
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
        # Remove the temporary OpenConnect user first so extrausers is cleaned.
        run(
            ["sudo", "-n", "/usr/local/sbin/scutarius-root", "ocserv-user-delete", TEMP_USER],
            check_rc=False,
        )
        for name in OC_STATE_FILES:
            sudo_write(f"{STATE_DIR}/{name}", INITIAL[name])
        sudo_write(OCPASSWD, INITIAL["ocpasswd"], "640", "root:ocserv")
        helper("ocserv-apply")
        sudo_write(WG_FILE, INITIAL["wg_text"])
        helper("wg-apply")
        helper("firewall-apply")
        print("Restored initial Phase 24 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN cleanup failed: {exc}")


def main() -> int:
    INITIAL["wg_text"] = sudo_read(WG_FILE)
    initial_wg = json.loads(INITIAL["wg_text"])
    for name in OC_STATE_FILES:
        INITIAL[name] = sudo_read(f"{STATE_DIR}/{name}")
    INITIAL["ocpasswd"] = sudo_read(OCPASSWD)
    worker = "p24-worker"
    for name in OC_STATE_FILES:
        INITIAL.setdefault("oc_json", {})[name] = json.loads(INITIAL[name])

    iface_names = {i["name"] for i in initial_wg["interfaces"]}
    number = 1
    while f"wg{number}" in iface_names:
        number += 1
    NEW_IFACE = f"wg{number}"
    used_ports = {int(i["port"]) for i in initial_wg["interfaces"]}
    cfg_raw = json.loads(sudo_read(CONFIG_FILE))
    port = int(cfg_raw.get("wg_port", 51820)) + 1
    while port in used_ports and port < 65535:
        port += 1
    used_nets = [ipaddress.ip_network(i["network"]) for i in initial_wg["interfaces"]]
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

    priv_a, pub_a = wg_genkey(), ""
    pub_a = wg_pubkey(priv_a)
    priv_b, pub_b = wg_genkey(), ""
    pub_b = wg_pubkey(priv_b)
    priv_c, pub_c = wg_genkey(), ""
    pub_c = wg_pubkey(priv_c)
    priv_d, pub_d = wg_genkey(), ""
    pub_d = wg_pubkey(priv_d)
    priv_e, pub_e = wg_genkey(), ""
    pub_e = wg_pubkey(priv_e)
    new_peer_psk = run(["wg", "genpsk"], check_rc=True).stdout.strip()
    new_addr = f"{list(ipaddress.ip_network(network).hosts())[3]}/32"

    gui = Gui()
    gui.login()
    try:
        # -------------------------------------------------- WireGuard page/keys
        _, wg_html = gui.get("/wireguard")
        check(
            "WireGuard-Seite zeigt Key-Felder und Peer-Bearbeiten-Link",
            'name="public_key"' in wg_html and 'name="private_key"' in wg_html
            and 'href="/wireguard?edit_peer=' in wg_html
            and "Bearbeiten" in wg_html
            and "flash err" not in wg_html,
        )
        wg0_priv = sudo_read("/etc/wireguard/server.key").strip()
        wg0_pub = sudo_read("/etc/scutarius/wg-wg0.pub").strip()
        _, edit_wg0 = gui.get("/wireguard?edit_iface=wg0")
        check(
            "Interface-Bearbeiten zeigt bestehende Public/Private Keys (wg0)",
            f'name="public_key" value="{wg0_pub}"' in edit_wg0
            and f'name="private_key" value="{wg0_priv}"' in edit_wg0
            and "flash err" not in edit_wg0,
        )

        # ------------------------------------------ Interface add with own keys
        _, query, _ = gui.submit(
            "/wireguard/interface/add",
            {
                "name": NEW_IFACE,
                "port": str(port),
                "network": network,
                "endpoint": "p24-a.example",
                "public_key": pub_a,
                "private_key": priv_a,
                "enabled": "on",
            },
        )
        st = wg_state()
        iface = next((i for i in st["interfaces"] if i["name"] == NEW_IFACE), None)
        check(
            "Interface mit konfiguriertem Public/Private Key angelegt",
            bool(query.get("ok")) and iface is not None
            and iface.get("private_key") == priv_a and iface.get("public_key") == pub_a,
            f"{query} {iface}",
        )
        check(
            "Interface-Keydateien + wg-Runtime nutzen konfigurierte Schlüssel",
            sudo_read(f"/etc/wireguard/{NEW_IFACE}.key").strip() == priv_a
            and sudo_read(f"/etc/scutarius/wg-{NEW_IFACE}.pub").strip() == pub_a
            and wg_dump_first(NEW_IFACE)[0] == priv_a
            and wg_dump_first(NEW_IFACE)[1] == pub_a
            and file_mode(f"/etc/wireguard/{NEW_IFACE}.key") == "600 root:root"
            and file_mode(f"/etc/scutarius/wg-{NEW_IFACE}.pub") == "644 scutarius:scutarius",
        )
        _, edit_new = gui.get(f"/wireguard?edit_iface={NEW_IFACE}")
        check(
            "Interface-Bearbeiten zeigt konfigurierte Schlüssel",
            f'name="public_key" value="{pub_a}"' in edit_new
            and f'name="private_key" value="{priv_a}"' in edit_new,
        )

        # -------------------------------------------- Invalid pair + valid update
        before = wg_state()
        _, query, _ = gui.submit(
            "/wireguard/interface/update",
            {
                "name": NEW_IFACE,
                "port": str(port),
                "network": network,
                "endpoint": "p24-a.example",
                "public_key": pub_b,
                "private_key": priv_a,
                "enabled": "on",
            },
        )
        check(
            "Nicht zusammenpassendes Key-Paar abgelehnt",
            bool(query.get("err"))
            and "PublicKey passt nicht zum PrivateKey" in query.get("err", [""])[0]
            and wg_state() == before
            and sudo_read(f"/etc/wireguard/{NEW_IFACE}.key").strip() == priv_a,
            str(query)[:300],
        )
        _, query, _ = gui.submit(
            "/wireguard/interface/update",
            {
                "name": NEW_IFACE,
                "port": str(port),
                "network": network,
                "endpoint": "p24-b.example",
                "public_key": pub_b,
                "private_key": priv_b,
                "enabled": "on",
            },
        )
        iface2 = next((i for i in wg_state()["interfaces"] if i["name"] == NEW_IFACE), None)
        check(
            "Interface-Keywechsel (Paar B) gespeichert und angewendet",
            bool(query.get("ok")) and iface2 is not None
            and iface2.get("endpoint") == "p24-b.example"
            and iface2.get("private_key") == priv_b and iface2.get("public_key") == pub_b
            and sudo_read(f"/etc/wireguard/{NEW_IFACE}.key").strip() == priv_b
            and sudo_read(f"/etc/scutarius/wg-{NEW_IFACE}.pub").strip() == pub_b
            and wg_dump_first(NEW_IFACE)[0] == priv_b
            and wg_dump_first(NEW_IFACE)[1] == pub_b,
            f"{query} {iface2}",
        )
        _, query, _ = gui.submit(
            "/wireguard/interface/update",
            {
                "name": NEW_IFACE,
                "port": str(port),
                "network": network,
                "endpoint": "p24-b.example",
                "private_key": priv_c,
                "public_key": "",
                "enabled": "on",
            },
        )
        iface3 = next((i for i in wg_state()["interfaces"] if i["name"] == NEW_IFACE), None)
        check(
            "Nur Private Key ändern leitet Public Key automatisch ab",
            bool(query.get("ok")) and iface3 is not None
            and iface3.get("private_key") == priv_c and iface3.get("public_key") == pub_c
            and wg_dump_first(NEW_IFACE)[0] == priv_c
            and wg_dump_first(NEW_IFACE)[1] == pub_c,
            f"{query} {iface3}",
        )
        check(
            "wg-quick für neues Interface aktiv",
            run(["sudo", "-n", "systemctl", "is-active", f"wg-quick@{NEW_IFACE}"], check_rc=False).stdout.strip()
            == "active",
        )

        # ---------------------------------------------- Peer add + edit + toggle
        _, query, _ = gui.submit(
            "/wireguard/add",
            {
                "name": NEW_PEER,
                "interface": NEW_IFACE,
                "allowed_ips": "",
                "dns": "192.168.56.10, 9.9.9.9",
                "use_psk": "on",
            },
        )
        peer = next((p for p in wg_state()["peers"] if p.get("name") == NEW_PEER), None)
        check(
            "Test-Peer auf neuem Interface angelegt",
            bool(query.get("ok")) and peer is not None and peer.get("interface") == NEW_IFACE,
            str(query)[:300],
        )
        assert peer is not None
        peer_id = peer["id"]
        _, edit_peer_html = gui.get(f"/wireguard?edit_peer={peer_id}")
        check(
            "Peer-Bearbeiten-Formular ist vorbefüllt",
            'id="edit-peer"' in edit_peer_html
            and 'action="/wireguard/peer/update"' in edit_peer_html
            and f'name="name" value="{NEW_PEER}"' in edit_peer_html
            and f'name="pubkey" value="{peer["pubkey"]}"' in edit_peer_html
            and f'name="private" value="{peer["private"]}"' in edit_peer_html
            and "flash err" not in edit_peer_html,
        )
        _, query, _ = gui.submit(
            "/wireguard/peer/update",
            {
                "id": peer_id,
                "name": NEW_PEER + "-edit",
                "interface": NEW_IFACE,
                "address": new_addr,
                "allowed_ips": "192.168.56.0/24, 172.16.0.0/12",
                "dns": "192.168.56.10, 9.9.9.9",
                "pubkey": pub_d,
                "private": priv_d,
                "preshared": new_peer_psk,
            },
        )
        peer2 = next((p for p in wg_state()["peers"] if p.get("id") == peer_id), None)
        expected_allowed = ["192.168.56.0/24", "172.16.0.0/12", network]
        check(
            "Peer bearbeiten: Name, Adresse, Keys, PSK, Split-Netze + DNS",
            bool(query.get("ok")) and peer2 is not None
            and peer2.get("name") == NEW_PEER + "-edit"
            and peer2.get("address") == new_addr
            and peer2.get("pubkey") == pub_d and peer2.get("private") == priv_d
            and peer2.get("preshared") == new_peer_psk
            and peer2.get("full_tunnel") is False
            and peer2.get("allowed_ips") == expected_allowed
            and peer2.get("dns") == ["192.168.56.10", "9.9.9.9"],
            f"{query} {peer2}",
        )
        new_conf = sudo_read(f"/etc/wireguard/{NEW_IFACE}.conf")
        dump = run(["sudo", "-n", "wg", "show", NEW_IFACE, "dump"], check_rc=True).stdout
        check(
            "Neue Peer-Konfiguration + Runtime aktiv",
            f"PublicKey = {pub_d}" in new_conf
            and f"PresharedKey = {new_peer_psk}" in new_conf
            and pub_d in dump,
            new_conf[:600],
        )
        _, client_html = gui.get(f"/wireguard/peer/{peer_id}")
        check(
            "Peer-Clientconfig nach Bearbeitung aktualisiert",
            f"PrivateKey = {priv_d}" in client_html
            and f"Address = {new_addr}" in client_html
            and "DNS = 192.168.56.10, 9.9.9.9" in client_html
            and "AllowedIPs = 192.168.56.0/24, 172.16.0.0/12, " + network in client_html,
            client_html[:700],
        )
        _, query, _ = gui.submit(
            "/wireguard/peer/update",
            {
                "id": peer_id,
                "name": NEW_PEER + "-edit",
                "interface": NEW_IFACE,
                "address": new_addr,
                "full_tunnel": "on",
                "allowed_ips": "172.16.0.0/12",
                "dns": "8.8.8.8",
                "pubkey": pub_d,
                "private": priv_d,
                "preshared": new_peer_psk,
            },
        )
        peer3 = next((p for p in wg_state()["peers"] if p.get("id") == peer_id), None)
        _, client_full = gui.get(f"/wireguard/peer/{peer_id}")
        check(
            "Peer auf Full Tunnel umstellen ignoriert Split-Felder",
            bool(query.get("ok")) and peer3 is not None
            and peer3.get("full_tunnel") is True
            and peer3.get("allowed_ips") == [] and peer3.get("dns") == []
            and "AllowedIPs = 0.0.0.0/0, ::/0" in client_full
            and "DNS = 1.1.1.1" in client_full,
            f"{query} {peer3}",
        )
        _, query, _ = gui.submit(
            "/wireguard/peer/update",
            {
                "id": peer_id,
                "name": NEW_PEER + "-edit",
                "interface": NEW_IFACE,
                "address": new_addr,
                "full_tunnel": "on",
                "private": priv_e,
                "pubkey": "",
                "preshared": "",
            },
        )
        peer4 = next((p for p in wg_state()["peers"] if p.get("id") == peer_id), None)
        check(
            "Peer: neuer Private Key + leerer Public Key + PSK entfernen",
            bool(query.get("ok")) and peer4 is not None
            and peer4.get("private") == priv_e and peer4.get("pubkey") == pub_e
            and peer4.get("preshared") == "" and pub_e in
            run(["sudo", "-n", "wg", "show", NEW_IFACE, "dump"], check_rc=True).stdout,
            f"{query} {peer4}",
        )

        # -------------------------------------------- Peer/Interface cleanup UI
        _, query, _ = gui.submit("/wireguard/delete", {"id": peer_id})
        check("Test-Peer entfernt", bool(query.get("ok")) and all(p.get("id") != peer_id for p in wg_state()["peers"]))
        _, query, _ = gui.submit("/wireguard/interface/delete", {"name": NEW_IFACE})
        check(
            "Test-Interface entfernt + Dateien bereinigt",
            bool(query.get("ok")) and all(i["name"] != NEW_IFACE for i in wg_state()["interfaces"])
            and not file_exists(f"/etc/wireguard/{NEW_IFACE}.key")
            and not file_exists(f"/etc/scutarius/wg-{NEW_IFACE}.pub"),
        )

        # --------------------------------------------------- OpenConnect users
        _, query, _ = gui.submit(
            "/openconnect/groups/add",
            {
                "id": TEMP_GROUP,
                "label": "P24 Testgruppe",
                "description": "Phase 24 Test",
                "network": "",
                "full_tunnel": "on",
                "routes": "",
                "no_routes": "",
                "dns": "",
                "filter_default": "allow",
                "ldap_groups": "",
                "radius_groups": "",
            },
        )
        check("Temporäre OpenConnect-Gruppe angelegt", bool(query.get("ok")), str(query)[:300])
        _, query, _ = gui.submit(
            "/openconnect/users",
            {
                "username": TEMP_USER,
                "group": "default",
                "password": PASSWORD_OLD,
                "password_confirm": PASSWORD_OLD,
            },
        )
        user = oc_user(TEMP_USER)
        check(
            "Temporärer OpenConnect-Benutzer angelegt",
            bool(query.get("ok")) and user is not None and user.get("group") == "default",
            f"{query} {user}",
        )
        _, users_html = gui.get("/openconnect?tab=server")
        check(
            "Lokale Benutzerliste verlinkt Bearbeiten",
            f'href="/openconnect?tab=server&amp;edit_user={TEMP_USER}#edit-user"' in users_html,
        )
        _, edit_user_html = gui.get(f"/openconnect?tab=server&edit_user={TEMP_USER}")
        check(
            "OpenConnect-Benutzer-Bearbeiten-Formular ist vorbefüllt",
            'id="edit-user"' in edit_user_html
            and 'action="/openconnect/users/update"' in edit_user_html
            and f'name="username" value="{TEMP_USER}" readonly' in edit_user_html
            and '<option value="default" selected' in edit_user_html
            and 'name="password"' in edit_user_html and 'name="password_confirm"' in edit_user_html
            and "flash err" not in edit_user_html,
        )
        check("PAM-Login mit altem Passwort funktioniert", pam_login(TEMP_USER, PASSWORD_OLD) == 0)
        _, query, _ = gui.submit(
            "/openconnect/users/update",
            {
                "username": TEMP_USER,
                "group": TEMP_GROUP,
                "password": PASSWORD_NEW,
                "password_confirm": PASSWORD_NEW,
            },
        )
        user2 = oc_user(TEMP_USER)
        check(
            "OpenConnect-Benutzer: Gruppe + Passwort geändert",
            bool(query.get("ok")) and user2 is not None and user2.get("group") == TEMP_GROUP,
            f"{query} {user2}",
        )
        check(
            "PAM-Login nutzt neues Passwort, lehnt altes ab",
            pam_login(TEMP_USER, PASSWORD_NEW) == 0 and pam_login(TEMP_USER, PASSWORD_OLD) != 0,
        )
        _, edit_user_html2 = gui.get(f"/openconnect?tab=server&edit_user={TEMP_USER}")
        check(
            "Bearbeiten-Formular zeigt neue Gruppe ausgewählt",
            f'<option value="{TEMP_GROUP}" selected' in edit_user_html2,
        )
        before_update = wg_state()
        _, query, _ = gui.submit(
            "/openconnect/users/update",
            {
                "username": TEMP_USER,
                "group": "default",
                "password": "",
                "password_confirm": "",
            },
        )
        user3 = oc_user(TEMP_USER)
        check(
            "OpenConnect-Benutzer: Gruppe ändern mit leerem Passwort behält Passwort",
            bool(query.get("ok")) and user3 is not None and user3.get("group") == "default"
            and pam_login(TEMP_USER, PASSWORD_NEW) == 0,
            f"{query} {user3}",
        )
        _, query, _ = gui.submit(
            "/openconnect/users/update",
            {
                "username": TEMP_USER,
                "group": TEMP_GROUP,
                "password": "Mismatch!Pass1",
                "password_confirm": "Mismatch!Pass2",
            },
        )
        check(
            "OpenConnect-Benutzer: Passwort-Wiederholung muss passen",
            bool(query.get("err")) and "stimmen nicht" in query.get("err", [""])[0]
            and oc_user(TEMP_USER) is not None and oc_user(TEMP_USER).get("group") == "default",
            str(query)[:250],
        )
        _, query, _ = gui.submit(
            "/openconnect/users/update",
            {
                "username": "p24-missing",
                "group": "default",
                "password": PASSWORD_NEW,
                "password_confirm": PASSWORD_NEW,
            },
        )
        check(
            "OpenConnect-Benutzer: Update unbekannter Benutzer wird abgelehnt",
            bool(query.get("err")) and "nicht gefunden" in query.get("err", [""])[0]
            and oc_user("p24-missing") is None,
            str(query)[:250],
        )
        _, query, _ = gui.submit(
            "/openconnect/users/update",
            {
                "username": TEMP_USER,
                "group": "default",
                "password": PASSWORD_NEW,
                "password_confirm": PASSWORD_NEW,
            },
        )
        check(
            "OpenConnect-Benutzer: Passwort ohne Änderung setzbar",
            bool(query.get("ok")) and pam_login(TEMP_USER, PASSWORD_NEW) == 0,
        )
        _, query, _ = gui.submit("/openconnect/users/delete", {"username": TEMP_USER})
        check("Temporärer OpenConnect-Benutzer gelöscht", bool(query.get("ok")) and oc_user(TEMP_USER) is None)
        _, query, _ = gui.submit("/openconnect/groups/delete", {"id": TEMP_GROUP})
        check("Temporäre OpenConnect-Gruppe gelöscht", bool(query.get("ok")))
        check("wg0 während der Tests unverändert", wg_dump_first("wg0")[0] == wg0_priv)
    except Exception as exc:  # noqa: BLE001
        check("Testablauf ohne unerwartete Ausnahme", False, f"{type(exc).__name__}: {exc}")
    finally:
        cleanup()

    final_wg = wg_state()
    check("WireGuard-State nach Cleanup wie initial", final_wg == initial_wg)
    for name in OC_STATE_FILES:
        check(f"{name} nach Cleanup wie initial", json.loads(sudo_read(f"{STATE_DIR}/{name}")) == INITIAL["oc_json"][name])
    check("ocpasswd nach Cleanup wie initial", sudo_read(OCPASSWD) == INITIAL["ocpasswd"])
    check(
        "Dienste nach Cleanup aktiv",
        all(
            run(["systemctl", "is-active", unit], check_rc=False).stdout.strip() == "active"
            for unit in ("scutarius", "wg-quick@wg0", "ocserv", "nftables")
        ),
    )
    check("Test-Interface-Dateien nach Cleanup entfernt", not file_exists(f"/etc/wireguard/{NEW_IFACE}.key")
          and not file_exists(f"/etc/wireguard/{NEW_IFACE}.conf"))

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 24 live tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
