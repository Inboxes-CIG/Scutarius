"""Live test Phase 28: WireGuard key rotation, import/export, read-only visibility."""

from __future__ import annotations

import base64
import http.cookiejar
import ipaddress
import json
import os
import re
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")
WG_FILE = "/etc/scutarius/wireguard.json"
CONFIG_FILE = "/etc/scutarius/config.json"
USERS_FILE = "/etc/scutarius/users.json"
STATE_DIR = "/etc/scutarius"
RO_USER = "p28ro"
RO_PASS = "P28Read!only2026"
PEER_NAME = "p28-peer"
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


def helper(action: str, timeout: int = 180) -> dict:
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


def find_peer(peer_id: str) -> dict | None:
    return next((p for p in wg_state().get("peers", []) if p.get("id") == peer_id), None)


def wg_pubkey(private: str) -> str:
    return run(["wg", "pubkey"], check_rc=True, input_text=private + "\n").stdout.strip()


def wg_dump_first(iface: str) -> list[str]:
    proc = run(["sudo", "-n", "wg", "show", iface, "dump"], check_rc=True)
    lines = (proc.stdout or "").splitlines()
    return lines[0].split("\t") if lines else []


def wg_dump(iface: str) -> str:
    return run(["sudo", "-n", "wg", "show", iface, "dump"], check_rc=True).stdout


def file_exists(path: str) -> bool:
    return run(["sudo", "-n", "test", "-e", path]).returncode == 0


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

    def get_status(self, path: str, timeout: int = 120) -> tuple[int, str]:
        try:
            with self.opener.open(BASE + path, timeout=timeout) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", errors="replace")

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

    def login(self, username: str, password: str) -> None:
        final, _, _ = self.post("/login", [("username", username), ("password", password)], timeout=60)
        assert "/login" not in final, f"login failed for {username}: {final}"
        _, html = self.get("/wireguard")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str]) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()))

    def post_multipart(
        self,
        path: str,
        fields: dict[str, str],
        file_field: str,
        filename: str,
        data: bytes,
        timeout: int = 300,
    ) -> tuple[str, dict, str]:
        boundary = "----ScutariusP28Boundary"
        chunks: list[bytes] = []
        for key, value in fields.items():
            chunks.append(
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\n\r\n{value}\r\n".encode("utf-8")
            )
        chunks.append(
            (
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"{file_field}\"; "
                f"filename=\"{filename}\"\r\nContent-Type: application/json\r\n\r\n"
            ).encode("utf-8")
            + data
            + b"\r\n"
        )
        chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
        req = urllib.request.Request(
            BASE + path,
            data=b"".join(chunks),
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method="POST",
        )
        with self.opener.open(req, timeout=timeout) as resp:
            final = resp.geturl()
            return final, urllib.parse.parse_qs(urllib.parse.urlsplit(final).query), resp.read().decode("utf-8")


def cleanup() -> None:
    if not INITIAL:
        return
    try:
        admin = INITIAL.get("admin")
        if admin is not None:
            try:
                admin.submit("/system/users/delete", {"username": RO_USER})
            except Exception:  # noqa: BLE001
                pass
        sudo_write(USERS_FILE, INITIAL["users_text"], "600", "scutarius:scutarius")
        sudo_write(WG_FILE, INITIAL["wg_text"], "600", "scutarius:scutarius")
        helper("wg-apply")
        helper("firewall-apply")
        new_iface = INITIAL.get("new_iface", "")
        if new_iface:
            for path in (
                f"/etc/wireguard/{new_iface}.conf",
                f"/etc/wireguard/.scutarius-{new_iface}.conf",
                f"/etc/wireguard/{new_iface}.key",
                f"/etc/scutarius/wg-{new_iface}.pub",
            ):
                run(["sudo", "-n", "rm", "-f", path])
            run(["sudo", "-n", "systemctl", "disable", "--now", f"wg-quick@{new_iface}"])
        print("Restored initial Phase 28 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN cleanup failed: {exc}")


def main() -> int:
    INITIAL["wg_text"] = sudo_read(WG_FILE)
    INITIAL["users_text"] = sudo_read(USERS_FILE)
    initial_wg = json.loads(INITIAL["wg_text"])
    iface_names = {i["name"] for i in initial_wg["interfaces"]}
    number = 1
    while f"wg{number}" in iface_names:
        number += 1
    NEW = f"wg{number}"
    INITIAL["new_iface"] = NEW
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

    gui = Gui()
    gui.login(USER, PASSWORD)
    INITIAL["admin"] = gui
    temp_peer_id = ""
    try:
        # -------------------------------------------------- temp readonly role
        _, query, _ = gui.submit(
            "/system/users/add",
            {"username": RO_USER, "role": "readonly", "password": RO_PASS, "password_confirm": RO_PASS},
        )
        check("temporary read-only user created", bool(query.get("ok")), str(query)[:250])

        # -------------------------------------------------- temp interface add
        _, query, _ = gui.submit(
            "/wireguard/interface/add",
            {
                "name": NEW,
                "port": str(port),
                "network": network,
                "endpoint": "p28-before.example",
                "enabled": "on",
            },
        )
        state = wg_state()
        iface = next((i for i in state["interfaces"] if i["name"] == NEW), None)
        check(
            "temporary interface created with generated key pair",
            bool(query.get("ok"))
            and iface is not None
            and bool(iface.get("private_key"))
            and bool(iface.get("public_key"))
            and wg_pubkey(iface["private_key"]) == iface["public_key"],
            f"{query} {iface}",
        )
        assert iface is not None
        old_iface_priv = str(iface["private_key"])
        old_iface_pub = str(iface["public_key"])
        _, admin_html = gui.get("/wireguard")
        _, admin_edit = gui.get(f"/wireguard?edit_iface={NEW}")
        check(
            "admin sees rotate/import/export controls and key fields",
            'action="/wireguard/interface/rotate-key"' in admin_html
            and 'href="/wireguard/export"' in admin_html
            and 'action="/wireguard/import"' in admin_html
            and f'name="private_key" value="{old_iface_priv}"' in admin_edit
            and f'name="public_key" value="{old_iface_pub}"' in admin_edit,
        )

        # ------------------------------------------------ interface key rotate
        _, query, _ = gui.submit("/wireguard/interface/rotate-key", {"name": NEW})
        iface2 = next((i for i in wg_state()["interfaces"] if i["name"] == NEW), None)
        assert iface2 is not None
        new_iface_priv = str(iface2.get("private_key"))
        new_iface_pub = str(iface2.get("public_key"))
        dump_first = wg_dump_first(NEW)
        conf_new = sudo_read(f"/etc/wireguard/{NEW}.conf")
        check(
            "interface rotation generates fresh matching pair and applies to files/runtime",
            bool(query.get("ok"))
            and new_iface_priv != old_iface_priv
            and new_iface_pub != old_iface_pub
            and wg_pubkey(new_iface_priv) == new_iface_pub
            and sudo_read(f"/etc/wireguard/{NEW}.key").strip() == new_iface_priv
            and sudo_read(f"/etc/scutarius/wg-{NEW}.pub").strip() == new_iface_pub
            and f"PrivateKey = {new_iface_priv}" in conf_new
            and old_iface_priv not in conf_new
            and dump_first[:2] == [new_iface_priv, new_iface_pub],
            f"{query} {iface2} dump={dump_first[:2]}",
        )

        # ------------------------------------------------------- temp peer add
        _, query, _ = gui.submit(
            "/wireguard/add",
            {"name": PEER_NAME, "interface": NEW, "full_tunnel": "on", "use_psk": "on"},
        )
        peer = next((p for p in wg_state()["peers"] if p.get("name") == PEER_NAME), None)
        check(
            "temporary peer created on rotated interface",
            bool(query.get("ok")) and peer is not None and peer.get("interface") == NEW and bool(peer.get("preshared")),
            str(query)[:250],
        )
        assert peer is not None
        temp_peer_id = str(peer["id"])
        old_peer_priv = str(peer["private"])
        old_peer_pub = str(peer["pubkey"])
        old_psk = str(peer["preshared"])
        _, admin_html = gui.get("/wireguard")
        check("admin page now offers peer key rotation", 'action="/wireguard/peer/rotate-key"' in admin_html)

        # ------------------------------------------------------ peer key rotate
        _, query, _ = gui.submit("/wireguard/peer/rotate-key", {"id": temp_peer_id})
        peer2 = find_peer(temp_peer_id)
        assert peer2 is not None
        new_peer_priv = str(peer2["private"])
        new_peer_pub = str(peer2["pubkey"])
        conf_peer = sudo_read(f"/etc/wireguard/{NEW}.conf")
        dump_peer = wg_dump(NEW)
        _, client_html = gui.get(f"/wireguard/peer/{temp_peer_id}")
        check(
            "peer rotation generates fresh pair, keeps PSK/address, applies config/runtime",
            bool(query.get("ok"))
            and new_peer_priv != old_peer_priv
            and new_peer_pub != old_peer_pub
            and wg_pubkey(new_peer_priv) == new_peer_pub
            and peer2.get("preshared") == old_psk
            and peer2.get("address") == peer.get("address")
            and f"PublicKey = {new_peer_pub}" in conf_peer
            and old_peer_pub not in conf_peer
            and new_peer_pub in dump_peer
            and old_peer_pub not in dump_peer
            and f"PrivateKey = {new_peer_priv}" in client_html
            and f"PrivateKey = {old_peer_priv}" not in client_html,
            f"{query} {peer2}",
        )

        # -------------------------------------------------------------- export
        req = urllib.request.Request(BASE + "/wireguard/export")
        with gui.opener.open(req, timeout=120) as resp:
            export_status = resp.status
            export_headers = dict(resp.headers)
            export_bytes = resp.read()
        export_doc = json.loads(export_bytes.decode("utf-8"))
        disposition = next(
            (value for key, value in export_headers.items() if key.lower() == "content-disposition"),
            "",
        )
        check(
            "export downloads valid JSON attachment with complete state",
            export_status == 200
            and "attachment" in disposition
            and re.search(r'filename="wireguard-export-\d{8}-\d{6}\.json"', disposition) is not None
            and export_doc.get("format") == "scutarius-wireguard-export"
            and export_doc.get("export_version") == 1
            and export_doc.get("wireguard") == wg_state(),
            disposition,
        )

        # -------------------------------------------------------------- import
        imported = json.loads(export_bytes.decode("utf-8"))
        for item in imported["wireguard"]["interfaces"]:
            if item.get("name") == NEW:
                item["endpoint"] = "p28-import.example"
        imported["wireguard"]["peers"] = [
            {**p, "name": PEER_NAME + "-imp"} if p.get("id") == temp_peer_id else p
            for p in imported["wireguard"]["peers"]
        ]
        import_bytes = (json.dumps(imported, indent=2) + "\n").encode("utf-8")
        _, query, _ = gui.post_multipart(
            "/wireguard/import", {"csrf": gui.csrf}, "import_file", "wireguard-export.json", import_bytes
        )
        state_after = wg_state()
        iface3 = next((i for i in state_after["interfaces"] if i["name"] == NEW), None)
        peer3 = next((p for p in state_after["peers"] if p.get("id") == temp_peer_id), None)
        check(
            "import validates and applies exported state (endpoint/name changed)",
            bool(query.get("ok"))
            and iface3 is not None
            and iface3.get("endpoint") == "p28-import.example"
            and iface3.get("private_key") == new_iface_priv
            and peer3 is not None
            and peer3.get("name") == PEER_NAME + "-imp"
            and peer3.get("private") == new_peer_priv
            and peer3.get("pubkey") == new_peer_pub
            and new_peer_pub in wg_dump(NEW),
            f"{query} {iface3} {peer3}",
        )
        _, peer_page = gui.get(f"/wireguard/peer/{temp_peer_id}")
        check(
            "client page rebuilt from imported rotated peer",
            f"PrivateKey = {new_peer_priv}" in peer_page
            and f"Endpoint = p28-import.example:{port}" in peer_page,
        )

        before_bad = wg_state()
        bad_doc = {
            "format": "scutarius-wireguard-export",
            "export_version": 1,
            "wireguard": {
                "interfaces": [
                    {
                        "name": "wg7",
                        "port": port,
                        "network": "10.77.0.0/24",
                        "endpoint": "bad.example",
                        "enabled": True,
                        "private_key": "bad",
                        "public_key": "bad",
                    }
                ],
                "peers": [],
            },
        }
        _, query, _ = gui.post_multipart(
            "/wireguard/import",
            {"csrf": gui.csrf},
            "import_file",
            "bad.json",
            json.dumps(bad_doc).encode("utf-8"),
        )
        check(
            "invalid import rejected without changing state",
            bool(query.get("err"))
            and "Ungueltiger WireGuard-Schluessel" in query.get("err", [""])[0]
            and wg_state() == before_bad
            and new_peer_pub in wg_dump(NEW),
            str(query)[:300],
        )

        # ------------------------------------------------ read-only visibility
        ro = Gui()
        ro.login(RO_USER, RO_PASS)
        final, ro_html = ro.get("/wireguard")
        sensitive_values = [
            new_iface_priv,
            new_iface_pub,
            new_peer_priv,
            new_peer_pub,
            old_psk,
            sudo_read("/etc/wireguard/server.key").strip(),
        ]
        for prev in initial_wg.get("peers", []):
            if prev.get("private"):
                sensitive_values.append(str(prev["private"]))
            if prev.get("preshared"):
                sensitive_values.append(str(prev["preshared"]))
        forbidden_html = [
            'name="private_key"',
            'name="public_key"',
            'name="pubkey"',
            'name="private"',
            'name="preshared"',
            'action="/wireguard/interface/rotate-key"',
            'action="/wireguard/peer/rotate-key"',
            'action="/wireguard/import"',
            'href="/wireguard/export"',
            'action="/wireguard/interface/delete"',
            'id="edit-iface"',
            'id="edit-peer"',
            'id="wg-transfer"',
        ]
        check(
            "read-only overview hides key fields/actions and contains no secret values",
            final.endswith("/wireguard")
            and "Read-only-Ansicht" in ro_html
            and NEW in ro_html
            and PEER_NAME + "-imp" in ro_html
            and all(token not in ro_html for token in forbidden_html)
            and all(value and value not in ro_html for value in sensitive_values),
            [t for t in forbidden_html if t in ro_html],
        )
        _, ro_edit_iface = ro.get(f"/wireguard?edit_iface={NEW}")
        _, ro_edit_peer = ro.get(f"/wireguard?edit_peer={temp_peer_id}")
        check(
            "read-only edit query params do not render edit forms or keys",
            'id="edit-iface"' not in ro_edit_iface
            and 'id="edit-peer"' not in ro_edit_peer
            and 'name="private_key"' not in ro_edit_iface
            and 'name="private"' not in ro_edit_peer
            and all(value and value not in ro_edit_iface for value in (new_iface_priv, new_iface_pub))
            and all(value and value not in ro_edit_peer for value in (new_peer_priv, new_peer_pub, old_psk)),
        )
        status, ro_peer = ro.get_status(f"/wireguard/peer/{temp_peer_id}")
        check(
            "read-only peer detail hides client config, QR and delete/edit",
            status == 200
            and "Peer-Details (Read-only)" in ro_peer
            and "PrivateKey =" not in ro_peer
            and "data:image" not in ro_peer
            and "Peer bearbeiten" not in ro_peer
            and "Peer löschen" not in ro_peer
            and all(value and value not in ro_peer for value in (new_peer_priv, new_peer_pub, old_psk)),
            f"status={status}",
        )
        status, ro_conf = ro.get_status(f"/wireguard/peer/{temp_peer_id}/config")
        check(
            "read-only client config download denied with 403 and no secrets",
            status == 403
            and "Read-only-Rolle" in ro_conf
            and "PrivateKey =" not in ro_conf
            and new_peer_priv not in ro_conf,
            f"status={status} body={ro_conf[:120]}",
        )
        before_ro_post = wg_state()
        final, query, _ = ro.submit("/wireguard/peer/rotate-key", {"id": temp_peer_id})
        check(
            "read-only POST key rotation blocked before changing state",
            bool(query.get("err"))
            and "Read-only" in query.get("err", [""])[0]
            and wg_state() == before_ro_post,
            str(query)[:250],
        )
        final, ro_export_body = ro.get("/wireguard/export")
        decoded_final = urllib.parse.unquote(final)
        check(
            "read-only export denied and returns HTML instead of JSON",
            "/wireguard?" in final
            and "Read-only" in decoded_final
            and "scutarius-wireguard-export" not in ro_export_body,
            final[:200],
        )
        _, admin_edit_after = gui.get(f"/wireguard?edit_iface={NEW}")
        check(
            "admin still sees rotated keys and edit controls",
            f'name="private_key" value="{new_iface_priv}"' in admin_edit_after
            and f'name="public_key" value="{new_iface_pub}"' in admin_edit_after,
        )

        audit = sudo_read("/var/log/scutarius/audit.log")
        for needle in (
            "wireguard.interface.rotate_key",
            "wireguard.peer.rotate_key",
            "wireguard.export",
            "wireguard.import",
            "wireguard.peer.rotate_key",
        ):
            check(f"audit log contains {needle}", needle in audit)

        # --------------------------------------------------- explicit cleanup
        _, query, _ = gui.submit("/wireguard/delete", {"id": temp_peer_id})
        check("temporary peer removed via GUI", bool(query.get("ok")) and find_peer(temp_peer_id) is None)
        temp_peer_id = ""
        _, query, _ = gui.submit("/wireguard/interface/delete", {"name": NEW})
        check(
            "temporary interface removed via GUI and files cleaned",
            bool(query.get("ok"))
            and all(i["name"] != NEW for i in wg_state()["interfaces"])
            and not file_exists(f"/etc/wireguard/{NEW}.conf")
            and not file_exists(f"/etc/wireguard/{NEW}.key")
            and not file_exists(f"/etc/scutarius/wg-{NEW}.pub"),
        )
        _, query, _ = gui.submit("/system/users/delete", {"username": RO_USER})
        check("temporary read-only user removed", bool(query.get("ok")) and RO_USER not in sudo_read(USERS_FILE))
        check(
            "wg0 still active after tests",
            run(["systemctl", "is-active", "wg-quick@wg0"]).stdout.strip() == "active",
        )
    finally:
        cleanup()

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 28 live tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
