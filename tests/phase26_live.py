"""Live test Phase 26: WireGuard interface MTU via GUI and wg-quick/runtime."""

from __future__ import annotations

import http.cookiejar
import ipaddress
import json
import os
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
FAILURES: list[str] = []
INITIAL: dict = {}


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


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path]).stdout


def sudo_write_text(path: str, text: str, mode: str = "600", owner: str = "scutarius:scutarius") -> None:
    tmp = "/tmp/scutarius-p26-write.tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(text)
    run(["sudo", "-n", "cp", tmp, path])
    run(["sudo", "-n", "rm", "-f", tmp])
    run(["sudo", "-n", "chown", owner, path])
    run(["sudo", "-n", "chmod", mode, path])


def helper(action: str) -> dict:
    proc = run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action])
    return json.loads(proc.stdout)


def wg_state() -> dict:
    return json.loads(sudo_read(WG_FILE))


def interface_mtu(name: str) -> str:
    return sudo_read(f"/sys/class/net/{name}/mtu").strip()


def file_exists(path: str) -> bool:
    return run(["sudo", "-n", "test", "-f", path], check_rc=False).returncode == 0


class Gui:
    def __init__(self) -> None:
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
        )
        self.csrf = ""

    def get(self, path: str) -> tuple[str, str]:
        with self.opener.open(BASE + path, timeout=120) as resp:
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
        final, _, _ = self.post("/login", [("username", USER), ("password", PASSWORD)], timeout=60)
        assert "/login" not in final, f"login failed: {final}"
        _, html = self.get("/wireguard")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str]) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()))


def cleanup(new_iface: str) -> None:
    if not INITIAL:
        return
    try:
        sudo_write_text(WG_FILE, INITIAL["wg_text"], "600", "scutarius:scutarius")
        helper("wg-apply")
        helper("firewall-apply")
        for path in (
            f"/etc/wireguard/{new_iface}.conf",
            f"/etc/wireguard/.scutarius-{new_iface}.conf",
            f"/etc/wireguard/{new_iface}.key",
            f"/etc/scutarius/wg-{new_iface}.pub",
        ):
            if file_exists(path):
                run(["sudo", "-n", "rm", "-f", path], check_rc=False)
        print("Restored initial Phase 26 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN cleanup failed: {exc}")


def main() -> int:
    INITIAL["wg_text"] = sudo_read(WG_FILE)
    INITIAL["wg0_mtu"] = interface_mtu("wg0")
    initial_wg = json.loads(INITIAL["wg_text"])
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

    gui = Gui()
    gui.login()
    try:
        _, wg_html = gui.get("/wireguard")
        _, wg0_edit = gui.get("/wireguard?edit_iface=wg0")
        check(
            "GUI add form shows optional MTU field (576-65535)",
            wg_html.count('name="mtu"') == 1
            and 'name="mtu" type="number" min="576" max="65535"' in wg_html
            and 'placeholder="leer = automatisch"' in wg_html
            and "MTU automatisch" in wg_html,
        )
        check(
            "GUI edit form shows MTU field",
            wg0_edit.count('name="mtu"') == 2
            and 'name="mtu" type="number" min="576" max="65535"' in wg0_edit
            and "edit_interface.mtu" not in wg0_edit,
        )

        # Invalid add is rejected before creating state/files.
        state_before = wg_state()
        _, query, _ = gui.submit(
            "/wireguard/interface/add",
            {
                "name": NEW_IFACE,
                "port": str(port),
                "mtu": "575",
                "network": network,
                "endpoint": "p26.example",
                "enabled": "on",
            },
        )
        check(
            "invalid add MTU 575 rejected without side effects",
            bool(query.get("err"))
            and "MTU muss zwischen 576 und 65535 liegen" in query.get("err", [""])[0]
            and wg_state() == state_before
            and not file_exists(f"/etc/wireguard/{NEW_IFACE}.conf"),
            str(query)[:300],
        )

        # Add with empty MTU = automatic default.
        _, query, _ = gui.submit(
            "/wireguard/interface/add",
            {
                "name": NEW_IFACE,
                "port": str(port),
                "mtu": "",
                "network": network,
                "endpoint": "p26.example",
                "enabled": "on",
            },
        )
        st = wg_state()
        iface = next((i for i in st["interfaces"] if i["name"] == NEW_IFACE), None)
        default_mtu = interface_mtu(NEW_IFACE) if iface else ""
        check(
            "interface created without MTU uses automatic default",
            bool(query.get("ok"))
            and iface is not None
            and "mtu" not in iface
            and "MTU =" not in sudo_read(f"/etc/wireguard/{NEW_IFACE}.conf")
            and bool(default_mtu)
            and run(["systemctl", "is-active", f"wg-quick@{NEW_IFACE}"], check_rc=False).stdout.strip() == "active",
            f"{query} {iface} mtu={default_mtu}",
        )

        # Set MTU 1380 while running (syncconf + live ip link set).
        _, query, _ = gui.submit(
            "/wireguard/interface/update",
            {
                "name": NEW_IFACE,
                "port": str(port),
                "mtu": "1380",
                "network": network,
                "endpoint": "p26.example",
                "enabled": "on",
            },
        )
        iface = next(i for i in wg_state()["interfaces"] if i["name"] == NEW_IFACE)
        _, edit_html = gui.get(f"/wireguard?edit_iface={NEW_IFACE}")
        check(
            "MTU 1380 saved in state and wg-quick config",
            bool(query.get("ok"))
            and iface.get("mtu") == 1380
            and sudo_read(f"/etc/wireguard/{NEW_IFACE}.conf").count("MTU = 1380") == 1
            and "MTU =" not in sudo_read(f"/etc/wireguard/.scutarius-{NEW_IFACE}.conf"),
            f"{query} {iface}",
        )
        check(
            "MTU 1380 applied to live interface and shown in edit form",
            interface_mtu(NEW_IFACE) == "1380"
            and 'name="mtu" type="number" min="576" max="65535" value="1380"' in edit_html
            and "MTU 1380" in gui.get("/wireguard")[1],
            f"sysfs={interface_mtu(NEW_IFACE)}",
        )

        # Invalid updates leave state/config/runtime untouched.
        for bad_mtu in ("65536", "abc", "1280.5"):
            before = wg_state()
            _, query, _ = gui.submit(
                "/wireguard/interface/update",
                {
                    "name": NEW_IFACE,
                    "port": str(port),
                    "mtu": bad_mtu,
                    "network": network,
                    "endpoint": "p26.example",
                    "enabled": "on",
                },
            )
            check(
                f"invalid update MTU {bad_mtu!r} rejected",
                bool(query.get("err"))
                and "MTU" in query.get("err", [""])[0]
                and wg_state() == before
                and interface_mtu(NEW_IFACE) == "1380"
                and sudo_read(f"/etc/wireguard/{NEW_IFACE}.conf").count("MTU = 1380") == 1,
                f"{query} {interface_mtu(NEW_IFACE)}",
            )

        # Change MTU to 1280.
        _, query, _ = gui.submit(
            "/wireguard/interface/update",
            {
                "name": NEW_IFACE,
                "port": str(port),
                "mtu": "1280",
                "network": network,
                "endpoint": "p26.example",
                "enabled": "on",
            },
        )
        iface = next(i for i in wg_state()["interfaces"] if i["name"] == NEW_IFACE)
        check(
            "MTU update to 1280 applied in state, conf and runtime",
            bool(query.get("ok"))
            and iface.get("mtu") == 1280
            and "MTU = 1280" in sudo_read(f"/etc/wireguard/{NEW_IFACE}.conf")
            and "MTU = 1380" not in sudo_read(f"/etc/wireguard/{NEW_IFACE}.conf")
            and interface_mtu(NEW_IFACE) == "1280",
            f"{query} {iface} mtu={interface_mtu(NEW_IFACE)}",
        )

        # Clear MTU -> restart restores default MTU.
        _, query, _ = gui.submit(
            "/wireguard/interface/update",
            {
                "name": NEW_IFACE,
                "port": str(port),
                "mtu": "",
                "network": network,
                "endpoint": "p26.example",
                "enabled": "on",
            },
        )
        iface = next(i for i in wg_state()["interfaces"] if i["name"] == NEW_IFACE)
        check(
            "clearing MTU removes state/conf entry and restores default runtime MTU",
            bool(query.get("ok"))
            and "mtu" not in iface
            and "MTU =" not in sudo_read(f"/etc/wireguard/{NEW_IFACE}.conf")
            and interface_mtu(NEW_IFACE) == default_mtu
            and run(["systemctl", "is-active", f"wg-quick@{NEW_IFACE}"], check_rc=False).stdout.strip() == "active",
            f"{query} {iface} sysfs={interface_mtu(NEW_IFACE)} default={default_mtu}",
        )

        # Delete test interface and verify cleanup.
        _, query, _ = gui.submit("/wireguard/interface/delete", {"name": NEW_IFACE})
        check(
            "test interface deleted and files cleaned",
            bool(query.get("ok"))
            and all(i["name"] != NEW_IFACE for i in wg_state()["interfaces"])
            and not file_exists(f"/etc/wireguard/{NEW_IFACE}.conf")
            and not file_exists(f"/etc/wireguard/{NEW_IFACE}.key")
            and not file_exists(f"/etc/scutarius/wg-{NEW_IFACE}.pub"),
        )
        check("WireGuard state after cleanup equals initial", wg_state() == initial_wg)
        check(
            "wg0 still active and MTU unchanged after tests",
            run(["systemctl", "is-active", "wg-quick@wg0"], check_rc=False).stdout.strip() == "active"
            and interface_mtu("wg0") == INITIAL["wg0_mtu"],
        )
    finally:
        cleanup(NEW_IFACE)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 26 live tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
