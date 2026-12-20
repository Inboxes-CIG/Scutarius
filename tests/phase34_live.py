"""Live Phase 34 test: OpenConnect IPv6 support through WebGUI, ocserv, firewall and client.

Runs on fw01 against https://192.168.56.10:8443. Temporarily enables a ULA IPv6
network, creates a temporary group/user/filter rules, verifies ocserv/group
configuration, NAT66/filter rules and a real OpenConnect handshake receiving an
IPv6 address, routes and DNS. Initial state is restored in all cases.
"""

from __future__ import annotations

import base64
import http.cookiejar
import ipaddress
import json
import os
import re
import signal
import ssl
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")

STATE_DIR = "/etc/scutarius"
OCSERV_CONF = "/etc/ocserv/ocserv.conf"
OCPASSWD = "/etc/ocserv/ocpasswd"
GROUPS_DIR = "/etc/ocserv/config-per-group"
NFT_CONF = "/etc/nftables.conf"
TMP = "/tmp/p34"
ENV_FILE = f"{TMP}.env"
LOG_FILE = f"{TMP}.log"
SCRIPT_FILE = f"{TMP}.vpnc-script"

V6_GLOBAL = "fd3f:3400::/48"
V6_DEFAULT = "fd3f:3400::/64"
V6_CIGTEST = "fd3f:3400:0:1::/64"
V6_GROUP = "fd3f:3400:0:2::/64"
TEST_GROUP = "p34v6"
TEST_USER = "p34v6user"
TEST_PASS = "P34V6!Pass"
ROUTE_V6 = "fd3f:3400:ff::/64"
NO_ROUTE_V6 = "fd3f:3400:ff::/65"
DNS_V6 = "2606:4700:4700::1111"

FAILURES: list[str] = []
INITIAL: dict[str, dict[str, str]] = {}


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
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        input=input_text,
    )
    if check_rc and proc.returncode != 0:
        raise RuntimeError(
            f"{cmd}: rc={proc.returncode} out={proc.stdout[:400]} err={proc.stderr[:400]}"
        )
    return proc


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path], check_rc=True).stdout


def sudo_write(path: str, text: str, mode: str, owner: str) -> None:
    data = base64.b64encode(text.encode("utf-8")).decode("ascii")
    run(
        [
            "sudo",
            "-n",
            "bash",
            "-c",
            f"printf '%s' '{data}' | base64 -d > {path} && chown {owner} {path} && chmod {mode} {path}",
        ],
        check_rc=True,
    )


def helper(action: str, timeout: int = 180) -> dict:
    proc = run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action], timeout=timeout)
    try:
        data = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        raise RuntimeError(
            f"helper {action}: invalid JSON: {proc.stdout[:300]} {proc.stderr[:300]}"
        ) from exc
    if proc.returncode != 0 or data.get("ok") is False:
        raise RuntimeError(f"helper {action}: {data.get('error') or data}")
    return data


def state(name: str) -> dict:
    return json.loads(sudo_read(f"{STATE_DIR}/{name}.json"))


def file_meta(path: str) -> tuple[str, str]:
    proc = run(["sudo", "-n", "stat", "-c", "%a %U:%G", path], check_rc=True)
    mode, owner = proc.stdout.strip().split(" ", 1)
    return mode, owner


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
        with self.opener.open(BASE + path, timeout=60) as resp:
            return resp.geturl(), resp.read().decode("utf-8")

    def post(self, path: str, data: list[tuple[str, str]]) -> tuple[str, dict, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(
            BASE + path,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(req, timeout=180) as resp:
            final = resp.geturl()
            html = resp.read().decode("utf-8")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(final).query)
        return final, query, html

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", USER), ("password", PASSWORD)])
        assert "/login" not in final, f"login failed: {final}"
        _, html = self.get("/openconnect")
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
                f"{name}: abgelehnt",
                bool(query.get("err")) and not query.get("ok"),
                final,
            )
        return final, query, html


def cleanup() -> None:
    if not INITIAL:
        return
    try:
        for path, info in INITIAL.items():
            sudo_write(path, info["text"], info["mode"], info["owner"])
        helper("ocserv-apply", timeout=120)
        run(["sudo", "-n", "rm", "-f", ENV_FILE, LOG_FILE, SCRIPT_FILE])
        print("Restored initial Phase 34 OpenConnect state.")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN cleanup failed: {exc}")


def add_trusted_cert_option() -> list[str]:
    return ["--cafile=/etc/ocserv/ssl/server.crt"]


def connect_client(username: str, password: str) -> tuple[dict[str, str], str, str, str]:
    """Run OpenConnect with a logging-only vpnc-script and capture session data."""
    script_text = (
        "#!/bin/sh\n"
        "if [ \"$reason\" = connect ] || [ \"$reason\" = reconnect ]; then\n"
        f"  env | sort > {ENV_FILE}\n"
        "fi\n"
        "exit 0\n"
    )
    sudo_write(SCRIPT_FILE, script_text, "755", "root:root")
    run(["sudo", "-n", "rm", "-f", ENV_FILE, LOG_FILE])
    log_handle = open(LOG_FILE, "wb")
    cmd = [
        "sudo",
        "-n",
        "openconnect",
        "--protocol=anyconnect",
        f"--user={username}",
        "--passwd-on-stdin",
        "--non-inter",
        *add_trusted_cert_option(),
        f"--script={SCRIPT_FILE}",
        "--verbose",
        "https://192.168.56.10:443",
    ]
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    assert proc.stdin is not None
    proc.stdin.write((password + "\n").encode("utf-8"))
    proc.stdin.flush()
    proc.stdin.close()
    deadline = time.time() + 30
    try:
        while time.time() < deadline:
            if os.path.exists(ENV_FILE) and os.path.getsize(ENV_FILE) > 0:
                break
            if proc.poll() is not None:
                break
            time.sleep(0.3)
        time.sleep(0.8)
        occtl_out = run(
            [
                "sudo",
                "-n",
                "occtl",
                "-s",
                "/run/ocserv-occtl.socket",
                "--json",
                "show",
                "users",
            ],
            timeout=15,
        ).stdout
    finally:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:  # noqa: BLE001
            pass
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:  # noqa: BLE001
                pass
            proc.wait(timeout=5)
        log_handle.close()
        # Ensure the test user's client process is gone.
        run(
            [
                "sudo",
                "-n",
                "pkill",
                "-TERM",
                "-f",
                f"openconnect.*--user={username}",
            ],
            timeout=10,
        )
    env_text = sudo_read(ENV_FILE) if os.path.exists(ENV_FILE) else ""
    log_text = sudo_read(LOG_FILE) if os.path.exists(LOG_FILE) else ""
    env: dict[str, str] = {}
    for line in env_text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            env[key] = value
    return env, env_text, log_text, occtl_out


def main() -> int:
    for path in (
        f"{STATE_DIR}/openconnect.json",
        f"{STATE_DIR}/openconnect-groups.json",
        OCPASSWD,
    ):
        mode, owner = file_meta(path)
        INITIAL[path] = {"text": sudo_read(path), "mode": mode, "owner": owner}

    initial_settings = state("openconnect")
    initial_groups = state("openconnect-groups")
    initial_passwd = INITIAL[OCPASSWD]["text"]
    print("Phase 34 live test: OpenConnect IPv6 (WebGUI, ocserv, firewall, client)")

    gui = Gui()
    gui.login()
    try:
        _, html = gui.get("/openconnect")
        _, group_html = gui.get("/openconnect?tab=groups&edit_group=default")
        check(
            "OpenConnect page exposes global/group IPv6 setting",
            'name="ipv6_network"' in html
            and "Globales IPv6-VPN-Netz" in html
            and 'name="ipv6_network"' in group_html
            and "IPv6-Pool der Gruppe" in group_html
            and "flash err" not in html
            and "flash err" not in group_html,
        )
        check(
            "OpenConnect group filter form exposes IPv6 destination and icmpv6",
            'value="icmpv6"' in group_html
            and "IPv4-/IPv6-CIDR" in group_html
            and "icmpv6 (IPv6)" in group_html,
        )

        settings_fields: dict[str, str | list[str]] = {
            "port": str(initial_settings.get("port", 443)),
            "network": str(initial_settings.get("network", "10.30.0.0/24")),
            "ipv6_network": V6_GLOBAL,
            "dns": ", ".join(initial_settings.get("dns") or ["1.1.1.1", "9.9.9.9"]),
            "max_clients": str(initial_settings.get("max_clients", 150)),
            "max_same_clients": str(initial_settings.get("max_same_clients", 2)),
        }
        if initial_settings.get("enabled", True):
            settings_fields["enabled"] = "on"
        if initial_settings.get("full_tunnel", True):
            settings_fields["full_tunnel"] = "on"
        gui.action("/openconnect/settings", settings_fields, label="OpenConnect IPv6 aktivieren")

        settings_now = state("openconnect")
        check(
            "global IPv6 network saved in OpenConnect state",
            settings_now.get("ipv6_network") == V6_GLOBAL,
            str(settings_now),
        )
        main_conf = sudo_read(OCSERV_CONF)
        check(
            "ocserv main config contains global IPv6 network and /128 subnet prefix",
            f"ipv6-network = {V6_GLOBAL}" in main_conf
            and "ipv6-subnet-prefix = 128" in main_conf,
            main_conf,
        )
        default_conf = sudo_read(f"{GROUPS_DIR}/vpn-default")
        cigtest_conf = sudo_read(f"{GROUPS_DIR}/vpn-cigtest")
        check(
            "existing groups receive auto-assigned IPv6 /64 pools without losing IPv4",
            f"ipv6-network = {V6_DEFAULT}" in default_conf
            and f"ipv6-network = {V6_CIGTEST}" in cigtest_conf
            and "ipv4-network = 10.30.0.0" in default_conf
            and "ipv4-network = 10.30.0.16" in cigtest_conf,
            default_conf + "\n" + cigtest_conf,
        )
        status = helper("ocserv-status", timeout=30)
        check(
            "ocserv remains active after enabling IPv6",
            status.get("service", {}).get("state") == "active"
            and status.get("settings", {}).get("ipv6_network") == V6_GLOBAL,
            str(status.get("service")),
        )

        group_fields: dict[str, str | list[str]] = {
            "id": TEST_GROUP,
            "label": "P34 IPv6",
            "description": "Live IPv6 test group",
            "network": "10.30.0.48/28",
            "ipv6_network": "",
            "routes": f"192.168.56.0/24, {ROUTE_V6}",
            "no_routes": NO_ROUTE_V6,
            "dns": f"1.1.1.1, {DNS_V6}",
            "filter_default": "deny",
            "ldap_groups": "",
            "radius_groups": "",
        }
        gui.action("/openconnect/groups/add", group_fields, label="IPv6-Testgruppe anlegen")
        groups_now = state("openconnect-groups")
        group = next((g for g in groups_now.get("groups", []) if g.get("id") == TEST_GROUP), None)
        check(
            "new group auto-assigns next free IPv6 /64 pool",
            bool(group) and group.get("ipv6_network") == V6_GROUP,
            str(group),
        )
        group_conf = sudo_read(f"{GROUPS_DIR}/vpn-{TEST_GROUP}")
        check(
            "generated group config renders IPv6 pool, routes, no-route and DNS",
            f"ipv6-network = {V6_GROUP}" in group_conf
            and "ipv6-subnet-prefix = 128" in group_conf
            and f"route = {ROUTE_V6}" in group_conf
            and f"no-route = {NO_ROUTE_V6}" in group_conf
            and f"dns = {DNS_V6}" in group_conf
            and "route = 192.168.56.0/24" in group_conf,
            group_conf,
        )

        for fields, desc in (
            (
                {
                    "id": TEST_GROUP,
                    "action": "accept",
                    "proto": "tcp",
                    "dest": ROUTE_V6,
                    "dport": "443",
                    "desc": "v6 web",
                    "enabled": "on",
                },
                "IPv6-Zielregel",
            ),
            (
                {
                    "id": TEST_GROUP,
                    "action": "accept",
                    "proto": "icmpv6",
                    "dest": "",
                    "dport": "",
                    "desc": "v6 ping",
                    "enabled": "on",
                },
                "ICMPv6-Regel",
            ),
        ):
            gui.action(
                "/openconnect/groups/filter/add",
                fields,
                label=f"Filterregel {desc} anlegen",
            )
        group = next(g for g in state("openconnect-groups")["groups"] if g["id"] == TEST_GROUP)
        check(
            "group state stores IPv6 filter rules",
            any(r.get("dest") == ROUTE_V6 and r.get("proto") == "tcp" for r in group.get("filter_rules", []))
            and any(r.get("proto") == "icmpv6" for r in group.get("filter_rules", [])),
            str(group.get("filter_rules")),
        )

        nft_conf = sudo_read(NFT_CONF)
        check(
            "firewall renders IPv6 group filters incl. default deny",
            f'iifname "vpns*" ip6 saddr {V6_GROUP} ip6 daddr {ROUTE_V6} tcp dport 443 accept comment "vpn-group {TEST_GROUP}: v6 web"' in nft_conf
            and f'iifname "vpns*" ip6 saddr {V6_GROUP} ip6 nexthdr ipv6-icmp accept comment "vpn-group {TEST_GROUP}: v6 ping"' in nft_conf
            and f'iifname "vpns*" ip6 saddr {V6_GROUP} drop comment "vpn-group {TEST_GROUP}: default deny"' in nft_conf,
            nft_conf[nft_conf.find(f"VPN group {TEST_GROUP}"):nft_conf.find(f"VPN group {TEST_GROUP}") + 900],
        )
        check(
            "firewall renders IPv6 NAT66 masquerade for OpenConnect pool",
            "add table ip6 nat" in nft_conf
            and "table ip6 nat {" in nft_conf
            and f'ip6 saddr {V6_GLOBAL} masquerade comment "openconnect ipv6 nat"' in nft_conf,
            nft_conf[-900:],
        )
        nft_check = run(["sudo", "-n", "nft", "-c", "-f", NFT_CONF], timeout=30)
        check(
            "nftables validates generated IPv6/NAT66 ruleset",
            nft_check.returncode == 0,
            (nft_check.stderr or nft_check.stdout)[:400],
        )
        active_nft = run(["sudo", "-n", "nft", "list", "ruleset"], timeout=30).stdout
        check(
            "active nftables ruleset contains IPv6 filters and NAT66",
            "table ip6 nat {" in active_nft
            and f"ip6 saddr {V6_GROUP}" in active_nft
            and f'ip6 saddr {V6_GLOBAL} masquerade comment "openconnect ipv6 nat"' in active_nft,
        )

        gui.action(
            "/openconnect/users",
            {
                "username": TEST_USER,
                "group": TEST_GROUP,
                "password": TEST_PASS,
                "password_confirm": TEST_PASS,
            },
            label="IPv6-Testbenutzer anlegen",
        )
        status = helper("ocserv-status", timeout=30)
        check(
            "test user is assigned to the IPv6 group",
            any(
                u.get("username") == TEST_USER and u.get("group") == TEST_GROUP
                for u in status.get("users", [])
            ),
            str(status.get("users")),
        )

        env, env_text, log_text, occtl_out = connect_client(TEST_USER, TEST_PASS)
        check(
            "OpenConnect client established a session",
            bool(env) and "Connected" in log_text,
            log_text[-1200:],
        )
        raw_v6 = env.get("INTERNAL_IP6_ADDRESS", "")
        netmask_v6 = env.get("INTERNAL_IP6_NETMASK", "")
        try:
            in_pool = bool(raw_v6) and ipaddress.ip_address(raw_v6) in ipaddress.ip_network(V6_GROUP)
        except ValueError:
            in_pool = False
        check(
            "OpenConnect client receives an IPv6 address from the group pool (/128)",
            in_pool and netmask_v6.endswith("/128"),
            f"INTERNAL_IP6_ADDRESS={raw_v6!r} INTERNAL_IP6_NETMASK={netmask_v6!r} env={env_text[:1200]}",
        )
        check(
            "OpenConnect client receives IPv6 split route, no-route and DNS",
            ROUTE_V6 in env_text and NO_ROUTE_V6 in env_text and DNS_V6 in env_text,
            env_text,
        )
        check(
            "ocserv reports the connected test user",
            TEST_USER in occtl_out,
            occtl_out[:1200],
        )
        try:
            users_dump = json.loads(occtl_out or "[]")
            entries = users_dump if isinstance(users_dump, list) else users_dump.get("users", [])
            session = next((u for u in entries if u.get("Username") == TEST_USER), None)
            v6_field = str((session or {}).get("IPv6", ""))
            check(
                "occtl session shows IPv6 assignment",
                bool(v6_field)
                and v6_field.startswith("fd3f:3400:"),
                str(session),
            )
        except ValueError as exc:
            check("occtl JSON readable", False, str(exc))
        # Restore checked separately below so the finally block still runs on failure.
    finally:
        cleanup()

    # Verify restoration was exact (state and helper apply).
    restored_openconnect = {
        f"{STATE_DIR}/openconnect.json": sudo_read(f"{STATE_DIR}/openconnect.json"),
        f"{STATE_DIR}/openconnect-groups.json": sudo_read(f"{STATE_DIR}/openconnect-groups.json"),
        OCPASSWD: sudo_read(OCPASSWD),
    }
    check(
        "initial state files restored exactly after live test",
        all(restored_openconnect[path] == INITIAL[path]["text"] for path in INITIAL),
    )
    check(
        "initial ocpasswd users preserved after cleanup",
        OCPASSWD in INITIAL
        and sudo_read(OCPASSWD) == initial_passwd
        and "p34v6user" not in sudo_read(OCPASSWD)
        and ("vpnuser" in initial_passwd) == ("vpnuser" in sudo_read(OCPASSWD)),
    )
    post_status = helper("ocserv-status", timeout=30)
    initial_users = sorted(item.get("username") for item in post_status.get("users", []))
    check(
        "ocserv active after restore and no test group/user remains",
        post_status.get("service", {}).get("state") == "active"
        and TEST_USER not in initial_users
        and not any(g.get("id") == TEST_GROUP for g in state("openconnect-groups")["groups"]),
        str(initial_users),
    )
    check(
        "initial settings do not gain IPv6 or other changes",
        state("openconnect").get("ipv6_network") in (None, "")
        if not initial_settings.get("ipv6_network")
        else state("openconnect").get("ipv6_network") == initial_settings.get("ipv6_network"),
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 34 live tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
