"""Live test Phase 30: LAN-to-LAN IPsec with per-connection VTI or policy mode."""

from __future__ import annotations

import base64
import http.cookiejar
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
STATE_DIR = "/etc/scutarius"
IPSEC_FILE = f"{STATE_DIR}/ipsec.json"
S2S_CONF = "/etc/swanctl/conf.d/30-scutarius-s2s.conf"
S2S_SECRETS = "/etc/swanctl/conf.d/50-scutarius-s2s-secrets.conf"
DROP_IN = "/etc/strongswan.d/scutarius.conf"
PREFAB = "/etc/swanctl/conf.d/20-connections.conf"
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


def file_exists(path: str) -> bool:
    return run(["sudo", "-n", "test", "-e", path]).returncode == 0


def helper(action: str, *args: str, timeout: int = 180, input_text: str | None = None) -> dict:
    proc = run(
        ["sudo", "-n", "/usr/local/sbin/scutarius-root", action, *args],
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


def ipsec_state() -> dict:
    return json.loads(sudo_read(IPSEC_FILE))


def find_conn(name: str) -> dict | None:
    return next((c for c in ipsec_state().get("connections", []) if c.get("name") == name), None)


def swanctl_conns() -> str:
    return run(["sudo", "-n", "swanctl", "--list-conns"], timeout=30).stdout


def nft_text() -> str:
    return run(["sudo", "-n", "nft", "list", "ruleset"], timeout=30, check_rc=True).stdout


def vti_names() -> list[str]:
    proc = run(["ip", "-o", "link", "show"], timeout=15)
    names: list[str] = []
    for line in proc.stdout.splitlines():
        parts = line.split(": ", 2)
        if len(parts) < 2:
            continue
        name = parts[1].split("@", 1)[0].strip()
        if name.startswith("vti-") and name not in names:
            names.append(name)
    return names


def link_text(name: str) -> str:
    return run(["ip", "-d", "link", "show", "dev", name], timeout=15).stdout


def link_exists(name: str) -> bool:
    return run(["ip", "link", "show", "dev", name], timeout=15).returncode == 0


def route_for(net: str) -> str:
    return run(["ip", "route", "show", net], timeout=15).stdout


def route_get(addr: str) -> str:
    return run(["ip", "route", "get", addr], timeout=15).stdout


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
        _, html = self.get("/ipsec")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str]) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()))


def s2s_fields(name: str, mode: str, remote_host: str, remote_ts: str, psk: str, **extra) -> dict:
    fields = {
        "name": name,
        "profile_id": "",
        "mode": mode,
        "remote_host": remote_host,
        "local_id": "fw01",
        "remote_id": "peer01",
        "version": "2",
        "auth": "psk",
        "psk": psk,
        "local_cert_id": "",
        "remote_cert_id": "",
        "proposals": "",
        "esp_proposals": "",
        "local_ts": "192.168.56.0/24",
        "remote_ts": remote_ts,
        "dpd_delay": "30s",
        "dpd_action": "restart",
        "start_action": "trap",
        "mobike": "on",
        "enabled": "on",
        "vti_if": "",
        "mark": "",
    }
    fields.update(extra)
    return fields


def cleanup() -> None:
    if not INITIAL:
        return
    if INITIAL.get("cleaned"):
        return
    try:
        sudo_write(IPSEC_FILE, INITIAL["ipsec_text"], "600", "scutarius:scutarius")
        helper("ipsec-s2s-apply", timeout=120)
        try:
            helper("firewall-apply", timeout=120)
        except Exception:  # noqa: BLE001
            pass
        for name in ("vti-p30vti", "vti-p30pol", "vti-p30-policy"):
            if link_exists(name):
                run(["sudo", "-n", "ip", "link", "del", "dev", name])
        INITIAL["cleaned"] = True
        print("Restored initial Phase 30 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN cleanup failed: {exc}")


def main() -> int:
    INITIAL["ipsec_text"] = sudo_read(IPSEC_FILE)
    INITIAL["s2s_conf"] = sudo_read(S2S_CONF) if file_exists(S2S_CONF) else ""
    INITIAL["s2s_secrets"] = sudo_read(S2S_SECRETS) if file_exists(S2S_SECRETS) else ""
    initial_ipsec = json.loads(INITIAL["ipsec_text"])
    gui = Gui()
    gui.login()
    try:
        # ------------------------------------------------------------ baseline
        check(
            "No prefabricated strongSwan connections or Roadwarrior pools",
            not file_exists(PREFAB)
            and file_exists(DROP_IN)
            and "install_routes = no" in sudo_read(DROP_IN)
            and "load = no" in sudo_read(DROP_IN),
            f"prefab={file_exists(PREFAB)} dropin={file_exists(DROP_IN)}",
        )
        conns0 = swanctl_conns()
        check(
            "swanctl loads no Roadwarrior template connections",
            "rw-ikev1" not in conns0 and "rw-ikev2" not in conns0 and "rw-pool" not in conns0,
            conns0[:800],
        )
        _, html = gui.get("/ipsec")
        check(
            "IPsec GUI offers per-connection VTI or Policy-based LAN-to-LAN mode",
            'name="mode"' in html
            and '<option value="vti"' in html
            and '<option value="policy"' in html
            and "VTI (route-based)" in html
            and "Policy-based (Traffic-Selector)" in html
            and "LAN-to-LAN: VTI oder Policy-based" in html
            and "rw-ikev2" not in html
            and "rw-ikev1" not in html
            and "Vorbereitete Verbindungen" not in html
            and "flash err" not in html,
        )

        # -------------------------------------------------------- add VTI entry
        _, query, _ = gui.submit(
            "/ipsec/s2s/add",
            s2s_fields(
                "p30-vti",
                "vti",
                "198.51.100.30",
                "192.168.77.0/24",
                "p30-secret-vti",
                vti_if="vti-p30vti",
                mark="50030",
            ),
        )
        conn_vti = find_conn("p30-vti")
        conf = sudo_read(S2S_CONF)
        check(
            "VTI LAN-to-LAN connection created with explicit VTI interface/mark",
            bool(query.get("ok"))
            and not query.get("err")
            and conn_vti is not None
            and conn_vti.get("mode") == "vti"
            and conn_vti.get("vti_if") == "vti-p30vti"
            and conn_vti.get("mark") == 50030
            and conn_vti.get("remote_ts") == ["192.168.77.0/24"],
            f"{query} {conn_vti}",
        )
        assert conn_vti is not None
        vti_conf_block = conf.split("p30-vti {", 1)[1] if "p30-vti {" in conf else ""
        check(
            "swanctl config for VTI connection uses mark_in/mark_out and loads",
            "mark_in = 50030" in vti_conf_block
            and "mark_out = 50030" in vti_conf_block
            and "remote_addrs = 198.51.100.30" in vti_conf_block
            and "p30-vti" in swanctl_conns()
            and "ike-p30-vti" in sudo_read(S2S_SECRETS)
            and 'secret = "p30-secret-vti"' in sudo_read(S2S_SECRETS),
            f"{vti_conf_block[:700]} conns={swanctl_conns()[:500]}",
        )
        check(
            "VTI kernel interface exists, is UP and has expected endpoint/mark",
            link_exists("vti-p30vti")
            and "vti remote 198.51.100.30" in link_text("vti-p30vti")
            and "local " in link_text("vti-p30vti")
            and bool(re.search(r"\bUP\b", run(["ip", "-o", "link", "show", "dev", "vti-p30vti"]).stdout)),
            link_text("vti-p30vti"),
        )
        check(
            "VTI disable_policy=1 and remote network routed via VTI",
            sudo_read("/proc/sys/net/ipv4/conf/vti-p30vti/disable_policy").strip() == "1"
            and "dev vti-p30vti" in route_for("192.168.77.0/24")
            and "dev vti-p30vti" in route_get("192.168.77.5"),
            f"disable={sudo_read('/proc/sys/net/ipv4/conf/vti-p30vti/disable_policy')} route={route_for('192.168.77.0/24')} get={route_get('192.168.77.5')}",
        )
        rules_now = nft_text()
        check(
            "firewall allows forwarding between LAN and vti-*",
            'iifname "vti-*"' in rules_now
            and 'oifname "vti-*"' in rules_now
            and 'iifname "wan0" ip saddr 10.20.0.0/24 accept' not in rules_now,
        )
        apply = helper("ipsec-s2s-apply", timeout=120)
        status = run(
            ["sudo", "-n", "/usr/local/sbin/scutarius-root", "ipsec-status"], timeout=30
        ).stdout
        check(
            "helper apply reports active VTI interface/route and status shows VTI section",
            apply.get("vti") == ["vti-p30vti"]
            and apply.get("vti_routes", 0) >= 1
            and apply.get("policy_connections") == 0
            and "### VTI-Interfaces" in status
            and "vti-p30vti" in status,
            f"{apply} status={status[:500]}",
        )

        # ----------------------------------------------------- add policy entry
        _, query, _ = gui.submit(
            "/ipsec/s2s/add",
            s2s_fields(
                "p30-policy",
                "policy",
                "198.51.100.31",
                "192.168.78.0/24",
                "p30-secret-policy",
            ),
        )
        conn_pol = find_conn("p30-policy")
        conf = sudo_read(S2S_CONF)
        check(
            "policy-based LAN-to-LAN connection created beside VTI connection",
            bool(query.get("ok"))
            and not query.get("err")
            and conn_pol is not None
            and conn_pol.get("mode") == "policy"
            and conn_pol.get("vti_if") == ""
            and conn_pol.get("mark") == 0
            and "p30-vti" in swanctl_conns()
            and "p30-policy" in swanctl_conns(),
            f"{query} {conn_pol}",
        )
        assert conn_pol is not None
        pol_block = conf.split("p30-policy {", 1)[1] if "p30-policy {" in conf else ""
        check(
            "policy connection has no VTI mark lines while VTI connection keeps them",
            conf.count("mark_in =") == 1
            and conf.count("mark_out =") == 1
            and "mark_in" not in pol_block
            and "mark_out" not in pol_block
            and "remote_ts = 192.168.78.0/24" in pol_block,
            conf,
        )
        check(
            "policy connection creates no VTI interface or VTI route",
            not link_exists("vti-p30-policy")
            and vti_names() == ["vti-p30vti"]
            and "dev vti-p30vti" not in route_get("192.168.78.5")
            and route_for("192.168.78.0/24").strip() == "",
            f"vti={vti_names()} route={route_for('192.168.78.0/24')} get={route_get('192.168.78.5')}",
        )
        rules_now = nft_text()
        nat_lines = [line for line in rules_now.splitlines() if "masquerade" in line and "192.168.78.0/24" in line]
        check(
            "firewall admits policy S2S remote network from WAN and excludes it from NAT",
            bool(re.search(r'iifname "wan0" ip saddr 192\.168\.78\.0/24 accept', rules_now))
            and any("oifname \"wan0\"" in line for line in nat_lines),
            f"nat={nat_lines[:4]} rules_snippet={rules_now[-1500:]}",
        )
        _, html = gui.get("/ipsec")
        check(
            "IPsec table shows both connections with VTI/Policy mode badges",
            "p30-vti" in html
            and "p30-policy" in html
            and ">VTI<" in html
            and ">Policy<" in html
            and "vti-p30vti" in html,
        )

        # --------------------------------------- toggle VTI off/on and persist
        _, query, _ = gui.submit("/ipsec/s2s/toggle", {"id": conn_vti["id"]})
        check(
            "disabling VTI connection removes its VTI interface and route, keeps policy connection",
            bool(query.get("ok"))
            and find_conn("p30-vti")["enabled"] is False
            and not link_exists("vti-p30vti")
            and route_for("192.168.77.0/24").strip() == ""
            and "p30-policy" in swanctl_conns()
            and "p30-vti" not in swanctl_conns(),
            f"{query} vti={vti_names()} route={route_for('192.168.77.0/24')}",
        )
        _, query, _ = gui.submit("/ipsec/s2s/toggle", {"id": conn_vti["id"]})
        check(
            "re-enabling VTI connection recreates VTI interface and route",
            bool(query.get("ok"))
            and find_conn("p30-vti")["enabled"] is True
            and link_exists("vti-p30vti")
            and "dev vti-p30vti" in route_for("192.168.77.0/24"),
            f"{query} vti={vti_names()} route={route_for('192.168.77.0/24')}",
        )

        # ------------------------------------ update policy connection to VTI
        _, query, _ = gui.submit(
            "/ipsec/s2s/update",
            s2s_fields(
                "p30-policy",
                "vti",
                "198.51.100.31",
                "192.168.78.0/24",
                "p30-secret-policy",
                vti_if="vti-p30pol",
                mark="50031",
            ) | {"id": conn_pol["id"]},
        )
        conn_pol2 = find_conn("p30-policy")
        check(
            "per-connection mode switch policy -> VTI applies VTI interface/route and mark",
            bool(query.get("ok"))
            and conn_pol2 is not None
            and conn_pol2.get("mode") == "vti"
            and conn_pol2.get("vti_if") == "vti-p30pol"
            and conn_pol2.get("mark") == 50031
            and conn_pol2.get("psk") == "p30-secret-policy"
            and link_exists("vti-p30pol")
            and "dev vti-p30pol" in route_for("192.168.78.0/24")
            and sudo_read(S2S_CONF).count("mark_in =") == 2,
            f"{query} {conn_pol2}",
        )
        rules_now = nft_text()
        check(
            "after switch to VTI, policy-only WAN/F NAT exemption is gone",
            'iifname "wan0" ip saddr 192.168.78.0/24 accept' not in rules_now
            and not any("masquerade" in line and "192.168.78.0/24" in line for line in rules_now.splitlines()),
            rules_now[-1500:],
        )

        # ------------------------------------------------------------- audit
        audit = sudo_read("/var/log/scutarius/audit.log")
        for needle in ("ipsec.s2s.add", "ipsec.s2s.toggle", "ipsec.s2s.update", "ipsec.s2s.delete"):
            check(f"audit log contains {needle}", needle in audit)

        # ----------------------------------------------------------- cleanup UI
        for name in ("p30-vti", "p30-policy"):
            conn = find_conn(name)
            if conn:
                _, query, _ = gui.submit("/ipsec/s2s/delete", {"id": conn["id"]})
                check(f"delete {name} via GUI", bool(query.get("ok")))
        check(
            "state, VTI interfaces/routes and config restored after deleting test connections",
            ipsec_state().get("connections") == initial_ipsec.get("connections", [])
            and ipsec_state().get("psk") == initial_ipsec.get("psk")
            and not any(name in ("vti-p30vti", "vti-p30pol") for name in vti_names())
            and route_for("192.168.77.0/24").strip() == ""
            and route_for("192.168.78.0/24").strip() == ""
            and "p30-vti" not in swanctl_conns()
            and "p30-policy" not in swanctl_conns()
            and "p30-vti" not in sudo_read(S2S_CONF)
            and "p30-policy" not in sudo_read(S2S_CONF)
            and 'iifname "wan0" ip saddr 192.168.78.0/24 accept' not in nft_text(),
            f"state={ipsec_state()} vti={vti_names()}",
        )
        check(
            "strongSwan and WebGUI still active after tests",
            run(["systemctl", "is-active", "strongswan"]).stdout.strip() == "active"
            and run(["systemctl", "is-active", "scutarius"]).stdout.strip() == "active",
        )
    finally:
        cleanup()

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 30 live tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
