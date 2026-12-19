"""Live test Phase 20: kernel static routes (main table, incl. default)."""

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
STATE_FILE = "/etc/scutarius/kernel-routes.json"
RUNTIME_FILE = "/run/scutarius-kernel-routes-state.json"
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


def helper(action: str, timeout: int = 90) -> dict:
    proc = run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action], timeout=timeout)
    try:
        data = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON: {proc.stdout[:200]} {proc.stderr[:200]}") from exc
    if proc.returncode != 0 or data.get("ok") is False:
        raise RuntimeError(f"helper {action}: {data.get('error') or data}")
    return data


def ip_route(family: int, *args: str) -> str:
    return run(["ip", f"-{family}", "route", "show", *args], check_rc=True).stdout


def state() -> dict:
    return json.loads(sudo_read(STATE_FILE))


def find_route(pred) -> dict | None:
    return next((r for r in state().get("routes", []) if pred(r)), None)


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

    def post(self, path: str, data: list[tuple[str, str]], timeout: int = 180) -> tuple[str, dict, str]:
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
        _, html = self.get("/routing?tab=kernel")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str]) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()))


def cleanup() -> None:
    if not INITIAL:
        return
    try:
        sudo_write(STATE_FILE, INITIAL["state_text"], "600", "scutarius:scutarius")
        helper("kernel-routes-apply")
        if INITIAL["runtime_text"] is None:
            run(["sudo", "-n", "rm", "-f", RUNTIME_FILE])
        else:
            sudo_write(RUNTIME_FILE, INITIAL["runtime_text"], "600", "root:root")
        print("Restored initial Phase 20 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN cleanup failed: {exc}")


def main() -> int:
    INITIAL["state_text"] = sudo_read(STATE_FILE)
    proc = run(["sudo", "-n", "cat", RUNTIME_FILE])
    INITIAL["runtime_text"] = proc.stdout if proc.returncode == 0 else None
    check(
        "Ausgangszustand: Kernel-Routen-State v1, Dienst aktiviert",
        json.loads(INITIAL["state_text"]).get("version") == 1
        and run(["systemctl", "is-enabled", "scutarius-kernel-routes.service"]).stdout.strip() == "enabled",
    )
    gui = Gui()
    gui.login()
    try:
        # ------------------------------------------------------------- Seite
        _, html = gui.get("/routing?tab=kernel")
        check(
            "Routing-Tab Kernel-Routen rendert + FRR-Tab bleibt",
            "Kernel-Routen (main-Tabelle)" in html
            and 'data-fw-tab="kernel"' in html
            and "Statische Routen (FRR)" in html
            and 'action="/routing/kernel/add"' in html
            and 'action="/routing/kernel/reapply"' in html
            and "flash err" not in html,
            html[:300],
        )
        status = helper("kernel-routes-status")
        check("kernel-routes-status ok", status.get("ok") is True and status.get("service") is not None, str(status)[:300])
        perms = run(["sudo", "-n", "stat", "-c", "%a %U:%G", STATE_FILE], check_rc=True).stdout.strip()
        check("kernel-routes.json 0600 scutarius", perms == "600 scutarius:scutarius", perms)

        # ------------------------------------------------------- Validierung
        before = state()
        _, query, _ = gui.submit(
            "/routing/kernel/add",
            {"destination": "198.51.100.0/24", "gateway": "fd00:88::1", "device": "", "metric": "150",
             "enabled": "on", "description": "bad"},
        )
        check(
            "Gateway mit falscher Familie abgelehnt",
            bool(query.get("err")) and "muss IPv4 sein" in query.get("err", [""])[0] and state() == before,
            str(query)[:250],
        )
        _, query, _ = gui.submit(
            "/routing/kernel/add",
            {"destination": "0.0.0.0/0", "gateway": "", "device": "", "metric": "5000", "enabled": "on"},
        )
        check("Route ohne Gateway/Interface abgelehnt", bool(query.get("err")) and state() == before, str(query)[:250])
        _, query, _ = gui.submit(
            "/routing/kernel/add",
            {"destination": "198.51.100.0/24", "gateway": "192.168.56.1", "device": "gibtsnicht0",
             "metric": "150", "enabled": "on"},
        )
        check("Unbekanntes Interface abgelehnt", bool(query.get("err")) and state() == before, str(query)[:250])

        # ---------------------------------------------------- IPv4-Netzroute
        _, query, _ = gui.submit(
            "/routing/kernel/add",
            {"destination": "198.51.100.77/24", "family": "", "gateway": "192.168.56.1",
             "device": "lan0", "metric": "150", "enabled": "on", "description": "P20 Testnetz"},
        )
        check("IPv4-Kernel-Route anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:300])
        v4 = find_route(lambda r: r.get("destination") == "198.51.100.0/24")
        check(
            "IPv4-Route im State normalisiert",
            v4 is not None and v4.get("family") == "ipv4" and v4.get("gateway") == "192.168.56.1"
            and v4.get("device") == "lan0" and v4.get("metric") == 150 and v4.get("description") == "P20 Testnetz",
            str(v4),
        )
        assert v4 is not None
        v4_id = v4["id"]
        routes4 = ip_route(4, "198.51.100.0/24")
        check(
            "IPv4-Route in Kernel-main-Tabelle",
            "198.51.100.0/24 via 192.168.56.1 dev lan0 metric 150" in routes4,
            routes4,
        )
        get_out = run(["ip", "-4", "route", "get", "198.51.100.5"]).stdout
        check("IPv4-Ziel routet über lan0-Gateway", "via 192.168.56.1 dev lan0" in get_out, get_out)

        # ---------------------------------------------------- IPv6-Netzroute
        _, query, _ = gui.submit(
            "/routing/kernel/add",
            {"destination": "2001:db8:20::/64", "family": "ipv6", "gateway": "fd00:88::2",
             "device": "br0", "metric": "120", "enabled": "on", "description": "P20 v6"},
        )
        v6 = find_route(lambda r: r.get("destination") == "2001:db8:20::/64")
        check(
            "IPv6-Kernel-Route angelegt + im Kernel",
            bool(query.get("ok")) and v6 is not None and v6.get("family") == "ipv6"
            and "2001:db8:20::/64 via fd00:88::2 dev br0 metric 120" in ip_route(6, "2001:db8:20::/64"),
            f"{query} {v6} {ip_route(6, '2001:db8:20::/64')}",
        )
        assert v6 is not None
        v6_id = v6["id"]

        # ------------------------------------------------------- Default-Route
        _, query, _ = gui.submit(
            "/routing/kernel/add",
            {"destination": "default", "family": "", "gateway": "192.168.56.1", "device": "lan0",
             "metric": "5000", "enabled": "on", "description": "P20 Default LAN"},
        )
        check("Default-Route (IPv4) anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:300])
        default = find_route(lambda r: r.get("destination") == "0.0.0.0/0" and r.get("metric") == 5000)
        check("Default-Route als 0.0.0.0/0 im State", default is not None, str(state()))
        assert default is not None
        default_id = default["id"]
        defaults = ip_route(4, "default")
        check(
            "Default-Route mit Metrik 5000 im Kernel, bestehende Default bleibt",
            "default via 192.168.56.1 dev lan0 metric 5000" in defaults and "default via 10.0.2.2" in defaults,
            defaults,
        )
        out = run(["ip", "-4", "route", "get", "1.1.1.1"]).stdout
        check("Bestehende Haupt-Default-Route bleibt bevorzugt", "via 10.0.2.2" in out, out)

        # ---------------------------------------------------------- Bearbeiten
        _, query, _ = gui.submit(
            "/routing/kernel/update",
            {"id": default_id, "destination": "default", "family": "ipv4", "gateway": "192.168.56.1",
             "device": "lan0", "metric": "5100", "enabled": "on", "description": "P20 Default LAN neu"},
        )
        defaults = ip_route(4, "default")
        check(
            "Default-Route bearbeiten (Metrik 5100)",
            bool(query.get("ok")) and "default via 192.168.56.1 dev lan0 metric 5100" in defaults
            and "metric 5000" not in defaults,
            f"{query} {defaults}",
        )

        # -------------------------------------------------------------- Toggle
        _, query, _ = gui.submit("/routing/kernel/toggle", {"id": v4_id})
        check(
            "Route deaktivieren entfernt sie aus dem Kernel",
            bool(query.get("ok")) and "198.51.100.0/24" not in ip_route(4) and find_route(lambda r: r["id"] == v4_id).get("enabled") is False,
            ip_route(4),
        )
        _, query, _ = gui.submit("/routing/kernel/toggle", {"id": v4_id})
        check(
            "Route aktivieren installiert sie wieder",
            bool(query.get("ok")) and "198.51.100.0/24 via 192.168.56.1 dev lan0 metric 150" in ip_route(4),
            ip_route(4),
        )

        # ------------------------------------------------------------- Reapply
        removed = run(["sudo", "-n", "ip", "-4", "route", "del", "198.51.100.0/24", "via", "192.168.56.1", "dev", "lan0", "metric", "150"])
        check("Test: Route extern entfernt", removed.returncode == 0 and "198.51.100.0/24" not in ip_route(4), removed.stderr)
        _, query, _ = gui.submit("/routing/kernel/reapply", {})
        check(
            "Jetzt anwenden stellt Route wieder her",
            bool(query.get("ok")) and "198.51.100.0/24 via 192.168.56.1 dev lan0 metric 150" in ip_route(4),
            str(query)[:250],
        )
        status = helper("kernel-routes-status")
        check(
            "Runtime zeigt 3 verwaltete Routen",
            status.get("ok") is True and len(status.get("runtime", {}).get("applied", [])) == 3,
            str(status)[:500],
        )

        # -------------------------------------------------------------- Audit
        audit = sudo_read("/var/log/scutarius/audit.log")
        for needle in ("routing.kernel.add", "routing.kernel.update", "routing.kernel.toggle", "routing.kernel.reapply"):
            check(f"Audit-Log enthaelt {needle}", needle in audit)

        # ------------------------------------------------------------ Loeschen
        for ident, dest in ((v4_id, "198.51.100.0/24"), (v6_id, "2001:db8:20::/64"), (default_id, "default")):
            _, query, _ = gui.submit("/routing/kernel/delete", {"id": ident})
            check(f"Kernel-Route {dest} loeschen ok", bool(query.get("ok")) and find_route(lambda r, i=ident: r["id"] == i) is None, str(query)[:250])
        check(
            "Kernel-Routen nach Cleanup entfernt",
            "198.51.100.0/24" not in ip_route(4)
            and "2001:db8:20::/64" not in ip_route(6)
            and "default via 192.168.56.1 dev lan0 metric 5100" not in ip_route(4, "default"),
            ip_route(4, "default"),
        )
        check("State wieder Ausgangszustand", state() == json.loads(INITIAL["state_text"]), str(state()))
        _, html = gui.get("/routing?tab=kernel")
        check("Kernel-Routen-Seite nach Cleanup fehlerfrei", "flash err" not in html and "Kernel-Routen (main-Tabelle)" in html)

        print()
        if FAILURES:
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 20 live tests passed.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        FAILURES.append(f"FATAL {exc}")
        return 1
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
