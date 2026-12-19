"""Live test Phase 17: IPsec proposals/profiles subpage + S2S profile usage."""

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
IPSEC_FILE = f"{STATE_DIR}/ipsec.json"
PROFILES_FILE = f"{STATE_DIR}/ipsec-profiles.json"
S2S_CONF = "/etc/swanctl/conf.d/30-scutarius-s2s.conf"
FAILURES: list[str] = []
INITIAL: dict = {}

IKE_A = "aes256gcm16-prfsha384-ecp384,aes256-sha256-prfsha256-modp2048"
ESP_A = "aes256gcm16-ecp384,aes256-sha256-modp2048"
IKE_B = "aes256-sha256-prfsha256-modp2048"
ESP_B = "aes256-sha256-modp2048"


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(cmd: list[str], check_rc: bool = True, timeout: int = 180) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check_rc and proc.returncode != 0:
        raise RuntimeError(f"{cmd}: rc={proc.returncode} out={proc.stdout} err={proc.stderr}")
    return proc


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path]).stdout


def sudo_write(path: str, text: str, mode: str = "600", owner: str = "scutarius:scutarius") -> None:
    data = base64.b64encode(text.encode("utf-8")).decode("ascii")
    run(
        [
            "sudo", "-n", "bash", "-c",
            f"printf '%s' '{data}' | base64 -d > {path} && chown {owner} {path} && chmod {mode} {path}",
        ]
    )


def helper(action: str, timeout: int = 120) -> dict:
    proc = run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action], check_rc=False, timeout=timeout)
    try:
        data = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON: {proc.stdout[:300]} {proc.stderr[:300]}") from exc
    if proc.returncode != 0 or data.get("ok") is False:
        raise RuntimeError(f"helper {action} failed rc={proc.returncode}: {data.get('error') or data}")
    return data


def ipsec_state() -> dict:
    return json.loads(sudo_read(IPSEC_FILE))


def profiles_state() -> dict:
    return json.loads(sudo_read(PROFILES_FILE))


def find_by_name(items: list[dict], name: str) -> dict | None:
    return next((item for item in items if item.get("name") == name), None)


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
        _, html = self.get("/ipsec")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str]) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()))


def panel_hidden(html: str, name: str) -> bool | None:
    match = re.search(rf'<div data-ipsec-panel="{name}"([^>]*)>', html)
    return None if not match else ("hidden" in match.group(1))


def cleanup() -> None:
    if not INITIAL:
        return
    try:
        sudo_write(IPSEC_FILE, json.dumps(INITIAL["ipsec"], indent=2) + "\n")
        sudo_write(PROFILES_FILE, json.dumps(INITIAL["profiles"], indent=2) + "\n")
        helper("ipsec-s2s-apply", timeout=120)
        print("Restored initial Phase 17 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN cleanup failed: {exc}")


def main() -> int:
    INITIAL["ipsec"] = ipsec_state()
    INITIAL["profiles"] = profiles_state()
    check(
        "Ausgangszustand: IPsec/Profile-States gueltig",
        INITIAL["ipsec"].get("version") == 2
        and INITIAL["profiles"].get("version") == 1
        and isinstance(INITIAL["profiles"].get("proposals"), list)
        and isinstance(INITIAL["profiles"].get("profiles"), list),
    )
    gui = Gui()
    gui.login()
    try:
        # -------------------------------------------------------- Navigation
        _, html = gui.get("/ipsec")
        check(
            "Sidebar: LDAP/AD-Eintrag entfernt, OpenConnect bleibt",
            'href="/openconnect?tab=ldap"' not in html
            and "ldap-ad" not in html
            and 'href="/openconnect"' in html
            and 'href="/ipsec"' in html,
        )
        check(
            "IPsec-Seite: Tabs Site-to-Site + Proposals & Profile",
            "data-ipsec-tabs" in html
            and 'data-ipsec-tab="s2s"' in html
            and 'data-ipsec-tab="profiles"' in html
            and 'data-ipsec-panel="s2s"' in html
            and 'data-ipsec-panel="profiles"' in html,
        )
        check(
            "IPsec /ipsec: S2S sichtbar, Profile verborgen",
            panel_hidden(html, "s2s") is False and panel_hidden(html, "profiles") is True,
        )
        final, oc_html = gui.get("/openconnect?tab=ldap")
        check(
            "OpenConnect: LDAP/AD-Tab weiterhin integriert und aktiv",
            "/openconnect" in final
            and 'data-oc-tab="ldap"' in oc_html
            and "LDAP / AD" in oc_html
            and 'class="active" href="/openconnect"' in oc_html,
        )
        _, html = gui.get("/ipsec?tab=profiles")
        check(
            "IPsec ?tab=profiles: Profile sichtbar, S2S verborgen, kein Fehler",
            panel_hidden(html, "s2s") is True
            and panel_hidden(html, "profiles") is False
            and "flash err" not in html
            and "Proposals" in html
            and "Profile" in html,
        )

        # -------------------------------------------------------- Proposals
        before = profiles_state()
        _, query, _ = gui.submit(
            "/ipsec/proposals/add",
            {"kind": "ike", "name": "p17-bad", "value": "aes;rm", "description": ""},
        )
        check(
            "Proposal mit ungueltigem Wert abgelehnt",
            bool(query.get("err")) and "Proposal" in query.get("err", [""])[0]
            and profiles_state() == before,
            str(query)[:250],
        )
        _, query, _ = gui.submit(
            "/ipsec/proposals/add",
            {"kind": "ike", "name": "p17-ike-v2", "value": IKE_A, "description": "IKEv2 Standard"},
        )
        check("IKE-Proposal anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        _, query, _ = gui.submit(
            "/ipsec/proposals/add",
            {"kind": "esp", "name": "p17-esp-v2", "value": ESP_A, "description": "ESP Standard"},
        )
        check("ESP-Proposal anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        st = profiles_state()
        ike_a = find_by_name(st["proposals"], "p17-ike-v2")
        esp_a = find_by_name(st["proposals"], "p17-esp-v2")
        check(
            "Proposals im State gespeichert",
            ike_a is not None and ike_a.get("kind") == "ike" and ike_a.get("value") == IKE_A
            and esp_a is not None and esp_a.get("kind") == "esp" and esp_a.get("value") == ESP_A,
            str(st)[:500],
        )
        check("Proposal-IDs vorhanden", bool(ike_a and re.fullmatch(r"[a-f0-9]{12}", ike_a["id"]) and esp_a))
        assert ike_a is not None and esp_a is not None
        perms = run(["sudo", "-n", "stat", "-c", "%a %U:%G", PROFILES_FILE]).stdout.strip()
        check("ipsec-profiles.json 0600 scutarius", perms == "600 scutarius:scutarius", perms)
        _, query, _ = gui.submit(
            "/ipsec/proposals/add",
            {"kind": "ike", "name": "p17-ike-v2", "value": IKE_B, "description": ""},
        )
        check(
            "Doppelter Proposal-Name abgelehnt",
            bool(query.get("err")) and "Doppelter Proposal-Name" in query.get("err", [""])[0],
            str(query)[:250],
        )

        # ---------------------------------------------------------- Profile
        _, query, _ = gui.submit(
            "/ipsec/profiles/add",
            {
                "name": "p17-bad-profile",
                "description": "",
                "version": "2",
                "ike_proposal_id": esp_a["id"],
                "esp_proposal_id": esp_a["id"],
                "dpd_delay": "30s",
                "dpd_action": "restart",
                "start_action": "trap",
                "mobike": "on",
            },
        )
        check(
            "Profil mit falschem Proposal-Typ abgelehnt",
            bool(query.get("err")) and "IKE-Proposal existiert nicht" in query.get("err", [""])[0]
            and find_by_name(profiles_state()["profiles"], "p17-bad-profile") is None,
            str(query)[:250],
        )
        _, query, _ = gui.submit(
            "/ipsec/profiles/add",
            {
                "name": "p17-profile",
                "description": "Testprofil",
                "version": "2",
                "ike_proposal_id": ike_a["id"],
                "esp_proposal_id": esp_a["id"],
                "dpd_delay": "45s",
                "dpd_action": "clear",
                "start_action": "start",
                "mobike": "on",
            },
        )
        check("Profil anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:250])
        profile = find_by_name(profiles_state()["profiles"], "p17-profile")
        check(
            "Profil im State mit Referenzen + DPD/MOBIKE",
            profile is not None
            and profile.get("version") == 2
            and profile.get("ike_proposal_id") == ike_a["id"]
            and profile.get("esp_proposal_id") == esp_a["id"]
            and profile.get("dpd_delay") == "45s"
            and profile.get("dpd_action") == "clear"
            and profile.get("start_action") == "start"
            and profile.get("mobike") is True,
            str(profile),
        )
        assert profile is not None
        profile_id = profile["id"]
        _, html = gui.get("/ipsec?tab=profiles")
        check(
            "Profil-Listenansicht zeigt Proposals + Profil",
            "p17-ike-v2" in html and "p17-esp-v2" in html and "p17-profile" in html
            and IKE_A in html and ESP_A in html and "Profil" in html,
        )
        _, html = gui.get("/ipsec")
        check(
            "S2S-Formular bietet Profilauswahl",
            'name="profile_id"' in html and f'value="{profile_id}"' in html and "Profil (überschreibt" in html,
        )

        # ------------------------------------------------------ S2S mit Profil
        _, query, _ = gui.submit(
            "/ipsec/s2s/add",
            {
                "name": "p17-site",
                "profile_id": profile_id,
                "remote_host": "198.51.100.77",
                "local_id": "fw01",
                "remote_id": "fw02",
                "version": "1",
                "auth": "psk",
                "psk": "p17-secret-pass",
                "local_cert_id": "",
                "remote_cert_id": "",
                "proposals": "aes128-sha1-modp1024",
                "esp_proposals": "aes128-sha1",
                "local_ts": "192.168.56.0/24",
                "remote_ts": "192.168.77.0/24",
                "dpd_delay": "99s",
                "dpd_action": "trap",
                "start_action": "none",
                "enabled": "on",
            },
        )
        check("S2S-Verbindung mit Profil anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:300])
        conn = find_by_name(ipsec_state()["connections"], "p17-site")
        check(
            "S2S uebernimmt Profilwerte (überschreibt manuelle Felder)",
            conn is not None
            and conn.get("profile_id") == profile_id
            and conn.get("version") == 2
            and conn.get("proposals") == IKE_A
            and conn.get("esp_proposals") == ESP_A
            and conn.get("dpd_delay") == "45s"
            and conn.get("dpd_action") == "clear"
            and conn.get("start_action") == "start"
            and conn.get("mobike") is True,
            str(conn)[:600],
        )
        assert conn is not None
        conn_id = conn["id"]
        conf = sudo_read(S2S_CONF)
        list_conns = run(["sudo", "-n", "swanctl", "--list-conns"], check_rc=False).stdout
        check(
            "swanctl-Konfiguration nutzt Profilwerte",
            f"proposals = {IKE_A}" in conf
            and f"esp_proposals = {ESP_A}" in conf
            and "dpd_delay = 45s" in conf
            and "dpd_action = clear" in conf
            and "start_action = start" in conf
            and "mobike = yes" in conf
            and "aes128-sha1-modp1024" not in conf,
            conf[-800:],
        )
        check("swanctl listet p17-site", "p17-site" in list_conns, list_conns[:500])
        _, html = gui.get("/ipsec")
        check("S2S-Liste zeigt verwendetes Profil", "p17-site" in html and "Profil: p17-profile" in html)

        # --------------------------------------- Proposal-Update propagiert
        _, query, _ = gui.submit(
            "/ipsec/proposals/update",
            {"id": ike_a["id"], "kind": "ike", "name": "p17-ike-v2", "value": IKE_B, "description": "IKEv2 aktualisiert"},
        )
        check("Proposal aktualisieren ok", bool(query.get("ok")) and not query.get("err"), str(query)[:300])
        conn = find_by_name(ipsec_state()["connections"], "p17-site")
        conf = sudo_read(S2S_CONF)
        check(
            "Proposal-Update wird auf S2S-Verbindung + swanctl uebertragen",
            conn is not None and conn.get("proposals") == IKE_B and f"proposals = {IKE_B}" in conf,
            str(conn)[:400],
        )
        list_conns = run(["sudo", "-n", "swanctl", "--list-conns"], check_rc=False).stdout
        check("swanctl nach Proposal-Update weiter aktiv", "p17-site" in list_conns, list_conns[:400])

        # ------------------------------------------ Profil-Update propagiert
        _, query, _ = gui.submit(
            "/ipsec/proposals/add",
            {"kind": "esp", "name": "p17-esp-v2b", "value": ESP_B, "description": "ESP stark"},
        )
        check("Zweites ESP-Proposal anlegen ok", bool(query.get("ok")), str(query)[:250])
        esp_b = find_by_name(profiles_state()["proposals"], "p17-esp-v2b")
        assert esp_b is not None
        _, query, _ = gui.submit(
            "/ipsec/profiles/update",
            {
                "id": profile_id,
                "name": "p17-profile",
                "description": "Testprofil aktualisiert",
                "version": "2",
                "ike_proposal_id": ike_a["id"],
                "esp_proposal_id": esp_b["id"],
                "dpd_delay": "60s",
                "dpd_action": "restart",
                "start_action": "trap",
            },
        )
        check("Profil aktualisieren ok", bool(query.get("ok")) and not query.get("err"), str(query)[:300])
        profile = find_by_name(profiles_state()["profiles"], "p17-profile")
        conn = find_by_name(ipsec_state()["connections"], "p17-site")
        conf = sudo_read(S2S_CONF)
        check(
            "Profil-Update wird auf S2S-Verbindung uebertragen",
            profile is not None
            and profile.get("esp_proposal_id") == esp_b["id"]
            and profile.get("dpd_delay") == "60s"
            and profile.get("mobike") is False
            and conn is not None
            and conn.get("esp_proposals") == ESP_B
            and conn.get("dpd_delay") == "60s"
            and conn.get("dpd_action") == "restart"
            and conn.get("start_action") == "trap"
            and conn.get("mobike") is False,
            f"profile={profile} conn={conn}",
        )
        check(
            "swanctl nach Profil-Update synchron",
            f"esp_proposals = {ESP_B}" in conf and "dpd_delay = 60s" in conf,
            conf[-600:],
        )

        # ------------------------------------------------- Abhängigkeiten
        before_profiles = profiles_state()
        _, query, _ = gui.submit("/ipsec/proposals/delete", {"id": esp_b["id"]})
        check(
            "Verwendetes Proposal nicht loeschbar",
            bool(query.get("err")) and "wird noch von 1 Profil(en) verwendet" in query.get("err", [""])[0]
            and profiles_state() == before_profiles,
            str(query)[:250],
        )
        before_ipsec = ipsec_state()
        _, query, _ = gui.submit("/ipsec/profiles/delete", {"id": profile_id})
        check(
            "Verwendetes Profil nicht loeschbar",
            bool(query.get("err"))
            and "wird noch von 1 Site-to-Site-Verbindung(en) verwendet" in query.get("err", [""])[0]
            and ipsec_state() == before_ipsec
            and profiles_state() == before_profiles,
            str(query)[:250],
        )

        # ------------------------------------ unbenutzte Objekte löschen + Audit
        _, query, _ = gui.submit(
            "/ipsec/proposals/add",
            {"kind": "esp", "name": "p17-unused-proposal", "value": "aes128-sha256-modp2048", "description": ""},
        )
        unused_prop = find_by_name(profiles_state()["proposals"], "p17-unused-proposal")
        check("Unbenutztes Proposal anlegen ok", bool(query.get("ok")) and unused_prop is not None)
        assert unused_prop is not None
        _, query, _ = gui.submit("/ipsec/proposals/delete", {"id": unused_prop["id"]})
        check(
            "Unbenutztes Proposal loeschen ok",
            bool(query.get("ok")) and find_by_name(profiles_state()["proposals"], "p17-unused-proposal") is None,
            str(query)[:250],
        )
        _, query, _ = gui.submit(
            "/ipsec/profiles/add",
            {
                "name": "p17-unused-profile",
                "description": "",
                "version": "2",
                "ike_proposal_id": ike_a["id"],
                "esp_proposal_id": esp_a["id"],
                "dpd_delay": "30s",
                "dpd_action": "restart",
                "start_action": "trap",
                "mobike": "on",
            },
        )
        unused_profile = find_by_name(profiles_state()["profiles"], "p17-unused-profile")
        check("Unbenutztes Profil anlegen ok", bool(query.get("ok")) and unused_profile is not None)
        assert unused_profile is not None
        _, query, _ = gui.submit("/ipsec/profiles/delete", {"id": unused_profile["id"]})
        check(
            "Unbenutztes Profil loeschen ok",
            bool(query.get("ok")) and find_by_name(profiles_state()["profiles"], "p17-unused-profile") is None,
            str(query)[:250],
        )
        audit = sudo_read("/var/log/scutarius/audit.log")
        for needle in (
            "ipsec.proposal.add", "ipsec.proposal.update", "ipsec.proposal.delete",
            "ipsec.profile.add", "ipsec.profile.update", "ipsec.profile.delete",
        ):
            check(f"Audit-Log enthaelt {needle}", needle in audit)

        # ---------------------------------------------------------- Cleanup
        _, query, _ = gui.submit("/ipsec/s2s/delete", {"id": conn_id})
        check("S2S-Verbindung loeschen ok", bool(query.get("ok")) and find_by_name(ipsec_state()["connections"], "p17-site") is None)
        _, query, _ = gui.submit("/ipsec/profiles/delete", {"id": profile_id})
        check("Profil nach S2S-Loeschen loeschbar", bool(query.get("ok")) and find_by_name(profiles_state()["profiles"], "p17-profile") is None)
        for name in ("p17-ike-v2", "p17-esp-v2", "p17-esp-v2b"):
            prop = find_by_name(profiles_state()["proposals"], name)
            if prop:
                _, query, _ = gui.submit("/ipsec/proposals/delete", {"id": prop["id"]})
                check(f"Proposal {name} loeschen ok", bool(query.get("ok")))
        check(
            "Testobjekte entfernt, Ausgangszustand wiederhergestellt",
            profiles_state() == INITIAL["profiles"] and ipsec_state() == INITIAL["ipsec"],
            f"profiles={profiles_state()} ipsec={ipsec_state()}",
        )
        conf = sudo_read(S2S_CONF)
        check("S2S-Konfiguration ohne p17-site", "p17-site" not in conf)
        for unit in ("scutarius", "strongswan", "nftables"):
            st = run(["systemctl", "is-active", unit], check_rc=False).stdout.strip()
            check(f"Dienst {unit} am Ende aktiv", st == "active", st)
        _, html = gui.get("/ipsec?tab=profiles")
        check("IPsec-Profilseite nach Cleanup fehlerfrei", "flash err" not in html and "Proposals" in html)

        print()
        if FAILURES:
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 17 live tests passed.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        FAILURES.append(f"FATAL {exc}")
        return 1
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
