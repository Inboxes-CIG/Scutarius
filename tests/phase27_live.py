"""Live test Phase 27: edit LDAP/RADIUS mappings, TOTP entries and rename local users."""

from __future__ import annotations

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
OCPASSWD = "/etc/ocserv/ocpasswd"
AUTH_JSON = "/etc/ocserv/auth.json"
STATE_FILES = (
    "openconnect.json",
    "openconnect-groups.json",
    "openconnect-ldap.json",
    "openconnect-radius.json",
    "openconnect-totp.json",
)
FAILURES: list[str] = []
INITIAL: dict = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(cmd: list[str], check_rc: bool = True, input_text: str | None = None, timeout: int = 120) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True, input=input_text, timeout=timeout)
    if check_rc and proc.returncode != 0:
        raise RuntimeError(f"{cmd}: rc={proc.returncode} out={proc.stdout} err={proc.stderr}")
    return proc


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path]).stdout


def sudo_write_text(path: str, text: str, mode: str = "600", owner: str = "scutarius:scutarius") -> None:
    tmp = "/tmp/scutarius-p27-write.tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(text)
    run(["sudo", "-n", "cp", tmp, path])
    run(["sudo", "-n", "rm", "-f", tmp])
    run(["sudo", "-n", "chown", owner, path])
    run(["sudo", "-n", "chmod", mode, path])


def state(name: str) -> dict:
    return json.loads(sudo_read(f"{STATE_DIR}/{name}.json"))


def auth_json() -> dict:
    return json.loads(sudo_read(AUTH_JSON))


def helper(action: str) -> dict:
    return json.loads(run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action]).stdout)


def pam_login(username: str, password: str) -> int:
    proc = subprocess.run(
        ["sudo", "-n", "env", f"PAM_USER={username}", "/usr/local/sbin/scutarius-vpn-auth"],
        input=password + "\n",
        capture_output=True,
        text=True,
        timeout=40,
    )
    return proc.returncode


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
        _, html = self.get("/openconnect")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str]) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()))


def force_restore() -> None:
    if not INITIAL:
        return
    try:
        for name, text in INITIAL["files"].items():
            mode = "640" if name == "ocpasswd" else "600"
            owner = "root:ocserv" if name == "ocpasswd" else "scutarius:scutarius"
            path = OCPASSWD if name == "ocpasswd" else f"{STATE_DIR}/{name}"
            sudo_write_text(path, text, mode, owner)
        helper("ocserv-apply")
        print("Restored initial OpenConnect state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN restore failed: {exc}")


def main() -> int:
    INITIAL["files"] = {name: sudo_read(f"{STATE_DIR}/{name}") for name in STATE_FILES}
    INITIAL["files"]["ocpasswd"] = sudo_read(OCPASSWD)
    initial = {name: json.loads(text) for name, text in INITIAL["files"].items() if name != "ocpasswd"}
    initial_ocpasswd = INITIAL["files"]["ocpasswd"]
    gui = Gui()
    gui.login()
    try:
        # ------------------------------------------------------- temp group
        _, query, _ = gui.submit(
            "/openconnect/groups/add",
            {
                "id": "p27grp",
                "label": "P27 Testgruppe",
                "description": "Phase27 Test",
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
        check("temp group p27grp created", bool(query.get("ok")), str(query)[:300])

        # ------------------------------------------------------- LDAP mapping
        _, query, _ = gui.submit(
            "/openconnect/ldap/users/add",
            {"username": "P27LdapUser", "group": "p27grp"},
        )
        check(
            "LDAP mapping added",
            bool(query.get("ok"))
            and state("openconnect-ldap")["user_groups"].get("P27LdapUser") == "p27grp"
            and auth_json()["ldap"]["user_groups"].get("p27ldapuser") == "vpn-p27grp",
            str(query)[:300],
        )
        final, ldap_edit = gui.get("/openconnect?tab=ldap&edit_ldap_user=P27LdapUser")
        check(
            "LDAP edit form prefilled + list link present",
            final.endswith("/openconnect?tab=ldap&edit_ldap_user=P27LdapUser")
            and 'id="edit-ldap-user"' in ldap_edit
            and 'action="/openconnect/ldap/users/update"' in ldap_edit
            and 'name="original_username" value="P27LdapUser"' in ldap_edit
            and 'name="username" value="P27LdapUser"' in ldap_edit
            and '<option value="p27grp" selected' in ldap_edit
            and "edit_ldap_user=P27LdapUser" in ldap_edit,
            ldap_edit[:500],
        )
        _, query, _ = gui.submit(
            "/openconnect/ldap/users/update",
            {"original_username": "P27LdapUser", "username": "P27LdapRenamed", "group": "default"},
        )
        check(
            "LDAP mapping renamed + regrouped",
            bool(query.get("ok"))
            and state("openconnect-ldap")["user_groups"] == {"P27LdapRenamed": "default"}
            and auth_json()["ldap"]["user_groups"].get("p27ldaprenamed") == "vpn-default"
            and "p27ldapuser" not in auth_json()["ldap"]["user_groups"],
            str(query)[:300],
        )
        _, ldap_edit2 = gui.get("/openconnect?tab=ldap&edit_ldap_user=p27ldaprenamed")
        check(
            "LDAP edit form resolves username case-insensitively + default selected",
            'name="original_username" value="P27LdapRenamed"' in ldap_edit2
            and '<option value="default" selected' in ldap_edit2,
        )
        # duplicate / unknown group / missing
        gui.submit("/openconnect/ldap/users/add", {"username": "p27otherldap", "group": "p27grp"})
        before = state("openconnect-ldap")
        _, query, _ = gui.submit(
            "/openconnect/ldap/users/update",
            {"original_username": "p27otherldap", "username": "p27ldaprenamed", "group": "default"},
        )
        check(
            "LDAP duplicate rename rejected without changes",
            bool(query.get("err")) and "existiert bereits" in query.get("err", [""])[0]
            and state("openconnect-ldap") == before,
            str(query)[:300],
        )
        _, query, _ = gui.submit(
            "/openconnect/ldap/users/update",
            {"original_username": "p27otherldap", "username": "p27otherldap", "group": "missing"},
        )
        check(
            "LDAP unknown group rejected without changes",
            bool(query.get("err")) and "existiert nicht" in query.get("err", [""])[0]
            and state("openconnect-ldap") == before,
        )
        gui.submit("/openconnect/ldap/users/delete", {"username": "p27otherldap"})

        # ----------------------------------------------------- RADIUS mapping
        _, query, _ = gui.submit(
            "/openconnect/radius/users/add",
            {"username": "P27RadiusUser", "group": "p27grp"},
        )
        check(
            "RADIUS mapping added",
            bool(query.get("ok"))
            and state("openconnect-radius")["user_groups"].get("P27RadiusUser") == "p27grp"
            and auth_json()["radius"]["user_groups"].get("p27radiususer") == "vpn-p27grp",
        )
        _, radius_edit = gui.get("/openconnect?tab=auth&edit_radius_user=P27RadiusUser")
        check(
            "RADIUS edit form prefilled + list link present",
            'id="edit-radius-user"' in radius_edit
            and 'action="/openconnect/radius/users/update"' in radius_edit
            and 'name="original_username" value="P27RadiusUser"' in radius_edit
            and 'name="username" value="P27RadiusUser"' in radius_edit
            and '<option value="p27grp" selected' in radius_edit
            and "edit_radius_user=P27RadiusUser" in radius_edit,
        )
        _, query, _ = gui.submit(
            "/openconnect/radius/users/update",
            {"original_username": "P27RadiusUser", "username": "P27RadiusRenamed", "group": "default"},
        )
        check(
            "RADIUS mapping renamed + regrouped",
            bool(query.get("ok"))
            and state("openconnect-radius")["user_groups"] == {"P27RadiusRenamed": "default"}
            and auth_json()["radius"]["user_groups"].get("p27radiusrenamed") == "vpn-default"
            and "p27radiususer" not in auth_json()["radius"]["user_groups"],
            str(query)[:300],
        )
        gui.submit("/openconnect/radius/users/add", {"username": "p27otherradius", "group": "p27grp"})
        before = state("openconnect-radius")
        _, query, _ = gui.submit(
            "/openconnect/radius/users/update",
            {"original_username": "p27otherradius", "username": "p27radiusrenamed", "group": "default"},
        )
        check(
            "RADIUS duplicate rename rejected without changes",
            bool(query.get("err")) and "existiert bereits" in query.get("err", [""])[0]
            and state("openconnect-radius") == before,
        )
        gui.submit("/openconnect/radius/users/delete", {"username": "p27otherradius"})

        # ------------------------------------------------------- TOTP entry edit
        _, query, _ = gui.submit(
            "/openconnect/totp/add",
            {"username": "p27totp", "secret": "", "desc": "Before"},
        )
        totp_entry = next(e for e in state("openconnect-totp")["entries"] if e["username"] == "p27totp")
        initial_secret = totp_entry["secret"]
        initial_created = totp_entry["created_at"]
        check(
            "TOTP entry created for edit test",
            bool(query.get("ok"))
            and len(initial_secret) == 32
            and auth_json()["totp"]["secrets"].get("p27totp") == initial_secret,
        )
        _, totp_edit = gui.get("/openconnect?tab=auth&edit_totp=p27totp")
        check(
            "TOTP edit form prefilled + list link present",
            'id="edit-totp"' in totp_edit
            and 'action="/openconnect/totp/update"' in totp_edit
            and 'name="original_username" value="p27totp"' in totp_edit
            and 'name="username" value="p27totp"' in totp_edit
            and 'name="desc" value="Before"' in totp_edit
            and "edit_totp=p27totp" in totp_edit,
        )
        # rename + desc change + secret kept
        _, query, _ = gui.submit(
            "/openconnect/totp/update",
            {"original_username": "p27totp", "username": "P27TotpRenamed", "desc": "After", "secret": ""},
        )
        renamed_totp = next(
            e for e in state("openconnect-totp")["entries"] if e["username"] == "P27TotpRenamed"
        )
        check(
            "TOTP entry renamed + description updated + secret kept",
            bool(query.get("ok"))
            and renamed_totp["secret"] == initial_secret
            and renamed_totp["desc"] == "After"
            and renamed_totp["created_at"] == initial_created
            and all(e["username"] != "p27totp" for e in state("openconnect-totp")["entries"])
            and auth_json()["totp"]["secrets"].get("p27totprenamed") == initial_secret
            and "p27totp" not in auth_json()["totp"]["secrets"],
            str(query)[:300],
        )
        # invalid secret keeps state
        before_totp = state("openconnect-totp")
        _, query, _ = gui.submit(
            "/openconnect/totp/update",
            {"original_username": "P27TotpRenamed", "username": "P27TotpRenamed", "desc": "X", "secret": "NOT-BASE32-0189"},
        )
        check(
            "TOTP invalid secret rejected without changes",
            bool(query.get("err")) and state("openconnect-totp") == before_totp,
        )
        # set new manual secret
        new_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        _, query, _ = gui.submit(
            "/openconnect/totp/update",
            {"original_username": "P27TotpRenamed", "username": "P27TotpRenamed", "desc": "After2", "secret": new_secret.lower()},
        )
        final_totp = next(
            e for e in state("openconnect-totp")["entries"] if e["username"] == "P27TotpRenamed"
        )
        check(
            "TOTP manual secret updated (normalized) and auth.json synced",
            bool(query.get("ok"))
            and final_totp["secret"] == new_secret
            and final_totp["desc"] == "After2"
            and final_totp["created_at"] >= initial_created
            and auth_json()["totp"]["secrets"].get("p27totprenamed") == new_secret,
            f"{query} {final_totp}",
        )
        gui.submit("/openconnect/totp/add", {"username": "p27totpother", "secret": "", "desc": ""})
        before_totp = state("openconnect-totp")
        _, query, _ = gui.submit(
            "/openconnect/totp/update",
            {"original_username": "p27totpother", "username": "p27totprenamed", "desc": "", "secret": ""},
        )
        check(
            "TOTP duplicate rename rejected without changes",
            bool(query.get("err")) and "existiert bereits" in query.get("err", [""])[0]
            and state("openconnect-totp") == before_totp,
        )
        gui.submit("/openconnect/totp/delete", {"username": "p27totpother"})

        # ----------------------------------------------------- local user rename
        local_pw = "P27Local!Pass1"
        _, query, _ = gui.submit(
            "/openconnect/users",
            {"username": "p27user", "group": "p27grp", "password": local_pw, "password_confirm": local_pw},
        )
        check(
            "local test user created",
            bool(query.get("ok"))
            and "p27user:vpn-p27grp:" in sudo_read(OCPASSWD)
            and pam_login("p27user", local_pw) == 0,
        )
        # add a TOTP entry for the local user to verify rename carries it over
        _, query, _ = gui.submit(
            "/openconnect/totp/add",
            {"username": "p27user", "secret": "", "desc": "local-user-totp"},
        )
        user_totp_secret = next(
            e["secret"] for e in state("openconnect-totp")["entries"] if e["username"] == "p27user"
        )
        _, edit_local = gui.get("/openconnect?tab=server&edit_user=p27user")
        check(
            "local user edit form offers optional rename field",
            'id="edit-user"' in edit_local
            and 'name="new_username"' in edit_local
            and 'name="username" value="p27user" readonly' in edit_local,
        )
        _, query, _ = gui.submit(
            "/openconnect/users/update",
            {"username": "p27user", "new_username": "p27renamed", "group": "default", "password": "", "password_confirm": ""},
        )
        ocpasswd_now = sudo_read(OCPASSWD)
        extrausers_now = sudo_read("/var/lib/extrausers/passwd")
        check(
            "local user renamed in ocpasswd + extrausers + group changed",
            bool(query.get("ok"))
            and "p27renamed:vpn-default:" in ocpasswd_now
            and "p27user:" not in ocpasswd_now
            and "p27renamed:" in extrausers_now
            and "p27user:" not in extrausers_now and "p27user\n" not in extrausers_now,
            f"{query} ocpasswd={ocpasswd_now[:500]}",
        )
        check(
            "PAM login uses renamed user with preserved password",
            pam_login("p27renamed", local_pw) == 0 and pam_login("p27user", local_pw) != 0,
        )
        check(
            "TOTP entry followed local user rename + auth.json synced",
            any(e["username"] == "p27renamed" and e["secret"] == user_totp_secret for e in state("openconnect-totp")["entries"])
            and all(e["username"] != "p27user" for e in state("openconnect-totp")["entries"])
            and auth_json()["totp"]["secrets"].get("p27renamed") == user_totp_secret,
        )
        # collision and system name rejected, no changes
        gui.submit(
            "/openconnect/users",
            {"username": "p27other", "group": "p27grp", "password": local_pw, "password_confirm": local_pw},
        )
        before_ocpasswd = sudo_read(OCPASSWD)
        _, query, _ = gui.submit(
            "/openconnect/users/update",
            {"username": "p27other", "new_username": "p27renamed", "group": "default", "password": "", "password_confirm": ""},
        )
        check(
            "local rename to existing user rejected without changes",
            bool(query.get("err")) and "existiert bereits" in query.get("err", [""])[0]
            and sudo_read(OCPASSWD) == before_ocpasswd,
            str(query)[:300],
        )
        _, query, _ = gui.submit(
            "/openconnect/users/update",
            {"username": "p27other", "new_username": "root", "group": "default", "password": "", "password_confirm": ""},
        )
        check(
            "local rename to system user rejected without changes",
            bool(query.get("err")) and "Systembenutzer" in query.get("err", [""])[0]
            and sudo_read(OCPASSWD) == before_ocpasswd,
            str(query)[:300],
        )
        # rename with new password in one step
        new_local_pw = "P27Local!Pass2"
        _, query, _ = gui.submit(
            "/openconnect/users/update",
            {"username": "p27other", "new_username": "p27other2", "group": "default", "password": new_local_pw, "password_confirm": new_local_pw},
        )
        check(
            "local rename + new password works",
            bool(query.get("ok"))
            and pam_login("p27other2", new_local_pw) == 0
            and pam_login("p27other", new_local_pw) != 0,
            str(query)[:300],
        )

        # ------------------------------------------------------------- cleanup
        for username in ("p27renamed", "p27other2"):
            gui.submit("/openconnect/users/delete", {"username": username})
        for entry in list(state("openconnect-totp")["entries"]):
            if entry["username"].casefold().startswith("p27"):
                gui.submit("/openconnect/totp/delete", {"username": entry["username"]})
        for username in list(state("openconnect-ldap")["user_groups"].keys()):
            if username.casefold().startswith("p27"):
                gui.submit("/openconnect/ldap/users/delete", {"username": username})
        for username in list(state("openconnect-radius")["user_groups"].keys()):
            if username.casefold().startswith("p27"):
                gui.submit("/openconnect/radius/users/delete", {"username": username})
        gui.submit("/openconnect/groups/delete", {"id": "p27grp"})
        check(
            "state back to initial after UI cleanup",
            state("openconnect-groups") == initial["openconnect-groups.json"]
            and state("openconnect-ldap") == initial["openconnect-ldap.json"]
            and state("openconnect-radius") == initial["openconnect-radius.json"]
            and state("openconnect-totp") == initial["openconnect-totp.json"]
            and sudo_read(OCPASSWD) == initial_ocpasswd,
        )
        extrausers_final = sudo_read("/var/lib/extrausers/passwd")
        check(
            "no test users left in extrausers",
            all(name not in extrausers_final for name in ("p27user", "p27renamed", "p27other", "p27other2")),
            extrausers_final[:500],
        )
        check("ocserv still active after tests", helper("ocserv-status").get("service", {}).get("state") == "active")
    finally:
        force_restore()

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 27 live tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
