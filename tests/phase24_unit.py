"""Phase 24 unit tests: WireGuard interface/peer editing + OpenConnect user editing."""

from __future__ import annotations

import re
import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))
import wireguard as wg  # noqa: E402

CFG = {
    "wan_if": "wan0",
    "lan_if": "lan0",
    "lan_ip": "192.168.56.10",
    "lan_net": "192.168.56.0/24",
    "wg_net": "10.10.0.0/24",
    "wg_port": 51820,
    "wg_endpoint": "192.168.56.10",
    "ipsec_pool": "10.20.0.0/24",
}
KEY_A = "A" * 42 + "E="
KEY_B = "B" * 42 + "E="
KEY_C = "C" * 42 + "E="
FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def expect_error(name: str, fn) -> None:
    try:
        fn()
    except wg.WireGuardError:
        check(name, True)
    except Exception as exc:  # noqa: BLE001
        check(name, False, f"{type(exc).__name__}: {exc}")
    else:
        check(name, False, "kein Fehler")


def iface_raw(**overrides) -> dict:
    raw = {
        "name": "wg0",
        "port": 51820,
        "network": "10.10.0.0/24",
        "endpoint": "192.168.56.10",
        "enabled": True,
    }
    raw.update(overrides)
    return raw


check("validate_key akzeptiert Base64-Schluessel", wg.validate_key(KEY_A, "Test") == KEY_A)
check("validate_key optional liefert leer", wg.validate_key("", "Test", required=False) == "")
expect_error("validate_key lehnt ungueltigen Schluessel ab", lambda: wg.validate_key("bad", "Test"))
expect_error("validate_key lehnt fehlenden Pflichtschluessel ab", lambda: wg.validate_key("", "Test"))

legacy = wg.normalize_state({"interfaces": [iface_raw()], "peers": []}, CFG)
check(
    "Legacy-Interface bleibt ohne Schluesselfelder",
    set(legacy["interfaces"][0]) == {"name", "port", "network", "endpoint", "enabled"},
    str(legacy["interfaces"][0]),
)

configured = wg.normalize_state(
    {"interfaces": [iface_raw(private_key=KEY_A, public_key=KEY_B)], "peers": []}, CFG
)
iface = configured["interfaces"][0]
check(
    "Interface speichert konfigurierte Public/Private Keys",
    iface.get("private_key") == KEY_A and iface.get("public_key") == KEY_B,
    str(iface),
)
expect_error(
    "Interface nur mit Private Key abgelehnt",
    lambda: wg.normalize_state({"interfaces": [iface_raw(private_key=KEY_A)], "peers": []}, CFG),
)
expect_error(
    "Interface nur mit Public Key abgelehnt",
    lambda: wg.normalize_state({"interfaces": [iface_raw(public_key=KEY_B)], "peers": []}, CFG),
)
expect_error(
    "Interface mit ungueltigem Private Key abgelehnt",
    lambda: wg.normalize_state(
        {"interfaces": [iface_raw(private_key="bad", public_key=KEY_B)], "peers": []}, CFG
    ),
)
expect_error(
    "Interface mit ungueltigem Public Key abgelehnt",
    lambda: wg.normalize_state(
        {"interfaces": [iface_raw(private_key=KEY_A, public_key="bad")], "peers": []}, CFG
    ),
)
state2 = wg.normalize_state(
    {
        "interfaces": [
            iface_raw(),
            iface_raw(name="wg1", port=51821, network="10.11.0.0/24", private_key=KEY_C, public_key=KEY_A),
        ],
        "peers": [],
    },
    CFG,
)
check(
    "Zweites Interface mit eigenen Keys bleibt unabhaengig",
    state2["interfaces"][0].get("private_key") is None
    and state2["interfaces"][1].get("private_key") == KEY_C
    and state2["interfaces"][1].get("public_key") == KEY_A,
)
check("default_state unveraendert", wg.default_state(CFG)["interfaces"][0].get("private_key") is None)

# ---------------------------------------------------------------- templates
tpl = repo / "webgui" / "app" / "templates"
wireguard_html = (tpl / "wireguard.html").read_text(encoding="utf-8")
peer_html = (tpl / "wireguard_peer.html").read_text(encoding="utf-8")
oc_html = (tpl / "openconnect.html").read_text(encoding="utf-8")
main_py = (repo / "webgui" / "app" / "main.py").read_text(encoding="utf-8")
roothelper_py = (repo / "webgui" / "app" / "roothelper.py").read_text(encoding="utf-8")

check(
    "Interface-Formulare (Bearbeiten + Hinzufuegen) haben Public/Private-Key-Felder",
    wireguard_html.count('name="public_key"') == 2
    and wireguard_html.count('name="private_key"') == 2
    and 'value="{{ edit_interface.public_key or \'\' }}"' in wireguard_html
    and 'value="{{ edit_interface.private_key or \'\' }}"' in wireguard_html,
)
check(
    "Interface-Key-Hinweise erklaeren Automatik und Paar-Pruefung",
    "müssen zusammenpassen" in wireguard_html
    and "Private Key" in wireguard_html
    and "automatisch" in wireguard_html,
)
check(
    "Peer-Bearbeiten-Formular vorhanden",
    'action="/wireguard/peer/update"' in wireguard_html
    and "ui.drawer('edit-peer'" in wireguard_html
    and 'name="pubkey"' in wireguard_html
    and 'name="private"' in wireguard_html
    and 'name="preshared"' in wireguard_html
    and 'name="address"' in wireguard_html
    and 'name="full_tunnel"' in wireguard_html
    and "edit_peer" in wireguard_html,
)
check(
    "Peer-Liste und Peer-Seite verlinken Bearbeiten",
    'href="/wireguard?edit_peer={{ p.id|urlencode }}#edit-peer"' in wireguard_html
    and 'href="/wireguard?edit_peer={{ peer.id|urlencode }}#edit-peer"' in peer_html
    and "Peer bearbeiten" in peer_html,
)
check(
    "OpenConnect-Benutzer-Tabelle verlinkt Bearbeiten",
    "ui.dialog('edit-user'" in oc_html
    and 'href="/openconnect?tab=users&amp;edit_user={{ u.username|urlencode }}#edit-user"' in oc_html,
)
check(
    "OpenConnect-Bearbeiten-Formular mit Gruppe + optionalem Passwort",
    'action="/openconnect/users/update"' in oc_html
    and 'name="username" value="{{ edit_user.username }}" readonly' in oc_html
    and 'name="group"' in oc_html
    and 'name="password" type="password" minlength="8"' in oc_html
    and 'name="password_confirm"' in oc_html
    and 'placeholder="leer = unverändert"' in oc_html,
)
check(
    "Main enthaelt Peer-/User-Update-Routen und Key-Helfer",
    '@app.post("/wireguard/peer/update")' in main_py
    and '@app.post("/openconnect/users/update")' in main_py
    and "def wg_pubkey" in main_py
    and "def _wg_iface_keys_from_form" in main_py
    and "def _wg_peer_keys_from_edit_form" in main_py
    and '"wg-interface-keys"' in main_py,
)
check(
    "Root-Helfer liest Interface-Keys und nutzt konfigurierte Keys beim Apply",
    "def wg_interface_keys" in roothelper_py
    and "def _wg_read_interface_keypair" in roothelper_py
    and '_wg_interface_keypair(name, item)' in roothelper_py
    and 'action == "wg-interface-keys"' in roothelper_py,
)
for name, text in (("wireguard.html", wireguard_html), ("wireguard_peer.html", peer_html), ("openconnect.html", oc_html)):
    check(
        f"{name}: Tags balanciert",
        text.count("<div") == text.count("</div>")
        and text.count("<section") == text.count("</section>")
        and text.count("<form") == text.count("</form>")
        and text.count("<details") == text.count("</details>"),
    )
check(
    "WireGuard- und OpenConnect-Add-Panels in Dialoge/Drawer migriert",
    len(re.findall(r'<details class="add-rule"', wireguard_html)) == 0
    and "ui.drawer('iface-add'" in wireguard_html
    and "ui.drawer('peer-add'" in wireguard_html
    and len(re.findall(r'<details class="add-rule"', oc_html)) == 0
    and "ui.dialog('ldap-user-add'" in oc_html
    and "ui.dialog('radius-user-add'" in oc_html
    and "ui.dialog('totp-add'" in oc_html,
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 24 unit tests passed.")
