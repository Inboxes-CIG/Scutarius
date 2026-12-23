"""Phase 28 unit tests: WireGuard key rotation, import/export and read-only visibility."""

from __future__ import annotations

import copy
import json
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
        check(name, False, "kein WireGuardError")


def base_state() -> dict:
    return wg.normalize_state(
        {
            "interfaces": [
                {
                    "name": "wg0",
                    "port": 51820,
                    "network": "10.10.0.0/24",
                    "endpoint": "192.168.56.10",
                    "enabled": True,
                    "private_key": KEY_A,
                    "public_key": KEY_B,
                }
            ],
            "peers": [
                {
                    "id": "peer0001",
                    "name": "Laptop",
                    "interface": "wg0",
                    "address": "10.10.0.2/32",
                    "pubkey": KEY_C,
                    "private": KEY_A,
                    "preshared": KEY_B,
                    "full_tunnel": True,
                    "allowed_ips": [],
                    "dns": [],
                    "created": 1700000000,
                }
            ],
        },
        CFG,
    )


state = base_state()
export = wg.build_export(state, 1700000123)
check(
    "build_export wraps format/version/timestamp/state",
    export.get("format") == wg.EXPORT_FORMAT
    and export.get("export_version") == wg.EXPORT_VERSION
    and export.get("exported_at") == 1700000123
    and export.get("wireguard") == state,
    str(export)[:300],
)
check("build_export does not mutate input", state == base_state())
text = json.dumps(export)
parsed = wg.parse_export(text.encode("utf-8"))
check("parse_export accepts export document", parsed == state)
raw_state = wg.parse_export(json.dumps(state))
check("parse_export accepts raw state document", raw_state == state)
check("parse_export normalizes to same state", wg.normalize_state(parsed, CFG) == state)

for bad_name, bad_payload in [
    ("empty", b""),
    ("blank", b"   \n"),
    ("invalid json", b"{not json"),
    ("non-object json", b"[]"),
    ("unexpected number", b"NaN"),
    ("wrong format", json.dumps({"format": "other", "wireguard": state}).encode()),
    ("wrong version", json.dumps({"format": wg.EXPORT_FORMAT, "export_version": 99, "wireguard": state}).encode()),
    ("missing wireguard", json.dumps({"format": wg.EXPORT_FORMAT, "export_version": 1}).encode()),
    ("no state keys", json.dumps({"foo": "bar"}).encode()),
    ("not utf8", b"\xff\xfe\x00"),
]:
    expect_error(f"parse_export rejects {bad_name}", lambda payload=bad_payload: wg.parse_export(payload))
expect_error(
    "parse_export rejects overly large input",
    lambda: wg.parse_export(b"{" + b" " * (wg.MAX_IMPORT_BYTES + 1) + b"}"),
)
bad_key_state = copy.deepcopy(state)
bad_key_state["interfaces"][0]["private_key"] = "bad"
expect_error("normalize_state still rejects imported bad key", lambda: wg.normalize_state(bad_key_state, CFG))

tpl = repo / "webgui" / "app" / "templates"
wireguard_html = (tpl / "wireguard.html").read_text(encoding="utf-8")
peer_html = (tpl / "wireguard_peer.html").read_text(encoding="utf-8")
main_text = (repo / "webgui" / "app" / "main.py").read_text(encoding="utf-8")
root_text = (repo / "webgui" / "app" / "roothelper.py").read_text(encoding="utf-8")

check(
    "main has rotate/import/export routes and audit actions",
    '@app.post("/wireguard/interface/rotate-key")' in main_text
    and '@app.post("/wireguard/peer/rotate-key")' in main_text
    and '@app.get("/wireguard/export")' in main_text
    and '@app.post("/wireguard/import")' in main_text
    and '"wireguard.interface.rotate_key"' in main_text
    and '"wireguard.peer.rotate_key"' in main_text
    and '"wireguard.export"' in main_text
    and '"wireguard.import"' in main_text
    and "wgmod.parse_export(data)" in main_text
    and "wgmod.build_export(state, int(time.time()))" in main_text,
)
check(
    "rotate routes generate fresh pair and apply/rollback via _wg_apply_commit",
    main_text.count("await _wg_apply_commit(before, normalized)") >= 5
    and 'iface["private_key"] = private' in main_text
    and 'iface["public_key"] = public' in main_text
    and 'peer["private"] = private' in main_text
    and 'peer["pubkey"] = public' in main_text,
)
check(
    "read-only role hides keys/export and denies config download",
    'can_manage = str(session.get("role", "")) != "readonly"' in main_text
    and 'if str(session.get("role", "")) == "readonly":' in main_text
    and "Read-only-Rolle: Export ist nicht erlaubt" in main_text
    and "Read-only-Rolle: Client-Konfiguration mit privatem Schluessel ist nicht erlaubt" in main_text
    and "can_manage=can_manage" in main_text
    and "if can_manage else None" in main_text,
)
check(
    "wireguard.html has rotation buttons, import/export and role guard",
    'action="/wireguard/interface/rotate-key"' in wireguard_html
    and 'action="/wireguard/peer/rotate-key"' in wireguard_html
    and 'href="/wireguard/export"' in wireguard_html
    and 'action="/wireguard/import"' in wireguard_html
    and 'name="import_file"' in wireguard_html
    and "{% if not can_manage %}" in wireguard_html
    and "{% if can_manage and edit_interface %}" in wireguard_html
    and "{% if can_manage and edit_peer %}" in wireguard_html
    and "Schlüssel rotieren" in wireguard_html
    and "{% if can_manage %}" in wireguard_html,
)
check(
    "wireguard_peer.html hides config/QR in read-only view",
    "{% if can_manage %}" in peer_html
    and "Peer-Details (Read-only)" in peer_html
    and "{% else %}" in peer_html
    and 'href="/wireguard?edit_peer={{ peer.id|urlencode }}#edit-peer"' in peer_html,
)
check(
    "add-rule panels migrated to drawers while key field markup is preserved",
    len(re.findall(r'<details class="add-rule"', wireguard_html)) == 0
    and "ui.drawer('iface-add'" in wireguard_html
    and "ui.drawer('peer-add'" in wireguard_html
    and "ui.drawer('edit-iface'" in wireguard_html
    and wireguard_html.count('name="public_key"') == 2
    and wireguard_html.count('name="private_key"') == 2
    and "value=\"{{ edit_interface.public_key or '' }}\"" in wireguard_html
    and "value=\"{{ edit_interface.private_key or '' }}\"" in wireguard_html,
)
for name, text_html in (("wireguard.html", wireguard_html), ("wireguard_peer.html", peer_html)):
    check(
        f"{name} tags remain balanced",
        text_html.count("<form") == text_html.count("</form>")
        and text_html.count("<section") == text_html.count("</section>")
        and text_html.count("<div") == text_html.count("</div>")
        and text_html.count("<details") == text_html.count("</details>"),
    )
check(
    "apply_wireguard still writes configured interface keys and syncs runtime",
    "_wg_interface_keypair(name, item)" in root_text
    and '["wg", "syncconf", name, str(fast_path)]' in root_text,
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 28 unit tests passed.")
