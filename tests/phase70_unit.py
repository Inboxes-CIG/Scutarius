"""Phase 70 unit tests: imported password hashes for OpenConnect users."""

from __future__ import annotations

import base64
import hashlib
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import configbackup as cfgmod  # noqa: E402
import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import openconnect_hashes as oh  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


# ------------------------------------------------------------ hash algorithms
check(
    "MD4 fallback matches standard vectors and NT hash",
    oh._md4_pure(b"").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"
    and oh._md4_pure(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"
    and oh.nt_hash_b64("password") == "iEb36u6PsRetBr3YMLdYbA==",
)
check(
    "encrypted hash matches reference vectors",
    oh.encrypted_hash("password", "") == "NuLKvvWGg.x9HEKO"
    and oh.encrypted_hash("password", "user") == "A5XOy94YKDPXCo7U"
    and oh.encrypted_hash("password", "user") != oh.encrypted_hash("password", "other"),
)

salt = bytes(range(16))
iterations = 5000
dk = hashlib.pbkdf2_hmac("sha512", b"TestPass!2026", salt, iterations, dklen=16)
pbkdf2_text = (
    f"$sha512${iterations}$"
    f"{base64.b64encode(salt).decode('ascii')}$"
    f"{base64.b64encode(dk).decode('ascii')}"
)
pbkdf2_rec = oh.normalize_hash_record("pbkdf2", pbkdf2_text)
check(
    "pbkdf2 hash normalizes and verifies",
    pbkdf2_rec == {"type": "pbkdf2", "hash": pbkdf2_text}
    and oh.verify_password("TestPass!2026", pbkdf2_rec)
    and not oh.verify_password("WrongPass!2026", pbkdf2_rec),
)
nt_rec = oh.normalize_hash_record("nt-encrypted", "8846f7eaee8fb117ad06bdd830b7586c")
check(
    "nt-encrypted accepts hex and normalizes to base64",
    nt_rec == {"type": "nt-encrypted", "hash": "iEb36u6PsRetBr3YMLdYbA=="}
    and oh.verify_password("password", nt_rec)
    and not oh.verify_password("wrong", nt_rec),
)
enc_rec = oh.normalize_hash_record("encrypted", "A5XOy94YKDPXCo7U", "", username="user")
check(
    "encrypted hash stores binding username and verifies",
    enc_rec == {
        "type": "encrypted",
        "hash": "A5XOy94YKDPXCo7U",
        "binding_username": "user",
    }
    and oh.verify_password("password", enc_rec)
    and not oh.verify_password("password", {**enc_rec, "binding_username": "other"})
    and not oh.verify_password("x" * 33, {**enc_rec, "binding_username": "user"}),
)
for kind, value in (
    ("unknown", "abc"),
    ("pbkdf2", "not-a-hash"),
    ("pbkdf2", "$sha512$0$AAECAwQFBgcICQoLDA0ODw==$CeEMVszilOxN3j4mZfij8g=="),
    ("pbkdf2", "$sha512$5000$AAECAwQFBgcICQoLDA0ODw==$AAAA"),
    ("nt-encrypted", "not-base64!"),
    ("encrypted", "short"),
    ("encrypted", "!" * 16),
):
    try:
        oh.normalize_hash_record(kind, value, "user", username="user")
    except oh.HashError:
        pass
    else:
        check(f"invalid hash rejected ({kind} {value!r})", False)

def renaming_ok(state: dict, new_name: str) -> bool:
    return (
        new_name in state["users"]
        and state["users"][new_name].get("binding_username") == "user"
    )


with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / oh.HASH_FILE_NAME
    state = oh.default_hash_state()
    state = oh.set_user_hash(state, "alice", pbkdf2_rec)
    state = oh.set_user_hash(state, "bob", enc_rec)
    oh.save_hash_state(path, state)
    loaded = oh.load_hash_state(path)
    renamed = oh.rename_user_hash(loaded, "bob", "robert")
    removed = oh.remove_user_hash(renamed, "alice")
    check(
        "hash state file round-trips, renames and removes entries",
        loaded["users"]["alice"]["type"] == "pbkdf2"
        and loaded["users"]["bob"]["binding_username"] == "user"
        and renaming_ok(renamed, "robert")
        and "bob" not in renamed["users"]
        and "alice" not in removed["users"],
    )

# ------------------------------------------------------------ root helper
root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
main_py = (APP / "main.py").read_text(encoding="utf-8")
helper_py = (REPO / "provision" / "helper" / "scutarius-vpn-auth").read_text(encoding="utf-8")
oc_html = (APP / "templates" / "openconnect.html").read_text(encoding="utf-8")
app_js = (APP / "static" / "app.js").read_text(encoding="utf-8")

check(
    "Root helper stores, saves, removes and renames imported hashes",
    "import openconnect_hashes as ochash" in root_py
    and 'OPENCONNECT_HASH_FILE = STATE / ochash.HASH_FILE_NAME' in root_py
    and "def _load_ocserv_hash_state(" in root_py
    and "def _save_ocserv_hash_state(" in root_py
    and "def _remove_ocserv_hash(" in root_py
    and "def ocserv_user_set_hash(" in root_py
    and 'action == "ocserv-user-set-hash"' in root_py
    and "ochash.normalize_hash_record(" in root_py
    and "_remove_ocserv_hash(name)" in root_py
    and "ochash.rename_user_hash(hash_state, old, new)" in root_py
    and '0o600' in root_py.split("def _save_ocserv_hash_state", 1)[1][:400],
)
check(
    "Root helper never returns hash values in public user status",
    '"hash_type": hash_entry.get("type", "")' in root_py
    and '"hash_binding_username"' in root_py
    and '"hash":' not in root_py.split("def _ocserv_users_public", 1)[1].split("def _system_usernames", 1)[0],
)
check(
    "Root helper keeps hash off argv and uses stdin",
    '"ocserv-user-set-hash"' in root_py
    and "hash_value = sys.stdin.read()" in root_py
    and "ocserv_user_set_hash(" in root_py,
)
check(
    "Main routes validate hash records and call ocserv-user-set-hash",
    'import openconnect_hashes as ochash' in main_py
    and "ochash.normalize_hash_record(" in main_py
    and '"ocserv-user-set-hash"' in main_py
    and 'input_text=record["hash"]' in main_py
    and 'credential=hash:{record[\'type\']}' in main_py
    and 'password=hash:{record[\'type\']}' in main_py
    and '"credential_mode"' in main_py
    and '"Bitte entweder Passwort oder Hash angeben"' in main_py,
)
check(
    "Main audit/messages never contain the hash value",
    "hash_value" in main_py
    and 'input_text=record["hash"]' in main_py
    and "_audit_action" in main_py
    and 'f"username={username} group={group_id} credential=hash:{record[\'type\']}"' in main_py
    and "record['hash']" not in main_py.split("_audit_action(", 1)[1][:400],
)

# ------------------------------------------------------------ PAM helper
check(
    "PAM helper verifies imported hashes before crypt placeholder",
    "HASH_STATE_FILE = Path(\"/etc/scutarius/openconnect-user-hashes.json\")" in helper_py
    and "def _load_hash_module()" in helper_py
    and "def load_user_hashes()" in helper_py
    and "def verify_user_hash(" in helper_py
    and "custom_hash = load_user_hashes().get(username)" in helper_py
    and "verify_user_hash(auth_password, custom_hash)" in helper_py
    and 'fail("bad_credentials")' in helper_py,
)

# ------------------------------------------------------------ UI + backup + i18n
check(
    "OpenConnect user forms offer password or hash with type and binding",
    'data-user-credential-form' in oc_html
    and oc_html.count('data-user-credential-form') == 2
    and 'name="credential_mode" value="password"' in oc_html
    and 'name="credential_mode" value="hash"' in oc_html
    and 'name="hash_type"' in oc_html
    and 'value="pbkdf2"' in oc_html
    and 'value="nt-encrypted"' in oc_html
    and 'value="encrypted"' in oc_html
    and 'name="hash_value"' in oc_html
    and 'name="binding_username"' in oc_html
    and 'data-hash-binding' in oc_html
    and "Hash ({{ u.hash_type }})" in oc_html
    and "Hash ({{ edit_user.hash_type }})" in oc_html,
)
check(
    "JavaScript toggles password/hash fields and binding field",
    'form[data-user-credential-form]' in app_js
    and "panel.hidden = !show" in app_js
    and 'hashType.value === "encrypted"' in app_js
    and "field.disabled = !show" in app_js,
)
check(
    "Sensitive hash state is included in backups and classified sensitive",
    "openconnect-user-hashes.json" in cfgmod.STATE_FILES
    and "openconnect-user-hashes.json" in cfgmod.SENSITIVE_STATE_FILES,
)

missing = sorted(
    {
        key
        for template in (APP / "templates").glob("*.html")
        for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        if key not in i18n_catalog.TEXT_EN
    }
)
check("All template keys are translated", not missing, str(missing[:5]))
check(
    "Hash UI messages have English translations",
    i18n_catalog.TEXT_EN.get("Hash hinterlegen") == "Store hash"
    and i18n_catalog.TEXT_EN.get("Hash-Typ") == "Hash type"
    and i18n_catalog.RUNTIME_EN.get("Bitte entweder Passwort oder Hash angeben")
    == "Please provide either a password or a hash"
    and i18n.translate_runtime("Unbekannter Hash-Typ: foo", "en")
    == "Unknown hash type: foo"
    and i18n.translate_runtime("Benutzer max gespeichert (Gruppe default, Hash: pbkdf2)", "en")
    == "User max saved (group default, hash: pbkdf2)",
)
check(
    "Template HTML/Jinja blocks stay balanced",
    oc_html.count("<div") == oc_html.count("</div>")
    and oc_html.count("{% if") == oc_html.count("{% endif %}")
    and oc_html.count("{% for") == oc_html.count("{% endfor %}")
    and oc_html.count("{% call") == oc_html.count("{% endcall %}"),
)
check("product version is 0.8.60", config.PRODUCT_VERSION == "0.8.60", config.PRODUCT_VERSION)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 70 unit tests passed.")
