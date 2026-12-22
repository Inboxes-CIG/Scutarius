"""Phase 5 unit tests: OpenConnect RADIUS/TOTP state, rendering, helper core.

Covers openconnect.py normalization/rendering/TOTP, migration v5, and the
standalone PAM helper's TOTP/RADIUS packet functions (protocol round-trips,
authenticator verification, group resolution).
"""

from __future__ import annotations

import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import re
import struct
import sys
import tempfile
import urllib.parse
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import config as appconfig  # noqa: E402
import migrations  # noqa: E402
import openconnect as oc  # noqa: E402

failures: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


def expect_error(name: str, fn, exc_type) -> None:
    try:
        fn()
    except exc_type as exc:
        check(name, True, str(exc))
    else:
        check(name, False, f"kein {exc_type.__name__}")


def load_helper():
    path = repo / "provision" / "helper" / "scutarius-vpn-auth"
    loader = importlib.machinery.SourceFileLoader("scutarius_vpn_auth", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


helper = load_helper()

# ------------------------------------------------------------------ groups
base_group = oc.default_group(True, "10.30.0.0/24")
check(
    "default group has Phase-5 fields",
    base_group["totp_required"] is False and base_group["radius_groups"] == [],
)
group_custom = oc.normalize_group(
    {
        "id": "admins",
        "label": "Admins",
        "network": "10.30.10.0/28",
        "full_tunnel": False,
        "routes": "192.168.56.0/24",
        "dns": "192.168.88.1",
        "filter_default": "deny",
        "ldap_groups": "VPN-Admins",
        "radius_groups": "vpn-admins\nVPN-Admins\nClass Admins",
        "totp_required": "on",
    }
)
check(
    "group normalizes radius_groups/totp_required",
    group_custom["totp_required"] is True
    and group_custom["radius_groups"] == ["vpn-admins", "Class Admins"],
    str(group_custom["radius_groups"]),
)
expect_error(
    "group rejects control chars in radius_groups",
    lambda: oc.normalize_group(
        {"id": "x", "network": "10.30.20.0/28", "radius_groups": "bad\x01value"}
    ),
    oc.OpenConnectError,
)
expect_error(
    "group rejects >32 radius_groups",
    lambda: oc.normalize_group(
        {
            "id": "x",
            "network": "10.30.20.0/28",
            "radius_groups": "\n".join(f"vpn-{i}" for i in range(33)),
        }
    ),
    oc.OpenConnectError,
)

groups_state = oc.normalize_groups_state(
    {
        "groups": [
            base_group,
            {
                **group_custom,
                "id": "admins",
                "label": "Admins",
                "network": "10.30.10.0/28",
                "ldap_groups": ["VPN-Admins"],
                "radius_groups": ["vpn-admins"],
                "totp_required": True,
                "fixed": False,
            },
        ]
    }
)

# ------------------------------------------------------------------ RADIUS
radius_default = oc.default_radius_settings()
check(
    "RADIUS defaults",
    radius_default["enabled"] is False
    and radius_default["port"] == 1812
    and radius_default["timeout"] == 5
    and radius_default["retries"] == 2
    and radius_default["nas_id"] == oc.default_radius_settings()["nas_id"]
    and radius_default["nas_id"] == appconfig.effective_fqdn()
    and radius_default["user_groups"] == {},
)
expect_error(
    "RADIUS enabled without server rejected",
    lambda: oc.normalize_radius_settings({"enabled": True, "secret": "testing123"}, groups_state),
    oc.OpenConnectError,
)
expect_error(
    "RADIUS enabled without secret rejected",
    lambda: oc.normalize_radius_settings({"enabled": True, "server": "127.0.0.1"}, groups_state),
    oc.OpenConnectError,
)
for bad_port in (0, 65536, "abc"):
    expect_error(
        f"RADIUS invalid port {bad_port!r} rejected",
        lambda bad_port=bad_port: oc.normalize_radius_settings(
            {"enabled": False, "server": "127.0.0.1", "port": bad_port}, groups_state
        ),
        oc.OpenConnectError,
    )
for bad_value in ("0", "16"):
    expect_error(
        f"RADIUS timeout {bad_value} rejected",
        lambda bad_value=bad_value: oc.normalize_radius_settings(
            {"timeout": bad_value}, groups_state
        ),
        oc.OpenConnectError,
    )
for bad_value in ("0", "6"):
    expect_error(
        f"RADIUS retries {bad_value} rejected",
        lambda bad_value=bad_value: oc.normalize_radius_settings(
            {"retries": bad_value}, groups_state
        ),
        oc.OpenConnectError,
    )
expect_error(
    "RADIUS invalid NAS id rejected",
    lambda: oc.normalize_radius_settings({"nas_id": "bad id!"}, groups_state),
    oc.OpenConnectError,
)
expect_error(
    "RADIUS secret control char rejected",
    lambda: oc.normalize_radius_settings({"secret": "bad\nsecret"}, groups_state),
    oc.OpenConnectError,
)
expect_error(
    "RADIUS secret >128 rejected",
    lambda: oc.normalize_radius_settings({"secret": "x" * 129}, groups_state),
    oc.OpenConnectError,
)
expect_error(
    "RADIUS unknown default group rejected",
    lambda: oc.normalize_radius_settings({"default_group": "missing"}, groups_state),
    oc.OpenConnectError,
)
expect_error(
    "RADIUS user mapping unknown group rejected",
    lambda: oc.normalize_radius_settings(
        {"user_groups": {"alice": "missing"}}, groups_state
    ),
    oc.OpenConnectError,
)
expect_error(
    "RADIUS duplicate user mapping casefold rejected",
    lambda: oc.normalize_radius_settings(
        {"user_groups": {"alice": "admins", "Alice": "admins"}}, groups_state
    ),
    oc.OpenConnectError,
)
radius_state = oc.normalize_radius_settings(
    {
        "enabled": True,
        "server": "::1",
        "port": "18120",
        "secret": "testing123",
        "timeout": "2",
        "retries": "1",
        "nas_id": "fw01-test",
        "default_group": "admins",
        "user_groups": {"Alice": "admins"},
    },
    groups_state,
)
check(
    "RADIUS settings normalized (IPv6 server, mapping, default group)",
    radius_state["enabled"] is True
    and radius_state["server"] == "::1"
    and radius_state["port"] == 18120
    and radius_state["default_group"] == "admins"
    and radius_state["user_groups"] == {"Alice": "admins"},
)

# --------------------------------------------------------------------- TOTP
secret_auto = oc.generate_totp_secret()
check(
    "generated TOTP secret is canonical base32 (160 bit)",
    len(secret_auto) == 32 and bool(re.fullmatch(r"[A-Z2-7]{32}", secret_auto)),
)
rfc_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # ASCII "12345678901234567890"
check(
    "TOTP secret normalization accepts lowercase/spaces/padding",
    oc.normalize_totp_secret("gezd gnbv gy3t qojq gezd gnbv gy3t qojq====") == rfc_secret,
)
expect_error(
    "TOTP invalid base32 rejected",
    lambda: oc.normalize_totp_secret("NOT-BASE32-0189"),
    oc.OpenConnectError,
)
expect_error(
    "TOTP too short secret rejected",
    lambda: oc.normalize_totp_secret("MFRGGZDF"),
    oc.OpenConnectError,
)
# RFC 6238 SHA1 vectors (8 digits -> trailing 6 digits with 6-digit truncation)
for timestamp, expected8 in (
    (59, "94287082"),
    (1111111109, "07081804"),
    (1111111111, "14050471"),
    (1234567890, "89005924"),
    (2000000000, "69279037"),
    (20000000000, "65353130"),
):
    expected6 = expected8[-6:]
    got = oc.totp_at(rfc_secret, timestamp)
    check(
        f"TOTP RFC 6238 vector t={timestamp} -> {expected6}",
        got == expected6,
        f"got {got}",
    )
check("verify_totp accepts current code", oc.verify_totp(rfc_secret, "287082", timestamp=59))
check(
    "verify_totp accepts previous step",
    oc.verify_totp(rfc_secret, oc.totp_at(rfc_secret, 29), timestamp=59),
)
check(
    "verify_totp accepts next step",
    oc.verify_totp(rfc_secret, oc.totp_at(rfc_secret, 89), timestamp=59),
)
check(
    "verify_totp rejects outside window",
    not oc.verify_totp(rfc_secret, oc.totp_at(rfc_secret, 149), timestamp=59),
)
check("verify_totp rejects non-numeric code", not oc.verify_totp(rfc_secret, "abcdef", timestamp=59))
check("verify_totp rejects invalid secret", not oc.verify_totp("NOT-BASE32", "287082", timestamp=59))
expected_issuer = f"{appconfig.effective_fqdn()} VPN"
check(
    "TOTP issuer uses configured FQDN",
    oc.default_totp_issuer() == expected_issuer,
    oc.default_totp_issuer(),
)
uri = oc.build_otpauth_uri("vpnuser", rfc_secret)
parsed_uri = urllib.parse.urlsplit(uri)
qs = urllib.parse.parse_qs(parsed_uri.query)
check(
    "otpauth URI structure",
    parsed_uri.scheme == "otpauth"
    and parsed_uri.netloc == "totp"
    and parsed_uri.path == "/" + urllib.parse.quote(f"{expected_issuer}:vpnuser", safe=":")
    and qs.get("secret") == [rfc_secret]
    and qs.get("issuer") == [expected_issuer]
    and qs.get("algorithm") == ["SHA1"]
    and qs.get("digits") == ["6"]
    and qs.get("period") == ["30"],
    uri,
)
custom_uri = oc.build_otpauth_uri("vpnuser", rfc_secret, issuer="edge.example.lan VPN")
custom_qs = urllib.parse.parse_qs(urllib.parse.urlsplit(custom_uri).query)
check(
    "otpauth URI accepts explicit issuer",
    custom_qs.get("issuer") == ["edge.example.lan VPN"]
    and urllib.parse.urlsplit(custom_uri).path == "/edge.example.lan%20VPN:vpnuser",
    custom_uri,
)
totp_state_raw = {
    "entries": [
        {"username": "Alice", "secret": rfc_secret.lower(), "desc": "Phone", "created_at": 1700000000},
    ]
}
totp_state = oc.normalize_totp_state(totp_state_raw)
check(
    "TOTP state normalized",
    totp_state["entries"][0]["username"] == "Alice"
    and totp_state["entries"][0]["secret"] == rfc_secret
    and totp_state["entries"][0]["desc"] == "Phone",
)
expect_error(
    "TOTP duplicate username casefold rejected",
    lambda: oc.normalize_totp_state(
        {
            "entries": [
                {"username": "Alice", "secret": rfc_secret},
                {"username": "alice", "secret": secret_auto},
            ]
        }
    ),
    oc.OpenConnectError,
)
expect_error(
    "TOTP invalid username rejected",
    lambda: oc.normalize_totp_state(
        {"entries": [{"username": "bad user!", "secret": rfc_secret}]}
    ),
    oc.OpenConnectError,
)

# ------------------------------------------------------------- auth render
ldap_state = oc.normalize_ldap_settings(
    {
        "enabled": False,
        "user_groups": {"Bob": "admins"},
        "default_group": "default",
    },
    groups_state,
)
auth_text = oc.render_auth_config(groups_state, ldap_state, radius_state, totp_state)
auth = json.loads(auth_text)
check(
    "auth.json groups carry profile/auth fields",
    auth["groups"]["vpn-admins"]["totp_required"] is True
    and auth["groups"]["vpn-admins"]["radius_groups"] == ["vpn-admins"]
    and auth["groups"]["vpn-default"]["totp_required"] is False,
)
check(
    "auth.json radius maps user/default groups to unix names",
    auth["radius"]["enabled"] is True
    and auth["radius"]["secret"] == "testing123"
    and auth["radius"]["default_group"] == "vpn-admins"
    and auth["radius"]["user_groups"] == {"alice": "vpn-admins"},
)
check(
    "auth.json totp secrets indexed case-insensitively",
    auth["totp"]["secrets"] == {"alice": rfc_secret},
)
legacy_auth = json.loads(oc.render_auth_config(groups_state, ldap_state))
check(
    "render_auth_config keeps backwards-compatible defaults",
    legacy_auth["radius"]["enabled"] is False
    and legacy_auth["radius"]["default_group"] == ""
    and legacy_auth["totp"]["secrets"] == {},
)

# ------------------------------------------------ helper TOTP/RADIUS core
check(
    "helper verify_totp matches RFC vector",
    helper.verify_totp(rfc_secret, "287082", now=59)
    and not helper.verify_totp(rfc_secret, "000000", now=59),
)
# Use the current time (TOTP window ±30s) to test password splitting.
test_secret = oc.generate_totp_secret()
real_now = int(__import__("time").time())
real_code = oc.totp_at(test_secret, real_now)
base_pw, ok_split = helper.split_totp_password("MyPassw0rd!" + real_code, test_secret)
check("helper split_totp_password extracts valid code", ok_split and base_pw == "MyPassw0rd!")
bad_pw, ok_bad = helper.split_totp_password("MyPassw0rd!000000", test_secret)
check(
    "helper split_totp_password keeps password on invalid code",
    (not ok_bad) and bad_pw == "MyPassw0rd!000000",
)
short_pw, ok_short = helper.split_totp_password("short", test_secret)
check("helper split_totp_password handles short password", not ok_short and short_pw == "short")

radius_secret = b"testing123"
request_auth = bytes(range(16))
long_radius_pw = "A-very-long-Radius-Passw0rd-For-Multi-Block!"
encoded = helper.encode_radius_password(long_radius_pw, radius_secret, request_auth)
# Independent RFC 2865 decode using the test's own MD5 chain
plain = b""
prev = request_auth
for idx in range(0, len(encoded), 16):
    block = encoded[idx : idx + 16]
    digest = hashlib.md5(radius_secret + prev).digest()
    plain += bytes(a ^ b for a, b in zip(block, digest))
    prev = block
check(
    "helper RADIUS User-Password encodes RFC 2865 (multi-block)",
    plain.rstrip(b"\x00") == long_radius_pw.encode() and len(encoded) == 48,
)
expect_error(
    "helper RADIUS User-Password rejects empty password",
    lambda: helper.encode_radius_password("", radius_secret, request_auth),
    ValueError,
)

req_packet, req_auth = helper.build_radius_request(
    0x5A, "alice", "P5-Radius!Pass", radius_secret, "fw01"
)
code, rid, length = struct.unpack(">BBH", req_packet[:4])
check(
    "helper RADIUS Access-Request header",
    code == 1
    and rid == 0x5A
    and length == len(req_packet)
    and req_auth == req_packet[4:20],
)
attrs = {}
pos = 20
while pos < len(req_packet):
    typ = req_packet[pos]
    alen = req_packet[pos + 1]
    attrs.setdefault(typ, []).append(req_packet[pos + 2 : pos + alen])
    pos += alen
check(
    "helper RADIUS Access-Request attributes",
    attrs.get(1) == [b"alice"]
    and attrs.get(6) == [struct.pack(">I", 1)]
    and attrs.get(32) == [b"fw01"]
    and 2 in attrs,
)
# decode the User-Password attribute from the request
enc_attr = attrs[2][0]
plain2 = b""
prev = req_auth
for idx in range(0, len(enc_attr), 16):
    block = enc_attr[idx : idx + 16]
    digest = hashlib.md5(radius_secret + prev).digest()
    plain2 += bytes(a ^ b for a, b in zip(block, digest))
    prev = block
check(
    "helper RADIUS request User-Password decodes with shared secret",
    plain2.rstrip(b"\x00") == b"P5-Radius!Pass",
)


def make_response(code: int, ident: int, req_auth: bytes, attrs_raw: bytes, secret: bytes) -> bytes:
    length = 20 + len(attrs_raw)
    header = struct.pack(">BBH", code, ident, length)
    auth = hashlib.md5(header + req_auth + attrs_raw + secret).digest()
    return header + auth + attrs_raw


def attr(typ: int, value: bytes) -> bytes:
    return bytes((typ, len(value) + 2)) + value


resp_attrs = attr(11, b"vpn-admins") + attr(25, b"ClassA") + attr(18, b"Welcome")
accept_packet = make_response(2, 0x5A, req_auth, resp_attrs, radius_secret)
parsed_code, parsed_attrs = helper.parse_radius_response(
    accept_packet, radius_secret, req_auth, 0x5A
)
check(
    "helper parses valid Access-Accept + Filter-Id/Class",
    parsed_code == 2
    and parsed_attrs["filter_id"] == ["vpn-admins"]
    and parsed_attrs["class"] == ["ClassA"]
    and parsed_attrs["reply_message"] == ["Welcome"],
)
reject_packet = make_response(3, 0x5A, req_auth, b"", radius_secret)
check(
    "helper parses Access-Reject",
    helper.parse_radius_response(reject_packet, radius_secret, req_auth, 0x5A)[0] == 3,
)
tampered = bytearray(accept_packet)
tampered[-1] ^= 0xFF
expect_error(
    "helper rejects tampered RADIUS response authenticator",
    lambda: helper.parse_radius_response(bytes(tampered), radius_secret, req_auth, 0x5A),
    ValueError,
)
expect_error(
    "helper rejects wrong shared secret response",
    lambda: helper.parse_radius_response(accept_packet, b"wrongsecret", req_auth, 0x5A),
    ValueError,
)
expect_error(
    "helper rejects mismatched identifier",
    lambda: helper.parse_radius_response(accept_packet, radius_secret, req_auth, 0x5B),
    ValueError,
)

auth_cfg = json.loads(auth_text)
check(
    "helper radius_group_for: explicit mapping wins",
    helper.radius_group_for(
        auth_cfg,
        "alice",
        {"filter_id": ["vpn-default"], "class": []},
    )
    == "vpn-admins",
)
check(
    "helper radius_group_for: Filter-Id mapping",
    helper.radius_group_for(
        auth_cfg,
        "charlie",
        {"filter_id": ["VPN-ADMINS"], "class": []},
    )
    == "vpn-admins",
)
check(
    "helper radius_group_for: Class mapping",
    helper.radius_group_for(
        auth_cfg,
        "charlie",
        {"filter_id": [], "class": ["vpn-admins"]},
    )
    == "vpn-admins",
)
check(
    "helper radius_group_for: default group fallback",
    helper.radius_group_for(
        auth_cfg,
        "charlie",
        {"filter_id": ["unknown"], "class": []},
    )
    == "vpn-admins",
)
no_default_cfg = json.loads(auth_text)
no_default_cfg["radius"]["default_group"] = ""
check(
    "helper radius_group_for: no mapping and no default -> None",
    helper.radius_group_for(
        no_default_cfg,
        "charlie",
        {"filter_id": ["unknown"], "class": []},
    )
    is None,
)

# --------------------------------------------------------------- migration
with tempfile.TemporaryDirectory(prefix="scutarius-p5-mig-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 4}), encoding="utf-8")
    old_groups = {
        "groups": [
            {
                "id": "default",
                "label": "Standard",
                "description": "Standard-VPN-Gruppe",
                "network": "10.30.0.0/28",
                "full_tunnel": True,
                "routes": [],
                "no_routes": [],
                "dns": [],
                "filter_default": "allow",
                "filter_rules": [],
                "ldap_groups": [],
                "fixed": True,
            }
        ]
    }
    (state_dir / "openconnect-groups.json").write_text(
        json.dumps(old_groups), encoding="utf-8"
    )
    (state_dir / "openconnect-ldap.json").write_text(
        json.dumps({"enabled": False, "bind_password": "keepme"}), encoding="utf-8"
    )
    version = migrations.ensure_current(state_dir)
    mig_schema = json.loads((state_dir / "schema.json").read_text(encoding="utf-8"))
    mig_groups = json.loads(
        (state_dir / "openconnect-groups.json").read_text(encoding="utf-8")
    )
    mig_radius = json.loads(
        (state_dir / "openconnect-radius.json").read_text(encoding="utf-8")
    )
    mig_totp = json.loads(
        (state_dir / "openconnect-totp.json").read_text(encoding="utf-8")
    )
    mig_ldap = json.loads(
        (state_dir / "openconnect-ldap.json").read_text(encoding="utf-8")
    )
    check(
        "migration v5+ bumps schema",
        version == migrations.CURRENT_SCHEMA
        and mig_schema["version"] == migrations.CURRENT_SCHEMA
        and version >= 5,
    )
    check(
        "migration v5 adds group auth fields non-destructively",
        mig_groups["groups"][0]["totp_required"] is False
        and mig_groups["groups"][0]["radius_groups"] == []
        and mig_groups["groups"][0]["network"] == "10.30.0.0/28",
    )
    check(
        "migration v5 creates RADIUS/TOTP defaults and preserves LDAP password",
        mig_radius["enabled"] is False
        and mig_radius["port"] == 1812
        and mig_totp == {"entries": []}
        and mig_ldap["bind_password"] == "keepme",
    )
    backups = list((state_dir / "migration-backups").glob("schema-before-*"))
    check("migration v5+ creates backup", bool(backups))

print()
if failures:
    print("FAILURES:", ", ".join(failures))
    raise SystemExit(1)
print("All Phase 5 unit tests passed.")
