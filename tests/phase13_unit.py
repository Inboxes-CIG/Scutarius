"""Phase 13 unit tests: PKI state/renderers, S2S state/renderers, migration."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import migrations  # noqa: E402
import pki as pkimod  # noqa: E402
import s2s as s2smod  # noqa: E402

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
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


# -------------------------------------------------------------------- PKI
check("pki default state", pkimod.default_state() == {"version": 1, "ca": None, "certificates": []})
check("cn hostname ok", pkimod.normalize_cn("fw01.example") == "fw01.example")
check("cn ip ok", pkimod.normalize_cn("192.168.56.10") == "192.168.56.10")
expect_error("cn injection rejected", lambda: pkimod.normalize_cn("fw01; rm -rf /"), pkimod.PkiError)
check("san plain DNS", pkimod.normalize_san_entry("fw01") == "DNS:fw01")
check("san IP", pkimod.normalize_san_entry("192.168.56.10") == "IP:192.168.56.10")
check("san prefixed", pkimod.normalize_san_entry("dns:Example.COM") == "DNS:Example.COM" or pkimod.normalize_san_entry("dns:Example.COM").lower() == "dns:example.com")
check("san ipv6", pkimod.normalize_san_entry("fd00:88::1") == "IP:fd00:88::1")
check("sans split+dedup", pkimod.normalize_sans("fw01, 192.168.56.10 fw01") == ["DNS:fw01", "IP:192.168.56.10"])
expect_error("san bad host rejected", lambda: pkimod.normalize_san_entry("bad host!"), pkimod.PkiError)
expect_error("sans >20 rejected", lambda: pkimod.normalize_sans([f"h{i}.example" for i in range(21)]), pkimod.PkiError)
check("default sans from cn dns", pkimod.default_sans_for_cn("fw01") == ["DNS:fw01"])
check("default sans from cn ip", pkimod.default_sans_for_cn("192.168.56.10") == ["IP:192.168.56.10"])

record = pkimod.normalize_cert_record(
    {
        "id": "0123abcd4567",
        "name": "  GUI   TLS ",
        "cn": "fw01",
        "sans": ["fw01", "192.168.56.10"],
        "type": "SERVER",
        "days": "825",
        "created_at": 100,
        "serial": "1000",
        "status": "active",
        "has_key": "on",
        "source": "direct",
    }
)
check(
    "cert record normalized",
    record["name"] == "GUI TLS"
    and record["type"] == "server"
    and record["sans"] == ["DNS:fw01", "IP:192.168.56.10"]
    and record["has_key"] is True
    and record["days"] == 825,
    str(record),
)
expect_error("cert bad id rejected", lambda: pkimod.normalize_cert_record({**record, "id": "XYZ"}), pkimod.PkiError)
expect_error("cert bad type rejected", lambda: pkimod.normalize_cert_record({**record, "type": "root"}), pkimod.PkiError)
expect_error("cert bad status rejected", lambda: pkimod.normalize_cert_record({**record, "status": "expired"}), pkimod.PkiError)
expect_error("cert name required rejected", lambda: pkimod.normalize_cert_record({**record, "name": " "}), pkimod.PkiError)
expect_error("cert days 0 rejected", lambda: pkimod.normalize_cert_record({**record, "days": 0}), pkimod.PkiError)

state = pkimod.normalize_state(
    {
        "version": 1,
        "ca": {"common_name": "fw01 CA", "days": 3650, "key_bits": 4096, "created_at": 50},
        "certificates": [record],
    }
)
check("pki state normalized", state["ca"]["key_bits"] == 4096 and len(state["certificates"]) == 1)
expect_error(
    "pki duplicate cert name rejected",
    lambda: pkimod.normalize_state({"certificates": [record, {**record, "id": "89abcdef0123", "name": "gui tls"}]}),
    pkimod.PkiError,
)
expect_error(
    "pki duplicate cert id rejected",
    lambda: pkimod.normalize_state({"certificates": [record, {**record, "name": "Other"}]}),
    pkimod.PkiError,
)
expect_error("pki ca bad bits rejected", lambda: pkimod.normalize_state({"ca": {"common_name": "CA", "key_bits": 1024}}), pkimod.PkiError)
check("pki summary", pkimod.summary(state)["certificates"] == 1 and pkimod.summary(state)["ca_exists"] is True)

ca_conf = pkimod.render_ca_config("/etc/scutarius/pki")
check(
    "ca config render",
    "dir = /etc/scutarius/pki/ca" in ca_conf
    and "database = $dir/index.txt" in ca_conf
    and "unique_subject = no" in ca_conf
    and "[ policy_any ]" in ca_conf,
)
ext_server = pkimod.render_extensions("server", ["DNS:fw01", "IP:192.168.56.10"])
check(
    "extensions server SANs",
    "extendedKeyUsage = serverAuth" in ext_server
    and "DNS.1 = fw01" in ext_server
    and "IP.1 = 192.168.56.10" in ext_server
    and "basicConstraints = CA:FALSE" in ext_server,
    ext_server,
)
check("extensions custom no EKU", "extendedKeyUsage" not in pkimod.render_extensions("custom", []))
check(
    "validate_pem csr ok",
    pkimod.validate_pem("-----BEGIN CERTIFICATE REQUEST-----\nabc\n-----END CERTIFICATE REQUEST-----", "csr", "CSR").endswith("\n"),
)
expect_error("validate_pem wrong kind rejected", lambda: pkimod.validate_pem("-----BEGIN CERTIFICATE-----\nx", "csr", "CSR"), pkimod.PkiError)
expect_error("validate_pem oversized rejected", lambda: pkimod.validate_pem("-----BEGIN CERTIFICATE REQUEST-----" + "x" * 70000, "csr", "CSR"), pkimod.PkiError)

# -------------------------------------------------------------------- S2S
raw_conn = {
    "id": "conn00000001",
    "name": "Site-A",
    "enabled": "on",
    "remote_host": "198.51.100.10",
    "local_id": "fw01",
    "remote_id": "fw02",
    "version": "2",
    "auth": "psk",
    "psk": "conn-secret",
    "proposals": "aes256gcm16-prfsha384-ecp384",
    "esp_proposals": "aes256gcm16-ecp384",
    "local_ts": "192.168.56.0/24",
    "remote_ts": ["192.168.77.0/24"],
    "dpd_delay": "30s",
    "dpd_action": "restart",
    "start_action": "trap",
    "mobike": "on",
}
conn = s2smod.normalize_connection(raw_conn, set())
check(
    "s2s connection normalized",
    conn["name"] == "site-a"
    and conn["remote_host"] == "198.51.100.10"
    and conn["version"] == 2
    and conn["local_ts"] == ["192.168.56.0/24"]
    and conn["remote_ts"] == ["192.168.77.0/24"]
    and conn["mobike"] is True,
    str(conn),
)
expect_error("s2s bad name rejected", lambda: s2smod.normalize_connection({**raw_conn, "name": "Bad Name!"}, set()), s2smod.S2sError)
expect_error("s2s bad remote rejected", lambda: s2smod.normalize_connection({**raw_conn, "remote_host": "host;id"}, set()), s2smod.S2sError)
expect_error("s2s bad version rejected", lambda: s2smod.normalize_connection({**raw_conn, "version": 3}, set()), s2smod.S2sError)
expect_error("s2s bad auth rejected", lambda: s2smod.normalize_connection({**raw_conn, "auth": "password"}, set()), s2smod.S2sError)
expect_error("s2s pubkey without cert rejected", lambda: s2smod.normalize_connection({**raw_conn, "auth": "pubkey"}, set()), s2smod.S2sError)
expect_error("s2s unknown cert rejected", lambda: s2smod.normalize_connection({**raw_conn, "auth": "pubkey", "local_cert_id": "0123abcd4567"}, set()), s2smod.S2sError)
pub_conn = s2smod.normalize_connection({**raw_conn, "auth": "pubkey", "local_cert_id": "0123abcd4567", "remote_cert_id": "89abcdef0123"}, {"0123abcd4567", "89abcdef0123"})
check("s2s pubkey with certs ok", pub_conn["auth"] == "pubkey" and pub_conn["local_cert_id"] == "0123abcd4567")
expect_error("s2s bad ts rejected", lambda: s2smod.normalize_connection({**raw_conn, "local_ts": ["not-a-net"]}, set()), s2smod.S2sError)
expect_error("s2s bad proposals rejected", lambda: s2smod.normalize_connection({**raw_conn, "proposals": "aes; rm"}, set()), s2smod.S2sError)
expect_error("s2s bad dpd rejected", lambda: s2smod.normalize_connection({**raw_conn, "dpd_delay": "soon"}, set()), s2smod.S2sError)
expect_error("s2s psk quote rejected", lambda: s2smod.normalize_connection({**raw_conn, "psk": 'bad"psk'}, set()), s2smod.S2sError)

s2s_state = s2smod.normalize_state({"psk": "global-psk-123", "connections": [raw_conn, {**raw_conn, "id": "conn00000002", "name": "site-b", "enabled": False, "psk": ""}]})
check(
    "s2s state v2 preserves psk + connections",
    s2s_state["version"] == 2 and s2s_state["psk"] == "global-psk-123" and len(s2s_state["connections"]) == 2,
)
check("s2s legacy {psk} upgrades", s2smod.normalize_state({"psk": "abc"})["connections"] == [])
expect_error("s2s duplicate name rejected", lambda: s2smod.normalize_state({"connections": [raw_conn, {**raw_conn, "id": "conn00000009"}]}), s2smod.S2sError)

conf = s2smod.render_connections(s2s_state)
check(
    "render connections psk",
    "connections {" in conf
    and "site-a {" in conf
    and "remote_addrs = 198.51.100.10" in conf
    and "auth = psk" in conf
    and "id = fw01" in conf and "id = fw02" in conf
    and "local_ts = 192.168.56.0/24" in conf
    and "remote_ts = 192.168.77.0/24" in conf
    and "site-b" not in conf
    and "mobike = yes" in conf,
    conf,
)
secrets_text = s2smod.render_secrets(s2s_state)
check(
    "render secrets uses per-conn psk",
    'secret = "conn-secret"' in secrets_text and "ike-site-a" in secrets_text,
    secrets_text,
)
fallback_state = s2smod.normalize_state({"psk": "global-psk-123", "connections": [{**raw_conn, "psk": ""}]})
check("render secrets falls back to global psk", 'secret = "global-psk-123"' in s2smod.render_secrets(fallback_state))
pub_state = {"version": 2, "psk": "", "connections": [pub_conn]}
pub_conf = s2smod.render_connections(pub_state)
check(
    "render connections pubkey certs",
    "auth = pubkey" in pub_conf
    and "certs = scutarius-0123abcd4567.crt" in pub_conf
    and "certs = scutarius-89abcdef0123.crt" in pub_conf,
    pub_conf,
)
empty_state = s2smod.normalize_state({"psk": "x"})
check(
    "render empty connections/secrets",
    "(keine aktiven Site-to-Site-Verbindungen)" in s2smod.render_connections(empty_state)
    and "(keine PSK-Secrets" in s2smod.render_secrets(empty_state),
)
check("s2s summary", s2smod.summary(s2s_state) == {"connections": 2, "enabled": 1, "psk_set": True})
check("s2s render deterministic", s2smod.render_connections(s2s_state) == conf)

# --------------------------------------------------------------- migration
with tempfile.TemporaryDirectory(prefix="scutarius-p13-mig-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 13}), encoding="utf-8")
    (state_dir / "ipsec.json").write_text(json.dumps({"psk": "keep-me-psk"}), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    mig_schema = json.loads((state_dir / "schema.json").read_text(encoding="utf-8"))
    mig_pki = json.loads((state_dir / "pki.json").read_text(encoding="utf-8"))
    mig_ipsec = json.loads((state_dir / "ipsec.json").read_text(encoding="utf-8"))
    check(
        "migration v14 bumps schema, creates pki defaults, upgrades ipsec preserving psk",
        version == migrations.CURRENT_SCHEMA >= 14
        and mig_schema["version"] == migrations.CURRENT_SCHEMA
        and mig_pki == pkimod.default_state()
        and mig_ipsec == {"version": 2, "psk": "keep-me-psk", "connections": []},
        f"{mig_pki} {mig_ipsec}",
    )

with tempfile.TemporaryDirectory(prefix="scutarius-p13-mig-existing-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 13}), encoding="utf-8")
    existing_pki = {"version": 1, "ca": {"common_name": "Test CA", "days": 3650, "key_bits": 2048, "created_at": 7}, "certificates": []}
    existing_s2s = {"version": 2, "psk": "p13-existing", "connections": []}
    (state_dir / "pki.json").write_text(json.dumps(existing_pki), encoding="utf-8")
    (state_dir / "ipsec.json").write_text(json.dumps(existing_s2s), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    check(
        "migration v14 preserves existing pki/ipsec states",
        version == migrations.CURRENT_SCHEMA
        and json.loads((state_dir / "pki.json").read_text(encoding="utf-8")) == existing_pki
        and json.loads((state_dir / "ipsec.json").read_text(encoding="utf-8")) == existing_s2s,
    )

print()
if failures:
    print("FAILURES:", ", ".join(failures))
    raise SystemExit(1)
print("All Phase 13 unit tests passed.")
