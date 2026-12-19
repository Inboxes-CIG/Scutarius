"""Phase 10 unit tests: backup specs, archive validation, migration."""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tarfile
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import configbackup as cfg  # noqa: E402
import migrations  # noqa: E402

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


def expect_error(name: str, fn) -> None:
    try:
        fn()
    except cfg.BackupError as exc:
        check(name, True, str(exc))
    else:
        check(name, False, "kein BackupError")


def make_tar(files: dict[str, bytes], manifest_over: dict | None = None, extra_entries: list[dict] | None = None) -> bytes:
    entries = cfg.build_manifest_entries(files)
    if extra_entries is not None:
        entries = extra_entries
    manifest = {
        "format_version": 1,
        "created_at": 1797000000,
        "hostname": "fw01",
        "schema_version": 10,
        "include_system": True,
        "include_secrets": True,
        "files": entries,
    }
    if manifest_over:
        manifest.update(manifest_over)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        body = (json.dumps(manifest) + "\n").encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
        for path, data in files.items():
            info = tarfile.TarInfo(path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


sample_files = {
    "state/config.json": b'{"site_name":"fw01"}\n',
    "state/users.json": b'{"admin":{"hash":"secret"}}\n',
    "state/secret.key": b"deadbeef\n",
    "state/dns-filter.json": b'{"version":1,"enabled":false}\n',
    "nftables.conf": b"# nft\n",
    "netplan/60-scutarius.yaml": b"network:\n  version: 2\n",
    "tls/cert.pem": b"-----BEGIN CERTIFICATE-----\nX\n",
    "tls/key.pem": b"-----BEGIN PRIVATE KEY-----\nX\n",
    "certificates/0123abcd/cert.pem": b"CERT\n",
    "certificates/0123abcd/key.pem": b"KEY\n",
    "certificates/0123abcd/meta.json": b'{"name":"t"}\n',
    "scripts/scutarius-script-abc123": b"#!/bin/bash\necho hi\n",
    "state/schema.json": b'{"version":10}\n',
}

# ------------------------------------------------------------------ paths
for name in ("config.json", "users.json", "monitoring.json", "secret.key", "schema.json"):
    check(f"state path allowed: {name}", cfg.is_allowed_archive_path(f"state/{name}"))
check("state unknown file rejected", not cfg.is_allowed_archive_path("state/evil.bin"))
check("state path traversal rejected", not cfg.is_allowed_archive_path("state/../etc/passwd"))
check("absolute path rejected", not cfg.is_allowed_archive_path("/etc/passwd"))
check("manifest allowed", cfg.is_allowed_archive_path("manifest.json"))
check("system nftables allowed", cfg.is_allowed_archive_path("nftables.conf"))
check("system cron allowed", cfg.is_allowed_archive_path("cron/scutarius-scripts"))
check("system unknown rejected", not cfg.is_allowed_archive_path("system/evil.sh"))
check("tls allowed", cfg.is_allowed_archive_path("tls/key.pem"))
check("cert store allowed", cfg.is_allowed_archive_path("certificates/0123abcd/key.pem"))
check("cert store bad id rejected", not cfg.is_allowed_archive_path("certificates/XYZ!/key.pem"))
check("cert store bad file rejected", not cfg.is_allowed_archive_path("certificates/0123abcd/evil"))
check("generated script allowed", cfg.is_allowed_archive_path("scripts/scutarius-script-abc123"))
check("generated script traversal rejected", not cfg.is_allowed_archive_path("scripts/../etc/passwd"))
check("empty path rejected", not cfg.is_allowed_archive_path(""))
check("backslash path rejected", not cfg.is_allowed_archive_path("state\\config.json"))

# -------------------------------------------------------------- classify
check("classify users sensitive", cfg.classify_sensitive("state/users.json") is True)
check("classify secret.key sensitive", cfg.classify_sensitive("state/secret.key") is True)
check("classify rad/totp/ipsec/monitoring sensitive", all(cfg.classify_sensitive(f"state/{n}") for n in ("openconnect-radius.json", "openconnect-totp.json", "ipsec.json", "monitoring.json")))
check("classify config not sensitive", cfg.classify_sensitive("state/config.json") is False)
check("classify wg server.key sensitive", cfg.classify_sensitive("wireguard/server.key") is True)
check("classify snmp conf sensitive", cfg.classify_sensitive("snmp/snmpd.conf") is True)
check("classify nft not sensitive", cfg.classify_sensitive("nftables.conf") is False)
check("classify cert key sensitive", cfg.classify_sensitive("certificates/0123abcd/key.pem") is True)
check("classify tls key sensitive", cfg.classify_sensitive("tls/key.pem") is True)
check("category detection", cfg.category("state/config.json") == "state" and cfg.category("nftables.conf") == "system" and cfg.category("certificates/0123abcd/cert.pem") == "certificates" and cfg.category("systemd/scutarius.service") == "system")

# --------------------------------------------------------------- restore
check("restore state normal", cfg.is_restore_path("state/config.json") is True)
check("restore schema deferred", cfg.is_restore_path("state/schema.json") is False)
check("restore netplan deferred", cfg.is_restore_path("netplan/60-scutarius.yaml") is False)
check("restore generated scripts deferred", cfg.is_restore_path("scripts/scutarius-script-abc123") is False)
check("restore manifest not a payload", cfg.is_restore_path("manifest.json") is False)
check("restore cert allowed", cfg.is_restore_path("certificates/0123abcd/cert.pem") is True)

# ------------------------------------------------------------------- ids
check("backup id valid", cfg.is_backup_id("scutarius-config-20261219-101530-ab12cd34.tar.gz") is True)
for bad in ("../etc/passwd", "scutarius-config-x.tar.gz", "config.tar.gz", "scutarius-config-20261219-101530-AB12CD34.tar.gz", "scutarius-config-20261219-101530-ab12cd34.tgz"):
    check(f"backup id rejected: {bad!r}", cfg.is_backup_id(bad) is False)

# ------------------------------------------------------------------ tar
valid = make_tar(sample_files)
result = cfg.validate_tar_bytes(valid, migrations.CURRENT_SCHEMA)
summ = result["summary"]
check(
    "validate accepts well-formed backup",
    summ["files"] == len(sample_files)
    and summ["schema_version"] == 10
    and summ["hostname"] == "fw01"
    and summ["created_at"] == 1797000000,
    str(summ),
)
check(
    "summary categories/sensitive/restore counts",
    summ["categories"].get("state") == 5
    and summ["categories"].get("certificates") == 3
    and summ["sensitive_files"] >= 4
    and summ["skipped_files"] == 3
    and summ["restore_files"] == len(sample_files) - 3
    and summ["total_size"] == sum(len(v) for v in sample_files.values()),
    str(summ),
)
check("validate returns payload bytes", result["files"]["state/config.json"] == sample_files["state/config.json"])

# tampered payload
tampered_files = dict(sample_files)
tampered_files["state/config.json"] = b'{"site_name":"evil"}\n'
wrong_entries = cfg.build_manifest_entries(sample_files)
tampered = make_tar(tampered_files, extra_entries=wrong_entries)
expect_error("sha256 mismatch rejected", lambda: cfg.validate_tar_bytes(tampered, migrations.CURRENT_SCHEMA))

# manifest lies about size
lied_entries = cfg.build_manifest_entries(sample_files)
lied_entries[0] = {**lied_entries[0], "size": lied_entries[0]["size"] + 1}
expect_error("size mismatch rejected", lambda: cfg.validate_tar_bytes(make_tar(sample_files, extra_entries=lied_entries), migrations.CURRENT_SCHEMA))

# missing file listed in manifest
missing_entries = cfg.build_manifest_entries(sample_files)
expect_error(
    "manifest file missing from tar rejected",
    lambda: cfg.validate_tar_bytes(make_tar({k: v for k, v in sample_files.items() if k != "state/users.json"}, extra_entries=missing_entries), migrations.CURRENT_SCHEMA),
)

# extra file not in manifest
extra_files = dict(sample_files)
extra_files["state/config.json"] = sample_files["state/config.json"]
expect_error(
    "extra unlisted file rejected",
    lambda: cfg.validate_tar_bytes(make_tar({**sample_files, "tls/cert.pem": sample_files["tls/cert.pem"]}, extra_entries=cfg.build_manifest_entries(sample_files)[:-1]), migrations.CURRENT_SCHEMA),
)

# disallowed path
expect_error(
    "disallowed archive path rejected",
    lambda: cfg.validate_tar_bytes(make_tar({"etc/passwd": b"root:x\n"}), migrations.CURRENT_SCHEMA),
)

# traversal path in tar
buf = io.BytesIO()
entries = [{"path": "../evil", "size": 3, "sha256": hashlib.sha256(b"bad").hexdigest(), "category": "other", "sensitive": False}]
manifest = {"format_version": 1, "created_at": 1, "hostname": "fw01", "schema_version": 10, "files": entries}
with tarfile.open(fileobj=buf, mode="w:gz") as tar:
    body = json.dumps(manifest).encode()
    info = tarfile.TarInfo("manifest.json"); info.size = len(body); tar.addfile(info, io.BytesIO(body))
    info = tarfile.TarInfo("../evil"); info.size = 3; tar.addfile(info, io.BytesIO(b"bad"))
expect_error("traversal member rejected", lambda: cfg.validate_tar_bytes(buf.getvalue(), migrations.CURRENT_SCHEMA))

# symlink member
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w:gz") as tar:
    body = json.dumps({"format_version": 1, "created_at": 1, "hostname": "fw01", "schema_version": 10, "files": []}).encode()
    info = tarfile.TarInfo("manifest.json"); info.size = len(body); tar.addfile(info, io.BytesIO(body))
    link = tarfile.TarInfo("state/config.json"); link.type = tarfile.SYMTYPE; link.linkname = "/etc/passwd"; link.size = 0
    tar.addfile(link)
expect_error("symlink member rejected", lambda: cfg.validate_tar_bytes(buf.getvalue(), migrations.CURRENT_SCHEMA))

# schema too new / format wrong / missing manifest / not gz
expect_error("future schema rejected", lambda: cfg.validate_tar_bytes(make_tar(sample_files, {"schema_version": migrations.CURRENT_SCHEMA + 1}), migrations.CURRENT_SCHEMA))
expect_error("unknown format rejected", lambda: cfg.validate_tar_bytes(make_tar(sample_files, {"format_version": 99}), migrations.CURRENT_SCHEMA))
expect_error("empty archive rejected", lambda: cfg.validate_tar_bytes(b"", migrations.CURRENT_SCHEMA))
expect_error("non-tar rejected", lambda: cfg.validate_tar_bytes(b"not a tarball", migrations.CURRENT_SCHEMA))
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w:gz") as tar:
    data = b"x"
    info = tarfile.TarInfo("state/config.json"); info.size = 1; tar.addfile(info, io.BytesIO(data))
expect_error("missing manifest rejected", lambda: cfg.validate_tar_bytes(buf.getvalue(), migrations.CURRENT_SCHEMA))

# invalid JSON state in a well-formed manifest
bad_json_files = dict(sample_files)
bad_json_files["state/config.json"] = b"not json"
expect_error("invalid state JSON rejected", lambda: cfg.validate_tar_bytes(make_tar(bad_json_files), migrations.CURRENT_SCHEMA))

# oversized declaration (manifest claims bigger file than limit)
big_entries = cfg.build_manifest_entries(sample_files)
big_entries[0] = {**big_entries[0], "size": cfg.MAX_FILE_BYTES + 1}
expect_error("manifest size > limit rejected via size mismatch", lambda: cfg.validate_tar_bytes(make_tar(sample_files, extra_entries=big_entries), migrations.CURRENT_SCHEMA))

# warnings
warn_state = cfg.validate_tar_bytes(make_tar(sample_files, {"hostname": "otherhost"}), migrations.CURRENT_SCHEMA)["summary"]
check("hostname warning present", any("otherhost" in w for w in warn_state["warnings"]), str(warn_state["warnings"]))
check("sensitive warning present", any("Geheimnisse" in w for w in warn_state["warnings"]))

# hostname equals default -> no such warning
check("no hostname warning for fw01", not any("Erstellt auf Host" in w for w in result["summary"]["warnings"]))

# ------------------------------------------------------------------ prune
items = [{"id": f"scutarius-config-20261219-1015{i:02d}-ab12cd3{i}.tar.gz"} for i in range(5)]
check("select_prune keeps newest N (newest first)", cfg.select_prune(items, 2) == items[2:] or cfg.select_prune(items, 2) == [it["id"] for it in items[2:]], str(cfg.select_prune(items, 2)))
check("select_prune keep 0 deletes all valid", len(cfg.select_prune(items, 0)) == 5)
check("select_prune keep > count deletes none", cfg.select_prune(items, 99) == [])
check("select_prune ignores invalid ids", cfg.select_prune([{"id": "../etc/passwd"}, *items], 0) and "../etc/passwd" not in cfg.select_prune([{"id": "../etc/passwd"}, *items], 0))

# --------------------------------------------------------------- migration
with tempfile.TemporaryDirectory(prefix="scutarius-p10-mig-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 10}), encoding="utf-8")
    (state_dir / "monitoring.json").write_text(json.dumps({"version": 1}), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    mig_schema = json.loads((state_dir / "schema.json").read_text(encoding="utf-8"))
    check(
        "migration v11 bumps schema + creates backups dir preserving state",
        version == migrations.CURRENT_SCHEMA >= 11
        and mig_schema["version"] == migrations.CURRENT_SCHEMA
        and (state_dir / "backups").is_dir()
        and json.loads((state_dir / "monitoring.json").read_text(encoding="utf-8")) == {"version": 1},
        f"{mig_schema}",
    )
    backups = list((state_dir / "migration-backups").glob("schema-before-*"))
    check("migration v11 backup contains monitoring.json", bool(backups) and (backups[0] / "monitoring.json").exists())

with tempfile.TemporaryDirectory(prefix="scutarius-p10-mig0-") as tmp:
    state_dir = Path(tmp)
    version = migrations.ensure_current(state_dir)
    check(
        "migration from scratch reaches schema 11 with backups dir",
        version == migrations.CURRENT_SCHEMA >= 11 and (state_dir / "backups").is_dir(),
    )

print()
if failures:
    print("FAILURES:", ", ".join(failures))
    raise SystemExit(1)
print("All Phase 10 unit tests passed.")
