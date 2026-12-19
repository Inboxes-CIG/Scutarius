"""Internal CA / certificate management for fw01 (Phase 13).

State /etc/scutarius/pki.json (version 1) mirrors metadata; secrets live under
/etc/scutarius/pki/ca (CA key/cert/index/serial, root 0700) and
/etc/scutarius/pki/issued/<id>/{cert.pem,key.pem,req.csr} (0600 root). The root
helper drives openssl (CA creation, direct issue, CSR signing, revoke/CRL)
and assignment to GUI TLS / ocserv.
"""

from __future__ import annotations

import ipaddress
import re
import uuid

import diagnostics

STATE_FILE = "pki.json"
PKI_DIR = "/etc/scutarius/pki"
CA_DIR = "/etc/scutarius/pki/ca"
ISSUED_DIR = "/etc/scutarius/pki/issued"

CERT_TYPES = ("server", "client", "ipsec-server", "ipsec-client", "peer", "custom")
EXTENDED_KEY_USAGE = {
    "server": "serverAuth",
    "client": "clientAuth",
    "ipsec-server": "serverAuth, clientAuth",
    "ipsec-client": "clientAuth",
    "peer": "clientAuth",
    "custom": "",
}
CERT_STATUSES = ("active", "revoked", "csr-pending")
MAX_CERTS = 100
MAX_PEM_CHARS = 65536


class PkiError(ValueError):
    pass


def _int(value: object, what: str, default: int | None = None, minimum: int | None = None, maximum: int | None = None) -> int:
    if value is None or (isinstance(value, str) and not value.strip()):
        if default is None:
            raise PkiError(f"{what} fehlt")
        number = default
    else:
        if isinstance(value, bool):
            raise PkiError(f"{what} ist ungueltig")
        text = str(value).strip()
        if not re.fullmatch(r"-?\d+", text):
            raise PkiError(f"{what} ist ungueltig: {value!r}")
        number = int(text)
    if minimum is not None and number < minimum:
        raise PkiError(f"{what} muss mindestens {minimum} sein")
    if maximum is not None and number > maximum:
        raise PkiError(f"{what} darf hoechstens {maximum} sein")
    return number


def _text(value: object, what: str, max_len: int, required: bool = False) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if required and not text:
        raise PkiError(f"{what} fehlt")
    if len(text) > max_len:
        raise PkiError(f"{what} darf hoechstens {max_len} Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise PkiError(f"{what} enthaelt Steuerzeichen")
    return text


def normalize_cn(value: object) -> str:
    try:
        return diagnostics.clean_host(value, "Common Name (CN)")
    except diagnostics.DiagnosticsError as exc:
        raise PkiError(str(exc)) from exc


def normalize_san_entry(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        raise PkiError("SAN-Eintrag fehlt")
    kind = ""
    rest = text
    if ":" in text and text.split(":", 1)[0].upper() in ("DNS", "IP"):
        kind, rest = text.split(":", 1)
        kind = kind.upper()
        rest = rest.strip()
    if kind == "IP" or (not kind and _looks_like_ip(rest)):
        try:
            return f"IP:{ipaddress.ip_address(rest)}"
        except ValueError as exc:
            raise PkiError(f"Ungueltige SAN-IP {value!r}") from exc
    try:
        return f"DNS:{diagnostics.clean_host(rest, 'SAN-Host')}"
    except diagnostics.DiagnosticsError as exc:
        raise PkiError(str(exc)) from exc


def _looks_like_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return bool(re.fullmatch(r"[0-9.]+", text or ""))


def normalize_sans(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = [part for part in re.split(r"[\s,;]+", value) if part]
    elif isinstance(value, list):
        items = value
    else:
        raise PkiError("SANs muessen eine Liste oder Text sein")
    if len(items) > 20:
        raise PkiError("Hoechstens 20 SANs erlaubt")
    result: list[str] = []
    for item in items:
        entry = normalize_san_entry(item)
        if entry not in result:
            result.append(entry)
    return result


def default_sans_for_cn(cn: str) -> list[str]:
    try:
        ip = ipaddress.ip_address(cn)
        return [f"IP:{ip}"]
    except ValueError:
        return [f"DNS:{cn}"]


def default_state() -> dict:
    return {
        "version": 1,
        "ca": None,
        "certificates": [],
    }


def normalize_cert_record(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise PkiError("Zertifikatseintrag ist korrupt")
    cert_id = str(raw.get("id") or uuid.uuid4().hex[:12]).strip().lower()
    if not re.fullmatch(r"[a-f0-9]{12}", cert_id):
        raise PkiError(f"Ungueltige Zertifikats-ID {raw.get('id')!r}")
    name = _text(raw.get("name"), "Zertifikatsname", 64, required=True)
    cn = normalize_cn(raw.get("cn"))
    ctype = str(raw.get("type") or "server").strip().lower()
    if ctype not in CERT_TYPES:
        raise PkiError("Zertifikatstyp muss server, client, ipsec-server, ipsec-client, peer oder custom sein")
    status = str(raw.get("status") or "active").strip().lower()
    if status not in CERT_STATUSES:
        raise PkiError("Zertifikatsstatus muss active, revoked oder csr-pending sein")
    return {
        "id": cert_id,
        "name": name,
        "cn": cn,
        "sans": normalize_sans(raw.get("sans")),
        "type": ctype,
        "days": _int(raw.get("days"), "Gueltigkeit (Tage)", 825, 1, 3650),
        "created_at": _int(raw.get("created_at"), "Erstellungszeit", 0, 0, 4294967295),
        "serial": _text(raw.get("serial"), "Seriennummer", 64),
        "fingerprint_sha256": _text(raw.get("fingerprint_sha256"), "Fingerabdruck", 128),
        "subject": _text(raw.get("subject"), "Betreff", 200),
        "issuer": _text(raw.get("issuer"), "Aussteller", 200),
        "not_before": _text(raw.get("not_before"), "Gueltig ab", 64),
        "not_after": _text(raw.get("not_after"), "Gueltig bis", 64),
        "status": status,
        "revoked_at": _int(raw.get("revoked_at"), "Widerrufszeit", 0, 0, 4294967295),
        "has_key": bool(raw.get("has_key")),
        "source": _text(raw.get("source"), "Quelle", 32) or "issued",
    }


def normalize_ca_meta(raw: object) -> dict | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise PkiError("CA-Metadaten sind korrupt")
    ca_name = _text(raw.get("common_name") or "fw01 CA", "CA-Common-Name", 253, required=True)
    if "/" in ca_name or "=" in ca_name:
        raise PkiError("CA-Common-Name darf kein / oder = enthalten")
    return {
        "common_name": ca_name,
        "days": _int(raw.get("days"), "CA-Gueltigkeit (Tage)", 3650, 1, 36500),
        "key_bits": _int(raw.get("key_bits"), "CA-Schluesselbits", 4096, 2048, 4096),
        "created_at": _int(raw.get("created_at"), "CA-Erstellungszeit", 0, 0, 4294967295),
    }


def normalize_state(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise PkiError("PKI-State ist korrupt")
    raw_certs = raw.get("certificates")
    if raw_certs is None:
        raw_certs = []
    if not isinstance(raw_certs, list):
        raise PkiError("certificates muss eine Liste sein")
    if len(raw_certs) > MAX_CERTS:
        raise PkiError(f"Hoechstens {MAX_CERTS} Zertifikate erlaubt")
    certs: list[dict] = []
    ids: set[str] = set()
    names: set[str] = set()
    for item in raw_certs:
        record = normalize_cert_record(item)
        if record["id"] in ids:
            raise PkiError(f"Doppelte Zertifikats-ID {record['id']}")
        if record["name"].casefold() in names:
            raise PkiError(f"Doppelter Zertifikatsname {record['name']!r}")
        ids.add(record["id"])
        names.add(record["name"].casefold())
        certs.append(record)
    certs.sort(key=lambda r: (r["created_at"], r["name"].casefold()))
    return {"version": 1, "ca": normalize_ca_meta(raw.get("ca")), "certificates": certs}


def validate_pem(value: object, kind: str, what: str) -> str:
    text = str(value or "")
    if len(text) > MAX_PEM_CHARS:
        raise PkiError(f"{what} zu gross (max. 64 KiB)")
    marker = "-----BEGIN CERTIFICATE REQUEST-----" if kind == "csr" else "-----BEGIN CERTIFICATE-----"
    if marker not in text:
        raise PkiError(f"{what} enthaelt kein gueltiges PEM ({kind})")
    return text if text.endswith("\n") else text + "\n"


def render_ca_config(pki_dir: str = PKI_DIR) -> str:
    base = str(pki_dir).rstrip("/")
    return f"""[ ca ]
default_ca = CA_default

[ CA_default ]
dir = {base}/ca
certs = $dir
new_certs_dir = $dir/newcerts
database = $dir/index.txt
serial = $dir/serial
certificate = $dir/ca.crt
private_key = $dir/ca.key
default_md = sha256
default_days = 825
default_crl_days = 30
policy = policy_any
unique_subject = no
x509_extensions = usr_cert
copy_extensions = none

[ policy_any ]
commonName = supplied

[ usr_cert ]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
"""


def render_extensions(cert_type: str, sans: list[str]) -> str:
    lines = [
        "[ usr_cert ]",
        "basicConstraints = CA:FALSE",
        "keyUsage = digitalSignature, keyEncipherment",
    ]
    eku = EXTENDED_KEY_USAGE.get(cert_type, "")
    if eku:
        lines.append(f"extendedKeyUsage = {eku}")
    dns_entries = [s.split(":", 1)[1] for s in sans if s.startswith("DNS:")]
    ip_entries = [s.split(":", 1)[1] for s in sans if s.startswith("IP:")]
    if dns_entries or ip_entries:
        lines.append("subjectAltName = @alt_names")
        lines.append("")
        lines.append("[ alt_names ]")
        for index, value in enumerate(dns_entries, start=1):
            lines.append(f"DNS.{index} = {value}")
        for index, value in enumerate(ip_entries, start=1):
            lines.append(f"IP.{index} = {value}")
    return "\n".join(lines) + "\n"


def summary(state: dict) -> dict:
    certs = state.get("certificates") or []
    return {
        "ca_exists": state.get("ca") is not None,
        "certificates": len(certs),
        "active": sum(1 for c in certs if c.get("status") == "active"),
        "revoked": sum(1 for c in certs if c.get("status") == "revoked"),
        "pending": sum(1 for c in certs if c.get("status") == "csr-pending"),
    }
