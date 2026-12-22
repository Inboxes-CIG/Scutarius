"""Let's Encrypt (ACME) certificates for fw01 (Phase 14).

State /etc/scutarius/acme.json (version 1). Issuance/renewal use certbot in
standalone HTTP-01 mode (temporary nftables port-80 rule managed by the root
helper); the resulting certificate under /etc/letsencrypt/live/<domain> can
be deployed to the WebGUI TLS and/or the OpenConnect server certificate.
"""

from __future__ import annotations

import ipaddress
import re

import diagnostics

STATE_FILE = "acme.json"
LE_LIVE_DIR = "/etc/letsencrypt/live"
RENEW_SERVICE_FILE = "/etc/systemd/system/scutarius-acme-renew.service"
RENEW_TIMER_FILE = "/etc/systemd/system/scutarius-acme-renew.timer"

SERVERS = {
    "production": "https://acme-v02.api.letsencrypt.org/directory",
    "staging": "https://acme-staging-v02.api.letsencrypt.org/directory",
}
KEY_TYPES = ("rsa2048", "rsa4096", "ecdsa256", "ecdsa384")
MAX_DOMAINS = 10
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class AcmeError(ValueError):
    pass


def _bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "on", "yes", "ja")


def _text(value: object, what: str, max_len: int) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if len(text) > max_len:
        raise AcmeError(f"{what} darf hoechstens {max_len} Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise AcmeError(f"{what} enthaelt Steuerzeichen")
    return text


def normalize_domain(value: object) -> str:
    text = str(value or "").strip().lower()
    if text.startswith("*."):
        raise AcmeError("Wildcard-Domains werden mit HTTP-01 nicht unterstuetzt (DNS-01 noetig)")
    if not text:
        raise AcmeError("Domain fehlt")
    try:
        ipaddress.ip_address(text)
    except ValueError:
        pass
    else:
        raise AcmeError(f"{value!r} ist eine IP-Adresse - Let's Encrypt braucht Domainnamen")
    if "." not in text:
        raise AcmeError(f"Domain {value!r} braucht mindestens eine TLD (Punkt)")
    try:
        host = diagnostics.clean_host(text, "Domain")
    except diagnostics.DiagnosticsError as exc:
        raise AcmeError(str(exc)) from exc
    return host.lower()


def normalize_domains(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = [part for part in re.split(r"[\s,;]+", value) if part]
    elif isinstance(value, list):
        items = value
    else:
        raise AcmeError("Domains muessen eine Liste oder Text sein")
    if len(items) > MAX_DOMAINS:
        raise AcmeError(f"Hoechstens {MAX_DOMAINS} Domains erlaubt")
    result: list[str] = []
    for item in items:
        domain = normalize_domain(item)
        if domain not in result:
            result.append(domain)
    return result


def normalize_email(value: object) -> str:
    text = _text(value, "E-Mail", 254)
    if text and not EMAIL_RE.fullmatch(text):
        raise AcmeError("Ungueltige E-Mail-Adresse")
    return text


def default_state() -> dict:
    return {
        "version": 1,
        "email": "",
        "domains": [],
        "key_type": "rsa2048",
        "server": "production",
        "agree_tos": False,
        "targets": {"gui": True, "ocserv": True},
        "last_run": 0,
        "last_error": "",
        "last_deploy": 0,
    }


def normalize_state(raw: object) -> dict:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise AcmeError("ACME-State ist korrupt")
    email = normalize_email(raw.get("email"))
    domains = normalize_domains(raw.get("domains"))
    key_type = str(raw.get("key_type") or "rsa2048").strip().lower()
    if key_type not in KEY_TYPES:
        raise AcmeError("Schluesseltyp muss rsa2048, rsa4096, ecdsa256 oder ecdsa384 sein")
    server = str(raw.get("server") or "production").strip().lower()
    if server not in SERVERS:
        raise AcmeError("Server muss production oder staging sein")
    raw_targets = raw.get("targets")
    if raw_targets is None:
        raw_targets = {}
    if not isinstance(raw_targets, dict):
        raise AcmeError("targets muss ein Objekt sein")
    targets = {
        "gui": _bool(raw_targets.get("gui"), True),
        "ocserv": _bool(raw_targets.get("ocserv"), True),
    }
    last_run = raw.get("last_run") or 0
    last_deploy = raw.get("last_deploy") or 0
    try:
        last_run = int(last_run)
    except (TypeError, ValueError):
        last_run = 0
    try:
        last_deploy = int(last_deploy)
    except (TypeError, ValueError):
        last_deploy = 0
    last_error_raw = re.sub(r"\s+", " ", str(raw.get("last_error") or "")).strip()
    last_error_raw = "".join(ch if ord(ch) >= 32 and ord(ch) != 127 else " " for ch in last_error_raw)
    return {
        "version": 1,
        "email": email,
        "domains": domains,
        "key_type": key_type,
        "server": server,
        "agree_tos": _bool(raw.get("agree_tos"), False),
        "targets": targets,
        "last_run": last_run,
        "last_error": last_error_raw[:400],
        "last_deploy": last_deploy,
    }


def validate_issue_ready(state: dict) -> None:
    if not state.get("domains"):
        raise AcmeError("Mindestens eine Domain angeben")
    if not state.get("email"):
        raise AcmeError("E-Mail-Adresse fuer Ablauf-Warnungen angeben")
    if not state.get("agree_tos"):
        raise AcmeError("Let's-Encrypt-AGB müssen bestätigt werden")


def _key_args(key_type: str) -> list[str]:
    if key_type == "rsa2048":
        return ["--key-type", "rsa", "--rsa-key-size", "2048"]
    if key_type == "rsa4096":
        return ["--key-type", "rsa", "--rsa-key-size", "4096"]
    if key_type == "ecdsa256":
        return ["--key-type", "ecdsa", "--elliptic-curve-key-size", "256"]
    return ["--key-type", "ecdsa", "--elliptic-curve-key-size", "384"]


def _port_expr_contains(expr: str, port: int) -> bool:
    text = str(expr or "").strip()
    if text.startswith("{") and text.endswith("}"):
        text = text[1:-1]
    for token in re.split(r"[,\s]+", text):
        token = token.strip()
        if not token:
            continue
        if token.isdigit():
            if int(token) == int(port):
                return True
            continue
        match = re.fullmatch(r"(\d+)[-:](\d+)", token)
        if match and int(match.group(1)) <= int(port) <= int(match.group(2)):
            return True
    return False


def dnat_rule_matches_port(rule_text: str, port: int = 80) -> bool:
    """Return True for a rendered nft DNAT rule matching TCP destination port."""
    text = str(rule_text or "")
    if "dnat" not in text or not re.search(r"\bdnat\s+(?:ip\s+)?to\s+", text):
        return False
    match = re.search(r"\btcp\s+dport\s+(\{[^}]*\}|[0-9]+(?:[-:][0-9]+)?)", text)
    if not match:
        return False
    return _port_expr_contains(match.group(1), port)


def parse_dnat_rules_for_port(listing: str, port: int = 80) -> list[dict]:
    """Parse `nft -a list chain ip nat prerouting` and return conflicting rules."""
    result: list[dict] = []
    for raw in str(listing or "").splitlines():
        line = raw.strip()
        if not line or "dnat" not in line:
            continue
        handle_match = re.search(r"#\s*handle\s+(\d+)\s*$", line)
        if not handle_match:
            continue
        rule_text = line[: handle_match.start()].strip()
        if not dnat_rule_matches_port(rule_text, port):
            continue
        result.append({"handle": handle_match.group(1), "rule": rule_text})
    return result


def primary_domain(state: dict) -> str:
    domains = state.get("domains") or []
    return str(domains[0]) if domains else ""


def build_issue_args(state: dict) -> list[str]:
    validate_issue_ready(state)
    args = [
        "certbot", "certonly",
        "--standalone",
        "--preferred-challenges", "http",
        "--non-interactive",
        "--agree-tos",
        "--email", str(state["email"]),
        "--server", SERVERS[str(state.get("server") or "production")],
        "--cert-name", primary_domain(state),
    ]
    args += _key_args(str(state.get("key_type") or "rsa2048"))
    for domain in state.get("domains") or []:
        args += ["-d", str(domain)]
    return args


def build_renew_args(state: dict, dry_run: bool = False) -> list[str]:
    primary = primary_domain(state)
    if not primary:
        raise AcmeError("Keine Domain konfiguriert")
    args = ["certbot", "renew", "--non-interactive", "--cert-name", primary]
    if dry_run:
        args.append("--dry-run")
    return args


def live_dir(domain: str) -> str:
    return f"{LE_LIVE_DIR}/{domain}"


def summary(state: dict, cert_info: dict | None = None) -> dict:
    return {
        "email": state.get("email", ""),
        "domains": list(state.get("domains") or []),
        "primary": primary_domain(state),
        "key_type": state.get("key_type", "rsa2048"),
        "server": state.get("server", "production"),
        "targets": dict(state.get("targets") or {}),
        "cert_exists": bool(cert_info),
        "last_run": int(state.get("last_run") or 0),
        "last_error": state.get("last_error", ""),
        "last_deploy": int(state.get("last_deploy") or 0),
    }
