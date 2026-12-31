"""Parse nftables block/rule log lines from the kernel journal."""

from __future__ import annotations

import re

BLOCK_PREFIX = "scutarius:BLOCK:"
RULE_PREFIX = "scutarius:RULE:"
LEGACY_PREFIX = "scutarius: "
MAX_DEFAULT_ENTRIES = 1000

_FIELD_SPLIT = re.compile(
    r"\s+(?=(?:IN|OUT|MAC|PHYSIN|PHYSOUT|SRC|DST|LEN|TOS|PREC|TTL|ID|PROTO|SPT|DPT|"
    r"WINDOW|RES|URGP|TYPE|CODE|HOPLIMIT|TC|CLASS|FLOWLBL)=)"
)
_FIELD_RE = re.compile(r"(?:^|\s)([A-Z][A-Z0-9_]*)=([^\s]*)")
_JOURNAL_RE = re.compile(r"^(?P<ts>\S+)\s+(?:\S+\s+)?kernel:\s+(?P<msg>scutarius:.*)$")

_DEFAULT_LABELS = {
    "input-invalid": "Standardregel: ungueltiger Verbindungsstatus (Input)",
    "forward-invalid": "Standardregel: ungueltiger Verbindungsstatus (Forward)",
    "forward-bad-ipv6-src": "Standardregel: ungueltige IPv6-Quelle",
    "forward-bad-ipv6-dst": "Standardregel: ungueltiges IPv6-Ziel",
    "forward-hoplimit1": "Standardregel: ICMPv6 Hop-Limit 1",
}


def _family_side(token: str, suffix: str) -> tuple[str, str]:
    family = "IPv4" if "ipv4" in token else "IPv6" if "ipv6" in token else "IP"
    side = "Quelle" if token.endswith("src") else "Ziel" if token.endswith("dst") else suffix
    return family, side


def reason_label(code: str) -> str:
    token = str(code or "").strip()
    if token.startswith("blocklist-"):
        family, side = _family_side(token, "Adresse")
        return f"IP-Blockliste: {family}-{side} blockiert"
    if token.startswith("geoip-block-"):
        family, side = _family_side(token, "Adresse")
        return f"Geo-IP-Blocklist: {family}-{side} blockiert"
    if token.startswith("geoip-allow-"):
        family, side = _family_side(token, "Adresse")
        return f"Geo-IP-Allowlist: {family}-{side} nicht erlaubt"
    if token == "input-policy":
        return "Firewall: Input-Policy (Standard-Drop)"
    if token == "forward-policy":
        return "Firewall: Forward-Policy (Standard-Drop)"
    if token.startswith("group-default-deny-"):
        gid = token[len("group-default-deny-") :]
        return f"OpenConnect-Gruppe {gid}: Standardaktion verweigern"
    if token.startswith("group-drop-"):
        gid = token[len("group-drop-") :]
        return f"OpenConnect-Gruppe {gid}: Filterregel verworfen (Drop)"
    if token.startswith("group-reject-"):
        gid = token[len("group-reject-") :]
        return f"OpenConnect-Gruppe {gid}: Filterregel abgelehnt (Reject)"
    if token.startswith("default-"):
        raw = token[len("default-") :]
        if raw.startswith("defconf-"):
            raw = raw[len("defconf-") :]
        if raw.endswith("-v6"):
            raw = raw[:-3]
        if raw == "forward-wan-drop" or raw.startswith("forward-wan-drop-"):
            return "Standardregel: WAN-Forward ohne DNAT/Erlaubnis"
        if raw in _DEFAULT_LABELS:
            return _DEFAULT_LABELS[raw]
        return "Standardregel: " + raw.replace("-", " ").replace("_", " ")
    if token:
        return "Blockiert: " + token.replace("-", " ").replace("_", " ")
    return "Blockiert"


def _split_label_fields(rest: str) -> tuple[str, str]:
    text = str(rest or "").strip()
    match = _FIELD_SPLIT.search(text)
    if not match:
        return text, ""
    return text[: match.start()].strip(), text[match.end() :].strip()


def _parse_fields(text: str) -> dict[str, str]:
    return {match.group(1): match.group(2) for match in _FIELD_RE.finditer(text or "")}


def parse_line(line: str) -> dict | None:
    match = _JOURNAL_RE.match(str(line or "").strip())
    if not match:
        return None
    ts = match.group("ts")
    msg = match.group("msg")
    action = "block"
    code = ""
    label = ""
    field_text = ""
    if msg.startswith(BLOCK_PREFIX):
        rest = msg[len(BLOCK_PREFIX) :]
        token, _, field_text = rest.partition(" ")
        code = token.strip()
        label = reason_label(code)
    elif msg.startswith(RULE_PREFIX):
        rest = msg[len(RULE_PREFIX) :]
        action_raw, sep, remainder = rest.partition(":")
        if not sep:
            return None
        action = action_raw.strip().lower() or "log"
        label_text, field_text = _split_label_fields(remainder)
        label = f"Filterregel: {label_text}" if label_text else "Filterregel"
        code = f"rule-{action}"
    elif msg.startswith(LEGACY_PREFIX):
        label_text, field_text = _split_label_fields(msg[len(LEGACY_PREFIX) :])
        action = "log"
        label = f"Filterregel (Logging): {label_text}" if label_text else "Filterregel (Logging)"
        code = "rule-log"
    else:
        return None
    fields = _parse_fields(field_text)
    entry = {
        "timestamp": ts,
        "time": ts[:19].replace("T", " ") if len(ts) >= 19 else ts,
        "origin": "nftables",
        "action": action,
        "reason": code,
        "reason_label": label,
        "rule_label": label_text if code.startswith("rule-") else "",
        "src": fields.get("SRC", ""),
        "dst": fields.get("DST", ""),
        "spt": fields.get("SPT", ""),
        "dpt": fields.get("DPT", ""),
        "proto": fields.get("PROTO", ""),
        "in": fields.get("IN", ""),
        "out": fields.get("OUT", ""),
        "icmp_type": fields.get("TYPE", ""),
        "icmp_code": fields.get("CODE", ""),
    }
    return entry


def suricata_block_entry(record: object) -> dict | None:
    """Convert a blocked/dropped Suricata EVE alert into a Block-Log entry."""
    if not isinstance(record, dict):
        return None
    action_raw = str(record.get("action") or "").strip().lower()
    if action_raw not in ("blocked", "block", "drop", "dropped", "reject", "rejected"):
        return None
    action = (
        "reject"
        if action_raw.startswith("reject")
        else "drop"
        if action_raw in ("drop", "dropped")
        else "block"
    )
    raw_time = str(record.get("time") or "").strip()
    time_text = raw_time[:19].replace("T", " ") if raw_time else ""
    sid = str(record.get("sid") or "").strip()
    signature = str(record.get("signature") or "").strip() or "Regel"
    source = str(record.get("in_iface") or "").strip()
    return {
        "timestamp": raw_time,
        "time": time_text,
        "origin": "suricata",
        "action": action,
        "reason": f"suricata-{sid}" if sid else "suricata",
        "reason_label": f"Suricata: {signature}",
        "rule_label": "",
        "src": str(record.get("src_ip") or ""),
        "dst": str(record.get("dst_ip") or ""),
        "spt": str(record.get("src_port") if record.get("src_port") is not None else ""),
        "dpt": str(record.get("dst_port") if record.get("dst_port") is not None else ""),
        "proto": str(record.get("proto") or "").strip().lower(),
        "in": source,
        "out": "",
        "icmp_type": "",
        "icmp_code": "",
    }


def parse_journal(text: object, max_entries: int = MAX_DEFAULT_ENTRIES) -> list[dict]:
    limit = max(1, min(int(max_entries or MAX_DEFAULT_ENTRIES), MAX_DEFAULT_ENTRIES))
    entries: list[dict] = []
    for line in str(text or "").splitlines():
        entry = parse_line(line)
        if entry is not None:
            entries.append(entry)
    entries.reverse()
    return entries[:limit]


def matches_query(entry: dict, query: str) -> bool:
    needle = str(query or "").strip().casefold()
    if not needle:
        return True
    haystack = " ".join(
        str(entry.get(key, ""))
        for key in (
            "time",
            "action",
            "reason",
            "reason_label",
            "rule_label",
            "src",
            "dst",
            "spt",
            "dpt",
            "proto",
            "in",
            "out",
            "icmp_type",
            "icmp_code",
        )
    ).casefold()
    return needle in haystack
