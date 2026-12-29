"""Persistent VPN connection history for all VPN services.

The root helper samples active sessions/users periodically and records
connect/disconnect events in /etc/scutarius/vpn-sessions.json.  The same
events are appended as text lines to /var/log/scutarius/vpn.log so they can
be forwarded via rsyslog.  WireGuard has no explicit login/logout events, so a
peer counts as connected while its latest handshake is younger than
WG_STALE_SECONDS; the disconnect timestamp is derived from the last handshake
plus that window.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone

STATE_FILE = "vpn-sessions.json"
MAX_EVENTS = 500
WG_STALE_SECONDS = 180

SERVICE_KEYS = (
    "wireguard",
    "openconnect",
    "openvpn_user",
    "openvpn_s2s",
    "openvpn_client",
    "ipsec",
)

SERVICE_LABELS = {
    "wireguard": "WireGuard",
    "openconnect": "OpenConnect",
    "openvpn_user": "OpenVPN User-VPN",
    "openvpn_s2s": "OpenVPN Site-to-Site",
    "openvpn_client": "OpenVPN Client",
    "ipsec": "IPsec",
}

REASON_LABELS = {
    "unreachable": "nicht erreichbar",
    "terminated": "beendet",
    "service_stopped": "Dienst gestoppt",
}

_EVENT_TEXT_KEYS = (
    "service",
    "type",
    "peer",
    "peer_id",
    "connection",
    "sa",
    "interface",
    "user",
    "group",
    "group_label",
    "vpn_ip",
    "vpn_ip6",
    "remote_ip",
    "local_ip",
    "endpoint",
    "device",
    "session_id",
    "local_ts",
    "remote_ts",
    "ike",
    "state",
    "reason",
)

_SESSION_ACTIVE_KEYS = (
    "session_id",
    "user",
    "peer",
    "peer_id",
    "connection",
    "sa",
    "interface",
    "vpn_ip",
    "vpn_ip6",
    "remote_ip",
    "local_ip",
    "endpoint",
    "device",
    "group",
    "group_label",
    "remote_ts",
    "local_ts",
    "ike",
    "state",
)

_LOG_FIELD_ORDER = (
    "connection",
    "peer",
    "peer_id",
    "user",
    "group",
    "group_label",
    "interface",
    "session_id",
    "vpn_ip",
    "vpn_ip6",
    "remote_ip",
    "local_ip",
    "endpoint",
    "device",
    "remote_ts",
    "local_ts",
    "sa",
    "ike",
    "state",
    "reason",
)


class VpnLogError(ValueError):
    pass


def _int(value: object, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _text(value: object, limit: int = 200) -> str:
    return str(value or "").strip()[:limit]


def _empty_section() -> dict:
    return {"active": {}, "events": []}


def default_state() -> dict:
    return {
        "version": 2,
        **{service: _empty_section() for service in SERVICE_KEYS},
    }


def _normalize_event(raw: object, service: str) -> dict | None:
    if not isinstance(raw, dict):
        return None
    kind = _text(raw.get("type"), 20).lower()
    if kind not in ("connect", "disconnect"):
        return None
    event = {
        "service": service,
        "type": kind,
        "time": max(0, _int(raw.get("time"))),
    }
    for key in _EVENT_TEXT_KEYS:
        if key in ("service", "type"):
            continue
        value = raw.get(key)
        if value not in (None, ""):
            event[key] = _text(value, 200)
    duration = raw.get("duration_s")
    if kind == "disconnect":
        event["duration_s"] = max(0, _int(duration))
    return event


def _normalize_events(raw: object, service: str) -> list[dict]:
    events: list[dict] = []
    if isinstance(raw, list):
        for item in raw[-MAX_EVENTS:]:
            event = _normalize_event(item, service)
            if event is None:
                continue
            if (
                service == "openconnect"
                and event.get("type") in ("connect", "disconnect")
                and not _valid_oc_user(event.get("user"))
            ):
                continue
            events.append(event)
    return events


def _normalize_wg_active(raw: object) -> dict:
    result: dict[str, dict] = {}
    if not isinstance(raw, dict):
        return result
    for key, item in raw.items():
        if not isinstance(item, dict):
            continue
        k = _text(key, 240)
        if not k:
            continue
        result[k] = {
            "interface": _text(item.get("interface"), 32),
            "pubkey": _text(item.get("pubkey"), 120),
            "peer": _text(item.get("peer"), 120),
            "peer_id": _text(item.get("peer_id"), 64),
            "vpn_ip": _text(item.get("vpn_ip"), 120),
            "endpoint": _text(item.get("endpoint"), 160),
            "remote_ip": _text(item.get("remote_ip"), 120),
            "since": max(0, _int(item.get("since"))),
            "last_handshake": max(0, _int(item.get("last_handshake"))),
        }
    return result


_ANON_USERS = {"", "(none)", "none", "-", "(null)"}


def _valid_oc_user(value: object) -> bool:
    return _text(value, 120).casefold() not in _ANON_USERS


def _normalize_oc_active(raw: object) -> dict:
    result: dict[str, dict] = {}
    if not isinstance(raw, dict):
        return result
    for key, item in raw.items():
        if not isinstance(item, dict):
            continue
        k = _text(key, 300)
        if not k or not _valid_oc_user(item.get("user")):
            continue
        result[k] = {
            "session_id": _text(item.get("session_id"), 80),
            "user": _text(item.get("user"), 120),
            "group": _text(item.get("group"), 120),
            "group_label": _text(item.get("group_label"), 120),
            "remote_ip": _text(item.get("remote_ip"), 120),
            "vpn_ip": _text(item.get("vpn_ip"), 120),
            "device": _text(item.get("device"), 120),
            "since": max(0, _int(item.get("since"))),
        }
    return result


def _normalize_session_active(raw: object) -> dict:
    result: dict[str, dict] = {}
    if not isinstance(raw, dict):
        return result
    for key, item in raw.items():
        if not isinstance(item, dict):
            continue
        k = _text(key, 240)
        if not k:
            continue
        entry: dict = {"since": max(0, _int(item.get("since")))}
        for field in _SESSION_ACTIVE_KEYS:
            value = item.get(field)
            if value not in (None, ""):
                entry[field] = _text(value, 200)
        result[k] = entry
    return result


def normalize_state(raw: object) -> dict:
    if not isinstance(raw, dict):
        return default_state()
    wg = raw.get("wireguard") if isinstance(raw.get("wireguard"), dict) else {}
    oc = raw.get("openconnect") if isinstance(raw.get("openconnect"), dict) else {}
    state = {
        "version": 2,
        "wireguard": {
            "active": _normalize_wg_active(wg.get("active")),
            "events": _normalize_events(wg.get("events"), "wireguard"),
        },
        "openconnect": {
            "active": _normalize_oc_active(oc.get("active")),
            "events": _normalize_events(oc.get("events"), "openconnect"),
        },
    }
    for service in ("openvpn_user", "openvpn_s2s", "openvpn_client", "ipsec"):
        section = raw.get(service) if isinstance(raw.get(service), dict) else {}
        state[service] = {
            "active": _normalize_session_active(section.get("active")),
            "events": _normalize_events(section.get("events"), service),
        }
    return state


def endpoint_ip(endpoint: object) -> str:
    text = _text(endpoint, 160)
    if not text:
        return ""
    if text.startswith("["):
        end = text.find("]")
        return text[1:end] if end > 0 else text.strip("[]")
    if text.count(":") == 1:
        return text.rsplit(":", 1)[0]
    return text


def _trim_events(events: list[dict]) -> None:
    if len(events) > MAX_EVENTS:
        del events[: len(events) - MAX_EVENTS]


def _emit(emitted: list[dict] | None, event: dict) -> None:
    if emitted is not None:
        emitted.append(event)


def record_wireguard_snapshot(
    state: dict,
    samples: list[dict] | None,
    now: int | None = None,
    stale_seconds: int = WG_STALE_SECONDS,
    only_interface: str = "",
    emitted: list[dict] | None = None,
) -> bool:
    """Update active WG sessions and events from wg dump samples.

    Returns True when the state changed.  ``only_interface`` restricts the
    update to one interface (used when the page calls wg-show per interface);
    sessions of other interfaces stay untouched.
    """
    now = int(now if now is not None else time.time())
    section = state.setdefault("wireguard", _empty_section())
    active = section.setdefault("active", {})
    events = section.setdefault("events", [])
    only = _text(only_interface, 32).lower()
    changed = False
    seen: set[str] = set()
    for sample in samples or []:
        if not isinstance(sample, dict):
            continue
        iface = _text(sample.get("interface"), 32).lower()
        pubkey = _text(sample.get("pubkey"), 120)
        if not iface or not pubkey:
            continue
        if only and iface != only:
            continue
        try:
            handshake = _int(sample.get("handshake"))
        except (TypeError, ValueError):
            handshake = 0
        if handshake <= 0 or now - handshake > stale_seconds:
            continue
        key = f"{iface}|{pubkey}"
        seen.add(key)
        endpoint = _text(sample.get("endpoint"), 160)
        remote_ip = endpoint_ip(endpoint)
        vpn_ip = _text(sample.get("vpn_ip"), 120)
        peer_name = _text(sample.get("peer"), 120) or pubkey[:16]
        peer_id = _text(sample.get("peer_id"), 64)
        existing = active.get(key)
        if existing is None:
            since = handshake if 0 < handshake <= now else now
            active[key] = {
                "interface": iface,
                "pubkey": pubkey,
                "peer": peer_name,
                "peer_id": peer_id,
                "vpn_ip": vpn_ip,
                "endpoint": endpoint,
                "remote_ip": remote_ip,
                "since": since,
                "last_handshake": handshake,
            }
            event = {
                "service": "wireguard",
                "type": "connect",
                "time": since,
                "peer": peer_name,
                "peer_id": peer_id,
                "interface": iface,
                "vpn_ip": vpn_ip,
                "remote_ip": remote_ip,
                "endpoint": endpoint,
            }
            events.append(event)
            _emit(emitted, event)
            changed = True
        else:
            updated = {
                **existing,
                "peer": peer_name,
                "peer_id": peer_id,
                "vpn_ip": vpn_ip or existing.get("vpn_ip", ""),
                "endpoint": endpoint,
                "remote_ip": remote_ip,
                "last_handshake": handshake,
            }
            if updated != existing:
                active[key] = updated
                changed = True
    for key, session in list(active.items()):
        iface = str(session.get("interface") or "").lower()
        if only and iface != only:
            continue
        if key in seen:
            continue
        since = max(0, _int(session.get("since")))
        last_hs = max(0, _int(session.get("last_handshake")))
        if last_hs > 0:
            end_time = min(now, max(since, last_hs + stale_seconds))
        else:
            end_time = now
        event = {
            "service": "wireguard",
            "type": "disconnect",
            "time": end_time,
            "peer": session.get("peer", ""),
            "peer_id": session.get("peer_id", ""),
            "interface": session.get("interface", ""),
            "vpn_ip": session.get("vpn_ip", ""),
            "remote_ip": session.get("remote_ip", ""),
            "endpoint": session.get("endpoint", ""),
            "reason": "unreachable",
            "duration_s": max(0, end_time - since),
        }
        events.append(event)
        _emit(emitted, event)
        del active[key]
        changed = True
    if changed:
        _trim_events(events)
    return changed


def record_openconnect_snapshot(
    state: dict,
    sessions: list[dict] | None,
    now: int | None = None,
    running: bool = True,
    available: bool = True,
    emitted: list[dict] | None = None,
) -> bool:
    """Update active OpenConnect sessions and events from occtl samples."""
    now = int(now if now is not None else time.time())
    section = state.setdefault("openconnect", _empty_section())
    active = section.setdefault("active", {})
    events = section.setdefault("events", [])
    if not running:
        changed = False
        for key, session in list(active.items()):
            since = max(0, _int(session.get("since")))
            event = {
                "service": "openconnect",
                "type": "disconnect",
                "time": now,
                "session_id": session.get("session_id", ""),
                "user": session.get("user", ""),
                "group": session.get("group", ""),
                "group_label": session.get("group_label", ""),
                "remote_ip": session.get("remote_ip", ""),
                "vpn_ip": session.get("vpn_ip", ""),
                "device": session.get("device", ""),
                "reason": "service_stopped",
                "duration_s": max(0, now - since),
            }
            events.append(event)
            _emit(emitted, event)
            del active[key]
            changed = True
        if changed:
            _trim_events(events)
        return changed
    if not available:
        return False
    seen: set[str] = set()
    changed = False
    for raw in sessions or []:
        if not isinstance(raw, dict):
            continue
        user = _text(raw.get("user") or raw.get("username"), 120)
        if not _valid_oc_user(user):
            continue
        sid = _text(raw.get("id") or raw.get("session_id"), 80)
        remote_ip = _text(raw.get("remote_ip"), 120)
        vpn_ip = _text(raw.get("vpn_ip"), 120)
        group = _text(raw.get("group"), 120)
        group_label = _text(raw.get("group_label"), 120) or group
        device = _text(raw.get("device"), 120)
        raw_since = max(0, _int(raw.get("raw_connected_at") or raw.get("since")))
        since = raw_since if raw_since > 0 else now
        key = (
            f"{sid}|{since}|{user}|{remote_ip}"
            if sid
            else f"{user}|{remote_ip}|{vpn_ip}|{since}"
        )
        seen.add(key)
        existing = active.get(key)
        if existing is None:
            active[key] = {
                "session_id": sid,
                "user": user,
                "group": group,
                "group_label": group_label,
                "remote_ip": remote_ip,
                "vpn_ip": vpn_ip,
                "device": device,
                "since": since,
            }
            event = {
                "service": "openconnect",
                "type": "connect",
                "time": since,
                "session_id": sid,
                "user": user,
                "group": group,
                "group_label": group_label,
                "remote_ip": remote_ip,
                "vpn_ip": vpn_ip,
                "device": device,
            }
            events.append(event)
            _emit(emitted, event)
            changed = True
        else:
            updated = {
                **existing,
                "user": user or existing.get("user", ""),
                "group": group or existing.get("group", ""),
                "group_label": group_label or existing.get("group_label", ""),
                "remote_ip": remote_ip or existing.get("remote_ip", ""),
                "vpn_ip": vpn_ip or existing.get("vpn_ip", ""),
                "device": device or existing.get("device", ""),
            }
            if updated != existing:
                active[key] = updated
                changed = True
    for key, session in list(active.items()):
        if key in seen:
            continue
        since = max(0, _int(session.get("since")))
        event = {
            "service": "openconnect",
            "type": "disconnect",
            "time": now,
            "session_id": session.get("session_id", ""),
            "user": session.get("user", ""),
            "group": session.get("group", ""),
            "group_label": session.get("group_label", ""),
            "remote_ip": session.get("remote_ip", ""),
            "vpn_ip": session.get("vpn_ip", ""),
            "device": session.get("device", ""),
            "reason": "terminated",
            "duration_s": max(0, now - since),
        }
        events.append(event)
        _emit(emitted, event)
        del active[key]
        changed = True
    # Drop anonymous placeholder entries silently (failed auth attempts are
    # logged separately by the PAM helper with the attempted username/IP).
    for key, session in list(active.items()):
        if not _valid_oc_user(session.get("user")):
            del active[key]
            changed = True
    if changed:
        _trim_events(events)
    return changed


def _session_fields(fields: dict | None) -> dict:
    result: dict[str, str] = {}
    if not isinstance(fields, dict):
        return result
    for key in _SESSION_ACTIVE_KEYS:
        value = fields.get(key)
        if value not in (None, ""):
            result[key] = _text(value, 200)
    return result


def record_service_snapshot(
    state: dict,
    service: str,
    samples: list[dict] | None,
    now: int | None = None,
    running: bool = True,
    available: bool = True,
    emitted: list[dict] | None = None,
    disconnect_reason: str = "terminated",
    stopped_reason: str = "service_stopped",
    stop_keys: set[str] | None = None,
    unavailable_keys: set[str] | None = None,
) -> bool:
    """Update a generic session service (OpenVPN/IPsec) and its events.

    Each sample is ``{"key", "since", "fields"}``.  ``stop_keys`` are active
    keys whose backing service unit is stopped; ``unavailable_keys`` are keys
    that must stay active because their status could not be queried.
    """
    now = int(now if now is not None else time.time())
    section = state.setdefault(service, _empty_section())
    active = section.setdefault("active", {})
    events = section.setdefault("events", [])
    stop = set(stop_keys or ())
    unavailable = set(unavailable_keys or ())

    def close_session(key: str, session: dict, reason: str) -> None:
        since = max(0, _int(session.get("since")))
        event = {
            "service": service,
            "type": "disconnect",
            "time": now,
            "reason": reason,
            "duration_s": max(0, now - since),
        }
        for field in _SESSION_ACTIVE_KEYS:
            value = session.get(field)
            if value not in (None, ""):
                event[field] = _text(value, 200)
        events.append(event)
        _emit(emitted, event)
        del active[key]

    if not running:
        changed = False
        for key, session in list(active.items()):
            close_session(key, session, stopped_reason)
            changed = True
        if changed:
            _trim_events(events)
        return changed
    if not available:
        return False

    seen: set[str] = set()
    changed = False
    for sample in samples or []:
        if not isinstance(sample, dict):
            continue
        key = _text(sample.get("key"), 240)
        if not key or key in seen:
            continue
        seen.add(key)
        fields = _session_fields(sample.get("fields"))
        existing = active.get(key)
        if existing is None:
            since = max(0, _int(sample.get("since"))) or now
            session = {"since": since, **fields}
            active[key] = session
            event = {
                "service": service,
                "type": "connect",
                "time": since,
                **fields,
            }
            events.append(event)
            _emit(emitted, event)
            changed = True
        else:
            merged = {**existing, **fields}
            if merged != existing:
                active[key] = merged
                changed = True

    for key, session in list(active.items()):
        if key in seen or key in unavailable:
            continue
        close_session(
            key,
            session,
            stopped_reason if key in stop else disconnect_reason,
        )
        changed = True
    if changed:
        _trim_events(events)
    return changed


def recent_events(state: dict, limit: int = 20) -> list[dict]:
    normalized = normalize_state(state)
    events = [
        event
        for service in SERVICE_KEYS
        for event in normalized[service]["events"]
    ]
    events.sort(
        key=lambda item: (
            int(item.get("time") or 0),
            1 if item.get("type") == "disconnect" else 0,
        ),
        reverse=True,
    )
    return events[: max(1, min(int(limit), MAX_EVENTS))]


def event_matches(event: dict, query: object) -> bool:
    needle = str(query or "").strip().casefold()
    if not needle:
        return True
    service = str(event.get("service") or "")
    parts = [
        str(value)
        for key, value in event.items()
        if key not in ("type",)
    ]
    parts.append(SERVICE_LABELS.get(service, service))
    parts.append(REASON_LABELS.get(str(event.get("reason") or ""), ""))
    if event.get("type") == "connect":
        parts.append("verbunden")
    elif event.get("type") == "disconnect":
        parts.append("getrennt")
    return needle in " ".join(parts).casefold()


def search_events(state: dict, query: object = "", limit: int = 200) -> list[dict]:
    try:
        cap = max(1, min(int(limit), MAX_EVENTS))
    except (TypeError, ValueError):
        cap = 200
    found: list[dict] = []
    for event in recent_events(state, MAX_EVENTS):
        if event_matches(event, query):
            found.append(event)
            if len(found) >= cap:
                break
    return found


def format_event_line(event: dict, tz=None) -> str:
    """Format one event as a single-line key=value log record."""
    try:
        timestamp = float(event.get("time") or 0)
    except (TypeError, ValueError):
        timestamp = 0.0
    try:
        if tz is not None:
            moment = datetime.fromtimestamp(timestamp, tz=timezone.utc).astimezone(tz)
        else:
            moment = datetime.fromtimestamp(timestamp).astimezone()
        stamp = moment.isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        stamp = "1970-01-01T00:00:00+00:00"
    kind = _text(event.get("type"), 20).lower() or "event"
    service = _text(event.get("service"), 40) or "unknown"
    parts = [stamp, f"event={kind}", f"service={service}"]
    for field in _LOG_FIELD_ORDER:
        value = event.get(field)
        if value in (None, ""):
            continue
        parts.append(
            f"{field}={json.dumps(str(value), ensure_ascii=False)}"
        )
    if kind == "disconnect" or "duration_s" in event:
        parts.append(f"duration_s={max(0, _int(event.get('duration_s')))}")
    return " ".join(parts)


def wireguard_events(state: dict) -> list[dict]:
    return list(normalize_state(state)["wireguard"]["events"][::-1])


def openconnect_events(state: dict) -> list[dict]:
    events = normalize_state(state)["openconnect"]["events"]
    return [
        event
        for event in events[::-1]
        if event.get("type") not in ("connect", "disconnect")
        or _valid_oc_user(event.get("user"))
    ]


def service_events(state: dict, service: str) -> list[dict]:
    if service not in SERVICE_KEYS:
        return []
    return list(normalize_state(state)[service]["events"][::-1])


def active_counts(state: dict) -> dict:
    normalized = normalize_state(state)
    return {
        service: len(normalized[service]["active"])
        for service in SERVICE_KEYS
    }
