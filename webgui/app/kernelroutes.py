"""Kernel static routes (main table, incl. default) for fw01 (Phase 20).

State lives in /etc/scutarius/kernel-routes.json version 1:

    {"version": 1,
     "routes": [{"id", "family": "ipv4"|"ipv6", "destination", "gateway",
                 "device", "metric", "onlink", "enabled", "description"}]}

These routes are applied directly with ``ip route replace`` in the kernel main
table (not FRR staticd) and restored at boot by scutarius-kernel-routes.service.
The root helper tracks applied routes in /run/scutarius-kernel-routes-state.json
for cleanup and rollback.
"""

from __future__ import annotations

import ipaddress
import json
import re
import uuid

STATE_FILE = "kernel-routes.json"
MAX_ROUTES = 100
ID_RE = re.compile(r"^[a-f0-9]{12}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}$")


class KernelRoutesError(ValueError):
    pass


def _bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "on", "yes", "ja")


def _int(value: object, what: str, default: int | None = None, minimum: int | None = None, maximum: int | None = None) -> int:
    if value is None or (isinstance(value, str) and not value.strip()):
        if default is None:
            raise KernelRoutesError(f"{what} fehlt")
        number = default
    else:
        if isinstance(value, bool):
            raise KernelRoutesError(f"{what} ist ungueltig")
        text = str(value).strip()
        if not re.fullmatch(r"-?\d+", text):
            raise KernelRoutesError(f"{what} ist ungueltig: {value!r}")
        number = int(text)
    if minimum is not None and number < minimum:
        raise KernelRoutesError(f"{what} muss mindestens {minimum} sein")
    if maximum is not None and number > maximum:
        raise KernelRoutesError(f"{what} darf hoechstens {maximum} sein")
    return number


def _text(value: object, what: str, max_len: int) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if len(text) > max_len:
        raise KernelRoutesError(f"{what} darf hoechstens {max_len} Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise KernelRoutesError(f"{what} enthaelt Steuerzeichen")
    return text


def _ident(value: object) -> str:
    ident = str(value or "").strip().lower() or uuid.uuid4().hex[:12]
    if not ID_RE.fullmatch(ident):
        raise KernelRoutesError(f"Ungueltige Routen-ID {value!r}")
    return ident


def is_default(route: dict) -> bool:
    return str(route.get("destination") or "") in ("0.0.0.0/0", "::/0")


def normalize_route(raw: object, interfaces: list[str] | set[str] | None = None) -> dict:
    if not isinstance(raw, dict):
        raise KernelRoutesError("Kernel-Route ist korrupt")
    ident = _ident(raw.get("id"))
    family_hint = str(raw.get("family") or "").strip().lower()
    if family_hint in ("auto", "automatisch"):
        family_hint = ""
    if family_hint and family_hint not in ("ipv4", "ipv6"):
        raise KernelRoutesError("Familie muss ipv4 oder ipv6 sein")
    raw_dest = str(raw.get("destination") or "").strip()
    if not raw_dest:
        raise KernelRoutesError("Ziel (CIDR) fehlt")
    if raw_dest.lower() == "default":
        family = family_hint or "ipv4"
        destination = "0.0.0.0/0" if family == "ipv4" else "::/0"
    else:
        try:
            network = ipaddress.ip_network(raw_dest, strict=False)
        except ValueError as exc:
            raise KernelRoutesError(f"Ungueltiges Ziel (CIDR erwartet): {raw_dest!r}") from exc
        family = f"ipv{network.version}"
        if family_hint and family_hint != family:
            raise KernelRoutesError(f"Ziel {raw_dest!r} passt nicht zu {family_hint}")
        destination = str(network)
    version = 4 if family == "ipv4" else 6

    gateway = str(raw.get("gateway") or "").strip()
    if gateway:
        try:
            address = ipaddress.ip_address(gateway)
        except ValueError as exc:
            raise KernelRoutesError(f"Ungueltiges Gateway: {gateway!r}") from exc
        if address.version != version:
            raise KernelRoutesError(f"Gateway {gateway!r} muss IPv{version} sein")
        if address.is_loopback or address.is_multicast or address.is_unspecified:
            raise KernelRoutesError(f"Gateway {gateway!r} ist nicht verwendbar")
        gateway = str(address)

    device = str(raw.get("device") or "").strip()
    if device:
        if not IFACE_RE.fullmatch(device) or device == "lo":
            raise KernelRoutesError(f"Ungueltiges Interface {device!r}")
        if interfaces is not None and device not in set(interfaces):
            raise KernelRoutesError(f"Unbekanntes Interface {device!r}")
    if not gateway and not device:
        raise KernelRoutesError("Gateway oder Interface muss angegeben werden")

    metric = _int(raw.get("metric"), "Metrik", 100, 1, 65535)
    onlink = _bool(raw.get("onlink"), False)
    if onlink and not (gateway and device):
        raise KernelRoutesError("ONLINK benoetigt Gateway und Interface")
    return {
        "id": ident,
        "family": family,
        "destination": destination,
        "gateway": gateway,
        "device": device,
        "metric": metric,
        "onlink": onlink,
        "enabled": _bool(raw.get("enabled"), True),
        "description": _text(raw.get("description"), "Beschreibung", 80),
    }


def default_state() -> dict:
    return {"version": 1, "routes": []}


def normalize_state(raw: object, interfaces: list[str] | set[str] | None = None) -> dict:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise KernelRoutesError("Kernel-Routen-State ist korrupt")
    raw_routes = raw.get("routes")
    if raw_routes is None:
        raw_routes = []
    if not isinstance(raw_routes, list):
        raise KernelRoutesError("routes muss eine Liste sein")
    if len(raw_routes) > MAX_ROUTES:
        raise KernelRoutesError(f"Hoechstens {MAX_ROUTES} Kernel-Routen erlaubt")
    routes: list[dict] = []
    ids: set[str] = set()
    keys: set[tuple[str, int]] = set()
    for item in raw_routes:
        route = normalize_route(item, interfaces)
        if route["id"] in ids:
            raise KernelRoutesError(f"Doppelte Routen-ID {route['id']}")
        key = (route["destination"], route["metric"])
        if key in keys:
            raise KernelRoutesError(
                f"Doppelte Route {route['destination']} mit Metrik {route['metric']}"
            )
        ids.add(route["id"])
        keys.add(key)
        routes.append(route)
    routes.sort(key=sort_key)
    return {"version": 1, "routes": routes}


def sort_key(route: dict) -> tuple:
    network = ipaddress.ip_network(route["destination"], strict=False)
    return (
        0 if route["family"] == "ipv4" else 1,
        0 if network.prefixlen == 0 else 1,
        int(network.network_address),
        network.prefixlen,
        int(route["metric"]),
        route["id"],
    )


def find_route(state: dict, route_id: str) -> dict | None:
    ident = str(route_id or "").strip().lower()
    return next((r for r in state.get("routes") or [] if r.get("id") == ident), None)


def route_spec(route: dict) -> dict:
    return {
        "family": route["family"],
        "destination": route["destination"],
        "gateway": route.get("gateway", ""),
        "device": route.get("device", ""),
        "metric": int(route.get("metric", 100)),
        "onlink": bool(route.get("onlink", False)),
    }


def spec_key(spec: dict) -> tuple:
    return (
        str(spec.get("family") or ""),
        str(spec.get("destination") or ""),
        str(spec.get("gateway") or ""),
        str(spec.get("device") or ""),
        int(spec.get("metric") or 0),
        bool(spec.get("onlink", False)),
    )


def render_command(route: dict, action: str = "replace") -> list[str]:
    if action not in ("replace", "del"):
        raise KernelRoutesError("Aktion muss replace oder del sein")
    family = str(route.get("family") or "")
    destination = str(route.get("destination") or "")
    if family not in ("ipv4", "ipv6") or not destination:
        raise KernelRoutesError("Route fuer ip-Befehl unvollstaendig")
    command = ["ip", "-6" if family == "ipv6" else "-4", "route", "replace" if action == "replace" else "del", destination]
    gateway = str(route.get("gateway") or "")
    device = str(route.get("device") or "")
    if gateway:
        command += ["via", gateway]
    if device:
        command += ["dev", device]
    if action == "replace" and gateway and route.get("onlink"):
        command += ["onlink"]
    metric = _int(route.get("metric"), "Metrik", 100, 1, 65535)
    command += ["metric", str(metric)]
    return command


def _live_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        text = str(value).strip()
        return int(text) if text else None
    except (TypeError, ValueError):
        return None


def _live_destination(value: object, family: str) -> str:
    text = str(value or "").strip()
    if not text or text == "default":
        return "0.0.0.0/0" if family == "ipv4" else "::/0"
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return text


def _live_base_route(item: dict, family: str) -> dict:
    flags = [str(flag).lower() for flag in (item.get("flags") or []) if str(flag).strip()]
    route_type = str(item.get("type") or "unicast").strip().lower() or "unicast"
    return {
        "family": family,
        "destination": _live_destination(item.get("dst"), family),
        "gateway": str(item.get("gateway") or "").strip(),
        "device": str(item.get("dev") or "").strip(),
        "protocol": str(item.get("protocol") or "boot").strip().lower() or "boot",
        "metric": _live_int(item.get("metric")),
        "scope": str(item.get("scope") or "").strip().lower(),
        "prefsrc": str(item.get("prefsrc") or "").strip(),
        "type": route_type,
        "flags": flags,
        "onlink": "onlink" in flags,
        "pref": str(item.get("pref") or "").strip().lower(),
        "expires": _live_int(item.get("expires")),
        "mtu": _live_int(item.get("mtu")),
        "nexthop_index": 0,
        "nexthop_count": 0,
        "managed": False,
    }


def _live_sort_key(route: dict) -> tuple:
    family = 0 if route.get("family") == "ipv4" else 1
    destination = str(route.get("destination") or "")
    try:
        network = ipaddress.ip_network(destination, strict=False)
        network_key: tuple = (
            0 if network.prefixlen == 0 else 1,
            int(network.network_address),
            network.prefixlen,
        )
    except ValueError:
        network_key = (2, 0, 0, destination)
    metric = route.get("metric")
    return (
        family,
        network_key,
        int(metric) if isinstance(metric, int) else 10**9,
        str(route.get("protocol") or ""),
        str(route.get("device") or ""),
        str(route.get("gateway") or ""),
        int(route.get("nexthop_index") or 0),
    )


def parse_live_routes(payload: object, family: str = "ipv4") -> list[dict]:
    """Parse ``ip -j route show table main`` JSON into read-only rows.

    Dynamic routes (DHCP, RA, BGP/OSPF, FRR) are included unchanged; multipath
    entries are expanded into one row per nexthop so each gateway/interface is
    visible. No route is modified or saved.
    """
    fam = str(family or "").strip().lower()
    if fam in ("v4", "4", "ipv4"):
        fam = "ipv4"
    elif fam in ("v6", "6", "ipv6"):
        fam = "ipv6"
    else:
        raise KernelRoutesError("Familie muss ipv4 oder ipv6 sein")
    data = payload
    if isinstance(payload, str):
        text = payload.strip()
        if not text:
            return []
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise KernelRoutesError("ip -j route lieferte ungueltiges JSON") from exc
    if data is None:
        return []
    if not isinstance(data, list):
        raise KernelRoutesError("ip -j route lieferte keine Liste")
    routes: list[dict] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        base = _live_base_route(item, fam)
        nexthops = item.get("nexthops")
        if isinstance(nexthops, list) and nexthops:
            count = 0
            for index, nh in enumerate(nexthops, start=1):
                if not isinstance(nh, dict):
                    continue
                row = dict(base)
                row["gateway"] = str(nh.get("gateway") or "").strip()
                row["device"] = str(nh.get("dev") or "").strip()
                row["metric"] = _live_int(nh.get("metric")) if nh.get("metric") is not None else base["metric"]
                nh_flags = [str(flag).lower() for flag in (nh.get("flags") or []) if str(flag).strip()]
                if nh_flags:
                    row["flags"] = list(dict.fromkeys([*row["flags"], *nh_flags]))
                row["onlink"] = "onlink" in row["flags"]
                row["nexthop_index"] = index
                row["nexthop_count"] = len(nexthops)
                if nh.get("weight") is not None:
                    row["weight"] = _live_int(nh.get("weight"))
                routes.append(row)
                count += 1
            for row in routes[-count:] if count else []:
                row["nexthop_count"] = count
            continue
        routes.append(base)
    return sorted(routes, key=_live_sort_key)


def live_route_is_managed(route: dict, specs: list[dict]) -> bool:
    if not isinstance(route, dict) or not isinstance(specs, list):
        return False
    family = str(route.get("family") or "")
    destination = str(route.get("destination") or "")
    gateway = str(route.get("gateway") or "")
    device = str(route.get("device") or "")
    metric = int(route.get("metric") or 0)
    onlink = bool(route.get("onlink"))
    for spec in specs:
        if not isinstance(spec, dict):
            continue
        if str(spec.get("family") or "") != family:
            continue
        if str(spec.get("destination") or "") != destination:
            continue
        if str(spec.get("gateway") or "") != gateway:
            continue
        if str(spec.get("device") or "") != device:
            continue
        if int(spec.get("metric") or 0) != metric:
            continue
        if bool(spec.get("onlink")) != onlink:
            continue
        return True
    return False


def summary(state: dict) -> dict:
    routes = state.get("routes") or []
    return {
        "routes": len(routes),
        "enabled": sum(1 for r in routes if r.get("enabled")),
        "default_routes": sum(1 for r in routes if is_default(r)),
        "ipv4": sum(1 for r in routes if r.get("family") == "ipv4"),
        "ipv6": sum(1 for r in routes if r.get("family") == "ipv6"),
    }
