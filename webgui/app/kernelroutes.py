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


def summary(state: dict) -> dict:
    routes = state.get("routes") or []
    return {
        "routes": len(routes),
        "enabled": sum(1 for r in routes if r.get("enabled")),
        "default_routes": sum(1 for r in routes if is_default(r)),
        "ipv4": sum(1 for r in routes if r.get("family") == "ipv4"),
        "ipv6": sum(1 for r in routes if r.get("family") == "ipv6"),
    }
