"""Routing state (static routes, prefix/community lists, route-maps, BGP/OSPF)
and FRR configuration renderer for fw01.

All values are re-validated on the root side. The root helper validates the
rendered configuration with ``vtysh -C -f`` before applying it.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import uuid

NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
IF_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,14}$")
DESC_RE = re.compile(r"[^A-Za-z0-9 ._:/-]")
WELL_KNOWN_COMMUNITIES = {
    "internet",
    "no-export",
    "no-advertise",
    "local-as",
    "no-peer",
}
BGP_REDISTRIBUTE_SOURCES = {
    "ipv4": ("connected", "static", "ospf"),
    "ipv6": ("connected", "static", "ospf6"),
}
OSPF_REDISTRIBUTE_SOURCES = ("connected", "static", "bgp")


class RoutingError(ValueError):
    pass


def default_routing() -> dict:
    return {
        "version": 1,
        "static_routes": [],
        "prefix_lists": [],
        "community_lists": [],
        "route_maps": [],
        "bgp": {
            "enabled": False,
            "asn": 65001,
            "router_id": "",
            "neighbors": [],
            "networks": [],
            "redistribute": [],
        },
        "ospf": {
            "enabled": False,
            "router_id": "",
            "networks": [],
            "passive_interfaces": [],
            "redistribute": [],
            "area_filters": [],
        },
        "ospf6": {
            "enabled": False,
            "router_id": "",
            "interfaces": [],
            "redistribute": [],
            "area_filters": [],
        },
    }


FRR_MANAGED_DAEMONS = ("bgpd", "ospfd", "ospf6d")


def _frr_has_static_routes(state: dict) -> bool:
    return any(
        isinstance(item, dict) and _bool(item.get("enabled"), True)
        for item in (state.get("static_routes") or [])
    )


def frr_daemon_flags(state: dict) -> dict[str, bool]:
    """Return which configurable FRR daemons are required by the routing state.

    zebra, mgmtd and staticd are always started by FRR's init script whenever
    frr.service runs; only bgpd, ospfd and ospf6d can be switched individually.
    """
    state = state if isinstance(state, dict) else {}
    bgp = state.get("bgp") if isinstance(state.get("bgp"), dict) else {}
    ospf = state.get("ospf") if isinstance(state.get("ospf"), dict) else {}
    ospf6 = state.get("ospf6") if isinstance(state.get("ospf6"), dict) else {}
    return {
        "bgpd": _bool(bgp.get("enabled"), False),
        "ospfd": _bool(ospf.get("enabled"), False),
        "ospf6d": _bool(ospf6.get("enabled"), False),
    }


def frr_required_daemons(state: dict) -> list[str]:
    """Return daemons expected to run while FRR is active (incl. always-on staticd)."""
    if not frr_needed(state):
        return []
    flags = frr_daemon_flags(state)
    return [daemon for daemon in FRR_MANAGED_DAEMONS if flags.get(daemon)] + ["staticd"]


def frr_needed(state: dict) -> bool:
    """FRR is only needed for active BGP/OSPF/OSPFv3 or enabled static routes."""
    return bool(_frr_has_static_routes(state) or any(frr_daemon_flags(state).values()))


def render_frr_daemons(template: str, state: dict) -> str:
    """Update managed daemon switches in /etc/frr/daemons from routing state."""
    flags = frr_daemon_flags(state)
    lines: list[str] = []
    seen: set[str] = set()
    for line in str(template or "").splitlines():
        match = re.match(r"^([a-z0-9_]+)=", line)
        if match and match.group(1) in FRR_MANAGED_DAEMONS:
            name = match.group(1)
            if name in seen:
                continue
            seen.add(name)
            lines.append(f"{name}={'yes' if flags.get(name) else 'no'}")
        elif match and match.group(1) == "staticd":
            # staticd is always started by frrinit.sh when frr runs; drop stale switches.
            continue
        else:
            lines.append(line)
    for daemon in FRR_MANAGED_DAEMONS:
        if daemon not in seen:
            lines.append(f"{daemon}={'yes' if flags.get(daemon) else 'no'}")
    return "\n".join(lines) + "\n"


def _bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _int(
    value: object,
    what: str,
    default: int | None = None,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if value is None or (isinstance(value, str) and not value.strip()):
        if default is None:
            raise RoutingError(f"{what} fehlt")
        number = default
    else:
        if isinstance(value, bool):
            raise RoutingError(f"{what} ist ungueltig")
        try:
            text = str(value).strip()
            if not re.fullmatch(r"-?\d+", text):
                raise ValueError(text)
            number = int(text)
        except (TypeError, ValueError) as exc:
            raise RoutingError(f"{what} ist ungueltig: {value!r}") from exc
    if minimum is not None and number < minimum:
        raise RoutingError(f"{what} muss mindestens {minimum} sein")
    if maximum is not None and number > maximum:
        raise RoutingError(f"{what} darf hoechstens {maximum} sein")
    return number


def _desc(value: object, limit: int = 64) -> str:
    return DESC_RE.sub("", str(value or "")).strip()[:limit]


def _ident(value: object) -> str:
    ident = str(value or "").strip()[:32]
    return ident or uuid.uuid4().hex[:12]


def _name(value: object, what: str) -> str:
    name = str(value or "").strip()
    if not NAME_RE.fullmatch(name):
        raise RoutingError(f"Ungueltiger {what}-Name {value!r} (A-Z a-z 0-9 _ -, max. 32)")
    return name


def _iface(value: object, what: str) -> str:
    name = str(value or "").strip().lower()
    if not IF_RE.fullmatch(name) or name == "lo":
        raise RoutingError(f"Ungueltiges {what}-Interface {value!r}")
    return name


def _ip(value: object, what: str, version: int | None = None) -> str:
    try:
        addr = ipaddress.ip_address(str(value or "").strip())
    except ValueError as exc:
        raise RoutingError(f"Ungueltige {what}: {value!r}") from exc
    if version is not None and addr.version != version:
        raise RoutingError(f"{what} muss IPv{version} sein")
    return str(addr)


def _network(value: object, what: str, family: str | None = None) -> tuple[str, str]:
    try:
        net = ipaddress.ip_network(str(value or "").strip(), strict=False)
    except ValueError as exc:
        raise RoutingError(f"Ungueltiges {what}: {value!r}") from exc
    fam = f"ipv{net.version}"
    if family is not None and fam != family:
        raise RoutingError(f"{what} {value!r} passt nicht zu {family}")
    return str(net), fam


def _area(value: object, what: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise RoutingError(f"{what} fehlt (z. B. 0.0.0.0)")
    try:
        if re.fullmatch(r"\d+", text):
            addr = ipaddress.IPv4Address(int(text))
        else:
            addr = ipaddress.ip_address(text)
    except (ValueError, ipaddress.AddressValueError) as exc:
        raise RoutingError(f"Ungueltige {what}: {value!r}") from exc
    if addr.version != 4:
        raise RoutingError(f"{what} muss eine IPv4-Adresse sein (z. B. 0.0.0.0)")
    return str(addr)


def _community_token(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        raise RoutingError("Community-Eintrag darf nicht leer sein")
    if text.lower() in WELL_KNOWN_COMMUNITIES:
        return text.lower()
    match = re.fullmatch(r"(\d{1,5}):(\d{1,5})", text)
    if not match:
        raise RoutingError(f"Ungueltige Community: {value!r} (z. B. 65001:100 oder no-export)")
    high, low = int(match.group(1)), int(match.group(2))
    if not (0 <= high <= 65535 and 0 <= low <= 65535):
        raise RoutingError(f"Community-Werte muessen 0-65535 sein: {value!r}")
    return f"{high}:{low}"


def _community_tokens(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        parts = [part for part in re.split(r"[,\s]+", value.strip()) if part]
    elif isinstance(value, (list, tuple, set)):
        parts = [str(part).strip() for part in value if str(part).strip()]
    else:
        raise RoutingError("Community-Liste ist ungueltig")
    result: list[str] = []
    for part in parts:
        token = _community_token(part)
        if token not in result:
            result.append(token)
    return result


def _normalize_static_routes(raw: object) -> list[dict]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise RoutingError("static_routes muss eine Liste sein")
    result: list[dict] = []
    ids: set[str] = set()
    seen: set[tuple[str, str, int]] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise RoutingError("Statische Route ist ungueltig")
        ident = _ident(item.get("id"))
        if ident in ids:
            raise RoutingError(f"Doppelte ID bei statischer Route: {ident}")
        ids.add(ident)
        prefix, family = _network(item.get("prefix"), "Statische Route (Prefix)")
        if item.get("family") and str(item.get("family")).lower() != family:
            raise RoutingError(f"Statische Route {prefix}: Familie passt nicht")
        via = _ip(item.get("via"), "Next-Hop", 4 if family == "ipv4" else 6)
        distance = _int(item.get("distance"), "Distanz", 1, 1, 255)
        key = (prefix, via, distance)
        if key in seen:
            raise RoutingError(f"Statische Route {prefix} via {via} (Distanz {distance}) ist doppelt")
        seen.add(key)
        result.append(
            {
                "id": ident,
                "family": family,
                "prefix": prefix,
                "via": via,
                "distance": distance,
                "desc": _desc(item.get("desc")),
                "enabled": _bool(item.get("enabled"), True),
            }
        )
    return result


def _normalize_prefix_lists(raw: object) -> list[dict]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise RoutingError("prefix_lists muss eine Liste sein")
    result: list[dict] = []
    names: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise RoutingError("Prefix-Liste ist ungueltig")
        name = _name(item.get("name"), "Prefix-Liste")
        if name in names:
            raise RoutingError(f"Doppelte Prefix-Liste {name}")
        names.add(name)
        family = str(item.get("family") or "ipv4").strip().lower()
        if family not in ("ipv4", "ipv6"):
            raise RoutingError(f"Prefix-Liste {name}: Familie muss ipv4 oder ipv6 sein")
        max_prefix = 32 if family == "ipv4" else 128
        raw_entries = item.get("entries")
        if not isinstance(raw_entries, list) or not raw_entries:
            raise RoutingError(f"Prefix-Liste {name} benoetigt mindestens einen Eintrag")
        entries: list[dict] = []
        seqs: set[int] = set()
        for entry in raw_entries:
            if not isinstance(entry, dict):
                raise RoutingError(f"Prefix-Liste {name}: Eintrag ist ungueltig")
            seq = _int(entry.get("seq"), f"Prefix-Liste {name} Sequenz", minimum=1, maximum=4294967295)
            if seq in seqs:
                raise RoutingError(f"Prefix-Liste {name}: Sequenz {seq} ist doppelt")
            seqs.add(seq)
            action = str(entry.get("action") or "permit").strip().lower()
            if action not in ("permit", "deny"):
                raise RoutingError(f"Prefix-Liste {name}: Aktion muss permit oder deny sein")
            prefix, fam = _network(entry.get("prefix"), f"Prefix-Liste {name} Prefix", family)
            network = ipaddress.ip_network(prefix)
            ge_raw = entry.get("ge")
            le_raw = entry.get("le")
            ge = None if ge_raw in (None, "") else _int(ge_raw, "ge", minimum=1, maximum=max_prefix)
            le = None if le_raw in (None, "") else _int(le_raw, "le", minimum=1, maximum=max_prefix)
            if ge is not None and ge < network.prefixlen:
                raise RoutingError(
                    f"Prefix-Liste {name}: ge ({ge}) muss >= Prefix-Laenge ({network.prefixlen}) sein"
                )
            if le is not None and le < network.prefixlen:
                raise RoutingError(
                    f"Prefix-Liste {name}: le ({le}) muss >= Prefix-Laenge ({network.prefixlen}) sein"
                )
            if ge is not None and le is not None and ge > le:
                raise RoutingError(f"Prefix-Liste {name}: ge ({ge}) darf nicht groesser als le ({le}) sein")
            entries.append(
                {
                    "seq": seq,
                    "action": action,
                    "prefix": prefix,
                    "ge": ge,
                    "le": le,
                }
            )
        entries.sort(key=lambda entry: entry["seq"])
        result.append(
            {
                "name": name,
                "family": family,
                "desc": _desc(item.get("desc")),
                "entries": entries,
            }
        )
    return result


def _normalize_community_lists(raw: object) -> list[dict]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise RoutingError("community_lists muss eine Liste sein")
    result: list[dict] = []
    names: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise RoutingError("Community-Liste ist ungueltig")
        name = _name(item.get("name"), "Community-Liste")
        if name in names:
            raise RoutingError(f"Doppelte Community-Liste {name}")
        names.add(name)
        list_type = str(item.get("type") or "standard").strip().lower()
        if list_type not in ("standard", "expanded"):
            raise RoutingError(f"Community-Liste {name}: Typ muss standard oder expanded sein")
        raw_entries = item.get("entries")
        if not isinstance(raw_entries, list) or not raw_entries:
            raise RoutingError(f"Community-Liste {name} benoetigt mindestens einen Eintrag")
        entries: list[str] = []
        for entry in raw_entries:
            if list_type == "standard":
                token = _community_token(entry)
            else:
                token = str(entry or "").strip()
                if not token or len(token) > 128 or any(ord(ch) < 33 or ord(ch) > 126 for ch in token):
                    raise RoutingError(
                        f"Community-Liste {name}: ungueltiger Expanded-Ausdruck {entry!r}"
                    )
            if token not in entries:
                entries.append(token)
        result.append(
            {
                "name": name,
                "type": list_type,
                "desc": _desc(item.get("desc")),
                "entries": entries,
            }
        )
    return result


def _inline_prefix_list_name(map_name: str, seq: object) -> str:
    digest = hashlib.sha1(f"{map_name}:{seq}".encode("utf-8")).hexdigest()[:8]
    return f"scutrm_{digest}_{seq}"


def _normalize_route_maps(
    raw: object,
    prefix_lists: dict[str, dict],
    community_lists: dict[str, dict],
) -> list[dict]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise RoutingError("route_maps muss eine Liste sein")
    result: list[dict] = []
    names: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise RoutingError("Route-Map ist ungueltig")
        name = _name(item.get("name"), "Route-Map")
        if name in names:
            raise RoutingError(f"Doppelte Route-Map {name}")
        names.add(name)
        raw_entries = item.get("entries") or []
        if not isinstance(raw_entries, list):
            raise RoutingError(f"Route-Map {name}: Sequenzen muessen eine Liste sein")
        entries: list[dict] = []
        seqs: set[int] = set()
        families: set[str] = set()
        for entry in raw_entries:
            if not isinstance(entry, dict):
                raise RoutingError(f"Route-Map {name}: Sequenz ist ungueltig")
            seq = _int(entry.get("seq"), f"Route-Map {name} Sequenz", minimum=1, maximum=65535)
            if seq in seqs:
                raise RoutingError(f"Route-Map {name}: Sequenz {seq} ist doppelt")
            seqs.add(seq)
            action = str(entry.get("action") or "permit").strip().lower()
            if action not in ("permit", "deny"):
                raise RoutingError(f"Route-Map {name}: Aktion muss permit oder deny sein")
            match_prefix_list = str(entry.get("match_prefix_list") or "").strip()
            if match_prefix_list:
                if match_prefix_list not in prefix_lists:
                    raise RoutingError(
                        f"Route-Map {name} Sequenz {seq}: Prefix-Liste {match_prefix_list!r} existiert nicht"
                    )
            match_community_list = str(entry.get("match_community_list") or "").strip()
            if match_community_list:
                if match_community_list not in community_lists:
                    raise RoutingError(
                        f"Route-Map {name} Sequenz {seq}: Community-Liste {match_community_list!r} existiert nicht"
                    )
            raw_match_prefix = str(entry.get("match_prefix") or "").strip()
            match_prefix = ""
            match_ge: int | None = None
            match_le: int | None = None
            seq_family = ""
            if raw_match_prefix:
                if match_prefix_list:
                    raise RoutingError(
                        f"Route-Map {name} Sequenz {seq}: entweder Match-Prefix oder Prefix-Liste angeben"
                    )
                match_prefix, seq_family = _network(
                    raw_match_prefix, f"Route-Map {name} Sequenz {seq} Match-Prefix"
                )
                max_prefix = 32 if seq_family == "ipv4" else 128
                network = ipaddress.ip_network(match_prefix)
                ge_raw = entry.get("match_ge")
                le_raw = entry.get("match_le")
                match_ge = (
                    None
                    if ge_raw in (None, "")
                    else _int(ge_raw, "Prefix-Laenge ge", minimum=1, maximum=max_prefix)
                )
                match_le = (
                    None
                    if le_raw in (None, "")
                    else _int(le_raw, "Prefix-Laenge le", minimum=1, maximum=max_prefix)
                )
                if match_ge is not None and match_ge < network.prefixlen:
                    raise RoutingError(
                        f"Route-Map {name} Sequenz {seq}: ge ({match_ge}) muss >= Prefix-Laenge ({network.prefixlen}) sein"
                    )
                if match_le is not None and match_le < network.prefixlen:
                    raise RoutingError(
                        f"Route-Map {name} Sequenz {seq}: le ({match_le}) muss >= Prefix-Laenge ({network.prefixlen}) sein"
                    )
                if match_ge is not None and match_le is not None and match_ge > match_le:
                    raise RoutingError(
                        f"Route-Map {name} Sequenz {seq}: ge ({match_ge}) darf nicht groesser als le ({match_le}) sein"
                    )
                generated = _inline_prefix_list_name(name, seq)
                if generated in prefix_lists:
                    raise RoutingError(
                        f"Route-Map {name} Sequenz {seq}: generierter Prefix-Listen-Name {generated!r} ist bereits vergeben"
                    )
            elif entry.get("match_ge") not in (None, "") or entry.get("match_le") not in (None, ""):
                raise RoutingError(
                    f"Route-Map {name} Sequenz {seq}: Prefix-Laenge ge/le benoetigt Match-Prefix"
                )
            elif match_prefix_list:
                seq_family = str(prefix_lists[match_prefix_list]["family"])
            if seq_family:
                families.add(seq_family)

            def _opt_int(key: str, what: str) -> int | None:
                value = entry.get(key)
                if value in (None, ""):
                    return None
                return _int(value, what, minimum=0, maximum=4294967295)

            set_local_pref = _opt_int("set_local_pref", "local-preference")
            set_metric = _opt_int("set_metric", "Metric")
            set_community = _community_tokens(entry.get("set_community"))
            if len(set_community) > 16:
                raise RoutingError(
                    f"Route-Map {name} Sequenz {seq}: hoechstens 16 set-community Werte"
                )
            additive = _bool(entry.get("set_community_additive"), False) and bool(set_community)
            next_hop = str(entry.get("set_next_hop") or "").strip()
            if next_hop:
                next_hop = _ip(next_hop, "set next-hop")
                if seq_family:
                    nh_family = "ipv4" if ":" not in next_hop else "ipv6"
                    if nh_family != seq_family:
                        raise RoutingError(
                            f"Route-Map {name} Sequenz {seq}: Next-Hop-Familie passt nicht zur Prefix-Liste"
                        )
            entries.append(
                {
                    "seq": seq,
                    "action": action,
                    "match_prefix_list": match_prefix_list,
                    "match_prefix": match_prefix,
                    "match_ge": match_ge,
                    "match_le": match_le,
                    "match_community_list": match_community_list,
                    "set_local_pref": set_local_pref,
                    "set_metric": set_metric,
                    "set_community": set_community,
                    "set_community_additive": additive,
                    "set_next_hop": next_hop,
                }
            )
        if len(families) > 1:
            raise RoutingError(
                f"Route-Map {name}: IPv4- und IPv6-Prefix-Matches duerfen nicht gemischt werden"
            )
        entries.sort(key=lambda entry: entry["seq"])
        result.append(
            {
                "name": name,
                "desc": _desc(item.get("desc")),
                "family": next(iter(families), ""),
                "entries": entries,
            }
        )
    return result


def _normalize_area_filters(
    raw: object,
    prefix_lists: dict[str, dict],
    family: str,
    what: str,
) -> list[dict]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise RoutingError(f"{what}: area_filters muss eine Liste sein")
    result: list[dict] = []
    ids: set[str] = set()
    seen: set[tuple[str, str]] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise RoutingError(f"{what}-Area-Filter ist ungueltig")
        ident = _ident(item.get("id"))
        if ident in ids:
            raise RoutingError(f"Doppelte ID bei {what}-Area-Filter: {ident}")
        ids.add(ident)
        area = _area(item.get("area"), f"{what}-Area-Filter Area")
        direction = str(item.get("direction") or "out").strip().lower()
        if direction not in ("in", "out"):
            raise RoutingError(f"{what}-Area-Filter: Richtung muss in oder out sein")
        pl_name = str(item.get("prefix_list") or "").strip()
        if not pl_name:
            raise RoutingError(f"{what}-Area-Filter: Prefix-Liste fehlt")
        pl = prefix_lists.get(pl_name)
        if pl is None:
            raise RoutingError(
                f"{what}-Area-Filter: Prefix-Liste {pl_name!r} existiert nicht"
            )
        if pl["family"] != family:
            raise RoutingError(
                f"{what}-Area-Filter: Prefix-Liste {pl_name!r} muss Familie {family} haben"
            )
        key = (area, direction)
        if key in seen:
            raise RoutingError(
                f"{what}-Area-Filter: fuer Area {area} Richtung {direction} existiert bereits ein Filter"
            )
        seen.add(key)
        result.append(
            {
                "id": ident,
                "area": area,
                "direction": direction,
                "prefix_list": pl_name,
                "desc": _desc(item.get("desc")),
                "enabled": _bool(item.get("enabled"), True),
            }
        )
    return result


def normalize_routing(data: object, interface_names: list[str] | None = None) -> dict:
    if not isinstance(data, dict):
        raise RoutingError("Routing-Zustand ist ungueltig")
    prefix_lists = _normalize_prefix_lists(data.get("prefix_lists"))
    community_lists = _normalize_community_lists(data.get("community_lists"))
    prefix_by_name = {item["name"]: item for item in prefix_lists}
    community_by_name = {item["name"]: item for item in community_lists}
    route_maps = _normalize_route_maps(data.get("route_maps"), prefix_by_name, community_by_name)
    route_maps_by_name = {item["name"]: item for item in route_maps}
    static_routes = _normalize_static_routes(data.get("static_routes"))

    allowed_ifaces = set(interface_names or [])
    allowed_ifaces.add("wg0")

    def _iface_checked(value: object, what: str) -> str:
        name = _iface(value, what)
        if interface_names is not None and name not in allowed_ifaces:
            raise RoutingError(f"{what}-Interface {name!r} ist nicht konfiguriert")
        return name

    def _route_map_ref(
        value: object, what: str, family: str = "", require_entries: bool = True
    ) -> str:
        name = str(value or "").strip()
        if not name:
            return ""
        route_map = route_maps_by_name.get(name)
        if route_map is None:
            raise RoutingError(f"{what}: Route-Map {name!r} existiert nicht")
        if require_entries and not route_map["entries"]:
            raise RoutingError(f"{what}: Route-Map {name!r} hat noch keine Sequenzen")
        map_family = str(route_map.get("family") or "")
        if family and map_family and map_family != family:
            raise RoutingError(
                f"{what}: Route-Map {name!r} ist fuer {map_family} definiert, nicht fuer {family}"
            )
        return name

    def _prefix_list_ref(value: object, what: str, family: str) -> str:
        name = str(value or "").strip()
        if not name:
            return ""
        prefix_list = prefix_by_name.get(name)
        if prefix_list is None:
            raise RoutingError(f"{what}: Prefix-Liste {name!r} existiert nicht")
        if prefix_list["family"] != family:
            raise RoutingError(
                f"{what}: Prefix-Liste {name!r} muss Familie {family} haben"
            )
        return name

    def _router_id(value: object, what: str) -> str:
        text = str(value or "").strip()
        if not text:
            return ""
        addr = _ip(text, what, 4)
        if addr == "0.0.0.0":
            raise RoutingError(f"{what} darf nicht 0.0.0.0 sein")
        return addr

    # BGP
    bgp_raw = data.get("bgp") if isinstance(data.get("bgp"), dict) else {}
    bgp = {
        "enabled": _bool(bgp_raw.get("enabled"), False),
        "asn": _int(bgp_raw.get("asn"), "BGP-ASN", 65001, 1, 4294967295),
        "router_id": _router_id(bgp_raw.get("router_id"), "BGP-Router-ID"),
        "neighbors": [],
        "networks": [],
        "redistribute": [],
    }
    neighbor_ids: set[str] = set()
    neighbor_addrs: set[str] = set()
    for raw in bgp_raw.get("neighbors") or []:
        if not isinstance(raw, dict):
            raise RoutingError("BGP-Neighbor ist ungueltig")
        ident = _ident(raw.get("id"))
        if ident in neighbor_ids:
            raise RoutingError(f"Doppelte ID bei BGP-Neighbor: {ident}")
        neighbor_ids.add(ident)
        address = _ip(raw.get("address"), "BGP-Neighbor-Adresse")
        if address in neighbor_addrs:
            raise RoutingError(f"BGP-Neighbor {address} ist doppelt")
        neighbor_addrs.add(address)
        family = "ipv4" if ":" not in address else "ipv6"
        remote_as = _int(raw.get("remote_as"), f"Remote-AS fuer {address}", minimum=1, maximum=4294967295)
        update_source = str(raw.get("update_source") or "").strip()
        if update_source:
            update_source = _iface_checked(update_source, "BGP Update-Source")
        password = str(raw.get("password") or "")
        if password:
            if len(password) > 80 or any(ord(ch) < 33 or ord(ch) > 126 for ch in password):
                raise RoutingError(
                    f"BGP-Passwort fuer {address}: 1-80 druckbare ASCII-Zeichen ohne Leerzeichen"
                )
        ebgp_multihop = _int(raw.get("ebgp_multihop"), "eBGP-Multihop", 0, 0, 255)
        next_hop_self = _bool(raw.get("next_hop_self"), False)
        route_map_in = _route_map_ref(
            raw.get("route_map_in"), f"BGP-Neighbor {address} route-map in", family
        )
        route_map_out = _route_map_ref(
            raw.get("route_map_out"), f"BGP-Neighbor {address} route-map out", family
        )
        prefix_list_in = _prefix_list_ref(
            raw.get("prefix_list_in"),
            f"BGP-Neighbor {address} Prefix-Liste in",
            family,
        )
        prefix_list_out = _prefix_list_ref(
            raw.get("prefix_list_out"),
            f"BGP-Neighbor {address} Prefix-Liste out",
            family,
        )
        bgp["neighbors"].append(
            {
                "id": ident,
                "address": address,
                "family": family,
                "remote_as": remote_as,
                "description": _desc(raw.get("description")),
                "update_source": update_source,
                "password": password,
                "ebgp_multihop": ebgp_multihop,
                "next_hop_self": next_hop_self,
                "route_map_in": route_map_in,
                "route_map_out": route_map_out,
                "prefix_list_in": prefix_list_in,
                "prefix_list_out": prefix_list_out,
                "enabled": _bool(raw.get("enabled"), True),
            }
        )
    network_ids: set[str] = set()
    network_keys: set[tuple[str, str]] = set()
    for raw in bgp_raw.get("networks") or []:
        if not isinstance(raw, dict):
            raise RoutingError("BGP-Network ist ungueltig")
        ident = _ident(raw.get("id"))
        if ident in network_ids:
            raise RoutingError(f"Doppelte ID bei BGP-Network: {ident}")
        network_ids.add(ident)
        prefix, family = _network(raw.get("prefix"), "BGP-Network")
        if raw.get("family") and str(raw.get("family")).lower() != family:
            raise RoutingError(f"BGP-Network {prefix}: Familie passt nicht")
        route_map = _route_map_ref(raw.get("route_map"), f"BGP-Network {prefix}", family)
        key = (family, prefix)
        if key in network_keys:
            raise RoutingError(f"BGP-Network {prefix} ist doppelt")
        network_keys.add(key)
        bgp["networks"].append(
            {
                "id": ident,
                "family": family,
                "prefix": prefix,
                "route_map": route_map,
                "enabled": _bool(raw.get("enabled"), True),
            }
        )
    redist_ids: set[str] = set()
    redist_seen: set[tuple[str, str]] = set()
    for raw in bgp_raw.get("redistribute") or []:
        if not isinstance(raw, dict):
            raise RoutingError("BGP-Redistribution ist ungueltig")
        ident = _ident(raw.get("id"))
        if ident in redist_ids:
            raise RoutingError(f"Doppelte ID bei BGP-Redistribution: {ident}")
        redist_ids.add(ident)
        family = str(raw.get("family") or "ipv4").strip().lower()
        if family not in ("ipv4", "ipv6"):
            raise RoutingError("BGP-Redistribution: Familie muss ipv4 oder ipv6 sein")
        source = str(raw.get("source") or "").strip().lower()
        if source not in BGP_REDISTRIBUTE_SOURCES[family]:
            raise RoutingError(
                f"BGP-Redistribution ({family}): Quelle muss {', '.join(BGP_REDISTRIBUTE_SOURCES[family])} sein"
            )
        route_map = _route_map_ref(raw.get("route_map"), f"BGP-Redistribution {source}", family)
        key = (family, source)
        if key in redist_seen:
            raise RoutingError(f"BGP-Redistribution {source} ({family}) ist doppelt")
        redist_seen.add(key)
        bgp["redistribute"].append(
            {
                "id": ident,
                "family": family,
                "source": source,
                "route_map": route_map,
                "enabled": _bool(raw.get("enabled"), True),
            }
        )

    # OSPFv2
    ospf_raw = data.get("ospf") if isinstance(data.get("ospf"), dict) else {}
    ospf = {
        "enabled": _bool(ospf_raw.get("enabled"), False),
        "router_id": _router_id(ospf_raw.get("router_id"), "OSPF-Router-ID"),
        "networks": [],
        "passive_interfaces": [],
        "redistribute": [],
        "area_filters": [],
    }
    ospf_net_ids: set[str] = set()
    ospf_net_keys: set[tuple[str, str]] = set()
    for raw in ospf_raw.get("networks") or []:
        if not isinstance(raw, dict):
            raise RoutingError("OSPF-Network ist ungueltig")
        ident = _ident(raw.get("id"))
        if ident in ospf_net_ids:
            raise RoutingError(f"Doppelte ID bei OSPF-Network: {ident}")
        ospf_net_ids.add(ident)
        prefix, _ = _network(raw.get("prefix"), "OSPF-Network", "ipv4")
        area = _area(raw.get("area"), "OSPF-Area")
        key = (prefix, area)
        if key in ospf_net_keys:
            raise RoutingError(f"OSPF-Network {prefix} in Area {area} ist doppelt")
        ospf_net_keys.add(key)
        ospf["networks"].append(
            {
                "id": ident,
                "prefix": prefix,
                "area": area,
                "enabled": _bool(raw.get("enabled"), True),
            }
        )
    passive = []
    for value in ospf_raw.get("passive_interfaces") or []:
        name = _iface_checked(value, "OSPF passive")
        if name not in passive:
            passive.append(name)
    ospf["passive_interfaces"] = passive
    ospf_redist_ids: set[str] = set()
    ospf_redist_seen: set[str] = set()
    for raw in ospf_raw.get("redistribute") or []:
        if not isinstance(raw, dict):
            raise RoutingError("OSPF-Redistribution ist ungueltig")
        ident = _ident(raw.get("id"))
        if ident in ospf_redist_ids:
            raise RoutingError(f"Doppelte ID bei OSPF-Redistribution: {ident}")
        ospf_redist_ids.add(ident)
        source = str(raw.get("source") or "").strip().lower()
        if source not in OSPF_REDISTRIBUTE_SOURCES:
            raise RoutingError("OSPF-Redistribution: Quelle muss connected, static oder bgp sein")
        route_map = _route_map_ref(raw.get("route_map"), f"OSPF-Redistribution {source}", "ipv4")
        if source in ospf_redist_seen:
            raise RoutingError(f"OSPF-Redistribution {source} ist doppelt")
        ospf_redist_seen.add(source)
        ospf["redistribute"].append(
            {
                "id": ident,
                "source": source,
                "route_map": route_map,
                "enabled": _bool(raw.get("enabled"), True),
            }
        )
    ospf["area_filters"] = _normalize_area_filters(
        ospf_raw.get("area_filters"), prefix_by_name, "ipv4", "OSPF"
    )

    # OSPFv3
    ospf6_raw = data.get("ospf6") if isinstance(data.get("ospf6"), dict) else {}
    ospf6 = {
        "enabled": _bool(ospf6_raw.get("enabled"), False),
        "router_id": _router_id(ospf6_raw.get("router_id"), "OSPFv3-Router-ID"),
        "interfaces": [],
        "redistribute": [],
        "area_filters": [],
    }
    ospf6_ids: set[str] = set()
    ospf6_names: set[str] = set()
    for raw in ospf6_raw.get("interfaces") or []:
        if not isinstance(raw, dict):
            raise RoutingError("OSPFv3-Interface ist ungueltig")
        ident = _ident(raw.get("id"))
        if ident in ospf6_ids:
            raise RoutingError(f"Doppelte ID bei OSPFv3-Interface: {ident}")
        ospf6_ids.add(ident)
        name = _iface_checked(raw.get("name"), "OSPFv3")
        if name in ospf6_names:
            raise RoutingError(f"OSPFv3-Interface {name} ist doppelt")
        ospf6_names.add(name)
        area = _area(raw.get("area", "0.0.0.0"), "OSPFv3-Area")
        cost = _int(raw.get("cost"), "OSPFv3-Cost", 0, 0, 65535)
        ospf6["interfaces"].append(
            {
                "id": ident,
                "name": name,
                "area": area,
                "cost": cost,
                "passive": _bool(raw.get("passive"), False),
                "enabled": _bool(raw.get("enabled"), True),
            }
        )
    ospf6_redist_ids: set[str] = set()
    ospf6_redist_seen: set[str] = set()
    for raw in ospf6_raw.get("redistribute") or []:
        if not isinstance(raw, dict):
            raise RoutingError("OSPFv3-Redistribution ist ungueltig")
        ident = _ident(raw.get("id"))
        if ident in ospf6_redist_ids:
            raise RoutingError(f"Doppelte ID bei OSPFv3-Redistribution: {ident}")
        ospf6_redist_ids.add(ident)
        source = str(raw.get("source") or "").strip().lower()
        if source not in OSPF_REDISTRIBUTE_SOURCES:
            raise RoutingError("OSPFv3-Redistribution: Quelle muss connected, static oder bgp sein")
        route_map = _route_map_ref(raw.get("route_map"), f"OSPFv3-Redistribution {source}", "ipv6")
        if source in ospf6_redist_seen:
            raise RoutingError(f"OSPFv3-Redistribution {source} ist doppelt")
        ospf6_redist_seen.add(source)
        ospf6["redistribute"].append(
            {
                "id": ident,
                "source": source,
                "route_map": route_map,
                "enabled": _bool(raw.get("enabled"), True),
            }
        )
    ospf6["area_filters"] = _normalize_area_filters(
        ospf6_raw.get("area_filters"), prefix_by_name, "ipv6", "OSPFv3"
    )

    return {
        "version": 1,
        "static_routes": static_routes,
        "prefix_lists": prefix_lists,
        "community_lists": community_lists,
        "route_maps": route_maps,
        "bgp": bgp,
        "ospf": ospf,
        "ospf6": ospf6,
    }


def render_frr(state: dict) -> str:
    prefix_family = {
        item["name"]: item["family"] for item in (state.get("prefix_lists") or [])
    }
    lines = [
        "frr version 10.5",
        "frr defaults traditional",
        "hostname fw01",
        "log syslog informational",
        "service integrated-vtysh-config",
        "!",
    ]
    for item in state.get("prefix_lists") or []:
        command = "ipv6 prefix-list" if item["family"] == "ipv6" else "ip prefix-list"
        if item.get("desc"):
            lines.append(f"! prefix-list {item['name']}: {item['desc']}")
        for entry in item.get("entries") or []:
            suffix = ""
            if entry.get("ge") is not None:
                suffix += f" ge {entry['ge']}"
            if entry.get("le") is not None:
                suffix += f" le {entry['le']}"
            lines.append(
                f"{command} {item['name']} seq {entry['seq']} {entry['action']} {entry['prefix']}{suffix}"
            )
    if state.get("prefix_lists"):
        lines.append("!")

    inline_prefix_lines: list[str] = []
    for item in state.get("route_maps") or []:
        for entry in item.get("entries") or []:
            inline_prefix = entry.get("match_prefix")
            if not inline_prefix:
                continue
            inline_family = "ipv6" if ":" in str(inline_prefix) else "ipv4"
            inline_command = "ipv6 prefix-list" if inline_family == "ipv6" else "ip prefix-list"
            generated = _inline_prefix_list_name(item["name"], entry["seq"])
            suffix = ""
            if entry.get("match_ge") is not None:
                suffix += f" ge {entry['match_ge']}"
            if entry.get("match_le") is not None:
                suffix += f" le {entry['match_le']}"
            inline_prefix_lines.append(
                f"{inline_command} {generated} seq 10 permit {inline_prefix}{suffix}"
            )
    if inline_prefix_lines:
        lines.extend(inline_prefix_lines)
        lines.append("!")

    for item in state.get("community_lists") or []:
        if item.get("desc"):
            lines.append(f"! community-list {item['name']}: {item['desc']}")
        for entry in item.get("entries") or []:
            lines.append(
                f"bgp community-list {item['type']} {item['name']} permit {entry}"
            )
    if state.get("community_lists"):
        lines.append("!")

    for item in state.get("route_maps") or []:
        if not item.get("entries"):
            continue
        if item.get("desc"):
            lines.append(f"! route-map {item['name']}: {item['desc']}")
        for entry in item.get("entries") or []:
            lines.append(f"route-map {item['name']} {entry['action']} {entry['seq']}")
            match_prefix = entry.get("match_prefix_list")
            if match_prefix:
                fam = prefix_family.get(match_prefix, "ipv4")
            elif entry.get("match_prefix"):
                match_prefix = _inline_prefix_list_name(item["name"], entry["seq"])
                fam = "ipv6" if ":" in str(entry["match_prefix"]) else "ipv4"
            if match_prefix:
                keyword = "ipv6 address" if fam == "ipv6" else "ip address"
                lines.append(f" match {keyword} prefix-list {match_prefix}")
            if entry.get("match_community_list"):
                lines.append(f" match community {entry['match_community_list']}")
            if entry.get("set_local_pref") is not None:
                lines.append(f" set local-preference {entry['set_local_pref']}")
            if entry.get("set_metric") is not None:
                lines.append(f" set metric {entry['set_metric']}")
            if entry.get("set_community"):
                suffix = " additive" if entry.get("set_community_additive") else ""
                lines.append(f" set community {' '.join(entry['set_community'])}{suffix}")
            next_hop = entry.get("set_next_hop")
            if next_hop:
                if ":" in next_hop:
                    lines.append(f" set ipv6 next-hop global {next_hop}")
                else:
                    lines.append(f" set ip next-hop {next_hop}")
            lines.append("!")
    if state.get("route_maps"):
        lines.append("!")

    static_lines = []
    for item in state.get("static_routes") or []:
        if not item.get("enabled", True):
            continue
        command = "ipv6 route" if item["family"] == "ipv6" else "ip route"
        static_lines.append(f"{command} {item['prefix']} {item['via']} {item['distance']}")
    if static_lines:
        lines.extend(static_lines)
        lines.append("!")

    bgp = state.get("bgp") or {}
    if bgp.get("enabled"):
        lines.append(f"router bgp {int(bgp.get('asn', 65001))}")
        if bgp.get("router_id"):
            lines.append(f" bgp router-id {bgp['router_id']}")
        lines.append(" no bgp ebgp-requires-policy")
        neighbors = [n for n in (bgp.get("neighbors") or []) if n.get("enabled", True)]
        for neighbor in neighbors:
            addr = neighbor["address"]
            parts = [f" neighbor {addr} remote-as {int(neighbor['remote_as'])}"]
            if neighbor.get("description"):
                parts.append(f" neighbor {addr} description {neighbor['description']}")
            if neighbor.get("update_source"):
                parts.append(f" neighbor {addr} update-source {neighbor['update_source']}")
            if neighbor.get("password"):
                parts.append(f" neighbor {addr} password {neighbor['password']}")
            if int(neighbor.get("ebgp_multihop") or 0) > 0:
                parts.append(f" neighbor {addr} ebgp-multihop {int(neighbor['ebgp_multihop'])}")
            lines.extend(parts)
        for family in ("ipv4", "ipv6"):
            networks = [
                n for n in (bgp.get("networks") or [])
                if n.get("enabled", True) and n.get("family") == family
            ]
            redistrib = [
                r for r in (bgp.get("redistribute") or [])
                if r.get("enabled", True) and r.get("family") == family
            ]
            family_neighbors = [
                n for n in neighbors if n.get("family") == family
            ]
            if not (family_neighbors or networks or redistrib):
                continue
            lines.append(f" address-family {family} unicast")
            for network in networks:
                suffix = f" route-map {network['route_map']}" if network.get("route_map") else ""
                lines.append(f"  network {network['prefix']}{suffix}")
            for redist in redistrib:
                suffix = f" route-map {redist['route_map']}" if redist.get("route_map") else ""
                lines.append(f"  redistribute {redist['source']}{suffix}")
            for neighbor in family_neighbors:
                addr = neighbor["address"]
                lines.append(f"  neighbor {addr} activate")
                if neighbor.get("next_hop_self"):
                    lines.append(f"  neighbor {addr} next-hop-self")
                if neighbor.get("prefix_list_in"):
                    lines.append(
                        f"  neighbor {addr} prefix-list {neighbor['prefix_list_in']} in"
                    )
                if neighbor.get("prefix_list_out"):
                    lines.append(
                        f"  neighbor {addr} prefix-list {neighbor['prefix_list_out']} out"
                    )
                if neighbor.get("route_map_in"):
                    lines.append(f"  neighbor {addr} route-map {neighbor['route_map_in']} in")
                if neighbor.get("route_map_out"):
                    lines.append(f"  neighbor {addr} route-map {neighbor['route_map_out']} out")
            lines.append(" exit-address-family")
        lines.append("!")

    ospf = state.get("ospf") or {}
    if ospf.get("enabled"):
        lines.append("router ospf")
        if ospf.get("router_id"):
            lines.append(f" ospf router-id {ospf['router_id']}")
        for network in ospf.get("networks") or []:
            if not network.get("enabled", True):
                continue
            lines.append(f" network {network['prefix']} area {network['area']}")
        for name in ospf.get("passive_interfaces") or []:
            lines.append(f" passive-interface {name}")
        for area_filter in ospf.get("area_filters") or []:
            if not area_filter.get("enabled", True):
                continue
            lines.append(
                f" area {area_filter['area']} filter-list prefix "
                f"{area_filter['prefix_list']} {area_filter['direction']}"
            )
        for redist in ospf.get("redistribute") or []:
            if not redist.get("enabled", True):
                continue
            suffix = f" route-map {redist['route_map']}" if redist.get("route_map") else ""
            lines.append(f" redistribute {redist['source']}{suffix}")
        lines.append("!")

    ospf6 = state.get("ospf6") or {}
    if ospf6.get("enabled"):
        lines.append("router ospf6")
        if ospf6.get("router_id"):
            lines.append(f" ospf6 router-id {ospf6['router_id']}")
        for area_filter in ospf6.get("area_filters") or []:
            if not area_filter.get("enabled", True):
                continue
            lines.append(
                f" area {area_filter['area']} filter-list prefix "
                f"{area_filter['prefix_list']} {area_filter['direction']}"
            )
        for redist in ospf6.get("redistribute") or []:
            if not redist.get("enabled", True):
                continue
            suffix = f" route-map {redist['route_map']}" if redist.get("route_map") else ""
            lines.append(f" redistribute {redist['source']}{suffix}")
        lines.append("!")
        for iface in ospf6.get("interfaces") or []:
            if not iface.get("enabled", True):
                continue
            lines.append(f"interface {iface['name']}")
            lines.append(f" ipv6 ospf6 area {iface['area']}")
            if int(iface.get("cost") or 0) > 0:
                lines.append(f" ipv6 ospf6 cost {int(iface['cost'])}")
            if iface.get("passive"):
                lines.append(" ipv6 ospf6 passive")
            lines.append("!")

    lines.append("line vty")
    return "\n".join(lines) + "\n"
