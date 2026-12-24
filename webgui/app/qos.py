"""QoS state and tc apply script renderer for fw01.

Per interface:
  * egress shaping via HTB root class + child classes (rate/ceil/prio) and
    optional fq_codel leaf qdiscs; optional flower filters matching source/
    destination networks
  * ingress rate limit via ingress qdisc + u32/police (drop excess)

The generated shell script is applied by the root helper and by
``scutarius-qos.service`` at boot.
"""

from __future__ import annotations

import ipaddress
import re
import uuid

IF_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,14}$")
CLASS_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.:/-]{0,31}$")
MAX_RATE = 100000000
MAX_CLASSES = 32
MATCH_PROTOS = ("", "tcp", "udp", "sctp", "icmp", "icmpv6")


class QosError(ValueError):
    pass


def default_qos() -> dict:
    return {"version": 1, "interfaces": []}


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
            raise QosError(f"{what} fehlt")
        number = default
    else:
        if isinstance(value, bool):
            raise QosError(f"{what} ist ungueltig")
        try:
            text = str(value).strip()
            if not re.fullmatch(r"-?\d+", text):
                raise ValueError(text)
            number = int(text)
        except (TypeError, ValueError) as exc:
            raise QosError(f"{what} ist ungueltig: {value!r}") from exc
    if minimum is not None and number < minimum:
        raise QosError(f"{what} muss mindestens {minimum} sein")
    if maximum is not None and number > maximum:
        raise QosError(f"{what} darf hoechstens {maximum} sein")
    return number


def _ident(value: object) -> str:
    return str(value or "").strip()[:32] or uuid.uuid4().hex[:12]


def _iface(value: object) -> str:
    name = str(value or "").strip().lower()
    if not IF_RE.fullmatch(name) or name == "lo":
        raise QosError(f"Ungueltiges Interface {value!r}")
    return name


def _network(value: object, what: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise QosError(f"Ungueltiges {what}: {value!r}") from exc
    return str(net)


def _port(value: object, what: str) -> int:
    if value is None or (isinstance(value, str) and not value.strip()):
        return 0
    if isinstance(value, bool):
        raise QosError(f"{what} ist ungueltig")
    text = str(value).strip()
    if not re.fullmatch(r"\d+", text):
        raise QosError(f"{what} ist ungueltig: {value!r}")
    number = int(text)
    if not 1 <= number <= 65535:
        raise QosError(f"{what} muss zwischen 1 und 65535 liegen")
    return number


def _class_name(value: object, index: int) -> str:
    name = str(value or "").strip()
    if not name:
        name = f"class{index + 1}"
    if not CLASS_NAME_RE.fullmatch(name):
        raise QosError(
            f"Ungueltiger Klassenname {value!r} (A-Z a-z 0-9 _ . : / -, max. 32)"
        )
    return name


def normalize_qos(data: object, interface_names: list[str] | None = None) -> dict:
    if not isinstance(data, dict):
        raise QosError("QoS-Zustand ist ungueltig")
    raw_interfaces = data.get("interfaces") or []
    if not isinstance(raw_interfaces, list):
        raise QosError("qos.interfaces muss eine Liste sein")
    allowed = set(interface_names or [])
    allowed.add("wg0")
    result: list[dict] = []
    interface_ids: set[str] = set()
    interface_names_seen: set[str] = set()
    for raw in raw_interfaces:
        if not isinstance(raw, dict):
            raise QosError("QoS-Interface-Eintrag ist ungueltig")
        ident = _ident(raw.get("id"))
        if ident in interface_ids:
            raise QosError(f"Doppelte ID im QoS-Interface-Eintrag: {ident}")
        interface_ids.add(ident)
        name = _iface(raw.get("interface"))
        if interface_names is not None and name not in allowed:
            raise QosError(f"QoS-Interface {name!r} ist nicht konfiguriert")
        if name in interface_names_seen:
            raise QosError(f"QoS fuer Interface {name} ist bereits konfiguriert")
        interface_names_seen.add(name)
        enabled = _bool(raw.get("enabled"), True)
        egress = _int(raw.get("egress_kbps"), "Egress-Rate", 0, 0, MAX_RATE)
        ingress = _int(raw.get("ingress_kbps"), "Ingress-Rate", 0, 0, MAX_RATE)
        if enabled and egress == 0 and ingress == 0:
            raise QosError(
                f"QoS {name}: aktiviert benoetigt Egress- und/oder Ingress-Rate > 0"
            )
        raw_classes = raw.get("classes") or []
        if not isinstance(raw_classes, list):
            raise QosError(f"QoS {name}: classes muss eine Liste sein")
        if len(raw_classes) > MAX_CLASSES:
            raise QosError(f"QoS {name}: hoechstens {MAX_CLASSES} Klassen")
        if raw_classes and egress == 0:
            raise QosError(f"QoS {name}: Klassen benoetigen eine Egress-Rate > 0")
        classes: list[dict] = []
        class_ids: set[str] = set()
        class_names: set[str] = set()
        total_rate = 0
        default_count = 0
        for index, entry in enumerate(raw_classes):
            if not isinstance(entry, dict):
                raise QosError(f"QoS {name}: Klassen-Eintrag ist ungueltig")
            cid = _ident(entry.get("id"))
            if cid in class_ids:
                raise QosError(f"QoS {name}: doppelte Klassen-ID {cid}")
            class_ids.add(cid)
            cname = _class_name(entry.get("name"), index)
            if cname.lower() in class_names:
                raise QosError(f"QoS {name}: Klassenname {cname!r} ist doppelt")
            class_names.add(cname.lower())
            priority = _int(entry.get("priority"), f"Klasse {cname} Prioritaet", 0, 0, 7)
            rate = _int(entry.get("rate_kbps"), f"Klasse {cname} Rate", minimum=1, maximum=MAX_RATE)
            ceil_raw = entry.get("ceil_kbps")
            if ceil_raw in (None, "", 0, "0"):
                ceil = rate
            else:
                ceil = _int(ceil_raw, f"Klasse {cname} Ceil", minimum=1, maximum=MAX_RATE)
            if ceil < rate:
                raise QosError(f"QoS {name}: Klasse {cname}: Ceil darf nicht kleiner als Rate sein")
            if ceil > egress:
                raise QosError(
                    f"QoS {name}: Klasse {cname}: Ceil ({ceil}) darf Egress-Rate ({egress}) nicht ueberschreiten"
                )
            total_rate += rate
            match_src = _network(entry.get("match_src"), f"Klasse {cname} Quellnetz")
            match_dst = _network(entry.get("match_dst"), f"Klasse {cname} Zielnetz")
            if match_src and match_dst:
                if ipaddress.ip_network(match_src).version != ipaddress.ip_network(match_dst).version:
                    raise QosError(
                        f"QoS {name}: Klasse {cname}: Quell- und Zielnetz muessen dieselbe IP-Familie haben"
                    )
            match_proto = str(entry.get("match_proto") or "").strip().lower()
            if match_proto not in MATCH_PROTOS:
                raise QosError(
                    f"QoS {name}: Klasse {cname}: Protokoll muss leer, tcp, udp, sctp, icmp oder icmpv6 sein"
                )
            match_sport = _port(entry.get("match_sport"), f"Klasse {cname} Quellport")
            match_dport = _port(entry.get("match_dport"), f"Klasse {cname} Zielport")
            if (match_sport or match_dport) and match_proto not in ("tcp", "udp", "sctp"):
                raise QosError(
                    f"QoS {name}: Klasse {cname}: Ports benoetigen Protokoll tcp, udp oder sctp"
                )
            has_match = bool(
                match_src or match_dst or match_proto or match_sport or match_dport
            )
            if not has_match:
                default_count += 1
            classes.append(
                {
                    "id": cid,
                    "name": cname,
                    "priority": priority,
                    "rate_kbps": rate,
                    "ceil_kbps": ceil,
                    "match_src": match_src,
                    "match_dst": match_dst,
                    "match_proto": match_proto,
                    "match_sport": str(match_sport or ""),
                    "match_dport": str(match_dport or ""),
                }
            )
        if classes:
            if total_rate > egress:
                raise QosError(
                    f"QoS {name}: Summe der Klassen-Raten ({total_rate} kbit/s) uebersteigt Egress-Rate ({egress} kbit/s)"
                )
            if default_count != 1:
                raise QosError(
                    f"QoS {name}: bei Klassen muss genau eine Klasse ohne Match-Kriterien (Netz/Protokoll/Port) als Standardklasse existieren"
                )
        result.append(
            {
                "id": ident,
                "interface": name,
                "enabled": enabled,
                "egress_kbps": egress,
                "ingress_kbps": ingress,
                "classes": classes,
            }
        )
    return {"version": 1, "interfaces": result}


def _burst_kbytes(rate_kbps: int) -> int:
    # Roughly 15 ms burst at the configured rate, bounded to 16..8192 KiB.
    burst = int(rate_kbps * 1.5 / 800)
    return max(16, min(8192, burst))


def render_qos_script(state: dict, all_interfaces: list[str] | None = None) -> str:
    interfaces = state.get("interfaces") or []
    reset_names: list[str] = []
    for name in (all_interfaces or []) + [item["interface"] for item in interfaces]:
        norm = str(name or "").strip().lower()
        if norm and norm != "lo" and norm not in reset_names and IF_RE.fullmatch(norm):
            reset_names.append(norm)

    lines = [
        "#!/bin/bash",
        "# ============================================================================",
        "# fw01 QoS (tc) - GENERATED by scutarius (qos.py)",
        "# Applied by roothelper after changes and at boot via scutarius-qos.service.",
        "# ============================================================================",
        "set -u",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "export PATH",
        "",
        'fail() { echo "scutarius-qos: $*" >&2; exit 1; }',
        "",
        "wait_link() {",
        '    local dev="$1" i',
        "    for i in $(seq 1 80); do",
        '        [ -e "/sys/class/net/$dev" ] && return 0',
        "        sleep 0.25",
        "    done",
        "    return 1",
        "}",
        "",
        "reset_qdisc() {",
        '    local dev="$1"',
        '    [ -e "/sys/class/net/$dev" ] || return 0',
        '    tc qdisc del dev "$dev" root >/dev/null 2>&1 || true',
        '    tc qdisc del dev "$dev" ingress >/dev/null 2>&1 || true',
        "}",
        "",
    ]

    for name in reset_names:
        lines.append(f'reset_qdisc "{name}"')

    for item in interfaces:
        name = item["interface"]
        if not item.get("enabled", True):
            continue
        if item.get("egress_kbps", 0) <= 0 and item.get("ingress_kbps", 0) <= 0:
            continue
        lines.append("")
        lines.append(f"# QoS {name}")
        lines.append(f'wait_link "{name}" || fail "Interface {name} nicht gefunden"')

        egress = int(item.get("egress_kbps") or 0)
        classes = item.get("classes") or []
        if egress > 0:
            if classes:
                plan = []
                default_minor = None
                for idx, cls in enumerate(classes):
                    minor = 10 + idx * 10
                    plan.append((minor, cls))
                    if not any(
                        (
                            cls.get("match_src"),
                            cls.get("match_dst"),
                            cls.get("match_proto"),
                            cls.get("match_sport"),
                            cls.get("match_dport"),
                        )
                    ):
                        default_minor = minor
            else:
                plan = [
                    (
                        10,
                        {
                            "name": "default",
                            "priority": 0,
                            "rate_kbps": egress,
                            "ceil_kbps": egress,
                            "match_src": "",
                            "match_dst": "",
                        },
                    )
                ]
                default_minor = 10
            lines.append(
                f'tc qdisc replace dev "{name}" root handle 1: htb default {default_minor} r2q 10 '
                f'|| fail "HTB root fuer {name} fehlgeschlagen"'
            )
            lines.append(
                f'tc class add dev "{name}" parent 1: classid 1:1 htb rate {egress}kbit ceil {egress}kbit '
                f'|| fail "HTB Root-Klasse fuer {name} fehlgeschlagen"'
            )
            for minor, cls in plan:
                rate = int(cls["rate_kbps"])
                ceil = int(cls["ceil_kbps"])
                priority = int(cls.get("priority") or 0)
                lines.append(
                    f'tc class add dev "{name}" parent 1:1 classid 1:{minor} htb '
                    f'rate {rate}kbit ceil {ceil}kbit prio {priority} '
                    f'|| fail "HTB Klasse {minor} fuer {name} fehlgeschlagen"'
                )
                lines.append(
                    f'tc qdisc add dev "{name}" parent 1:{minor} handle {minor}: fq_codel '
                    f'|| fail "fq_codel fuer {name} Klasse {minor} fehlgeschlagen"'
                )
            filter_prio = 1
            for minor, cls in plan:
                match_src = cls.get("match_src") or ""
                match_dst = cls.get("match_dst") or ""
                match_proto = cls.get("match_proto") or ""
                match_sport = str(cls.get("match_sport") or "")
                match_dport = str(cls.get("match_dport") or "")
                if not any((match_src, match_dst, match_proto, match_sport, match_dport)):
                    continue
                version = (
                    ipaddress.ip_network(match_src or match_dst).version
                    if (match_src or match_dst)
                    else 4
                )
                protocol = "ipv6" if version == 6 else "ip"
                parts = [
                    f'tc filter add dev "{name}" parent 1: protocol {protocol}',
                    f"prio {filter_prio} flower",
                ]
                if match_src:
                    parts.append(f"src_ip {match_src}")
                if match_dst:
                    parts.append(f"dst_ip {match_dst}")
                if match_proto:
                    parts.append(f"ip_proto {match_proto}")
                if match_sport:
                    parts.append(f"src_port {match_sport}")
                if match_dport:
                    parts.append(f"dst_port {match_dport}")
                parts.append(f"classid 1:{minor}")
                lines.append(
                    " ".join(parts) + f' || fail "Flower-Filter fuer {name} Klasse {minor} fehlgeschlagen"'
                )
                filter_prio += 1

        ingress = int(item.get("ingress_kbps") or 0)
        if ingress > 0:
            burst = _burst_kbytes(ingress)
            lines.append(
                f'tc qdisc add dev "{name}" handle ffff: ingress '
                f'|| fail "Ingress-Qdisc fuer {name} fehlgeschlagen"'
            )
            lines.append(
                f'tc filter add dev "{name}" parent ffff: protocol all prio 1 u32 match u32 0 0 '
                f'police rate {ingress}kbit burst {burst}k drop flowid :1 '
                f'|| fail "Ingress-Police fuer {name} fehlgeschlagen"'
            )

    lines.append("")
    lines.append("exit 0")
    return "\n".join(lines) + "\n"
