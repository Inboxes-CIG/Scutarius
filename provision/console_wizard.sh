#!/usr/bin/env bash
# Interactive console installer helpers for Scutarius.
# Sourced by install.sh (expects colors/ok/warn/die from install.sh).

WIZ_RESULT=""
WIZ_YES=0
PREINSTALL_BACKUP=""
BOOTSTRAP_NETPLAN=0
WAN_DHCP=1
WAN_CIDR=""
WAN_DNS="${WAN_DNS:-1.1.1.1, 9.9.9.9}"
WAN_DHCP4="${WAN_DHCP4:-1}"
WAN_ADDRESS4="${WAN_ADDRESS4:-}"
WAN_ADDRESS6="${WAN_ADDRESS6:-}"
WAN_GATEWAY="${WAN_GATEWAY:-}"
WAN_GATEWAY6="${WAN_GATEWAY6:-}"
DEDICATED_MGMT="${DEDICATED_MGMT:-0}"
MGMT_IF="${MGMT_IF:-}"
MGMT_IPV4="${MGMT_IPV4:-}"
MGMT_IPV6="${MGMT_IPV6:-}"
CREATE_BRIDGE="${CREATE_BRIDGE:-0}"
BRIDGE_NAME="${BRIDGE_NAME:-br0}"
BRIDGE_AUTO="${BRIDGE_AUTO:-1}"
BRIDGE_MEMBERS="${BRIDGE_MEMBERS:-}"
LAN_IPV6="${LAN_IPV6:-}"
DHCP_ENABLED="${DHCP_ENABLED:-1}"
DHCP_START="${DHCP_START:-}"
DHCP_END="${DHCP_END:-}"
DHCP_LEASE="${DHCP_LEASE:-12h}"
DNS_ENABLED="${DNS_ENABLED:-1}"
DNS_UPSTREAM="${DNS_UPSTREAM:-1.1.1.1, 9.9.9.9}"
LAN_FORM_DERIVED=1
if [[ -n "${LAN_IPV4:-}" ]]; then
    LAN_FORM_DERIVED=0
elif [[ -n "${LAN_IP:-}" && -n "${LAN_NET:-}" ]]; then
    LAN_IPV4="$(python3 - "$LAN_IP" "$LAN_NET" <<'PY' 2>/dev/null || true
import ipaddress, sys
try:
    net = ipaddress.ip_network(sys.argv[2], strict=False)
    addr = ipaddress.ip_address(sys.argv[1])
    print(f"{addr}/{net.prefixlen}" if addr in net and addr.version == 4 else "")
except ValueError:
    print("")
PY
)"
    [[ -n "$LAN_IPV4" ]] || LAN_IPV4="${LAN_IP}/24"
fi

wiz_trim() {
    local value="$1"
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
    printf '%s' "$value"
}

load_existing_config() {
    local output="" values=()
    if ! output="$(LANG_DE="$LANG_DE" python3 - <<'PY'
import json
import os
import sys
from pathlib import Path

lang_de = os.environ.get("LANG_DE") == "1"
path = Path("/etc/scutarius/config.json")
try:
    cfg = json.loads(path.read_text(encoding="utf-8"))
except Exception as exc:
    print(("config.json nicht lesbar: " if lang_de else "config.json not readable: ") + str(exc), file=sys.stderr)
    sys.exit(1)
if not isinstance(cfg, dict):
    print("config.json enthaelt kein JSON-Objekt" if lang_de else "config.json does not contain a JSON object", file=sys.stderr)
    sys.exit(1)
hostname = str(cfg.get("hostname") or cfg.get("site_name") or "fw01").strip()
values = [
    cfg.get("wan_if") or "wan0",
    cfg.get("lan_if") or "lan0",
    cfg.get("lan_ip") or "192.168.56.10",
    cfg.get("lan_net") or "192.168.56.0/24",
    hostname,
    cfg.get("fqdn") or f"{hostname}.lan",
    cfg.get("gui_port") or 8443,
    cfg.get("wg_net") or "10.10.0.0/24",
    cfg.get("wg_port") or 51820,
    cfg.get("management_ip") or cfg.get("lan_ip") or "192.168.56.10",
]
for value in values:
    print(str(value).replace("\n", " ").strip())
PY
)"; then
        die "$(t "Bestehende Konfiguration /etc/scutarius/config.json konnte nicht gelesen werden" "Existing configuration /etc/scutarius/config.json could not be read")"
    fi
    mapfile -t values <<<"$output"
    (( ${#values[@]} >= 10 )) || die "$(t "Bestehende Konfiguration /etc/scutarius/config.json ist unvollstaendig" "Existing configuration /etc/scutarius/config.json is incomplete")"
    WAN_IF="${values[0]}"
    LAN_IF="${values[1]}"
    LAN_IP="${values[2]}"
    LAN_NET="${values[3]}"
    SITE_HOSTNAME="${values[4]}"
    SITE_FQDN="${values[5]}"
    GUI_PORT="${values[6]}"
    WG_NET="${values[7]}"
    WG_PORT="${values[8]}"
    MGMT_IP="${values[9]:-${values[2]}}"
}

wiz_iface_names() {
    ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | sed 's/@.*//' \
        | grep -vE '^(lo|ip_vti0|wg[0-9]{1,3}|vti-.+|vpns[0-9]*)$' | sort -u
}

wiz_iface_ipv4s() {
    ip -4 -o addr show dev "$1" scope global 2>/dev/null | awk '{print $4}' | paste -sd, - 2>/dev/null || true
}

wiz_iface_mac() {
    cat "/sys/class/net/$1/address" 2>/dev/null || true
}

wiz_iface_state() {
    local state
    state="$(cat "/sys/class/net/$1/operstate" 2>/dev/null || true)"
    printf '%s' "${state:-unknown}"
}

wiz_default_route_iface() {
    ip -4 route show default 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") {print $(i + 1); exit}}' | head -1
}

wiz_iface_has_ip() {
    local iface="$1" addr="$2"
    ip -4 -o addr show dev "$iface" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -Fxq "$addr"
}

wiz_valid_hostname() {
    local value="$1"
    [[ ${#value} -ge 1 && ${#value} -le 63 && "$value" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]]
}

wiz_valid_fqdn() {
    local value="$1" label
    [[ -n "$value" && ${#value} -le 253 && "$value" == *.* ]]
    local IFS='.'
    for label in $value; do
        [[ -n "$label" && ${#label} -le 63 && "$label" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]] || return 1
    done
    return 0
}

wiz_valid_ipv4() {
    python3 -c 'import ipaddress, sys; ipaddress.IPv4Address(sys.argv[1])' "$1" >/dev/null 2>&1
}

wiz_valid_network() {
    python3 -c 'import ipaddress, sys; n=ipaddress.ip_network(sys.argv[1], strict=False); sys.exit(0 if n.version == 4 else 1)' "$1" >/dev/null 2>&1
}

wiz_ip_in_network() {
    python3 -c 'import ipaddress, sys; sys.exit(0 if ipaddress.IPv4Address(sys.argv[1]) in ipaddress.ip_network(sys.argv[2], strict=False) else 1)' "$1" "$2" >/dev/null 2>&1
}

wiz_lan_prefix() {
    python3 -c 'import ipaddress, sys; print(ipaddress.ip_network(sys.argv[1], strict=False).prefixlen)' "$1" 2>/dev/null || echo 24
}

wiz_suggest_lan_net() {
    local ip="$1" current="${2:-}" suggested=""
    if [[ -n "$current" ]] && wiz_ip_in_network "$ip" "$current"; then
        python3 -c 'import ipaddress, sys; print(ipaddress.ip_network(sys.argv[1], strict=False))' "$current" 2>/dev/null && return 0
    fi
    suggested="$(python3 -c 'import ipaddress, sys; print(ipaddress.ip_interface(sys.argv[1] + "/24").network)' "$ip" 2>/dev/null || true)"
    printf '%s' "${suggested:-192.168.56.0/24}"
}

wiz_valid_wg_net() {
    python3 -c '
import ipaddress, sys
n = ipaddress.ip_network(sys.argv[1], strict=False)
lan = ipaddress.ip_network(sys.argv[2], strict=False)
ok = n.version == 4 and n.is_private and 8 <= n.prefixlen <= 30 and not n.overlaps(lan)
sys.exit(0 if ok else 1)
' "$1" "$2" >/dev/null 2>&1
}

wiz_list_ifaces() {
    local idx=0 name ips mac state default_if marker
    default_if="$(wiz_default_route_iface || true)"
    printf '%s\n' "$(t "Erkannte Netzwerk-Interfaces:" "Detected network interfaces:")"
    while IFS= read -r name; do
        [[ -n "$name" ]] || continue
        idx=$((idx + 1))
        ips="$(wiz_iface_ipv4s "$name")"
        mac="$(wiz_iface_mac "$name")"
        state="$(wiz_iface_state "$name")"
        marker=""
        [[ "$name" == "$default_if" ]] && marker=" $(t "[Default-Route]" "[default route]")"
        printf '  %2d) %-10s %-9s %-19s %s%s\n' "$idx" "$name" "$state" "${mac:-?}" "${ips:--}" "$marker"
    done < <(wiz_iface_names)
}

wiz_resolve_iface() {
    local answer="$1" names=()
    mapfile -t names < <(wiz_iface_names)
    if [[ "$answer" =~ ^[0-9]+$ ]] && (( answer >= 1 && answer <= ${#names[@]} )); then
        WIZ_RESULT="${names[$((answer - 1))]}"
        return 0
    fi
    if ip link show dev "$answer" >/dev/null 2>&1; then
        WIZ_RESULT="$answer"
        return 0
    fi
    return 1
}

wiz_ask_plain() {
    local prompt="$1" default_value="${2:-}" reply=""
    printf '%s [%s]: ' "$prompt" "$default_value"
    if ! read -r reply; then reply=""; fi
    reply="$(wiz_trim "$reply")"
    [[ -n "$reply" ]] || reply="$default_value"
    WIZ_RESULT="$reply"
}

wiz_ask_secret() {
    local prompt="$1" first="" second=""
    while true; do
        printf '%s' "$prompt"
        if ! read -r -s first; then first=""; fi
        first="${first%$'\r'}"
        printf '\n'
        if [[ -z "$first" ]]; then
            WIZ_RESULT=""
            return 0
        fi
        if (( ${#first} < 8 )); then
            printf '    %s\n' "$(t "Mindestens 8 Zeichen erforderlich." "At least 8 characters required.")"
            continue
        fi
        if [[ "$first" == *[[:cntrl:]]* ]]; then
            printf '    %s\n' "$(t "Steuerzeichen sind nicht erlaubt." "Control characters are not allowed.")"
            continue
        fi
        printf '%s' "$(t "Wiederholen: " "Repeat: ")"
        if ! read -r -s second; then second=""; fi
        second="${second%$'\r'}"
        printf '\n'
        if [[ "$first" != "$second" ]]; then
            printf '    %s\n' "$(t "Eingaben stimmen nicht ueberein." "Entries do not match.")"
            continue
        fi
        WIZ_RESULT="$first"
        return 0
    done
}

wiz_ask_yes_no() {
    local prompt="$1" default="${2:-j}" hint="" reply=""
    if [[ "$default" == j || "$default" == J ]]; then
        hint="$(t "[J/n]" "[Y/n]")"
    else
        hint="$(t "[j/N]" "[y/N]")"
    fi
    while true; do
        printf '%s %s: ' "$prompt" "$hint"
        if ! read -r reply; then reply="$default"; fi
        reply="$(wiz_trim "$reply")"
        [[ -n "$reply" ]] || reply="$default"
        case "${reply,,}" in
            j|ja|y|yes) WIZ_YES=1; return 0 ;;
            n|nein|no) WIZ_YES=0; return 0 ;;
            *) printf '    %s\n' "$(t "Bitte j oder n antworten." "Please answer y or n.")" ;;
        esac
    done
}

wiz_pick_interface() {
    local prompt="$1" default_name="$2" exclude="${3:-}" reply="" chosen=""
    while true; do
        wiz_ask_plain "$prompt $(t "(Nummer oder Name)" "(number or name)")" "$default_name"
        reply="$WIZ_RESULT"
        if ! wiz_resolve_iface "$reply"; then
            printf '    %s\n' "$(t "Interface '$reply' nicht gefunden." "Interface '$reply' not found.")"
            continue
        fi
        chosen="$WIZ_RESULT"
        if [[ -n "$exclude" && "$chosen" == "$exclude" ]]; then
            printf '    %s\n' "$(t "WAN- und LAN-Interface muessen verschieden sein." "WAN and LAN interfaces must be different.")"
            continue
        fi
        WIZ_RESULT="$chosen"
        return 0
    done
}

wiz_valid_cidr() {
    local version="$1" value="$2"
    python3 -c 'import ipaddress, sys; i = ipaddress.ip_interface(sys.argv[2]); sys.exit(0 if i.version == int(sys.argv[1]) else 1)' "$version" "$value" >/dev/null 2>&1
}

wiz_valid_ip() {
    local version="$1" value="$2"
    python3 -c 'import ipaddress, sys; i = ipaddress.ip_address(sys.argv[2]); sys.exit(0 if i.version == int(sys.argv[1]) else 1)' "$version" "$value" >/dev/null 2>&1
}

wiz_lan_derive() {
    local cidr="$1"
    python3 - "$cidr" <<'PY' 2>/dev/null || true
import ipaddress, sys
try:
    i = ipaddress.ip_interface(sys.argv[1])
    if i.version == 4:
        print(i.ip)
        print(i.network)
except ValueError:
    pass
PY
}

wiz_gateway_in_cidr() {
    local cidr="$1" gw="$2" version="$3"
    python3 - "$cidr" "$gw" "$version" <<'PY' >/dev/null 2>&1
import ipaddress, sys
i = ipaddress.ip_interface(sys.argv[1])
g = ipaddress.ip_address(sys.argv[2])
sys.exit(0 if i.version == int(sys.argv[3]) and g.version == int(sys.argv[3]) and g in i.network else 1)
PY
}

wiz_validate_dhcp_range() {
    local lan_cidr="$1" start="$2" end="$3"
    python3 - "$lan_cidr" "$start" "$end" <<'PY' >/dev/null 2>&1
import ipaddress, sys
lan = ipaddress.ip_interface(sys.argv[1])
start = ipaddress.ip_address(sys.argv[2])
end = ipaddress.ip_address(sys.argv[3])
net = lan.network
ok = (
    start.version == 4 and end.version == 4 and lan.version == 4
    and start in net and end in net
    and start < end
    and start != lan.ip and end != lan.ip
)
sys.exit(0 if ok else 1)
PY
}

wiz_validate_dns_list() {
    local raw="$1"
    python3 - "$raw" <<'PY' >/dev/null 2>&1
import ipaddress, re, sys
parts = [p.strip() for p in re.split(r"[,\s;]+", sys.argv[1]) if p.strip()]
if not parts:
    sys.exit(1)
for part in parts:
    ipaddress.ip_address(part)
PY
}

wiz_dhcp_defaults() {
    local cidr="$1"
    python3 - "$cidr" <<'PY' 2>/dev/null || true
import ipaddress, sys
try:
    net = ipaddress.ip_interface(sys.argv[1]).network
    if net.prefixlen <= 24:
        print(net.network_address + 100)
        print(net.network_address + 200)
    else:
        hosts = list(net.hosts())
        if len(hosts) >= 4:
            print(hosts[1])
            print(hosts[-2])
except ValueError:
    pass
PY
}

wiz_member_words() {
    printf '%s' "$1" | tr ',;' '   '
}

wiz_validate_all() {
    local errors=0 iface member members=() wiz_dhcp_out=() lease_re
    lease_re='^[0-9]{1,4}[smhd]$'
    if [[ "$CREATE_BRIDGE" -eq 1 ]]; then
        if [[ ! "$BRIDGE_NAME" =~ ^[a-z0-9][a-z0-9_.-]{0,14}$ ]]; then
            printf '%s\n' "$(t "Ungueltiger Bridge-Name: $BRIDGE_NAME" "Invalid bridge name: $BRIDGE_NAME")"
            errors=$((errors + 1))
        fi
        if ! ip link show dev "$WAN_IF" >/dev/null 2>&1; then
            printf '%s\n' "$(t "Interface '$WAN_IF' nicht gefunden (vorhanden: $(wiz_iface_names | tr '\n' ' '))" "Interface '$WAN_IF' not found (available: $(wiz_iface_names | tr '\n' ' '))")"
            errors=$((errors + 1))
        fi
        if [[ "$BRIDGE_AUTO" -eq 1 ]]; then
            members=()
            while IFS= read -r iface; do
                [[ -n "$iface" ]] || continue
                [[ "$iface" == "$WAN_IF" ]] && continue
                if [[ "$DEDICATED_MGMT" -eq 1 && "$iface" == "$MGMT_IF" ]]; then continue; fi
                members+=("$iface")
            done < <(wiz_iface_names)
            if (( ${#members[@]} == 0 )); then
                printf '%s\n' "$(t "Bridge: keine aktiven Link-Schnittstellen erkannt" "Bridge: no active link interfaces detected")"
                errors=$((errors + 1))
            fi
            BRIDGE_MEMBERS="${members[*]}"
        else
            members=()
            for member in $(wiz_member_words "$BRIDGE_MEMBERS"); do
                if ! ip link show dev "$member" >/dev/null 2>&1; then
                    printf '%s\n' "$(t "Bridge-Mitglied '$member' nicht gefunden." "Bridge member '$member' not found.")"
                    errors=$((errors + 1))
                    continue
                fi
                if [[ "$member" == "$WAN_IF" ]]; then
                    printf '%s\n' "$(t "Das WAN-Interface darf nicht Bridge-Mitglied sein." "The WAN interface must not be a bridge member.")"
                    errors=$((errors + 1))
                    continue
                fi
                members+=("$member")
            done
            if (( ${#members[@]} == 0 )); then
                printf '%s\n' "$(t "Bridge benoetigt mindestens ein Mitglied." "Bridge needs at least one member.")"
                errors=$((errors + 1))
            fi
            BRIDGE_MEMBERS="${members[*]}"
        fi
        LAN_IF="$BRIDGE_NAME"
    else
        if [[ "$WAN_IF" == "$LAN_IF" ]]; then
            printf '%s\n' "$(t "WAN- und LAN-Interface sind identisch ($WAN_IF)." "WAN and LAN interfaces are identical ($WAN_IF).")"
            errors=$((errors + 1))
        fi
        for iface in "$WAN_IF" "$LAN_IF"; do
            if ! ip link show dev "$iface" >/dev/null 2>&1; then
                printf '%s\n' "$(t "Interface '$iface' nicht gefunden (vorhanden: $(wiz_iface_names | tr '\n' ' '))" "Interface '$iface' not found (available: $(wiz_iface_names | tr '\n' ' '))")"
                errors=$((errors + 1))
            fi
        done
    fi
    if [[ "$DEDICATED_MGMT" -eq 1 ]]; then
        if [[ -z "$MGMT_IF" ]] || ! ip link show dev "$MGMT_IF" >/dev/null 2>&1; then
            printf '%s\n' "$(t "Management-Interface '$MGMT_IF' nicht gefunden." "Management interface '$MGMT_IF' not found.")"
            errors=$((errors + 1))
        fi
        if [[ "$MGMT_IF" == "$WAN_IF" || "$MGMT_IF" == "$LAN_IF" ]]; then
            printf '%s\n' "$(t "Management-Interface darf nicht mit WAN oder LAN identisch sein." "Management interface must not be identical to WAN or LAN.")"
            errors=$((errors + 1))
        fi
        if [[ "$CREATE_BRIDGE" -eq 1 ]] && wiz_member_words "$BRIDGE_MEMBERS" | grep -qw -- "$MGMT_IF"; then
            printf '%s\n' "$(t "Das Management-Interface darf nicht Bridge-Mitglied sein." "The management interface must not be a bridge member.")"
            errors=$((errors + 1))
        fi
        if ! wiz_valid_cidr 4 "$MGMT_IPV4"; then
            printf '%s\n' "$(t "Ungueltige Management-IPv4 (CIDR): $MGMT_IPV4" "Invalid management IPv4 (CIDR): $MGMT_IPV4")"
            errors=$((errors + 1))
        fi
        if [[ -n "$MGMT_IPV6" ]] && ! wiz_valid_cidr 6 "$MGMT_IPV6"; then
            printf '%s\n' "$(t "Ungueltige Management-IPv6 (CIDR): $MGMT_IPV6" "Invalid management IPv6 (CIDR): $MGMT_IPV6")"
            errors=$((errors + 1))
        fi
    fi
    wiz_valid_hostname "$SITE_HOSTNAME" || { printf '%s\n' "$(t "Ungueltiger Hostname: $SITE_HOSTNAME" "Invalid hostname: $SITE_HOSTNAME")"; errors=$((errors + 1)); }
    wiz_valid_fqdn "$SITE_FQDN" || { printf '%s\n' "$(t "Ungueltiger FQDN: $SITE_FQDN" "Invalid FQDN: $SITE_FQDN")"; errors=$((errors + 1)); }
    if [[ "${LAN_FORM_DERIVED:-0}" -eq 1 && -n "$LAN_IP" && -n "$LAN_NET" ]]; then
        wiz_valid_ipv4 "$LAN_IP" || { printf '%s\n' "$(t "Ungueltige LAN-IP: $LAN_IP" "Invalid LAN IP: $LAN_IP")"; errors=$((errors + 1)); }
        wiz_valid_network "$LAN_NET" || { printf '%s\n' "$(t "Ungueltiges LAN-Netz: $LAN_NET" "Invalid LAN network: $LAN_NET")"; errors=$((errors + 1)); }
        if wiz_valid_ipv4 "$LAN_IP" && wiz_valid_network "$LAN_NET" && ! wiz_ip_in_network "$LAN_IP" "$LAN_NET"; then
            printf '%s\n' "$(t "LAN-IP $LAN_IP liegt nicht in LAN-Netz $LAN_NET." "LAN IP $LAN_IP is not inside LAN network $LAN_NET.")"
            errors=$((errors + 1))
        fi
    elif ! wiz_valid_cidr 4 "$LAN_IPV4"; then
        printf '%s\n' "$(t "Ungueltige LAN-IPv4 (CIDR): $LAN_IPV4" "Invalid LAN IPv4 (CIDR): $LAN_IPV4")"
        errors=$((errors + 1))
    else
        while IFS= read -r iface; do
            [[ -n "$iface" ]] || continue
            case $iface in
                */*) LAN_NET="$iface" ;;
                *) LAN_IP="$iface" ;;
            esac
        done < <(wiz_lan_derive "$LAN_IPV4")
        wiz_valid_network "$LAN_NET" || { printf '%s\n' "$(t "Ungueltiges LAN-Netz: $LAN_NET" "Invalid LAN network: $LAN_NET")"; errors=$((errors + 1)); }
        if wiz_valid_ipv4 "$LAN_IP" && wiz_valid_network "$LAN_NET" && ! wiz_ip_in_network "$LAN_IP" "$LAN_NET"; then
            printf '%s\n' "$(t "LAN-IP $LAN_IP liegt nicht in LAN-Netz $LAN_NET." "LAN IP $LAN_IP is not inside LAN network $LAN_NET.")"
            errors=$((errors + 1))
        fi
    fi
    if [[ -n "$LAN_IPV6" ]] && ! wiz_valid_cidr 6 "$LAN_IPV6"; then
        printf '%s\n' "$(t "Ungueltige LAN-IPv6 (CIDR): $LAN_IPV6" "Invalid LAN IPv6 (CIDR): $LAN_IPV6")"
        errors=$((errors + 1))
    fi
    if [[ "$WAN_DHCP4" -eq 1 ]]; then
        if [[ -n "$WAN_ADDRESS6" ]] && ! wiz_valid_cidr 6 "$WAN_ADDRESS6"; then
            printf '%s\n' "$(t "Ungueltige WAN-IPv6 (CIDR): $WAN_ADDRESS6" "Invalid WAN IPv6 (CIDR): $WAN_ADDRESS6")"
            errors=$((errors + 1))
        fi
        if [[ -n "$WAN_GATEWAY6" && -z "$WAN_ADDRESS6" ]]; then
            printf '%s\n' "$(t "WAN-IPv6-Gateway benoetigt eine statische WAN-IPv6-Adresse." "WAN IPv6 gateway requires a static WAN IPv6 address.")"
            errors=$((errors + 1))
        fi
    else
        if ! wiz_valid_cidr 4 "$WAN_ADDRESS4"; then
            printf '%s\n' "$(t "Ungueltige WAN-IPv4 (CIDR): $WAN_ADDRESS4" "Invalid WAN IPv4 (CIDR): $WAN_ADDRESS4")"
            errors=$((errors + 1))
        fi
        if [[ -n "$WAN_GATEWAY" ]]; then
            if ! wiz_valid_ip 4 "$WAN_GATEWAY"; then
                printf '%s\n' "$(t "Ungueltige WAN-Gateway-IPv4: $WAN_GATEWAY" "Invalid WAN gateway IPv4: $WAN_GATEWAY")"
                errors=$((errors + 1))
            elif wiz_valid_cidr 4 "$WAN_ADDRESS4" && ! wiz_gateway_in_cidr "$WAN_ADDRESS4" "$WAN_GATEWAY" 4; then
                printf '%s\n' "$(t "WAN-Gateway $WAN_GATEWAY liegt nicht im WAN-Subnetz." "WAN gateway $WAN_GATEWAY is not inside the WAN subnet.")"
                errors=$((errors + 1))
            fi
        fi
        if [[ -n "$WAN_ADDRESS6" ]] && ! wiz_valid_cidr 6 "$WAN_ADDRESS6"; then
            printf '%s\n' "$(t "Ungueltige WAN-IPv6 (CIDR): $WAN_ADDRESS6" "Invalid WAN IPv6 (CIDR): $WAN_ADDRESS6")"
            errors=$((errors + 1))
        fi
        if [[ -n "$WAN_GATEWAY6" ]]; then
            if ! wiz_valid_ip 6 "$WAN_GATEWAY6"; then
                printf '%s\n' "$(t "Ungueltige WAN-Gateway-IPv6: $WAN_GATEWAY6" "Invalid WAN gateway IPv6: $WAN_GATEWAY6")"
                errors=$((errors + 1))
            elif wiz_valid_cidr 6 "$WAN_ADDRESS6" && ! wiz_gateway_in_cidr "$WAN_ADDRESS6" "$WAN_GATEWAY6" 6; then
                printf '%s\n' "$(t "WAN-Gateway $WAN_GATEWAY6 liegt nicht im WAN-Subnetz." "WAN gateway $WAN_GATEWAY6 is not inside the WAN subnet.")"
                errors=$((errors + 1))
            fi
        fi
    fi
    if [[ ! "$GUI_PORT" =~ ^[0-9]+$ ]] || (( GUI_PORT < 1024 || GUI_PORT > 65535 || GUI_PORT == 443 )); then
        printf '%s\n' "$(t "GUI-Port muss zwischen 1024 und 65535 liegen und darf nicht 443 sein: $GUI_PORT" "GUI port must be between 1024 and 65535 and must not be 443: $GUI_PORT")"
        errors=$((errors + 1))
    fi
    if ! wiz_valid_wg_net "$WG_NET" "$LAN_NET"; then
        printf '%s\n' "$(t "Ungueltiges WireGuard-Netz: $WG_NET (privates IPv4 /8-/30, darf LAN-Netz nicht ueberlappen)." "Invalid WireGuard network: $WG_NET (private IPv4 /8-/30, must not overlap the LAN network).")"
        errors=$((errors + 1))
    fi
    if [[ ! "$WG_PORT" =~ ^[0-9]+$ ]] || (( WG_PORT < 1 || WG_PORT > 65535 )); then
        printf '%s\n' "$(t "Ungueltiger WireGuard-Port: $WG_PORT" "Invalid WireGuard port: $WG_PORT")"
        errors=$((errors + 1))
    fi
    if [[ ! "$ADMIN_USER" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$ ]]; then
        printf '%s\n' "$(t "Ungueltiger Admin-Benutzername: $ADMIN_USER (2-32 Zeichen: Buchstaben, Ziffern, . _ -)." "Invalid admin username: $ADMIN_USER (2-32 characters: letters, digits, . _ -).")"
        errors=$((errors + 1))
    fi
    if [[ -n "$ADMIN_PASS" ]]; then
        if (( ${#ADMIN_PASS} < 8 )) || [[ "$ADMIN_PASS" == *[[:cntrl:]]* ]]; then
            printf '%s\n' "$(t "Admin-Passwort muss mindestens 8 Zeichen haben und darf keine Steuerzeichen enthalten." "Admin password must be at least 8 characters and must not contain control characters.")"
            errors=$((errors + 1))
        fi
    fi
    if [[ -n "$IPSEC_PSK" ]]; then
        if (( ${#IPSEC_PSK} < 8 )) || [[ "$IPSEC_PSK" == *[[:cntrl:]]* ]]; then
            printf '%s\n' "$(t "IPsec-PSK muss mindestens 8 Zeichen haben und darf keine Steuerzeichen enthalten." "IPsec PSK must be at least 8 characters and must not contain control characters.")"
            errors=$((errors + 1))
        fi
    fi
    if [[ "$DHCP_ENABLED" -eq 1 && -n "$DHCP_START" && -n "$DHCP_END" ]]; then
        if wiz_valid_cidr 4 "$LAN_IPV4" && ! wiz_validate_dhcp_range "$LAN_IPV4" "$DHCP_START" "$DHCP_END"; then
            printf '%s\n' "$(t "Ungueltiger DHCP-Bereich: $DHCP_START - $DHCP_END (muss im LAN-Netz liegen, Start < Ende, nicht die Router-IP)." "Invalid DHCP range: $DHCP_START - $DHCP_END (must be inside the LAN network, start < end, not the router IP).")"
            errors=$((errors + 1))
        elif ! wiz_valid_ip 4 "$DHCP_START" || ! wiz_valid_ip 4 "$DHCP_END"; then
            printf '%s\n' "$(t "Ungueltige DHCP-Start-/End-Adresse: $DHCP_START - $DHCP_END" "Invalid DHCP start/end address: $DHCP_START - $DHCP_END")"
            errors=$((errors + 1))
        fi
    fi
    if [[ ! "$DHCP_LEASE" =~ $lease_re ]]; then
        printf '%s\n' "$(t "Ungueltige DHCP-Lease-Zeit: $DHCP_LEASE (z. B. 12h, 1d, 30m)" "Invalid DHCP lease time: $DHCP_LEASE (e.g. 12h, 1d, 30m)")"
        errors=$((errors + 1))
    fi
    if [[ -n "$DNS_UPSTREAM" ]] && ! wiz_validate_dns_list "$DNS_UPSTREAM"; then
        printf '%s\n' "$(t "Ungueltige DNS-Upstream-Liste: $DNS_UPSTREAM" "Invalid DNS upstream list: $DNS_UPSTREAM")"
        errors=$((errors + 1))
    fi
    (( errors == 0 ))
}

wiz_print_summary() {
    local backup_note wan_mode lan_line mgmt_line bridge_line dhcp_line dns_line
    backup_note="$(t "wird vor Installationsbeginn automatisch erstellt" "created automatically before installation")"
    [[ -n "$PREINSTALL_BACKUP" ]] && backup_note="$PREINSTALL_BACKUP"
    local pw_note
    if [[ -n "$ADMIN_PASS" ]]; then
        pw_note="$(t "Passwort manuell gesetzt" "password set manually")"
    else
        pw_note="$(t "Passwort wird zufaellig erzeugt" "password will be generated randomly")"
    fi
    if [[ "$WAN_DHCP4" -eq 1 ]]; then
        wan_mode="DHCPv4"
        [[ -n "$WAN_ADDRESS6" ]] && wan_mode="$wan_mode, IPv6 $WAN_ADDRESS6"
    else
        wan_mode="static $WAN_ADDRESS4"
        [[ -n "$WAN_ADDRESS6" ]] && wan_mode="$wan_mode, IPv6 $WAN_ADDRESS6"
        [[ -n "$WAN_GATEWAY" ]] && wan_mode="$wan_mode via $WAN_GATEWAY"
    fi
    lan_line="$LAN_IF"
    if [[ "$CREATE_BRIDGE" -eq 1 ]]; then
        bridge_line="$BRIDGE_NAME: $BRIDGE_MEMBERS"
    else
        bridge_line="$(t "keine" "none")"
    fi
    if [[ "$DEDICATED_MGMT" -eq 1 ]]; then
        mgmt_line="$MGMT_IF $MGMT_IPV4"
        [[ -n "$MGMT_IPV6" ]] && mgmt_line="$mgmt_line, $MGMT_IPV6"
    else
        mgmt_line="$(t "LAN/Management gemeinsam" "LAN/management combined")"
    fi
    if [[ "$DHCP_ENABLED" -eq 1 ]]; then
        local dhcp_start="$DHCP_START" dhcp_end="$DHCP_END"
        if [[ -z "$dhcp_start" || -z "$dhcp_end" ]] && wiz_valid_cidr 4 "$LAN_IPV4"; then
            mapfile -t wiz_dhcp_out < <(wiz_dhcp_defaults "$LAN_IPV4")
            dhcp_start="${wiz_dhcp_out[0]:-$DHCP_START}"
            dhcp_end="${wiz_dhcp_out[1]:-$DHCP_END}"
        fi
        dhcp_line="$dhcp_start - $dhcp_end ($DHCP_LEASE)"
    else
        dhcp_line="$(t "deaktiviert" "disabled")"
    fi
    if [[ "$DNS_ENABLED" -eq 1 ]]; then
        dns_line="$(t "aktiv" "enabled") ($DNS_UPSTREAM)"
    else
        dns_line="$(t "deaktiviert" "disabled") ($DNS_UPSTREAM)"
    fi
    local sep="============================================================"
    printf '\n'
    printf '  %s\n' "$sep"
    printf '  %s\n' "$(t " Scutarius - Installationszusammenfassung" " Scutarius - installation summary")"
    printf '  %s\n' "$sep"
    printf '  %s: %s / %s\n' "$(t "Hostname / FQDN       " "Hostname / FQDN       ")" "$SITE_HOSTNAME" "$SITE_FQDN"
    printf '  %s: %s (%s)\n' "$(t "WAN-Interface         " "WAN interface         ")" "$WAN_IF" "$wan_mode"
    printf '  %s: %s\n' "$(t "Management-Interface  " "Management interface  ")" "$mgmt_line"
    printf '  %s: %s\n' "$(t "Bridge                " "Bridge                ")" "$bridge_line"
    printf '  %s: %s\n' "$(t "LAN-Interface         " "LAN interface         ")" "$lan_line"
    printf '  %s: %s / %s\n' "$(t "LAN-IP / Netz         " "LAN IP / network      ")" "$LAN_IP" "$LAN_NET"
    printf '  %s: %s\n' "$(t "LAN-IPv6              " "LAN IPv6              ")" "${LAN_IPV6:-$(t "aus" "off")}"
    printf '  %s: %s\n' "$(t "DHCPv4-Server         " "DHCPv4 server         ")" "$dhcp_line"
    printf '  %s: %s\n' "$(t "DNS-Server            " "DNS server            ")" "$dns_line"
    printf '  %s: https://%s:%s\n' "$(t "WebGUI                " "WebGUI                ")" "${MGMT_IP:-$LAN_IP}" "$GUI_PORT"
    printf '  %s: %s\n' "$(t "WireGuard             " "WireGuard             ")" "$(t "Standard deaktiviert (bestehende Konfiguration bleibt erhalten)" "disabled by default (existing configuration is preserved)")"
    printf '  %s: %s (%s)\n' "$(t "Admin-Benutzer        " "Admin user            ")" "$ADMIN_USER" "$pw_note"
    if [[ -n "$IPSEC_PSK" ]]; then
        printf '  %s: %s\n' "$(t "IPsec                 " "IPsec                 ")" "$(t "konfiguriert (IPSEC_PSK aus Umgebung; nur Site-to-Site/LAN-to-LAN)" "configured (IPSEC_PSK from environment; site-to-site/LAN-to-LAN only)")"
    else
        printf '  %s: %s\n' "$(t "IPsec                 " "IPsec                 ")" "$(t "Standard deaktiviert bis Konfiguration in der WebGUI (nur Site-to-Site/LAN-to-LAN)" "disabled by default until configured in the WebGUI (site-to-site/LAN-to-LAN only)")"
    fi
    printf '  %s: %s\n' "$(t "OpenVPN               " "OpenVPN               ")" "$(t "Standard deaktiviert bis Konfiguration in der WebGUI (User-VPN/Site-to-Site)" "disabled by default until configured in the WebGUI (user VPN/site-to-site)")"
    printf '  %s: %s\n' "$(t "OpenConnect           " "OpenConnect           ")" "$(t "Standard deaktiviert bis Konfiguration in der WebGUI (kein Standardbenutzer, Konten dort anlegen)" "disabled by default until configured in the WebGUI (no default user, create accounts there)")"
    printf '  %s: %s\n' "$(t "Pre-Installations-Backup" "Pre-install backup    ")" "$backup_note"
    if [[ "$BOOTSTRAP_NETPLAN" -eq 1 ]]; then
        printf '  %s: %s\n' "$(t "Netzwerk-Bootstrap    " "Network bootstrap     ")" "$(t "LAN $LAN_IF $LAN_IP/$(wiz_lan_prefix "$LAN_NET"), WAN $WAN_IF $wan_mode" "LAN $LAN_IF $LAN_IP/$(wiz_lan_prefix "$LAN_NET"), WAN $WAN_IF $wan_mode")"
    else
        printf '  %s: %s\n' "$(t "Netzwerk-Bootstrap    " "Network bootstrap     ")" "$(t "nicht noetig (LAN-IP ist bereits aktiv)" "not required (LAN IP is already active)")"
    fi
    printf '  %s\n' "$sep"
}

wiz_print_update_summary() {
    local sep="============================================================"
    printf '\n'
    printf '  %s\n' "$sep"
    printf '  %s\n' "$(t " Scutarius - Update bestehende Installation" " Scutarius - update existing installation")"
    printf '  %s\n' "$sep"
    printf '  %s: %s\n' "$(t "Modus                 " "Mode                  ")" "$(t "Update (bestehende Konfiguration, Benutzer, Zertifikate und States bleiben erhalten)" "update (existing configuration, users, certificates and states are preserved)")"
    printf '  %s: %s / %s\n' "$(t "Hostname / FQDN       " "Hostname / FQDN       ")" "$SITE_HOSTNAME" "$SITE_FQDN"
    printf '  %s: %s\n' "$(t "WAN-Interface         " "WAN interface         ")" "$WAN_IF"
    printf '  %s: %s\n' "$(t "LAN-Interface         " "LAN interface         ")" "$LAN_IF"
    printf '  %s: %s / %s\n' "$(t "LAN-IP / Netz         " "LAN IP / network      ")" "$LAN_IP" "$LAN_NET"
    printf '  %s: https://%s:%s\n' "$(t "WebGUI                " "WebGUI                ")" "${MGMT_IP:-$LAN_IP}" "$GUI_PORT"
    printf '  %s: %s\n' "$(t "Quelle                " "Source                ")" "${SRC:-?}"
    printf '  %s: %s\n' "$(t "Pre-Installations-Backup" "Pre-install backup    ")" "$(t "wird vor Updatebeginn automatisch erstellt" "created automatically before the update starts")"
    printf '  %s\n' "$sep"
}

wiz_check_ssh_key() {
    local user="${SUDO_USER:-root}" home=""
    home="$(getent passwd "$user" 2>/dev/null | cut -d: -f6 || true)"
    if [[ -s "$home/.ssh/authorized_keys" ]] || [[ -s /root/.ssh/authorized_keys ]]; then
        return 0
    fi
    printf '\n'
    warn "$(t "Kein SSH-Public-Key gefunden ($home/.ssh/authorized_keys bzw. /root/.ssh/authorized_keys)." "No SSH public key found ($home/.ssh/authorized_keys or /root/.ssh/authorized_keys).")"
    warn "$(t "Das Provisioning deaktiviert SSH-Passwort-Anmeldung; ohne Schluessel ist nur noch Konsolen-Zugang moeglich." "Provisioning disables SSH password login; without a key only console access remains possible.")"
    wiz_ask_yes_no "$(t "Trotzdem ohne SSH-Key fortfahren?" "Continue without an SSH key anyway?")" "n"
    if [[ "$WIZ_YES" -eq 0 ]]; then
        die "$(t "Abgebrochen: bitte zuerst einen SSH-Public-Key hinterlegen." "Aborted: please add an SSH public key first.")"
    fi
}

wizard_run() {
    local default_iface default_wan default_lan default_mgmt reply="" members=() member iface suggested_net
    wiz_list_ifaces
    default_iface="$(wiz_default_route_iface || true)"
    default_wan="$WAN_IF"
    if [[ -n "$default_iface" ]] && ip link show dev "$default_iface" >/dev/null 2>&1; then
        default_wan="$default_iface"
    elif ! ip link show dev "$default_wan" >/dev/null 2>&1; then
        default_wan="$(wiz_iface_names | head -1)"
    fi
    default_lan="$LAN_IF"
    if ! ip link show dev "$default_lan" >/dev/null 2>&1 || [[ "$default_lan" == "$default_wan" ]]; then
        default_lan="$(wiz_iface_names | grep -vx "$default_wan" | head -1)"
    fi
    [[ -n "$default_lan" ]] || default_lan="$default_wan"
    default_mgmt="$MGMT_IF"
    if [[ -z "$default_mgmt" ]] || ! ip link show dev "$default_mgmt" >/dev/null 2>&1 || [[ "$default_mgmt" == "$default_wan" ]]; then
        default_mgmt="$(wiz_iface_names | grep -vx "$default_wan" | head -1)"
    fi

    printf '\n'
    printf '%s\n' "$(t "Willkommen beim Scutarius-Installer. Die Abfragen koennen mit Enter uebernommen werden." "Welcome to the Scutarius installer. Press Enter to accept the defaults.")"

    # 1) Hostname / FQDN
    step "$(t "1/7 Hostname und FQDN" "1/7 Hostname and FQDN")"
    while true; do
        wiz_ask_plain "$(t "Hostname (kurz)" "Hostname (short)")" "$SITE_HOSTNAME"
        if wiz_valid_hostname "$WIZ_RESULT"; then SITE_HOSTNAME="$WIZ_RESULT"; break; fi
        printf '    %s\n' "$(t "Ungueltiger Hostname (Buchstaben, Ziffern, Bindestriche; max. 63 Zeichen)." "Invalid hostname (letters, digits, hyphens; max. 63 characters).")"
    done
    if [[ -z "${SCUTARIUS_FQDN:-}" || "$SITE_FQDN" == "fw01.lan" ]]; then
        SITE_FQDN="${SITE_HOSTNAME}.lan"
    fi
    while true; do
        wiz_ask_plain "FQDN" "$SITE_FQDN"
        if wiz_valid_fqdn "$WIZ_RESULT"; then SITE_FQDN="$WIZ_RESULT"; break; fi
        printf '    %s\n' "$(t "Ungueltiger FQDN (z. B. fw01.lan)." "Invalid FQDN (e.g. fw01.lan).")"
    done

    # 2) WAN interface and addressing
    step "$(t "2/7 WAN-Interface und Adressierung" "2/7 WAN interface and addressing")"
    wiz_pick_interface "$(t "WAN-Interface" "WAN interface")" "$default_wan"
    WAN_IF="$WIZ_RESULT"
    wiz_ask_yes_no "$(t "WAN-Interface $WAN_IF per DHCPv4 konfigurieren?" "Configure WAN interface $WAN_IF via DHCPv4?")" "$([[ "$WAN_DHCP4" -eq 1 ]] && echo j || echo n)"
    if [[ "$WIZ_YES" -eq 1 ]]; then
        WAN_DHCP4=1
        WAN_ADDRESS4=""
        WAN_GATEWAY=""
    else
        WAN_DHCP4=0
        while true; do
            wiz_ask_plain "$(t "WAN-IPv4 mit Prefix (z. B. 203.0.113.10/24)" "WAN IPv4 with prefix (e.g. 203.0.113.10/24)")" "$WAN_ADDRESS4"
            if wiz_valid_cidr 4 "$WIZ_RESULT"; then WAN_ADDRESS4="$WIZ_RESULT"; break; fi
            printf '    %s\n' "$(t "Ungueltige IPv4/CIDR-Angabe." "Invalid IPv4/CIDR value.")"
        done
        while true; do
            wiz_ask_plain "$(t "WAN-Gateway (IPv4, optional)" "WAN gateway (IPv4, optional)")" "$WAN_GATEWAY"
            if [[ -z "$WIZ_RESULT" ]] || wiz_valid_ip 4 "$WIZ_RESULT"; then WAN_GATEWAY="$WIZ_RESULT"; break; fi
            printf '    %s\n' "$(t "Ungueltige Gateway-IPv4." "Invalid gateway IPv4.")"
        done
    fi
    while true; do
        wiz_ask_plain "$(t "WAN-IPv6 mit Prefix (optional, leer = aus)" "WAN IPv6 with prefix (optional, empty = off)")" "$WAN_ADDRESS6"
        if [[ -z "$WIZ_RESULT" ]] || wiz_valid_cidr 6 "$WIZ_RESULT"; then WAN_ADDRESS6="$WIZ_RESULT"; break; fi
        printf '    %s\n' "$(t "Ungueltige IPv6/CIDR-Angabe." "Invalid IPv6/CIDR value.")"
    done
    if [[ -n "$WAN_ADDRESS6" ]]; then
        while true; do
            wiz_ask_plain "$(t "WAN-Gateway (IPv6, optional)" "WAN gateway (IPv6, optional)")" "$WAN_GATEWAY6"
            if [[ -z "$WIZ_RESULT" ]] || wiz_valid_ip 6 "$WIZ_RESULT"; then WAN_GATEWAY6="$WIZ_RESULT"; break; fi
            printf '    %s\n' "$(t "Ungueltige Gateway-IPv6." "Invalid gateway IPv6.")"
        done
    else
        WAN_GATEWAY6=""
    fi

    # 3) Management, bridge and LAN
    step "$(t "3/7 LAN, Bridge und Management" "3/7 LAN, bridge and management")"
    wiz_ask_yes_no "$(t "Eigenes Management-Interface verwenden?" "Use a dedicated management interface?")" "$([[ "$DEDICATED_MGMT" -eq 1 ]] && echo j || echo n)"
    if [[ "$WIZ_YES" -eq 1 ]]; then
        DEDICATED_MGMT=1
        wiz_pick_interface "$(t "Management-Interface" "Management interface")" "$default_mgmt" "$WAN_IF"
        MGMT_IF="$WIZ_RESULT"
        while true; do
            wiz_ask_plain "$(t "Management-IPv4 mit Prefix (z. B. 192.168.99.1/24)" "Management IPv4 with prefix (e.g. 192.168.99.1/24)")" "${MGMT_IPV4:-192.168.99.1/24}"
            if wiz_valid_cidr 4 "$WIZ_RESULT"; then MGMT_IPV4="$WIZ_RESULT"; break; fi
            printf '    %s\n' "$(t "Ungueltige IPv4/CIDR-Angabe." "Invalid IPv4/CIDR value.")"
        done
        while true; do
            wiz_ask_plain "$(t "Management-IPv6 mit Prefix (optional, leer = aus)" "Management IPv6 with prefix (optional, empty = off)")" "$MGMT_IPV6"
            if [[ -z "$WIZ_RESULT" ]] || wiz_valid_cidr 6 "$WIZ_RESULT"; then MGMT_IPV6="$WIZ_RESULT"; break; fi
            printf '    %s\n' "$(t "Ungueltige IPv6/CIDR-Angabe." "Invalid IPv6/CIDR value.")"
        done
    else
        DEDICATED_MGMT=0
        MGMT_IF=""
        MGMT_IPV4=""
        MGMT_IPV6=""
    fi
    wiz_ask_yes_no "$(t "LAN als Bridge betreiben?" "Operate LAN as a bridge?")" "$([[ "$CREATE_BRIDGE" -eq 1 ]] && echo j || echo n)"
    if [[ "$WIZ_YES" -eq 1 ]]; then
        CREATE_BRIDGE=1
        while true; do
            wiz_ask_plain "$(t "Bridge-Name" "Bridge name")" "$BRIDGE_NAME"
            if [[ "$WIZ_RESULT" =~ ^[a-z0-9][a-z0-9_.-]{0,14}$ ]] && ! ip link show dev "$WIZ_RESULT" >/dev/null 2>&1; then
                BRIDGE_NAME="$WIZ_RESULT"; break
            fi
            printf '    %s\n' "$(t "Ungueltiger oder bereits vorhandener Bridge-Name." "Invalid or already existing bridge name.")"
        done
        wiz_ask_yes_no "$(t "Alle freien Interfaces als Bridge-Mitglieder verwenden?" "Use all free interfaces as bridge members?")" "$([[ "$BRIDGE_AUTO" -eq 1 ]] && echo j || echo n)"
        if [[ "$WIZ_YES" -eq 1 ]]; then
            BRIDGE_AUTO=1
            BRIDGE_MEMBERS=""
        else
            BRIDGE_AUTO=0
            while true; do
                wiz_ask_plain "$(t "Bridge-Mitglieder (Namen, Leerzeichen/kommagetrennt)" "Bridge members (names, space/comma separated)")" "$BRIDGE_MEMBERS"
                members=()
                local ok_members=1
                for member in $(wiz_member_words "$WIZ_RESULT"); do
                    if ! ip link show dev "$member" >/dev/null 2>&1 || [[ "$member" == "$WAN_IF" ]]; then
                        ok_members=0
                    elif [[ "$DEDICATED_MGMT" -eq 1 && "$member" == "$MGMT_IF" ]]; then
                        ok_members=0
                    else
                        members+=("$member")
                    fi
                done
                (( ${#members[@]} > 0 )) || ok_members=0
                if (( ok_members == 1 )); then
                    BRIDGE_MEMBERS="${members[*]}"; break
                fi
                printf '    %s\n' "$(t "Ungueltige Bridge-Mitglieder (muessen existieren, nicht WAN/Management)." "Invalid bridge members (must exist, not WAN/management).")"
            done
        fi
        LAN_IF="$BRIDGE_NAME"
    else
        CREATE_BRIDGE=0
        BRIDGE_AUTO=0
        BRIDGE_MEMBERS=""
        local pick_exclude="$WAN_IF"
        [[ "$DEDICATED_MGMT" -eq 1 ]] && pick_exclude="$WAN_IF"
        wiz_pick_interface "$(t "LAN-Interface" "LAN interface")" "$default_lan" "$WAN_IF"
        LAN_IF="$WIZ_RESULT"
        if [[ "$DEDICATED_MGMT" -eq 1 && "$LAN_IF" == "$MGMT_IF" ]]; then
            printf '    %s\n' "$(t "LAN- und Management-Interface muessen verschieden sein." "LAN and management interfaces must be different.")"
            wiz_pick_interface "$(t "LAN-Interface" "LAN interface")" "$default_lan" "$WAN_IF"
            LAN_IF="$WIZ_RESULT"
        fi
    fi
    while true; do
        wiz_ask_plain "$(t "LAN-IPv4 mit Prefix (z. B. 192.168.56.10/24)" "LAN IPv4 with prefix (e.g. 192.168.56.10/24)")" "$LAN_IPV4"
        if wiz_valid_cidr 4 "$WIZ_RESULT"; then
            LAN_IPV4="$WIZ_RESULT"
            LAN_FORM_DERIVED=0
            while IFS= read -r iface; do
                [[ -n "$iface" ]] || continue
                case $iface in
                    */*) LAN_NET="$iface" ;;
                    *) LAN_IP="$iface" ;;
                esac
            done < <(wiz_lan_derive "$LAN_IPV4")
            break
        fi
        printf '    %s\n' "$(t "Ungueltige IPv4/CIDR-Angabe." "Invalid IPv4/CIDR value.")"
    done
    while true; do
        wiz_ask_plain "$(t "LAN-IPv6 mit Prefix (optional, leer = aus)" "LAN IPv6 with prefix (optional, empty = off)")" "$LAN_IPV6"
        if [[ -z "$WIZ_RESULT" ]] || wiz_valid_cidr 6 "$WIZ_RESULT"; then LAN_IPV6="$WIZ_RESULT"; break; fi
        printf '    %s\n' "$(t "Ungueltige IPv6/CIDR-Angabe." "Invalid IPv6/CIDR value.")"
    done

    # 4) DHCPv4 server
    step "$(t "4/7 DHCPv4-Server im LAN" "4/7 DHCPv4 server on LAN")"
    wiz_ask_yes_no "$(t "DHCPv4-Server auf dem LAN-Interface aktivieren?" "Enable DHCPv4 server on the LAN interface?")" "$([[ "$DHCP_ENABLED" -eq 1 ]] && echo j || echo n)"
    if [[ "$WIZ_YES" -eq 1 ]]; then
        DHCP_ENABLED=1
        local default_start="$DHCP_START" default_end="$DHCP_END"
        if [[ -z "$default_start" || -z "$default_end" ]]; then
            mapfile -t wiz_dhcp_out < <(wiz_dhcp_defaults "$LAN_IPV4")
            default_start="${wiz_dhcp_out[0]:-$DHCP_START}"
            default_end="${wiz_dhcp_out[1]:-$DHCP_END}"
        fi
        while true; do
            wiz_ask_plain "$(t "DHCP-Start-IP" "DHCP start IP")" "$default_start"
            local try_start="$WIZ_RESULT"
            wiz_ask_plain "$(t "DHCP-End-IP" "DHCP end IP")" "$default_end"
            local try_end="$WIZ_RESULT"
            if wiz_validate_dhcp_range "$LAN_IPV4" "$try_start" "$try_end"; then
                DHCP_START="$try_start"; DHCP_END="$try_end"; break
            fi
            printf '    %s\n' "$(t "Ungueltiger DHCP-Bereich (im LAN-Netz, Start < Ende, nicht Router-IP)." "Invalid DHCP range (inside LAN network, start < end, not router IP).")"
        done
        while true; do
            wiz_ask_plain "$(t "DHCP-Lease-Zeit (z. B. 12h, 1d, 30m)" "DHCP lease time (e.g. 12h, 1d, 30m)")" "$DHCP_LEASE"
            if [[ "$WIZ_RESULT" =~ ^[0-9]{1,4}[smhd]$ ]]; then DHCP_LEASE="$WIZ_RESULT"; break; fi
            printf '    %s\n' "$(t "Ungueltige Lease-Zeit." "Invalid lease time.")"
        done
    else
        DHCP_ENABLED=0
        DHCP_START=""
        DHCP_END=""
    fi

    # 5) DNS
    step "$(t "5/7 DNS-Server im LAN" "5/7 DNS server on LAN")"
    wiz_ask_yes_no "$(t "DNS-Server auf dem LAN-Interface aktivieren?" "Enable DNS server on the LAN interface?")" "$([[ "$DNS_ENABLED" -eq 1 ]] && echo j || echo n)"
    if [[ "$WIZ_YES" -eq 1 ]]; then DNS_ENABLED=1; else DNS_ENABLED=0; fi
    while true; do
        wiz_ask_plain "$(t "DNS-Upstream-Server (IPs, kommagetrennt)" "DNS upstream servers (IPs, comma-separated)")" "$DNS_UPSTREAM"
        if wiz_validate_dns_list "$WIZ_RESULT"; then DNS_UPSTREAM="$WIZ_RESULT"; break; fi
        printf '    %s\n' "$(t "Ungueltige DNS-Server-Liste." "Invalid DNS server list.")"
    done

    # 6) GUI port
    step "$(t "6/7 WebGUI-Port" "6/7 WebGUI port")"
    while true; do
        wiz_ask_plain "$(t "HTTPS-Port der WebGUI" "WebGUI HTTPS port")" "$GUI_PORT"
        if [[ "$WIZ_RESULT" =~ ^[0-9]+$ ]] && (( WIZ_RESULT >= 1024 && WIZ_RESULT <= 65535 && WIZ_RESULT != 443 )); then
            GUI_PORT="$WIZ_RESULT"; break
        fi
        printf '    %s\n' "$(t "Port muss zwischen 1024 und 65535 liegen und darf nicht 443 sein." "Port must be between 1024 and 65535 and must not be 443.")"
    done

    # 7) Admin account
    step "$(t "7/7 Admin-Benutzer" "7/7 Admin user")"
    while true; do
        wiz_ask_plain "$(t "Admin-Benutzername" "Admin username")" "$ADMIN_USER"
        if [[ "$WIZ_RESULT" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$ ]]; then
            ADMIN_USER="$WIZ_RESULT"; break
        fi
        printf '    %s\n' "$(t "2-32 Zeichen: Buchstaben, Ziffern, . _ - (Beginn alphanumerisch)." "2-32 characters: letters, digits, . _ - (must start with an alphanumeric character).")"
    done
    wiz_ask_secret "$(t "Admin-Passwort fuer ${ADMIN_USER} (leer = automatisch erzeugen): " "Admin password for ${ADMIN_USER} (empty = generate automatically): ")"
    ADMIN_PASS="$WIZ_RESULT"
    printf '    %s\n' "$(t "WireGuard, IPsec, OpenVPN und OpenConnect sind standardmaessig deaktiviert und werden erst in der WebGUI konfiguriert." "WireGuard, IPsec, OpenVPN and OpenConnect are disabled by default and are configured in the WebGUI.")"
    printf '    %s\n' "$(t "IPsec ist ausschliesslich fuer Site-to-Site/LAN-to-LAN (VTI oder Policy pro Verbindung); OpenConnect hat keinen Standardbenutzer und wird erst in der WebGUI aktiviert (Konten dort anlegen)." "IPsec is only for site-to-site/LAN-to-LAN (VTI or policy per connection); OpenConnect has no default user and is only enabled in the WebGUI (create accounts there).")"
    if ! wiz_validate_all; then
        die "$(t "Konfiguration ungueltig (Details oben)." "Invalid configuration (details above).")"
    fi
    if [[ "$CREATE_BRIDGE" -eq 1 && "$BRIDGE_AUTO" -eq 1 ]]; then
        LAN_IF="$BRIDGE_NAME"
    fi
    BOOTSTRAP_NETPLAN=0
    WAN_CIDR="$WAN_ADDRESS4"
    if [[ "$DEDICATED_MGMT" -eq 1 ]]; then
        MGMT_IP="${MGMT_IPV4%%/*}"
    else
        MGMT_IP="$LAN_IP"
    fi
    if ! wiz_iface_has_ip "$LAN_IF" "$LAN_IP"; then
        printf '\n'
        warn "$(t "Die LAN-IP $LAN_IP ist auf $LAN_IF noch nicht aktiv." "LAN IP $LAN_IP is not yet active on $LAN_IF.")"
        local boot_default="j"
        [[ -n "${SSH_CONNECTION:-}" ]] && boot_default="n"
        wiz_ask_yes_no "$(t "Bootstrap-Netzplan jetzt schreiben und anwenden (bestehende Netplan-Dateien werden gesichert; SSH kann kurz getrennt werden)?" "Write and apply the bootstrap netplan now (existing netplan files are backed up; SSH may disconnect briefly)?")" "$boot_default"
        if [[ "$WIZ_YES" -eq 0 ]]; then
            die "$(t "Abgebrochen: bitte zuerst $LAN_IP auf $LAN_IF konfigurieren oder den Bootstrap-Netzplan zulassen." "Aborted: please configure $LAN_IP on $LAN_IF first or allow the bootstrap netplan.")"
        fi
        BOOTSTRAP_NETPLAN=1
    fi
    wiz_print_summary
    if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
        return 0
    fi
    wiz_check_ssh_key
    wiz_ask_yes_no "$(t "Installation jetzt starten?" "Start installation now?")" "j"
    if [[ "$WIZ_YES" -eq 0 ]]; then
        die "$(t "Installation abgebrochen - es wurden keine Aenderungen vorgenommen." "Installation aborted - no changes were made.")"
    fi
}

wiz_netplan_addresses() {
    local v4="$1" v6="$2"
    if [[ -n "$v4" || -n "$v6" ]]; then
        printf '      addresses:\n'
        if [[ -n "$v4" ]]; then printf '        - %s\n' "$v4"; fi
        if [[ -n "$v6" ]]; then printf '        - %s\n' "$v6"; fi
    fi
    return 0
}

wizard_apply_bootstrap_netplan() {
    local ts netplan_dir lan_prefix backup_file="$PREINSTALL_BACKUP"
    local old_umask member members=() wan_if="$WAN_IF" lan_if="$LAN_IF"
    ts="$(date +%Y%m%d-%H%M%S)"
    netplan_dir="/var/backups/scutarius/netplan-${ts}"
    install -d -o root -g root -m 0700 "$netplan_dir"
    shopt -s nullglob
    local files=(/etc/netplan/*.yaml)
    shopt -u nullglob
    if (( ${#files[@]} > 0 )); then
        cp -a "${files[@]}" "$netplan_dir/"
        rm -f "${files[@]}"
    fi
    lan_prefix="$(wiz_lan_prefix "$LAN_NET")"
    if [[ "$CREATE_BRIDGE" -eq 1 ]]; then
        members=()
        if [[ "$BRIDGE_AUTO" -eq 1 ]]; then
            while IFS= read -r member; do
                [[ -n "$member" ]] || continue
                [[ "$member" == "$WAN_IF" ]] && continue
                if [[ "$DEDICATED_MGMT" -eq 1 && "$member" == "$MGMT_IF" ]]; then continue; fi
                members+=("$member")
            done < <(wiz_iface_names)
        else
            for member in $(wiz_member_words "$BRIDGE_MEMBERS"); do members+=("$member"); done
        fi
        lan_if="$BRIDGE_NAME"
    fi
    old_umask="$(umask)"
    umask 077
    {
        printf 'network:\n'
        printf '  version: 2\n'
        printf '  renderer: networkd\n'
        printf '  ethernets:\n'
        printf '    %s:\n' "$WAN_IF"
        if [[ "$WAN_DHCP4" -eq 1 ]]; then
            printf '      dhcp4: true\n'
            if [[ -n "$WAN_ADDRESS6" ]]; then
                printf '      addresses:\n'
                printf '        - %s\n' "$WAN_ADDRESS6"
            fi
            if [[ -n "$WAN_GATEWAY6" ]]; then
                printf '      routes:\n'
                printf '        - to: default\n'
                printf '          via: %s\n' "$WAN_GATEWAY6"
            fi
        else
            printf '      dhcp4: false\n'
            wiz_netplan_addresses "$WAN_ADDRESS4" "$WAN_ADDRESS6"
            if [[ -n "$WAN_GATEWAY" || -n "$WAN_GATEWAY6" ]]; then
                printf '      routes:\n'
                if [[ -n "$WAN_GATEWAY" ]]; then
                    printf '        - to: default\n'
                    printf '          via: %s\n' "$WAN_GATEWAY"
                fi
                if [[ -n "$WAN_GATEWAY6" ]]; then
                    printf '        - to: default\n'
                    printf '          via: %s\n' "$WAN_GATEWAY6"
                fi
            fi
            if [[ -n "$WAN_DNS" ]]; then
                printf '      nameservers:\n'
                printf '        addresses: [%s]\n' "$(printf '%s' "$WAN_DNS" | sed 's/, */, /g')"
            fi
        fi
        printf '      optional: true\n'
        if [[ "$CREATE_BRIDGE" -eq 1 ]]; then
            for member in "${members[@]}"; do
                [[ "$member" == "$WAN_IF" ]] && continue
                printf '    %s:\n' "$member"
                printf '      dhcp4: false\n'
                printf '      optional: true\n'
            done
        else
            printf '    %s:\n' "$LAN_IF"
            printf '      dhcp4: false\n'
            wiz_netplan_addresses "$LAN_IPV4" "$LAN_IPV6"
            printf '      optional: true\n'
        fi
        if [[ "$DEDICATED_MGMT" -eq 1 ]]; then
            printf '    %s:\n' "$MGMT_IF"
            printf '      dhcp4: false\n'
            wiz_netplan_addresses "$MGMT_IPV4" "$MGMT_IPV6"
            printf '      optional: true\n'
        fi
        if [[ "$CREATE_BRIDGE" -eq 1 ]]; then
            printf '  bridges:\n'
            printf '    %s:\n' "$BRIDGE_NAME"
            printf '      interfaces: [%s]\n' "$(IFS=', '; echo "${members[*]}")"
            printf '      dhcp4: false\n'
            wiz_netplan_addresses "$LAN_IPV4" "$LAN_IPV6"
            printf '      optional: true\n'
        fi
    } >/etc/netplan/60-scutarius-bootstrap.yaml
    chmod 0600 /etc/netplan/60-scutarius-bootstrap.yaml
    chown root:root /etc/netplan/60-scutarius-bootstrap.yaml
    umask "$old_umask"
    if ! netplan generate; then
        rm -f /etc/netplan/60-scutarius-bootstrap.yaml
        if (( ${#files[@]} > 0 )); then cp -a "$netplan_dir"/*.yaml /etc/netplan/; fi
        netplan generate >/dev/null 2>&1 || true
        die "$(t "Netzwerk-Bootstrap: netplan generate fehlgeschlagen (alte Netplan-Dateien wiederhergestellt)." "Network bootstrap: netplan generate failed (previous netplan files restored).")"
    fi
    if ! netplan apply; then
        rm -f /etc/netplan/60-scutarius-bootstrap.yaml
        if (( ${#files[@]} > 0 )); then cp -a "$netplan_dir"/*.yaml /etc/netplan/; fi
        netplan apply >/dev/null 2>&1 || true
        die "$(t "Netzwerk-Bootstrap: netplan apply fehlgeschlagen (alte Netplan-Dateien wiederhergestellt)." "Network bootstrap: netplan apply failed (previous netplan files restored).")"
    fi
    ok "$(t "Bootstrap-Netzplan angewendet (alte Dateien gesichert unter $netplan_dir)" "Bootstrap netplan applied (previous files backed up under $netplan_dir)")"
}

install_form_json() {
    SITE_HOSTNAME="$SITE_HOSTNAME" SITE_FQDN="$SITE_FQDN" \
    WAN_IF="$WAN_IF" WAN_DHCP4="$WAN_DHCP4" WAN_ADDRESS4="$WAN_ADDRESS4" \
    WAN_ADDRESS6="$WAN_ADDRESS6" WAN_GATEWAY="$WAN_GATEWAY" WAN_GATEWAY6="$WAN_GATEWAY6" \
    DEDICATED_MGMT="$DEDICATED_MGMT" MGMT_IF="$MGMT_IF" MGMT_IPV4="$MGMT_IPV4" MGMT_IPV6="$MGMT_IPV6" \
    CREATE_BRIDGE="$CREATE_BRIDGE" BRIDGE_NAME="$BRIDGE_NAME" BRIDGE_AUTO="$BRIDGE_AUTO" \
    BRIDGE_MEMBERS="$BRIDGE_MEMBERS" LAN_IF="$LAN_IF" LAN_IPV4="$LAN_IPV4" LAN_IPV6="$LAN_IPV6" \
    DHCP_ENABLED="$DHCP_ENABLED" DHCP_START="$DHCP_START" DHCP_END="$DHCP_END" DHCP_LEASE="$DHCP_LEASE" \
    DNS_ENABLED="$DNS_ENABLED" DNS_UPSTREAM="$DNS_UPSTREAM" \
    python3 - <<'PY'
import json, os, re
def flag(name, default=False):
    raw = os.environ.get(name)
    if raw is None:
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "on", "j", "ja")
members = [p for p in re.split(r"[,\s;]+", os.environ.get("BRIDGE_MEMBERS", "")) if p]
form = {
    "hostname": os.environ.get("SITE_HOSTNAME", ""),
    "fqdn": os.environ.get("SITE_FQDN", ""),
    "wan_if": os.environ.get("WAN_IF", ""),
    "wan_dhcp4": flag("WAN_DHCP4"),
    "wan_address4": os.environ.get("WAN_ADDRESS4", ""),
    "wan_address6": os.environ.get("WAN_ADDRESS6", ""),
    "wan_gateway": os.environ.get("WAN_GATEWAY", ""),
    "wan_gateway6": os.environ.get("WAN_GATEWAY6", ""),
    "dedicated_mgmt": flag("DEDICATED_MGMT"),
    "mgmt_if": os.environ.get("MGMT_IF", ""),
    "mgmt_ipv4": os.environ.get("MGMT_IPV4", ""),
    "mgmt_ipv6": os.environ.get("MGMT_IPV6", ""),
    "create_bridge": flag("CREATE_BRIDGE"),
    "bridge_name": os.environ.get("BRIDGE_NAME", "br0"),
    "bridge_auto": flag("BRIDGE_AUTO", True),
    "bridge_members": members,
    "lan_if": os.environ.get("LAN_IF", ""),
    "lan_ipv4": os.environ.get("LAN_IPV4", ""),
    "lan_ipv6": os.environ.get("LAN_IPV6", ""),
    "dhcp_enabled": flag("DHCP_ENABLED", True),
    "dhcp_start": os.environ.get("DHCP_START", ""),
    "dhcp_end": os.environ.get("DHCP_END", ""),
    "dhcp_lease": os.environ.get("DHCP_LEASE", "12h"),
    "dns_enabled": flag("DNS_ENABLED", True),
    "dns_upstream": os.environ.get("DNS_UPSTREAM", "1.1.1.1, 9.9.9.9"),
}
print(json.dumps(form))
PY
}

create_preinstall_backup() {
    local ts stamp file tmp rel old_umask attempt
    local candidates=() existing=()
    install -d -o root -g root -m 0700 /var/backups/scutarius
    stamp="$(date +%Y%m%d-%H%M%S)"
    file="/var/backups/scutarius/preinstall-${stamp}.tar.gz"
    if [[ -e "$file" ]]; then
        file="/var/backups/scutarius/preinstall-${stamp}-$$.tar.gz"
    fi
    candidates=(
        etc/scutarius etc/netplan etc/wireguard etc/swanctl etc/strongswan.conf
        etc/strongswan.d etc/ocserv etc/pam.d/ocserv etc/nftables.conf
        etc/dnsmasq.d etc/suricata etc/frr etc/chrony etc/keepalived
        etc/radvd.conf etc/kea etc/fail2ban etc/ssh etc/hosts etc/hostname
        etc/nsswitch.conf etc/apt/apt.conf.d/20auto-upgrades
        etc/cron.d/scutarius-scripts etc/sudoers.d/80-scutarius
        etc/logrotate.d/scutarius var/lib/extrausers
        etc/systemd/system/scutarius.service
        etc/systemd/system/scutarius-l2.service
        etc/systemd/system/scutarius-qos.service
        etc/systemd/system/scutarius-netwatch.service
        etc/systemd/system/scutarius-netwatch.timer
        etc/systemd/system/scutarius-multiwan.service
        etc/systemd/system/scutarius-multiwan.timer
        etc/systemd/system/scutarius-kernel-routes.service
        etc/systemd/system/scutarius-config-backup.service
        etc/systemd/system/scutarius-config-backup.timer
        etc/systemd/system/scutarius-acme-renew.service
        etc/systemd/system/scutarius-acme-renew.timer
        etc/systemd/system/scutarius-pbr.service
        etc/systemd/system/scutarius-blocklists.service
        etc/systemd/system/scutarius-blocklists.timer
        etc/systemd/system/scutarius-geoip.service
        etc/systemd/system/scutarius-geoip.timer
        etc/systemd/system/scutarius-ddns.service
        etc/systemd/system/scutarius-ddns.timer
        etc/systemd/system/frr.service.d
        etc/systemd/system/ocserv.service.d
        etc/systemd/system/suricata.service
        etc/systemd/system/dnsmasq.service.d
    )
    shopt -s nullglob
    for rel in /usr/local/sbin/scutarius-*; do
        candidates+=("${rel#/}")
    done
    shopt -u nullglob
    for rel in "${candidates[@]}"; do
        [[ -e "/$rel" ]] && existing+=("$rel")
    done
    if (( ${#existing[@]} == 0 )); then
        die "$(t "Pre-Installations-Backup: keine Konfigurationsdateien gefunden" "Pre-install backup: no configuration files found")"
    fi
    tmp="${file}.tmp"
    old_umask="$(umask)"
    umask 077
    # Cluster timers atomically replace runtime state files while the backup
    # runs; tar then exits 1 with "file changed as we read it". Exclude the
    # volatile runtime files and retry briefly before giving up.
    for attempt in 1 2 3 4 5; do
        rm -f "$tmp"
        if tar --warning=no-file-changed --warning=no-file-removed \
            --exclude='etc/scutarius/cluster-runtime.json' \
            --exclude='etc/scutarius/pending.json' \
            -czf "$tmp" -C / "${existing[@]}"; then
            break
        fi
        if (( attempt == 5 )); then
            rm -f "$tmp"
            umask "$old_umask"
            die "$(t "Pre-Installations-Backup fehlgeschlagen" "Pre-install backup failed")"
        fi
        sleep 1
    done
    chmod 0600 "$tmp"
    chown root:root "$tmp"
    mv -f "$tmp" "$file"
    ln -sfn "$(basename "$file")" /var/backups/scutarius/preinstall-latest.tar.gz
    umask "$old_umask"
    PREINSTALL_BACKUP="$file"
    ok "$(t "Pre-Installations-Backup: $file ($(du -h "$file" | cut -f1), 0600 root)" "Pre-install backup: $file ($(du -h "$file" | cut -f1), 0600 root)")"
}
