#!/usr/bin/env bash
# Interactive console installer helpers for Scutarius.
# Sourced by install.sh (expects colors/ok/warn/die from install.sh).

WIZ_RESULT=""
WIZ_YES=0
PREINSTALL_BACKUP=""
BOOTSTRAP_NETPLAN=0
WAN_DHCP=1
WAN_CIDR=""
WAN_GATEWAY=""
WAN_DNS="1.1.1.1, 9.9.9.9"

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
    cfg.get("ipsec_pool") or "10.20.0.0/24",
    cfg.get("management_ip") or cfg.get("lan_ip") or "192.168.56.10",
]
for value in values:
    print(str(value).replace("\n", " ").strip())
PY
)"; then
        die "$(t "Bestehende Konfiguration /etc/scutarius/config.json konnte nicht gelesen werden" "Existing configuration /etc/scutarius/config.json could not be read")"
    fi
    mapfile -t values <<<"$output"
    (( ${#values[@]} >= 11 )) || die "$(t "Bestehende Konfiguration /etc/scutarius/config.json ist unvollstaendig" "Existing configuration /etc/scutarius/config.json is incomplete")"
    WAN_IF="${values[0]}"
    LAN_IF="${values[1]}"
    LAN_IP="${values[2]}"
    LAN_NET="${values[3]}"
    SITE_HOSTNAME="${values[4]}"
    SITE_FQDN="${values[5]}"
    GUI_PORT="${values[6]}"
    WG_NET="${values[7]}"
    WG_PORT="${values[8]}"
    IPSEC_POOL="${values[9]}"
    MGMT_IP="${values[10]:-${values[2]}}"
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

wiz_validate_all() {
    local errors=0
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
    wiz_valid_hostname "$SITE_HOSTNAME" || { printf '%s\n' "$(t "Ungueltiger Hostname: $SITE_HOSTNAME" "Invalid hostname: $SITE_HOSTNAME")"; errors=$((errors + 1)); }
    wiz_valid_fqdn "$SITE_FQDN" || { printf '%s\n' "$(t "Ungueltiger FQDN: $SITE_FQDN" "Invalid FQDN: $SITE_FQDN")"; errors=$((errors + 1)); }
    wiz_valid_ipv4 "$LAN_IP" || { printf '%s\n' "$(t "Ungueltige LAN-IP: $LAN_IP" "Invalid LAN IP: $LAN_IP")"; errors=$((errors + 1)); }
    wiz_valid_network "$LAN_NET" || { printf '%s\n' "$(t "Ungueltiges LAN-Netz: $LAN_NET" "Invalid LAN network: $LAN_NET")"; errors=$((errors + 1)); }
    if wiz_valid_ipv4 "$LAN_IP" && wiz_valid_network "$LAN_NET" && ! wiz_ip_in_network "$LAN_IP" "$LAN_NET"; then
        printf '%s\n' "$(t "LAN-IP $LAN_IP liegt nicht in LAN-Netz $LAN_NET." "LAN IP $LAN_IP is not inside LAN network $LAN_NET.")"
        errors=$((errors + 1))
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
    (( errors == 0 ))
}

wiz_print_summary() {
    local backup_note
    backup_note="$(t "wird vor Installationsbeginn automatisch erstellt" "created automatically before installation")"
    [[ -n "$PREINSTALL_BACKUP" ]] && backup_note="$PREINSTALL_BACKUP"
    local pw_note
    if [[ -n "$ADMIN_PASS" ]]; then
        pw_note="$(t "Passwort manuell gesetzt" "password set manually")"
    else
        pw_note="$(t "Passwort wird zufaellig erzeugt" "password will be generated randomly")"
    fi
    local sep="============================================================"
    printf '\n'
    printf '  %s\n' "$sep"
    printf '  %s\n' "$(t " Scutarius - Installationszusammenfassung" " Scutarius - installation summary")"
    printf '  %s\n' "$sep"
    printf '  %s: %s / %s\n' "$(t "Hostname / FQDN       " "Hostname / FQDN       ")" "$SITE_HOSTNAME" "$SITE_FQDN"
    printf '  %s: %s\n' "$(t "WAN-Interface         " "WAN interface         ")" "$WAN_IF"
    printf '  %s: %s\n' "$(t "LAN-Interface         " "LAN interface         ")" "$LAN_IF"
    printf '  %s: %s / %s\n' "$(t "LAN-IP / Netz         " "LAN IP / network      ")" "$LAN_IP" "$LAN_NET"
    printf '  %s: https://%s:%s\n' "$(t "WebGUI                " "WebGUI                ")" "$LAN_IP" "$GUI_PORT"
    printf '  %s: %s\n' "$(t "WireGuard             " "WireGuard             ")" "$(t "Standard deaktiviert (bestehende Konfiguration bleibt erhalten)" "disabled by default (existing configuration is preserved)")"
    printf '  %s: %s (%s)\n' "$(t "Admin-Benutzer        " "Admin user            ")" "$ADMIN_USER" "$pw_note"
    if [[ -n "$IPSEC_PSK" ]]; then
        printf '  %s: %s\n' "$(t "IPsec                 " "IPsec                 ")" "$(t "konfiguriert (IPSEC_PSK aus Umgebung; nur Site-to-Site/LAN-to-LAN)" "configured (IPSEC_PSK from environment; site-to-site/LAN-to-LAN only)")"
    else
        printf '  %s: %s\n' "$(t "IPsec                 " "IPsec                 ")" "$(t "Standard deaktiviert bis Konfiguration in der WebGUI (nur Site-to-Site/LAN-to-LAN)" "disabled by default until configured in the WebGUI (site-to-site/LAN-to-LAN only)")"
    fi
    printf '  %s: %s\n' "$(t "OpenConnect           " "OpenConnect           ")" "$(t "kein Standardbenutzer (Konten in der WebGUI anlegen)" "no default user (create accounts in the WebGUI)")"
    printf '  %s: %s\n' "$(t "Pre-Installations-Backup" "Pre-install backup    ")" "$backup_note"
    if [[ "$BOOTSTRAP_NETPLAN" -eq 1 ]]; then
        if [[ "$WAN_DHCP" -eq 1 ]]; then
            printf '  %s: %s\n' "$(t "Netzwerk-Bootstrap    " "Network bootstrap     ")" "$(t "WAN $WAN_IF via DHCP, LAN $LAN_IF static $LAN_IP/$(wiz_lan_prefix "$LAN_NET")" "WAN $WAN_IF via DHCP, LAN $LAN_IF static $LAN_IP/$(wiz_lan_prefix "$LAN_NET")")"
        else
            printf '  %s: %s\n' "$(t "Netzwerk-Bootstrap    " "Network bootstrap     ")" "$(t "WAN $WAN_IF static $WAN_CIDR via $WAN_GATEWAY (DNS $WAN_DNS), LAN $LAN_IF static $LAN_IP/$(wiz_lan_prefix "$LAN_NET")" "WAN $WAN_IF static $WAN_CIDR via $WAN_GATEWAY (DNS $WAN_DNS), LAN $LAN_IF static $LAN_IP/$(wiz_lan_prefix "$LAN_NET")")"
        fi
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
    local default_iface default_wan default_lan reply=""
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

    printf '\n'
    printf '%s\n' "$(t "Willkommen beim Scutarius-Installer. Die Abfragen koennen mit Enter uebernommen werden." "Welcome to the Scutarius installer. Press Enter to accept the defaults.")"

    # 1) Hostname / FQDN
    step "$(t "1/5 Hostname und FQDN" "1/5 Hostname and FQDN")"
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

    # 2) Interfaces
    step "$(t "2/5 Netzwerk-Interfaces" "2/5 Network interfaces")"
    wiz_pick_interface "$(t "WAN-Interface" "WAN interface")" "$default_wan"
    WAN_IF="$WIZ_RESULT"
    wiz_pick_interface "$(t "LAN-/Management-Interface" "LAN/management interface")" "$default_lan" "$WAN_IF"
    LAN_IF="$WIZ_RESULT"

    # 3) LAN address
    step "$(t "3/5 LAN-Adresse und Netz" "3/5 LAN address and network")"
    while true; do
        wiz_ask_plain "$(t "LAN-/Management-IPv4" "LAN/management IPv4")" "$LAN_IP"
        if wiz_valid_ipv4 "$WIZ_RESULT"; then LAN_IP="$WIZ_RESULT"; break; fi
        printf '    %s\n' "$(t "Ungueltige IPv4-Adresse." "Invalid IPv4 address.")"
    done
    local suggested_net
    suggested_net="$(wiz_suggest_lan_net "$LAN_IP" "$LAN_NET")"
    while true; do
        wiz_ask_plain "$(t "LAN-Netz (CIDR)" "LAN network (CIDR)")" "$suggested_net"
        if wiz_valid_network "$WIZ_RESULT" && wiz_ip_in_network "$LAN_IP" "$WIZ_RESULT"; then
            LAN_NET="$(python3 -c 'import ipaddress, sys; print(ipaddress.ip_network(sys.argv[1], strict=False))' "$WIZ_RESULT")"
            break
        fi
        printf '    %s\n' "$(t "Ungueltiges LAN-Netz oder LAN-IP liegt nicht darin." "Invalid LAN network or LAN IP is not inside it.")"
    done

    BOOTSTRAP_NETPLAN=0
    WAN_DHCP=1
    WAN_CIDR=""
    WAN_GATEWAY=""
    WAN_DNS="1.1.1.1, 9.9.9.9"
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
        wiz_ask_yes_no "$(t "WAN-Interface $WAN_IF per DHCP konfigurieren?" "Configure WAN interface $WAN_IF via DHCP?")" "j"
        if [[ "$WIZ_YES" -eq 1 ]]; then
            WAN_DHCP=1
        else
            WAN_DHCP=0
            while true; do
                wiz_ask_plain "$(t "WAN-IPv4 mit Prefix (z. B. 203.0.113.10/24)" "WAN IPv4 with prefix (e.g. 203.0.113.10/24)")" "${WAN_CIDR:-}"
                if python3 -c 'import ipaddress, sys; ipaddress.IPv4Interface(sys.argv[1])' "$WIZ_RESULT" >/dev/null 2>&1; then
                    WAN_CIDR="$WIZ_RESULT"; break
                fi
                printf '    %s\n' "$(t "Ungueltige IPv4/CIDR-Angabe." "Invalid IPv4/CIDR value.")"
            done
            while true; do
                wiz_ask_plain "$(t "WAN-Gateway (IPv4)" "WAN gateway (IPv4)")" "${WAN_GATEWAY:-}"
                if wiz_valid_ipv4 "$WIZ_RESULT"; then WAN_GATEWAY="$WIZ_RESULT"; break; fi
                printf '    %s\n' "$(t "Ungueltige Gateway-IPv4." "Invalid gateway IPv4.")"
            done
            while true; do
                wiz_ask_plain "$(t "WAN-DNS-Server (IPv4, kommagetrennt)" "WAN DNS servers (IPv4, comma-separated)")" "$WAN_DNS"
                if python3 - "$WIZ_RESULT" <<'PY'
import ipaddress, re, sys
parts = [p.strip() for p in re.split(r"[,\s]+", sys.argv[1]) if p.strip()]
if not parts:
    sys.exit(1)
for part in parts:
    ipaddress.IPv4Address(part)
PY
                then
                    WAN_DNS="$WIZ_RESULT"; break
                fi
                printf '    %s\n' "$(t "Ungueltige DNS-Server-Liste." "Invalid DNS server list.")"
            done
        fi
    fi

    # 4) GUI port
    step "$(t "4/5 WebGUI-Port" "4/5 WebGUI port")"
    while true; do
        wiz_ask_plain "$(t "HTTPS-Port der WebGUI" "WebGUI HTTPS port")" "$GUI_PORT"
        if [[ "$WIZ_RESULT" =~ ^[0-9]+$ ]] && (( WIZ_RESULT >= 1024 && WIZ_RESULT <= 65535 && WIZ_RESULT != 443 )); then
            GUI_PORT="$WIZ_RESULT"; break
        fi
        printf '    %s\n' "$(t "Port muss zwischen 1024 und 65535 liegen und darf nicht 443 sein." "Port must be between 1024 and 65535 and must not be 443.")"
    done

    # 5) Admin account
    step "$(t "5/5 Admin-Benutzer" "5/5 Admin user")"
    while true; do
        wiz_ask_plain "$(t "Admin-Benutzername" "Admin username")" "$ADMIN_USER"
        if [[ "$WIZ_RESULT" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$ ]]; then
            ADMIN_USER="$WIZ_RESULT"; break
        fi
        printf '    %s\n' "$(t "2-32 Zeichen: Buchstaben, Ziffern, . _ - (Beginn alphanumerisch)." "2-32 characters: letters, digits, . _ - (must start with an alphanumeric character).")"
    done
    wiz_ask_secret "$(t "Admin-Passwort fuer ${ADMIN_USER} (leer = automatisch erzeugen): " "Admin password for ${ADMIN_USER} (empty = generate automatically): ")"
    ADMIN_PASS="$WIZ_RESULT"
    printf '    %s\n' "$(t "WireGuard und IPsec sind standardmaessig deaktiviert und werden erst in der WebGUI konfiguriert." "WireGuard and IPsec are disabled by default and are configured in the WebGUI.")"
    printf '    %s\n' "$(t "IPsec ist ausschliesslich fuer Site-to-Site/LAN-to-LAN (VTI oder Policy pro Verbindung); OpenConnect ohne Standardbenutzer." "IPsec is only for site-to-site/LAN-to-LAN (VTI or policy per connection); OpenConnect has no default user.")"
    if ! wiz_validate_all; then
        die "$(t "Konfiguration ungueltig (Details oben)." "Invalid configuration (details above).")"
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

wizard_apply_bootstrap_netplan() {
    local ts netplan_dir lan_prefix backup_file="$PREINSTALL_BACKUP"
    local old_umask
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
    old_umask="$(umask)"
    umask 077
    {
        printf 'network:\n'
        printf '  version: 2\n'
        printf '  renderer: networkd\n'
        printf '  ethernets:\n'
        printf '    %s:\n' "$WAN_IF"
        if [[ "$WAN_DHCP" -eq 1 ]]; then
            printf '      dhcp4: true\n'
            printf '      optional: true\n'
        else
            printf '      dhcp4: false\n'
            printf '      addresses:\n'
            printf '        - %s\n' "$WAN_CIDR"
            printf '      routes:\n'
            printf '        - to: default\n'
            printf '          via: %s\n' "$WAN_GATEWAY"
            printf '      nameservers:\n'
            printf '        addresses: [%s]\n' "$(printf '%s' "$WAN_DNS" | sed 's/, */, /g')"
            printf '      optional: true\n'
        fi
        printf '    %s:\n' "$LAN_IF"
        printf '      dhcp4: false\n'
        printf '      addresses:\n'
        printf '        - %s/%s\n' "$LAN_IP" "$lan_prefix"
        printf '      optional: true\n'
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

create_preinstall_backup() {
    local ts stamp file tmp rel old_umask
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
        etc/systemd/system/scutarius-ddns.service
        etc/systemd/system/scutarius-ddns.timer
        etc/systemd/system/frr.service.d
        etc/systemd/system/ocserv.service.d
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
    if ! tar --warning=no-file-changed --warning=no-file-removed -czf "$tmp" -C / "${existing[@]}"; then
        rm -f "$tmp"
        umask "$old_umask"
        die "$(t "Pre-Installations-Backup fehlgeschlagen" "Pre-install backup failed")"
    fi
    chmod 0600 "$tmp"
    chown root:root "$tmp"
    mv -f "$tmp" "$file"
    ln -sfn "$(basename "$file")" /var/backups/scutarius/preinstall-latest.tar.gz
    umask "$old_umask"
    PREINSTALL_BACKUP="$file"
    ok "$(t "Pre-Installations-Backup: $file ($(du -h "$file" | cut -f1), 0600 root)" "Pre-install backup: $file ($(du -h "$file" | cut -f1), 0600 root)")"
}
