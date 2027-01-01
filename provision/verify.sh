#!/usr/bin/env bash
# Read-only health check for fw01. Run as root:  sudo bash verify.sh
set -uo pipefail

LAN_IP="${LAN_IP:-192.168.56.10}"
GUI_PORT="${GUI_PORT:-8443}"
FAILED=0
WARNED=0
RULE_DIR=$(sed -nE 's|^[[:space:]]*default-rule-path:[[:space:]]*"?([^"]+)"?[[:space:]]*$|\1|p' /etc/suricata/suricata.yaml 2>/dev/null | head -1)
RULE_DIR=${RULE_DIR:-/var/lib/suricata/rules}

MGMT_IP=$(/opt/scutarius/venv/bin/python -c "import json;print(json.load(open('/etc/scutarius/config.json')).get('management_ip') or '192.168.56.10')" 2>/dev/null || echo "$LAN_IP")
GUI_PORT=$(/opt/scutarius/venv/bin/python -c "import json;print(int(json.load(open('/etc/scutarius/config.json')).get('gui_port') or 8443))" 2>/dev/null || echo 8443)

C_OK=$'\033[1;32m'; C_WARN=$'\033[1;33m'; C_BAD=$'\033[1;31m'; C_STEP=$'\033[1;36m'; C_OFF=$'\033[0m'

pass() { printf '  %sPASS%s  %s\n' "$C_OK" "$C_OFF" "$*"; }
fail() { printf '  %sFAIL%s  %s\n' "$C_BAD" "$C_OFF" "$*"; FAILED=$((FAILED + 1)); }
warn() { printf '  %sWARN%s  %s\n' "$C_WARN" "$C_OFF" "$*"; WARNED=$((WARNED + 1)); }
section() { printf '\n%s== %s%s\n' "$C_STEP" "$*" "$C_OFF"; }

command -v nft >/dev/null || { echo "nftables fehlt"; exit 2; }

section "System"
printf '  Hostname : %s\n' "$(hostname)"
printf '  Kernel   : %s\n' "$(uname -r)"
printf '  Uptime   : %s\n' "$(uptime -p 2>/dev/null || uptime)"
printf '  Load     : %s\n' "$(cut -d' ' -f1-3 /proc/loadavg)"
printf '  IP-Forwarding: %s\n' "$(cat /proc/sys/net/ipv4/ip_forward)"
[[ "$(cat /proc/sys/net/ipv4/ip_forward)" = "1" ]] && pass "IP-Forwarding aktiv" || fail "IP-Forwarding aus"

section "Dienste"
for unit in nftables suricata scutarius fail2ban; do
    state=$(systemctl is-active "$unit" 2>/dev/null || true)
    if [[ $state = active ]]; then pass "$unit aktiv"; else fail "$unit: $state"; fi
done
SSH_SERVICE_STATE=$(systemctl is-active ssh.service 2>/dev/null || true)
SSH_SOCKET_STATE=$(systemctl is-active ssh.socket 2>/dev/null || true)
if [[ $SSH_SERVICE_STATE = active || $SSH_SOCKET_STATE = active ]]; then
    pass "ssh aktiv (ssh.service: ${SSH_SERVICE_STATE:-unknown}, ssh.socket: ${SSH_SOCKET_STATE:-unknown})"
else
    fail "ssh: weder ssh.service noch ssh.socket aktiv (service=${SSH_SERVICE_STATE:-unknown}, socket=${SSH_SOCKET_STATE:-unknown})"
fi
WG_ENABLED_VERIFY=$(jq -r '[.interfaces[]? | select(.enabled == true)] | length' /etc/scutarius/wireguard.json 2>/dev/null || echo 0)
if [[ "${WG_ENABLED_VERIFY:-0}" -gt 0 ]]; then
    state=$(systemctl is-active wg-quick@wg0 2>/dev/null || true)
    if [[ $state = active ]]; then pass "wg-quick@wg0 aktiv"; else fail "wg-quick@wg0: $state"; fi
else
    if systemctl is-active --quiet wg-quick@wg0; then
        fail "WireGuard ist deaktiviert, wg-quick@wg0 laeuft aber"
    else
        pass "WireGuard deaktiviert (Standard; Aktivierung in der WebGUI)"
    fi
fi
IPSEC_CONFIGURED_VERIFY=$(jq -r 'if ((.psk // "") | length) > 0 or ((.connections // []) | length) > 0 then "true" else "false" end' /etc/scutarius/ipsec.json 2>/dev/null || echo false)
if [[ "$IPSEC_CONFIGURED_VERIFY" = "true" ]]; then
    state=$(systemctl is-active strongswan 2>/dev/null || true)
    if [[ $state = active ]]; then pass "strongswan aktiv"; else fail "strongswan: $state"; fi
else
    if systemctl is-active --quiet strongswan; then
        fail "IPsec ist deaktiviert, strongswan laeuft aber"
    else
        pass "IPsec deaktiviert (Standard; Konfiguration in der WebGUI)"
    fi
fi

section "Firewall"
# Capture once: "nft ... | grep -q" would close the pipe early and, with
# pipefail, report a SIGPIPE from nft as a failure.
RULESET=$(nft list ruleset 2>/dev/null || true)
if [[ -n $RULESET ]]; then
    pass "nftables-Regelsatz ladbar"
    grep -q 'hook input' <<<"$RULESET" && pass "INPUT-Hook vorhanden" || fail "INPUT-Hook fehlt"
    grep -q 'policy drop' <<<"$RULESET" && pass "Default-DROP aktiv" || fail "keine DROP-Policy"
    SUR_MODE_CHK=$(jq -r '.mode // "ips"' /etc/scutarius/suricata.json 2>/dev/null || echo ips)
if [[ "$SUR_MODE_CHK" = "ips" ]]; then
    grep -q 'queue flags bypass to 0' <<<"$RULESET" && pass "IPS-Queue-Regel vorhanden" || fail "IPS-Queue-Regel fehlt"
else
    grep -q 'queue flags bypass to 0' <<<"$RULESET" && fail "IDS-Modus: Queue-Regel unerwartet vorhanden" || pass "IDS-Modus: keine Queue-Regel in nftables"
fi
    grep -q 'masquerade' <<<"$RULESET" && pass "NAT-Masquerade vorhanden" || fail "NAT-Masquerade fehlt"
    if grep -qE 'iifname "lan0" tcp dport 22 accept' <<<"$RULESET"; then
        pass "SSH aus LAN erlaubt"
    else
        fail "SSH-Freigabe fuer lan0 fehlt"
    fi
else
    fail "nft list ruleset fehlgeschlagen"
fi

section "Firewall"
if [[ -f /etc/scutarius/address-lists.json ]] && jq -e '.lists | type == "array"' /etc/scutarius/address-lists.json >/dev/null 2>&1; then
    pass "Adresslisten-State vorhanden ($(jq -r '.lists | length' /etc/scutarius/address-lists.json) Listen)"
else
    fail "Adresslisten-State adress-lists.json fehlt/ungueltig"
fi
if [[ -f /etc/scutarius/filter-rules.json ]] && jq -e 'type == "array"' /etc/scutarius/filter-rules.json >/dev/null 2>&1 \
    && [[ -f /etc/scutarius/filter-chains.json ]] && jq -e 'type == "array"' /etc/scutarius/filter-chains.json >/dev/null 2>&1; then
    pass "Filterregeln/-chains-State gueltig ($(jq -r 'length' /etc/scutarius/filter-rules.json) Regeln, $(jq -r 'length' /etc/scutarius/filter-chains.json) Custom-Chains)"
else
    fail "Filterregeln/-chains-State ungueltig"
fi
if [[ -f /etc/scutarius/nat-rules.json ]] && jq -e '(.srcnat | type == "array") and (.dstnat | type == "array")' /etc/scutarius/nat-rules.json >/dev/null 2>&1; then
    pass "NAT-State gueltig ($(jq -r '.srcnat|length' /etc/scutarius/nat-rules.json) srcnat / $(jq -r '.dstnat|length' /etc/scutarius/nat-rules.json) dstnat)"
else
    fail "NAT-State ungueltig"
fi
if nft -c -f /etc/nftables.conf >/dev/null 2>&1; then
    pass "nftables-Konfiguration syntaktisch validiert"
else
    fail "nft -c -f /etc/nftables.conf schlaegt fehl"
fi
if grep -q 'chain forward' <<<"$RULESET" && grep -q 'chain input' <<<"$RULESET"; then
    pass "Filter-Basis-Chains input/forward vorhanden"
else
    fail "Filter-Basis-Chains fehlen"
fi
while IFS= read -r al; do
    [[ -n "$al" ]] || continue
    if grep -Fq "set al_${al} {" <<<"$RULESET"; then
        pass "Adressliste ${al}: nft-Set vorhanden"
    else
        fail "Adressliste ${al}: nft-Set fehlt"
    fi
done < <(jq -r '.lists[]?.name // empty' /etc/scutarius/address-lists.json 2>/dev/null)
if jq -e '[.lists[]? | select(.family == "ipv4")] | length > 0' /etc/scutarius/address-lists.json >/dev/null 2>&1; then
    if grep -qE '^[[:space:]]*set al_' <<<"$(sed -n '/table ip nat {/,/chain prerouting/p' /etc/nftables.conf 2>/dev/null)"; then
        pass "IPv4-Adresslisten im NAT-Table vorhanden"
    else
        fail "IPv4-Adresslisten im NAT-Table fehlen"
    fi
fi

section "Suricata IDS/IPS"
SUR_STATE=/etc/scutarius/suricata.json
SUR_MODE=$(jq -r '.mode // "ips"' "$SUR_STATE" 2>/dev/null || echo ips)
SUR_IFACE=$(jq -r '.ids_interface // "wan0"' "$SUR_STATE" 2>/dev/null || echo wan0)
SUR_CUSTOM=$(jq -r '.rules | length' "$SUR_STATE" 2>/dev/null || echo 0)
SUR_DISABLED=$(jq -r '.disabled_sids | length' "$SUR_STATE" 2>/dev/null || echo 0)
SUR_DROPCATS=$(jq -r '.drop_categories | length' "$SUR_STATE" 2>/dev/null || echo 0)
if [[ -f $SUR_STATE ]] && jq -e '.version >= 3 and (.mode == "ips" or .mode == "ids") and (.ids_interface | type == "string") and (.rules | type == "array") and (.disabled_sids | type == "array") and (.drop_categories | type == "array")' "$SUR_STATE" >/dev/null 2>&1; then
    pass "Suricata-State gueltig (Modus ${SUR_MODE}, IDS-Interface ${SUR_IFACE}, ${SUR_CUSTOM} Custom-Regeln, ${SUR_DISABLED} deaktivierte SIDs, ${SUR_DROPCATS} Drop-Kategorien)"
else
    fail "Suricata-State suricata.json fehlt/ungueltig"
fi
if [[ -f /etc/suricata/rules/scutarius-custom.rules ]] && grep -Fq '/etc/suricata/rules/scutarius-custom.rules' /etc/suricata/suricata.yaml; then
    pass "Custom-Regeldatei in suricata.yaml eingebunden"
else
    fail "Custom-Regeldatei /etc/suricata/rules/scutarius-custom.rules nicht eingebunden"
fi
if [[ -f /etc/suricata/disable.conf ]] \
    && diff -q <(jq -r '.disabled_sids[].sid' "$SUR_STATE" 2>/dev/null) <(grep -E '^[0-9]+$' /etc/suricata/disable.conf 2>/dev/null || true) >/dev/null 2>&1; then
    pass "disable.conf synchron (${SUR_DISABLED} deaktivierte SIDs)"
else
    fail "disable.conf fehlt oder nicht synchron zu suricata.json"
fi
if [[ -f /etc/suricata/drop.conf ]] && /opt/scutarius/venv/bin/python - "$SUR_STATE" /etc/suricata/drop.conf <<'PY'
import json, sys
sys.path.insert(0, "/opt/scutarius/app")
import suricata
try:
    state = suricata.normalize_state(json.load(open(sys.argv[1], encoding="utf-8")))
    expected = suricata.render_drop_conf(state)
    actual = open(sys.argv[2], encoding="utf-8").read()
except Exception:
    sys.exit(1)
sys.exit(0 if expected == actual else 1)
PY
then
    pass "drop.conf synchron (${SUR_DROPCATS} Drop-Kategorien)"
else
    fail "drop.conf fehlt oder nicht synchron zu suricata.json"
fi
if /usr/bin/python3 - <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, "/opt/scutarius/app")
import suricata
state_dir = Path("/etc/scutarius")
def load(name):
    try:
        return json.loads((state_dir / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
expected = suricata.collect_home_networks(
    load("interfaces.json"),
    cfg=load("config.json"),
    wireguard_state=load("wireguard.json"),
    openconnect_state=load("openconnect.json"),
    openconnect_groups=load("openconnect-groups.json"),
    openvpn_state=load("openvpn.json"),
    ipsec_state=load("ipsec.json"),
)
if not expected:
    sys.exit(1)
try:
    text = Path("/etc/suricata/suricata.yaml").read_text(encoding="utf-8")
except OSError:
    sys.exit(1)
actual = suricata.parse_home_net(text)
if actual != expected:
    print("HOME_NET erwartet: " + ",".join(expected))
    print("HOME_NET gefunden: " + ",".join(actual))
    sys.exit(1)
PY
then
    pass "Suricata HOME_NET synchron (Interfaces + VPN)"
else
    fail "Suricata HOME_NET nicht synchron zu interfaces.json/VPN"
fi
if /usr/bin/python3 - <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, "/opt/scutarius/app")
import suricata
try:
    text = Path("/etc/suricata/suricata.yaml").read_text(encoding="utf-8")
except OSError:
    sys.exit(1)
expected = suricata.live_capture_interfaces()
actual = suricata.parse_af_packet_interfaces(text)
if not expected or actual != expected:
    print("AF_PACKET erwartet: " + ",".join(expected))
    print("AF_PACKET gefunden: " + ",".join(actual))
    sys.exit(1)
PY
then
    pass "Suricata AF_PACKET-Interfaces synchron"
else
    fail "Suricata AF_PACKET-Interfaces nicht synchron zu den System-Interfaces"
fi
if /usr/bin/python3 - "/etc/scutarius/monitoring.json" <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, "/opt/scutarius/app")
import monitoring
import suricata
try:
    state = monitoring.normalize_state(json.load(open(sys.argv[1], encoding="utf-8")))
    text = Path("/etc/suricata/suricata.yaml").read_text(encoding="utf-8")
except Exception:
    sys.exit(1)
expected = monitoring.syslog_bpf_filter(state)
actual = suricata.parse_af_packet_bpf_filter(text)
if actual != expected:
    print("Syslog-BPF erwartet: " + (expected or "-"))
    print("Syslog-BPF gefunden: " + (actual or "-"))
    sys.exit(1)
PY
then
    pass "Suricata Syslog-BPF-Filter synchron zu monitoring.json"
else
    fail "Suricata Syslog-BPF-Filter nicht synchron zu monitoring.json"
fi
if /usr/bin/python3 - "$SUR_STATE" "$RULE_DIR/suricata.rules" <<'PY'
import json, re, sys
try:
    state = json.load(open(sys.argv[1], encoding="utf-8"))
    disabled = {int(item["sid"]) for item in state.get("disabled_sids", [])}
except Exception:
    sys.exit(1)
if not disabled:
    sys.exit(0)
active = set()
try:
    with open(sys.argv[2], encoding="utf-8", errors="replace") as handle:
        for line in handle:
            stripped = line.lstrip()
            if not stripped or stripped.startswith("#"):
                continue
            if not re.match(r"^(alert|drop|reject|pass)\s", stripped):
                continue
            match = re.search(r"\bsid\s*:\s*(\d+)\s*;", stripped)
            if match:
                active.add(int(match.group(1)))
except OSError:
    sys.exit(1)
sys.exit(1 if (disabled & active) else 0)
PY
then
    pass "deaktivierte SIDs sind im Basissatz nicht aktiv"
else
    fail "deaktivierte SIDs noch aktiv im Basissatz (suricata-apply fehlgeschlagen?)"
fi
if systemctl is-active --quiet suricata; then
    pass "Prozess laeuft"
    SUR_ARGS=$(systemctl show -p ExecStart --value suricata 2>/dev/null || true)
    if [[ "$SUR_MODE" = "ips" ]]; then
        if grep -q 'NFQ' /var/log/suricata/suricata.log 2>/dev/null; then
            pass "IPS: NFQUEUE-Modus initialisiert"
        else
            warn "IPS: NFQ-Initialisierung nicht im Log gefunden"
        fi
        if grep -Fq 'queue flags bypass to 0' <<<"$RULESET"; then
            pass "IPS: nftables NFQUEUE-Regeln aktiv"
        else
            fail "IPS: nftables queue-Regeln fehlen"
        fi
        if grep -Fq 'chain ips_input {' <<<"$RULESET" \
                && grep -Fq 'chain ips_output {' <<<"$RULESET"; then
            pass "IPS: lokaler Input-/Output-Traffic in NFQUEUE eingebunden"
        else
            fail "IPS: nftables-Chains ips_input/ips_output fehlen"
        fi
        if grep -Eq 'meta skuid ("syslog"|[0-9]+) ct mark set 0x40000000' <<<"$RULESET" \
                && grep -Fq 'ct mark 0x40000000 return' <<<"$RULESET"; then
            pass "IPS: rsyslog-Traffic symmetrisch von NFQUEUE ausgenommen (Conntrack-Mark)"
        else
            fail "IPS: rsyslog-Ausnahme einseitig (SYN-ACK wuerde als Midstream verworfen)"
        fi
        if grep -Fq -- '-q 0' <<<"$SUR_ARGS"; then
            pass "IPS: Suricata-Prozess mit -q 0"
        else
            fail "IPS: Suricata-Prozess nicht mit -q 0"
        fi
    else
        if grep -Fq 'queue flags bypass to 0' <<<"$RULESET"; then
            fail "IDS: nftables NFQUEUE-Regel unerwartet vorhanden"
        else
            pass "IDS: keine NFQUEUE-Regel in nftables"
        fi
        if [[ "$SUR_IFACE" = "all" ]]; then
            if grep -Eq -- '--af-packet([^=]|$)' <<<"$SUR_ARGS"; then
                pass "IDS: AF_PACKET auf allen Interfaces"
            else
                fail "IDS: Suricata-Prozess nicht mit --af-packet (alle Interfaces)"
            fi
        elif grep -Fq -- "--af-packet=${SUR_IFACE}" <<<"$SUR_ARGS"; then
            pass "IDS: AF_PACKET auf ${SUR_IFACE}"
        else
            fail "IDS: Suricata-Prozess nicht mit --af-packet=${SUR_IFACE}"
        fi
        if grep -Eiq 'AF_PACKET|af-packet|runmodes:' /var/log/suricata/suricata.log 2>/dev/null; then
            pass "IDS: AF_PACKET im Log initialisiert"
        else
            warn "IDS: AF_PACKET-Initialisierung nicht im Log gefunden"
        fi
    fi
    if grep -q 'Engine started' /var/log/suricata/suricata.log 2>/dev/null; then
        pass "Suricata-Engine gestartet"
    else
        warn "Engine-started-Meldung nicht im Log gefunden"
    fi
    rules=$(grep -c '' "$RULE_DIR/suricata.rules" 2>/dev/null || echo 0)
    [[ $rules -gt 1000 ]] && pass "Regeln geladen: $rules" || warn "Nur $rules Regeln geladen"
    if [[ -f /var/log/suricata/eve.json ]]; then
        pass "eve.json vorhanden"
    else
        warn "eve.json fehlt"
    fi
else
    fail "Suricata nicht aktiv"
fi

section "WireGuard"
WG_STATE=/etc/scutarius/wireguard.json
if [[ -f $WG_STATE ]] && /opt/scutarius/venv/bin/python - "$WG_STATE" <<'PY'
import json, sys
sys.path.insert(0, "/opt/scutarius/app")
import wireguard
cfg = json.load(open("/etc/scutarius/config.json", encoding="utf-8"))
base = {
    "wg_net": cfg.get("wg_net", "10.10.0.0/24"),
    "wg_port": cfg.get("wg_port", 51820),
    "wg_endpoint": cfg.get("wg_endpoint", "192.168.56.10"),
    "lan_net": cfg.get("lan_net", "192.168.56.0/24"),
}
try:
    state = wireguard.normalize_state(json.load(open(sys.argv[1], encoding="utf-8")), base)
except Exception:
    sys.exit(1)
sys.exit(0 if state["version"] == 2 else 1)
PY
then
    pass "WireGuard-State gueltig ($(jq -r '.interfaces|length' "$WG_STATE") Interface(s), $(jq -r '.peers|length' "$WG_STATE") Peer(s))"
else
    fail "WireGuard-State wireguard.json fehlt/ungueltig"
fi
if [[ "${WG_ENABLED_VERIFY:-0}" -gt 0 ]]; then
    if wg show wg0 >/dev/null 2>&1; then
        pass "wg0 aktiv, Port $(wg show wg0 listen-port)"
        WG_ACTIVE=$(wg show interfaces 2>/dev/null || true)
        pass "WireGuard-Interfaces aktiv: ${WG_ACTIVE:-keine}"
        peers=$(wg show wg0 peers | wc -l)
        printf '  Peers (wg0): %s\n' "$peers"
    else
        fail "wg0 nicht aktiv"
    fi
else
    pass "WireGuard deaktiviert (Standard; Aktivierung in der WebGUI)"
fi

section "IPsec (strongSwan)"
if [[ -f /etc/strongswan.d/scutarius.conf ]] && grep -q 'install_routes = no' /etc/strongswan.d/scutarius.conf; then
    pass "strongSwan-Defaults fuer VTI (install_routes = no) gesetzt"
else
    warn "strongSwan-Drop-in /etc/strongswan.d/scutarius.conf fehlt"
fi
if [[ -f /etc/swanctl/conf.d/20-connections.conf ]]; then
    fail "vorgefertigte Verbindungsvorlage 20-connections.conf vorhanden"
else
    pass "keine vorgefertigte Verbindungsvorlage"
fi
if [[ "$IPSEC_CONFIGURED_VERIFY" = "true" ]]; then
    if swanctl --list-conns >/tmp/swanctl-conns.txt 2>/dev/null; then
        pass "swanctl erreichbar"
        if grep -qE 'rw-ikev|rw-pool' /tmp/swanctl-conns.txt; then
            fail "Roadwarrior-Konfiguration geladen (nicht erlaubt)"
        else
            pass "keine Roadwarrior-Verbindungen geladen"
        fi
    else
        fail "swanctl nicht erreichbar"
    fi
else
    pass "IPsec deaktiviert (Standard; Konfiguration in der WebGUI)"
fi

section "OpenConnect (ocserv)"
OC_STATE=/etc/scutarius/openconnect.json
OC_ENABLED=$(jq -r '.enabled // false' "$OC_STATE" 2>/dev/null || echo false)
OC_PORT=$(jq -r '.port // 443' "$OC_STATE" 2>/dev/null || echo 443)
OC_WAN=$(jq -r '[.interfaces[]? | select(.zone=="wan")][0].name // empty' /etc/scutarius/interfaces.json 2>/dev/null || true)
OC_WAN=${OC_WAN:-wan0}
if [[ "$OC_ENABLED" = "true" ]]; then
    state=$(systemctl is-active ocserv 2>/dev/null || true)
    [[ $state = active ]] && pass "ocserv aktiv" || fail "ocserv: $state"
    if [[ -s /etc/ocserv/ocserv.conf ]]; then
        pass "ocserv.conf vorhanden"
    else
        fail "ocserv.conf fehlt"
    fi
    if [[ -f /etc/ocserv/ocpasswd ]]; then
        pass "ocpasswd vorhanden ($(grep -c ':' /etc/ocserv/ocpasswd 2>/dev/null || echo 0) Benutzer)"
    else
        fail "ocpasswd fehlt"
    fi
    if [[ -s /etc/ocserv/ssl/server.crt && -s /etc/ocserv/ssl/server.key ]]; then
        pass "OpenConnect-Zertifikat vorhanden"
    else
        fail "OpenConnect-Zertifikat fehlt"
    fi
    if ocserv -t -c /etc/ocserv/ocserv.conf >/dev/null 2>&1; then
        pass "ocserv-Konfiguration validiert"
    else
        fail "ocserv -t schlaegt fehl"
    fi
    if occtl -s /run/ocserv-occtl.socket show status >/dev/null 2>&1; then
        pass "occtl erreichbar"
    else
        fail "occtl nicht erreichbar"
    fi
    OC_TCP_LISTEN=$(ss -lnt 2>/dev/null || true)
    if grep -q ":${OC_PORT} " <<<"$OC_TCP_LISTEN"; then
        pass "ocserv lauscht auf TCP ${OC_PORT}"
    else
        fail "kein TCP-Listener auf Port ${OC_PORT}"
    fi
    OC_UDP_LISTEN=$(ss -lun 2>/dev/null || true)
    if grep -q ":${OC_PORT} " <<<"$OC_UDP_LISTEN"; then
        pass "ocserv lauscht auf UDP ${OC_PORT}"
    else
        fail "kein UDP-Listener auf Port ${OC_PORT}"
    fi
    if grep -Fq "iifname \"${OC_WAN}\" tcp dport ${OC_PORT} accept" <<<"$RULESET" \
        && grep -Fq "iifname \"${OC_WAN}\" udp dport ${OC_PORT} accept" <<<"$RULESET"; then
        pass "OpenConnect TCP/UDP ${OC_PORT} im WAN freigegeben"
    else
        fail "OpenConnect-Firewallregeln fuer ${OC_WAN} ${OC_PORT} fehlen"
    fi
    if grep -Fq 'iifname "vpns*" tcp dport 22 accept' <<<"$RULESET" \
        && grep -Fq "iifname \"vpns*\" oifname \"${OC_WAN}\" accept" <<<"$RULESET"; then
        pass "OpenConnect-Regeln (vpns* SSH/Forward) vorhanden"
    else
        fail "OpenConnect-Regeln (vpns*) fehlen"
    fi
    if grep -q '^config-per-group' /etc/ocserv/ocserv.conf \
        && [[ -s /etc/ocserv/config-per-group/vpn-default ]]; then
        pass "Gruppen-Konfiguration (config-per-group/vpn-default) vorhanden"
    else
        fail "Gruppen-Konfiguration fehlt"
    fi
    if [[ -s /etc/ocserv/auth.json ]] \
        && jq -e '.groups["vpn-default"] and .local_passwd_file' /etc/ocserv/auth.json >/dev/null 2>&1; then
        pass "Auth-Konfiguration auth.json vorhanden"
    else
        fail "Auth-Konfiguration auth.json fehlt oder ist ungueltig"
    fi
    if [[ -x /usr/local/sbin/scutarius-vpn-auth ]] && grep -q 'scutarius-vpn-auth' /etc/pam.d/ocserv; then
        pass "PAM-Helfer scutarius-vpn-auth aktiv"
    else
        fail "PAM-Helfer scutarius-vpn-auth fehlt"
    fi
    if grep -qE '^passwd:.*extrausers' /etc/nsswitch.conf && getent group vpn-default >/dev/null 2>&1; then
        pass "NSS extrausers aktiv (vpn-default)"
    else
        fail "NSS extrausers / Gruppe vpn-default fehlt"
    fi
    oc_first_user=$(cut -d: -f1 /etc/ocserv/ocpasswd 2>/dev/null | head -1)
    if [[ -n "$oc_first_user" ]]; then
        if getent passwd "$oc_first_user" >/dev/null 2>&1; then
            pass "NSS-Gruppenbindung ${oc_first_user} aktiv"
        else
            fail "NSS-Gruppenbindung ${oc_first_user} fehlt"
        fi
    else
        pass "kein Standard-Benutzer in ocpasswd (Benutzer werden in der GUI angelegt)"
    fi
    LDAP_ENABLED=$(jq -r '.ldap.enabled // false' /etc/ocserv/auth.json 2>/dev/null || echo false)
    if [[ "$LDAP_ENABLED" = "true" ]]; then
        if /usr/local/sbin/scutarius-vpn-auth --test >/tmp/scutarius-ldap-test.out 2>&1; then
            pass "LDAP/AD-Verbindungstest erfolgreich"
        else
            warn "LDAP/AD aktiv, Verbindungstest fehlgeschlagen: $(tail -1 /tmp/scutarius-ldap-test.out 2>/dev/null)"
        fi
    else
        pass "LDAP/AD deaktiviert (lokale Benutzer via PAM/ocpasswd)"
    fi
else
    pass "OpenConnect deaktiviert (Standard; Aktivierung in der WebGUI)"
    if systemctl is-active --quiet ocserv; then
        fail "ocserv laeuft trotz deaktiviertem Zustand"
    else
        pass "ocserv gestoppt"
    fi
fi

section "OpenConnect Auth"
if [[ -f /etc/scutarius/openconnect-radius.json ]] && jq -e '(.enabled | type == "boolean") and (.server | type == "string") and (.port >= 1 and .port <= 65535) and (.user_groups | type == "object")' /etc/scutarius/openconnect-radius.json >/dev/null 2>&1; then
    pass "RADIUS-State gueltig (enabled=$(jq -r '.enabled // false' /etc/scutarius/openconnect-radius.json 2>/dev/null || echo false))"
else
    fail "RADIUS-State openconnect-radius.json fehlt/ungueltig"
fi
if [[ -f /etc/scutarius/openconnect-totp.json ]] && jq -e '(.entries | type == "array")' /etc/scutarius/openconnect-totp.json >/dev/null 2>&1; then
    TOTP_COUNT=$(jq -r '.entries | length' /etc/scutarius/openconnect-totp.json 2>/dev/null || echo 0)
    TOTP_GROUPS=$(jq -r '[.groups[]? | select(.totp_required == true)] | length' /etc/scutarius/openconnect-groups.json 2>/dev/null || echo 0)
    pass "TOTP-State gueltig (${TOTP_COUNT} Eintraege, ${TOTP_GROUPS} Gruppe(n) mit TOTP-Pflicht)"
else
    fail "TOTP-State openconnect-totp.json fehlt/ungueltig"
fi
if /usr/bin/python3 -c 'compile(open("/usr/local/sbin/scutarius-vpn-auth", encoding="utf-8").read(), "scutarius-vpn-auth", "exec")' >/dev/null 2>&1; then
    pass "PAM-Helfer scutarius-vpn-auth syntaktisch gueltig (RADIUS/TOTP)"
else
    fail "PAM-Helfer scutarius-vpn-auth fehlt/ungueltig"
fi
if [[ -f /etc/ocserv/auth.json ]] && [[ $(stat -c '%a %U' /etc/ocserv/auth.json 2>/dev/null) = "600 root" ]] \
    && jq -e '(.groups | type == "object") and (.radius | type == "object") and (.totp | type == "object") and (.groups | to_entries | all(.value | has("totp_required") and has("radius_groups")))' /etc/ocserv/auth.json >/dev/null 2>&1; then
    pass "auth.json Phase-5-Struktur (Gruppenprofil, RADIUS, TOTP; 0600 root)"
else
    fail "auth.json Phase-5-Struktur/Rechte ungueltig"
fi
if [[ -f /etc/systemd/system/ocserv.service.d/10-scutarius-startlimit.conf ]] && grep -q 'StartLimitIntervalSec=0' /etc/systemd/system/ocserv.service.d/10-scutarius-startlimit.conf; then
    pass "ocserv Start-Limit deaktiviert (Drop-in)"
else
    warn "ocserv Drop-in 10-scutarius-startlimit.conf fehlt"
fi
RADIUS_ENABLED=$(jq -r '.enabled // false' /etc/scutarius/openconnect-radius.json 2>/dev/null || echo false)
if [[ "$RADIUS_ENABLED" = "true" ]]; then
    if /usr/local/sbin/scutarius-vpn-auth --test-radius >/tmp/scutarius-radius-test.out 2>&1; then
        pass "RADIUS-Verbindungstest erfolgreich"
    else
        warn "RADIUS aktiv, Verbindungstest fehlgeschlagen: $(tail -1 /tmp/scutarius-radius-test.out 2>/dev/null)"
    fi
else
    pass "RADIUS deaktiviert (lokale/LDAP Auth via PAM)"
fi

section "OpenVPN"
OVPN_STATE=/etc/scutarius/openvpn.json
if [[ -f $OVPN_STATE ]] && jq -e '.version == 1 and (.user_vpn | type == "object") and (.s2s | type == "object")' "$OVPN_STATE" >/dev/null 2>&1; then
    pass "OpenVPN-State gueltig"
else
    fail "OpenVPN-State openvpn.json fehlt/ungueltig"
fi
if command -v openvpn >/dev/null 2>&1; then
    pass "OpenVPN installiert ($(openvpn --version 2>/dev/null | head -1 | cut -d' ' -f1-2))"
else
    fail "OpenVPN nicht installiert"
fi
if [[ -x /usr/local/sbin/scutarius-openvpn-auth ]] \
    && /usr/bin/python3 -c 'compile(open("/usr/local/sbin/scutarius-openvpn-auth", encoding="utf-8").read(), "scutarius-openvpn-auth", "exec")' >/dev/null 2>&1; then
    pass "OpenVPN-Auth-Helfer syntaktisch gueltig"
else
    fail "OpenVPN-Auth-Helfer fehlt/ungueltig"
fi
if /usr/local/sbin/scutarius-root openvpn-status 2>/dev/null | jq -e '.ok == true and (.settings | type == "object")' >/dev/null 2>&1; then
    pass "OpenVPN-Status abrufbar ($(/usr/local/sbin/scutarius-root openvpn-status 2>/dev/null | jq -r '(.users // []) | length') Benutzer, $(/usr/local/sbin/scutarius-root openvpn-status 2>/dev/null | jq -r '(.sessions // []) | length') Sitzungen)"
else
    fail "OpenVPN-Status nicht abrufbar"
fi
if [[ "$(jq -r '.user_vpn.enabled // false' "$OVPN_STATE" 2>/dev/null)" = "true" ]]; then
    state=$(systemctl is-active scutarius-openvpn-user.service 2>/dev/null || true)
    [[ $state = active ]] && pass "OpenVPN User-VPN aktiv" || fail "scutarius-openvpn-user.service: $state"
    OVPN_PORT=$(jq -r '.user_vpn.port // 1194' "$OVPN_STATE")
    OVPN_PROTO=$(jq -r '.user_vpn.proto // "udp"' "$OVPN_STATE")
    if grep -q "${OVPN_PROTO} dport ${OVPN_PORT} accept.*openvpn user" <<<"$RULESET"; then
        pass "OpenVPN User-Port ${OVPN_PORT}/${OVPN_PROTO} im WAN freigegeben"
    else
        fail "OpenVPN User-Firewallregel fuer ${OVPN_PROTO} ${OVPN_PORT} fehlt"
    fi
    if grep -q 'iifname "ovpns0".*openvpn user' <<<"$RULESET"; then
        pass "OpenVPN User-VPN Forward-Regeln vorhanden"
    else
        fail "OpenVPN User-VPN Forward-Regeln fehlen"
    fi
    if [[ -s /etc/openvpn/scutarius/user-vpn.conf && -s /etc/openvpn/scutarius/ca.crt && -s /etc/openvpn/scutarius/tls-crypt.key && -s /etc/openvpn/scutarius/dh.pem ]]; then
        pass "OpenVPN-PKI und User-Konfiguration vorhanden"
    else
        fail "OpenVPN-PKI/User-Konfiguration unvollstaendig"
    fi
else
    pass "OpenVPN User-VPN deaktiviert (Zustand)"
    if systemctl is-active --quiet scutarius-openvpn-user.service; then
        fail "scutarius-openvpn-user.service laeuft trotz deaktiviertem Zustand"
    else
        pass "OpenVPN User-VPN gestoppt"
    fi
fi
if [[ "$(jq -r '.s2s.enabled // false' "$OVPN_STATE" 2>/dev/null)" = "true" ]]; then
    state=$(systemctl is-active scutarius-openvpn-s2s-server.service 2>/dev/null || true)
    [[ $state = active ]] && pass "OpenVPN Site-to-Site-Server aktiv" || fail "scutarius-openvpn-s2s-server.service: $state"
    if [[ -s /etc/openvpn/scutarius/s2s-server.conf && -s /etc/openvpn/scutarius/server-s2s.crt ]]; then
        pass "OpenVPN Site-to-Site-Konfiguration vorhanden"
    else
        fail "OpenVPN Site-to-Site-Konfiguration fehlt"
    fi
else
    pass "OpenVPN Site-to-Site-Server deaktiviert (Zustand)"
fi

section "Netzwerk / Interfaces"
if [[ -f /etc/scutarius/interfaces.json ]] && jq -e '.adopted == true' /etc/scutarius/interfaces.json >/dev/null 2>&1; then
    pass "Netzwerk wurde von scutarius uebernommen"
    if [[ -f /etc/netplan/60-scutarius.yaml ]]; then
        pass "Netplan 60-scutarius.yaml vorhanden"
    else
        fail "Netplan 60-scutarius.yaml fehlt"
    fi
    if netplan generate >/dev/null 2>&1; then
        pass "netplan generate erfolgreich"
    else
        fail "netplan generate schlaegt fehl"
    fi
    if [[ -f /etc/systemd/network/99-scutarius-unmanaged.network ]] \
            && grep -q '^Unmanaged=yes$' /etc/systemd/network/99-scutarius-unmanaged.network; then
        pass "Unkonfigurierte NICs bleiben unmanaged (kein DHCP/Default-Route)"
    else
        fail "systemd-networkd Catch-all fuer unkonfigurierte NICs fehlt"
    fi
    IPV4_ADDRS=$(ip -4 addr show 2>/dev/null || true)
    if grep -q "${MGMT_IP}" <<<"$IPV4_ADDRS"; then
        pass "Management-IP ${MGMT_IP} ist aktiv"
    else
        fail "Management-IP ${MGMT_IP} fehlt"
    fi
    if [[ $(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null) = "1" ]]; then
        pass "IPv6-Forwarding aktiv"
    else
        fail "IPv6-Forwarding ist aus"
    fi
    if /usr/local/sbin/scutarius-root interfaces-plan 2>/dev/null | jq -e '.ok == true' >/dev/null; then
        pass "Interface-/Firewall-Vorschau validiert"
    else
        fail "Interface-/Firewall-Vorschau fehlerhaft"
    fi
    for statefile in filter-rules.json filter-chains.json nat-rules.json; do
        if [[ -f "/etc/scutarius/$statefile" ]]; then
            pass "Zustand $statefile vorhanden"
        else
            fail "Zustand $statefile fehlt"
        fi
    done
    CLUSTER_ENABLED=false
    CLUSTER_MASTER=true
    if [[ -f /etc/scutarius/cluster.json ]] && jq -e '.enabled == true' /etc/scutarius/cluster.json >/dev/null 2>&1; then
        CLUSTER_ENABLED=true
        CLUSTER_ROLE_JSON=$(/usr/local/sbin/scutarius-root cluster-role 2>/dev/null || true)
        if jq -e '.ok == true and .enabled == true and .master == false' <<<"$CLUSTER_ROLE_JSON" >/dev/null 2>&1; then
            CLUSTER_MASTER=false
        fi
    fi
    DNS_NEED=$(jq -r '([.interfaces[]? | select((.dhcp_server.enabled == true) or (.dns.enabled == true))] | length) + (if ((.dns_static // []) | length) > 0 then 1 else 0 end)' /etc/scutarius/interfaces.json 2>/dev/null || echo 0)
    if [[ ${DNS_NEED:-0} -gt 0 ]]; then
        if [[ "$CLUSTER_ENABLED" == "true" && "$CLUSTER_MASTER" == "false" ]]; then
            if systemctl is-active --quiet dnsmasq; then
                fail "dnsmasq laeuft auf dem Cluster-Standby (muss deaktiviert sein)"
            else
                pass "dnsmasq im Cluster-Standby deaktiviert (Master-only-Dienst)"
            fi
        elif systemctl is-active --quiet dnsmasq; then
            pass "dnsmasq aktiv (DHCP/DNS/Static-Eintraege konfiguriert)"
        else
            fail "dnsmasq sollte aktiv sein, ist aber aus"
        fi
        if [[ -s /etc/dnsmasq.d/scutarius.conf ]] && dnsmasq --test -C /etc/dnsmasq.d/scutarius.conf >/dev/null 2>&1; then
            pass "dnsmasq-Konfiguration validiert"
        else
            fail "dnsmasq-Konfiguration ungueltig oder fehlt"
        fi
    else
        pass "kein DHCP/DNS konfiguriert"
    fi
    if [[ -f /etc/scutarius/pending.json ]]; then
        warn "Netzwerk-Aenderung wartet noch auf Bestaetigung"
    else
        pass "keine offene Netzwerk-Bestaetigung"
    fi
else
    warn "Netzwerk noch nicht uebernommen (Interfaces-Wizard offen)"
fi

section "Interfaces / L2"
if command -v keepalived >/dev/null 2>&1; then
    pass "keepalived installiert (VRRP)"
else
    fail "keepalived fehlt"
fi
if command -v mstpd >/dev/null 2>&1 && command -v mstpctl >/dev/null 2>&1 && [[ -x /usr/sbin/bridge-stp ]]; then
    pass "mstpd/mstpctl/bridge-stp installiert (RSTP)"
else
    fail "mstpd/mstpctl/bridge-stp fehlen (RSTP)"
fi
if command -v ethtool >/dev/null 2>&1; then
    pass "ethtool installiert"
else
    fail "ethtool fehlt"
fi
if [[ -f /etc/scutarius/schema.json ]] && jq -e '.version >= 29' /etc/scutarius/schema.json >/dev/null 2>&1; then
    pass "State-Schema (version $(jq -r '.version' /etc/scutarius/schema.json))"
else
    fail "State-Schema-Migration fehlt"
fi
if [[ -f /etc/scutarius/interfaces.json ]] && jq -e '.adopted == true' /etc/scutarius/interfaces.json >/dev/null 2>&1; then
    if jq -e '.version >= 4 and (.vrrp | type == "array") and (.dhcp_static | type == "array") and (.dns_static | type == "array")' /etc/scutarius/interfaces.json >/dev/null 2>&1; then
        pass "Interfaces-State Version 4 inkl. VRRP und statischer DHCP/DNS-Eintraege"
    else
        fail "Interfaces-State nicht auf Version 4 migriert"
    fi
    if [[ -x /usr/local/sbin/scutarius-l2-apply ]] && bash -n /usr/local/sbin/scutarius-l2-apply >/dev/null 2>&1; then
        pass "L2-Helfer scutarius-l2-apply vorhanden und syntaktisch gueltig"
    else
        fail "L2-Helfer scutarius-l2-apply fehlt/ungueltig"
    fi
    if [[ -f /etc/systemd/system/scutarius-l2.service ]] && systemctl is-enabled --quiet scutarius-l2.service; then
        pass "scutarius-l2.service aktiviert"
    else
        fail "scutarius-l2.service nicht aktiviert"
    fi
    if systemctl is-active --quiet scutarius-l2.service; then
        pass "scutarius-l2.service ausgefuehrt (L2-Runtime aktiv)"
    else
        fail "scutarius-l2.service nicht aktiv"
    fi
    if [[ -f /etc/bridge-stp.conf ]] && grep -q '^MANAGE_MSTPD=' /etc/bridge-stp.conf; then
        pass "bridge-stp.conf verwaltet"
    else
        fail "bridge-stp.conf fehlt"
    fi
    if [[ -s /etc/keepalived/keepalived.conf ]] && keepalived -t -f /etc/keepalived/keepalived.conf >/dev/null 2>&1; then
        pass "keepalived-Konfiguration validiert"
    else
        fail "keepalived-Konfiguration fehlt/ungueltig"
    fi
    VRRP_COUNT=$(jq -r '(.vrrp // []) | length' /etc/scutarius/interfaces.json 2>/dev/null || echo 0)
    if [[ ${VRRP_COUNT:-0} -gt 0 ]]; then
        if systemctl is-active --quiet keepalived; then
            pass "keepalived aktiv (${VRRP_COUNT} VRRP-Instanz(en))"
        else
            fail "keepalived nicht aktiv trotz ${VRRP_COUNT} VRRP-Instanz(en)"
        fi
        if grep -qE 'protocol (112|vrrp)|nexthdr (112|vrrp)' <<<"$RULESET"; then
            pass "VRRP-Protokoll 112 in nftables freigegeben"
        else
            fail "VRRP-Freigabe (Protokoll 112) in nftables fehlt"
        fi
    else
        pass "keine VRRP-Instanzen konfiguriert"
    fi
    while IFS= read -r br; do
        [[ -n "$br" ]] || continue
        if [[ "$(cat "/sys/class/net/${br}/bridge/vlan_filtering" 2>/dev/null)" = "1" ]]; then
            pass "Bridge ${br}: VLAN-Filtering aktiv"
        else
            fail "Bridge ${br}: VLAN-Filtering nicht aktiv"
        fi
    done < <(jq -r '.interfaces[]? | select(.kind=="bridge" and .vlan_filtering==true) | .name' /etc/scutarius/interfaces.json 2>/dev/null)
    if jq -e '[.interfaces[]? | select(.kind=="bridge" and .stp_mode=="rstp")] | length > 0' /etc/scutarius/interfaces.json >/dev/null 2>&1; then
        pass "RSTP-Bridges konfiguriert (mstpd)"
    else
        pass "keine RSTP-Bridges konfiguriert"
    fi
else
    warn "Netzwerk noch nicht uebernommen - L2-Laufzeitpruefung uebersprungen"
fi

section "Cluster"
if command -v conntrackd >/dev/null 2>&1; then
    pass "conntrackd installiert (Cluster-Sync)"
else
    fail "conntrackd fehlt"
fi
if [[ -x /usr/local/sbin/scutarius-vrrp-check && -x /usr/local/sbin/scutarius-vrrp-notify && -x /usr/local/sbin/scutarius-vrrp-notify-stop ]]; then
    pass "VRRP-Helfer scutarius-vrrp-check/-notify/-notify-stop vorhanden"
else
    fail "VRRP-Helfer fehlen"
fi
if [[ -f /etc/sudoers.d/81-scutarius-cluster ]] && visudo -cf /etc/sudoers.d/81-scutarius-cluster >/dev/null 2>&1; then
    pass "Cluster-Sudoers-Eintrag gueltig"
else
    fail "Cluster-Sudoers-Eintrag fehlt/ungueltig"
fi
if [[ -f /etc/scutarius/cluster.json ]] && jq -e '.enabled == true' /etc/scutarius/cluster.json >/dev/null 2>&1; then
    if /opt/scutarius/venv/bin/python - <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, "/opt/scutarius/app")
import cluster
try:
    state = cluster.normalize_state(json.load(open("/etc/scutarius/cluster.json", encoding="utf-8")))
    ifaces_raw = json.load(open("/etc/scutarius/interfaces.json", encoding="utf-8"))
    cfg_raw = json.load(open("/etc/scutarius/config.json", encoding="utf-8"))
    schema_raw = json.load(open("/etc/scutarius/schema.json", encoding="utf-8"))
    schema = int(schema_raw.get("version") or 0)
except Exception as exc:
    print("Cluster-State ungueltig:", exc)
    sys.exit(1)
errors = cluster.preflight_errors(state, ifaces_raw, cfg_raw, schema)
if errors:
    print("Cluster-Preflight: " + "; ".join(errors))
    sys.exit(1)
PY
    then
        pass "Cluster-Konfiguration gueltig (Preflight)"
    else
        fail "Cluster-Konfiguration ungueltig/Preflight fehlgeschlagen"
    fi
    if [[ -d /etc/scutarius/cluster && "$(stat -c '%a %U' /etc/scutarius/cluster 2>/dev/null)" = "700 root" && -f /etc/scutarius/cluster/id_ed25519 && "$(stat -c '%a %U' /etc/scutarius/cluster/id_ed25519 2>/dev/null)" = "600 root" ]]; then
        pass "Cluster-Schluesselverzeichnis (0700 root) und privater Schluessel (0600 root)"
    else
        fail "Cluster-Schluesselverzeichnis oder privater Schluessel fehlt/falsche Rechte"
    fi
    if [[ -s /etc/scutarius/cluster/known_hosts ]] && grep -q 'scutarius-cluster' /home/fwadmin/.ssh/authorized_keys 2>/dev/null; then
        pass "Peer-Host-Pinning und Cluster-Authorized-Key vorhanden"
    else
        fail "Peer-Host-Pinning oder Cluster-Authorized-Key fehlt"
    fi
    if /opt/scutarius/venv/bin/python - <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, "/opt/scutarius/app")
import cluster
try:
    state = cluster.normalize_state(json.load(open("/etc/scutarius/cluster.json", encoding="utf-8")))
    if not state.get("conntrackd"):
        sys.exit(0)
    conf = Path(cluster.CONNTRACKD_CONF)
    if not conf.exists() or conf.read_text(encoding="utf-8") != cluster.render_conntrackd_conf(state):
        sys.exit(1)
except Exception:
    sys.exit(1)
PY
    then
        if jq -e '.conntrackd == false' /etc/scutarius/cluster.json >/dev/null 2>&1; then
            pass "conntrackd im Cluster deaktiviert"
        elif systemctl is-active --quiet conntrackd; then
            pass "conntrackd aktiv und Konfiguration synchron"
        else
            fail "conntrackd nicht aktiv trotz Cluster-Konfiguration"
        fi
    else
        fail "conntrackd-Konfiguration fehlt/abweichend"
    fi
    if systemctl is-active --quiet scutarius-cluster-config-sync.timer; then
        pass "Cluster-Config-Sync-Timer aktiv"
    else
        fail "Cluster-Config-Sync-Timer nicht aktiv"
    fi
    if jq -e '.lease_sync == true' /etc/scutarius/cluster.json >/dev/null 2>&1; then
        if systemctl is-active --quiet scutarius-cluster-lease-sync.timer && systemctl is-active --quiet scutarius-cluster-lease-sync.path; then
            pass "Cluster-Lease-Sync (Timer + Pfadwaechter) aktiv"
        else
            fail "Cluster-Lease-Sync nicht aktiv"
        fi
    fi
    if jq -e '.fail2ban_sync == true' /etc/scutarius/cluster.json >/dev/null 2>&1; then
        if systemctl is-active --quiet scutarius-cluster-fail2ban-sync.timer && systemctl is-active --quiet scutarius-cluster-fail2ban-sync.path; then
            pass "Cluster-Fail2ban-Sync (Timer + Pfadwaechter) aktiv"
        else
            fail "Cluster-Fail2ban-Sync nicht aktiv"
        fi
    fi
else
    pass "Cluster deaktiviert"
    if systemctl is-active --quiet conntrackd; then
        fail "conntrackd aktiv obwohl Cluster deaktiviert"
    else
        pass "conntrackd gestoppt (Cluster deaktiviert)"
    fi
fi

section "Routing / QoS"
if [[ -f /etc/scutarius/routing.json ]] && jq -e '.version == 1 and (.static_routes|type=="array") and (.prefix_lists|type=="array") and (.community_lists|type=="array") and (.route_maps|type=="array") and (.bgp|type=="object") and (.ospf|type=="object") and (.ospf6|type=="object")' /etc/scutarius/routing.json >/dev/null 2>&1; then
    pass "Routing-State gueltig (FRR)"
else
    fail "Routing-State routing.json fehlt/ungueltig"
fi
if [[ -f /etc/scutarius/qos.json ]] && jq -e '.version == 1 and (.interfaces|type=="array")' /etc/scutarius/qos.json >/dev/null 2>&1; then
    pass "QoS-State gueltig ($(jq -r '.interfaces|length' /etc/scutarius/qos.json) Interface(s))"
else
    fail "QoS-State qos.json fehlt/ungueltig"
fi
if command -v vtysh >/dev/null 2>&1 && [[ -x /usr/lib/frr/bgpd && -x /usr/lib/frr/staticd ]]; then
    pass "FRR/vtysh installiert"
else
    fail "FRR/vtysh fehlt"
fi
FRR_MODE="error"
FRR_DAEMONS=""
if FRR_INFO=$(/usr/bin/python3 - <<'PY'
import json, sys
sys.path.insert(0, "/opt/scutarius/app")
import routing
try:
    raw = json.load(open("/etc/scutarius/routing.json", encoding="utf-8"))
    state = routing.normalize_routing(raw)
except Exception:
    sys.exit(1)
print("needed" if routing.frr_needed(state) else "idle")
print(",".join(routing.frr_required_daemons(state)))
PY
); then
    FRR_MODE=$(printf '%s\n' "$FRR_INFO" | sed -n '1p')
    FRR_DAEMONS=$(printf '%s\n' "$FRR_INFO" | sed -n '2p')
fi
if [[ "$FRR_MODE" == "needed" ]]; then
    if systemctl is-active --quiet frr; then
        pass "frr-Dienst aktiv (Bedarfsdaemons: ${FRR_DAEMONS:-keine})"
    else
        fail "frr-Dienst nicht aktiv trotz aktiver Routing-Konfiguration"
    fi
    FRR_DAEMON_FAIL=0
    for daemon in ${FRR_DAEMONS//,/ }; do
        if ! pgrep -x "$daemon" >/dev/null 2>&1; then
            fail "FRR-Daemon ${daemon} laeuft nicht"
            FRR_DAEMON_FAIL=1
        fi
    done
    for daemon in bgpd ospfd ospf6d staticd; do
        case ",${FRR_DAEMONS}," in
            *",${daemon},"*) continue ;;
        esac
        if pgrep -x "$daemon" >/dev/null 2>&1; then
            fail "FRR-Daemon ${daemon} laeuft unnoetig"
            FRR_DAEMON_FAIL=1
        fi
    done
    if [[ $FRR_DAEMON_FAIL -eq 0 ]]; then
        pass "FRR-Daemons bedarfsgerecht aktiv (${FRR_DAEMONS:-keine})"
    fi
elif [[ "$FRR_MODE" == "idle" ]]; then
    if systemctl is-active --quiet frr; then
        fail "frr-Dienst laeuft unnoetig (keine aktive Routing-Konfiguration)"
    else
        pass "frr-Dienst deaktiviert (keine aktive Routing-Konfiguration)"
    fi
    if systemctl is-enabled --quiet frr 2>/dev/null; then
        fail "frr-Dienst unnoetig fuer Autostart aktiviert"
    else
        pass "frr-Dienst nicht fuer Autostart aktiviert"
    fi
else
    fail "FRR-Bedarf nicht ermittelbar"
fi
if [[ -s /etc/frr/frr.conf ]] && vtysh -C -f /etc/frr/frr.conf >/dev/null 2>&1; then
    pass "FRR-Konfiguration validiert (vtysh -C)"
else
    fail "FRR-Konfiguration fehlt/ungueltig"
fi
if [[ -x /usr/local/sbin/scutarius-qos-apply ]] && bash -n /usr/local/sbin/scutarius-qos-apply >/dev/null 2>&1; then
    pass "QoS-Helfer scutarius-qos-apply vorhanden und syntaktisch gueltig"
else
    fail "QoS-Helfer scutarius-qos-apply fehlt/ungueltig"
fi
if [[ -f /etc/systemd/system/scutarius-qos.service ]] && systemctl is-enabled --quiet scutarius-qos.service; then
    pass "scutarius-qos.service aktiviert"
else
    fail "scutarius-qos.service nicht aktiviert"
fi
if systemctl is-active --quiet scutarius-qos.service; then
    pass "scutarius-qos.service ausgefuehrt (tc-Regeln aktiv)"
else
    fail "scutarius-qos.service nicht aktiv"
fi

section "IPv6-Server"
if [[ -f /etc/scutarius/interfaces.json ]] && jq -e '.version >= 5' /etc/scutarius/interfaces.json >/dev/null 2>&1; then
    pass "Interfaces-State Version 5 (IPv6-Server $(jq -r '[.interfaces[]? | select(.ipv6_server.enabled == true)] | length' /etc/scutarius/interfaces.json) aktiv)"
else
    fail "Interfaces-State nicht auf Version 5 migriert"
fi
for tool in radvd kea-dhcp6 dhclient; do
    if command -v "$tool" >/dev/null 2>&1; then
        pass "Tool ${tool} installiert"
    else
        fail "Tool ${tool} fehlt"
    fi
done
IPV6_SERVER_COUNT=$(jq -r '[.interfaces[]? | select(.ipv6_server.enabled == true)] | length' /etc/scutarius/interfaces.json 2>/dev/null || echo 0)
IPV6_STATEFUL_COUNT=$(jq -r '[.interfaces[]? | select(.ipv6_server.enabled == true and (.ipv6_server.mode == "dhcpv6-stateful" or .ipv6_server.mode == "slaac-dhcpv6"))] | length' /etc/scutarius/interfaces.json 2>/dev/null || echo 0)
while IFS= read -r ifname; do
    [[ -n "$ifname" ]] || continue
    if grep -Fq "iifname \"${ifname}\" udp dport 547 accept" <<<"$RULESET"; then
        pass "DHCPv6-Firewallfreigabe UDP 547 auf ${ifname} vorhanden"
    else
        fail "DHCPv6-Firewallfreigabe UDP 547 auf ${ifname} fehlt"
    fi
done < <(jq -r '.interfaces[]? | select(.ipv6_server.enabled == true) | .name' /etc/scutarius/interfaces.json 2>/dev/null)
if [[ ${IPV6_SERVER_COUNT:-0} -gt 0 ]]; then
    if [[ -f /etc/radvd.conf ]] && radvd -c -C /etc/radvd.conf >/dev/null 2>&1; then
        pass "radvd-Konfiguration syntaktisch gueltig"
    else
        fail "radvd-Konfiguration fehlt/ungueltig"
    fi
    if systemctl is-active --quiet radvd; then
        pass "radvd aktiv"
    else
        fail "radvd nicht aktiv (IPv6-Server aktiv)"
    fi
else
    pass "kein IPv6-Server konfiguriert (radvd-Dienst wird nicht benoetigt)"
fi
if [[ ${IPV6_STATEFUL_COUNT:-0} -gt 0 ]]; then
    if [[ -f /etc/kea/kea-dhcp6.conf ]] && kea-dhcp6 -t /etc/kea/kea-dhcp6.conf >/dev/null 2>&1; then
        pass "Kea-DHCPv6-Konfiguration syntaktisch gueltig"
    else
        fail "Kea-DHCPv6-Konfiguration fehlt/ungueltig"
    fi
    if systemctl is-active --quiet kea-dhcp6-server; then
        pass "kea-dhcp6-server aktiv"
    else
        fail "kea-dhcp6-server nicht aktiv (stateful DHCPv6)"
    fi
else
    pass "kein stateful DHCPv6 konfiguriert"
fi

section "Policy-Routing"
PBR_STATE=/etc/scutarius/pbr.json
if [[ -f $PBR_STATE ]] && jq -e '.version == 1 and (.rules | type == "array")' "$PBR_STATE" >/dev/null 2>&1; then
    pass "PBR-State gueltig ($(jq -r '.rules|length' "$PBR_STATE") Regeln)"
else
    fail "PBR-State pbr.json fehlt/ungueltig"
fi
if [[ -x /usr/local/sbin/scutarius-pbr-apply ]] && bash -n /usr/local/sbin/scutarius-pbr-apply >/dev/null 2>&1; then
    pass "PBR-Skript vorhanden und syntaktisch gueltig"
else
    fail "PBR-Skript fehlt oder syntaktisch ungueltig"
fi
if [[ -f /etc/systemd/system/scutarius-pbr.service ]] && systemctl is-enabled --quiet scutarius-pbr.service; then
    pass "scutarius-pbr.service installiert + aktiviert"
else
    fail "scutarius-pbr.service fehlt oder nicht aktiviert"
fi
PBR_STATUS=$(/usr/local/sbin/scutarius-root pbr-status 2>/dev/null || true)
if jq -e '.ok == true and (.summary | type == "object")' <<<"$PBR_STATUS" >/dev/null 2>&1; then
    pass "PBR-Status ueber Root-Helfer ($(jq -r '.summary.rules' <<<"$PBR_STATUS") Regeln, $(jq -r '.summary.enabled' <<<"$PBR_STATUS") aktiv)"
else
    fail "PBR-Status ueber Root-Helfer fehlerhaft"
fi

section "Lets Encrypt / ACME"
ACME_STATE=/etc/scutarius/acme.json
if [[ -f $ACME_STATE ]] && jq -e '.version == 1 and (.domains | type == "array") and (.targets | type == "object")' "$ACME_STATE" >/dev/null 2>&1; then
    pass "ACME-State gueltig ($(jq -r '.domains|length' "$ACME_STATE") Domain(s), Server $(jq -r '.server' "$ACME_STATE"))"
else
    fail "ACME-State acme.json fehlt/ungueltig"
fi
if command -v certbot >/dev/null 2>&1; then
    pass "certbot installiert ($(certbot --version 2>/dev/null | head -1))"
else
    fail "certbot fehlt"
fi
if [[ -f /etc/systemd/system/scutarius-acme-renew.service && -f /etc/systemd/system/scutarius-acme-renew.timer ]]; then
    pass "ACME-Renewal-Units installiert"
else
    fail "ACME-Renewal-Units fehlen"
fi
if systemctl is-enabled --quiet scutarius-acme-renew.timer; then
    pass "ACME-Renewal-Timer aktiviert"
else
    fail "ACME-Renewal-Timer nicht aktiviert"
fi
if systemctl is-active --quiet scutarius-acme-renew.timer; then
    pass "ACME-Renewal-Timer laeuft"
else
    fail "ACME-Renewal-Timer nicht aktiv"
fi
ACME_STATUS=$(/usr/local/sbin/scutarius-root acme-status 2>/dev/null || true)
if jq -e '.ok == true and (.summary | type == "object")' <<<"$ACME_STATUS" >/dev/null 2>&1; then
    pass "ACME-Status ueber Root-Helfer (Zertifikat vorhanden: $(jq -r '.summary.cert_exists' <<<"$ACME_STATUS"))"
else
    fail "ACME-Status ueber Root-Helfer fehlerhaft"
fi
if [[ $(jq -r '.summary.cert_exists' <<<"$ACME_STATUS" 2>/dev/null) = "true" ]]; then
    ACME_PRIMARY=$(jq -r '.summary.primary' <<<"$ACME_STATUS")
    if openssl x509 -in "/etc/letsencrypt/live/${ACME_PRIMARY}/fullchain.pem" -noout -checkend 0 >/dev/null 2>&1; then
        pass "Let-s-Encrypt-Zertifikat gueltig (noch nicht abgelaufen)"
    else
        fail "Let-s-Encrypt-Zertifikat abgelaufen/unlesbar"
    fi
else
    pass "kein ACME-Zertifikat vorhanden (optional)"
fi

section "PKI / Site-to-Site"
PKI_STATE=/etc/scutarius/pki.json
if [[ -f $PKI_STATE ]] && jq -e '.version == 1 and (.certificates | type == "array")' "$PKI_STATE" >/dev/null 2>&1; then
    pass "PKI-State gueltig ($(jq -r '.certificates|length' "$PKI_STATE") Zertifikate, CA $(if [[ -n "$(jq -r '.ca // empty' "$PKI_STATE")" ]]; then echo vorhanden; else echo fehlt; fi))"
else
    fail "PKI-State pki.json fehlt/ungueltig"
fi
if [[ -f /etc/scutarius/pki/ca/ca.crt && -f /etc/scutarius/pki/ca/ca.key ]]; then
    if [[ $(stat -c '%a %U' /etc/scutarius/pki/ca/ca.key 2>/dev/null) = "600 root" ]]; then
        pass "CA vorhanden (ca.crt/ca.key, Schluessel 0600 root)"
    else
        fail "CA-Schluessel-Rechte falsch (erwartet 0600 root)"
    fi
    if openssl x509 -in /etc/scutarius/pki/ca/ca.crt -noout >/dev/null 2>&1; then
        pass "CA-Zertifikat lesbar/ungueltigfrei"
    else
        fail "CA-Zertifikat unlesbar"
    fi
else
    pass "Keine CA erstellt (optional, über System-Tab PKI anlegbar)"
fi
IPSEC_STATE=/etc/scutarius/ipsec.json
if [[ -f $IPSEC_STATE ]] && jq -e '.version == 2 and (.connections | type == "array")' "$IPSEC_STATE" >/dev/null 2>&1; then
    pass "IPsec-State v2 gueltig ($(jq -r '.connections|length' "$IPSEC_STATE") S2S-Verbindungen)"
else
    fail "IPsec-State ipsec.json nicht auf Version 2 migriert"
fi
if /opt/scutarius/venv/bin/python - "$IPSEC_STATE" <<'PY'
import json, sys
sys.path.insert(0, "/opt/scutarius/app")
import s2s
try:
    state = s2s.normalize_state(json.load(open(sys.argv[1], encoding="utf-8")))
    expected_conf = s2s.render_connections(state)
    expected_secrets = s2s.render_secrets(state)
    actual_conf = open(s2s.CONNECTIONS_CONF, encoding="utf-8").read()
    actual_secrets = open(s2s.SECRETS_CONF, encoding="utf-8").read()
except Exception:
    sys.exit(1)
sys.exit(0 if expected_conf == actual_conf and expected_secrets == actual_secrets else 1)
PY
then
    pass "S2S-Konfiguration synchron zu ipsec.json"
else
    fail "S2S-Konfiguration nicht synchron zu ipsec.json"
fi
IPsec_PROFILE_STATE=/etc/scutarius/ipsec-profiles.json
if [[ -f $IPsec_PROFILE_STATE ]] && /opt/scutarius/venv/bin/python - "$IPsec_PROFILE_STATE" <<'PY'
import json, sys
sys.path.insert(0, "/opt/scutarius/app")
import ipsecprofiles
try:
    state = ipsecprofiles.normalize_state(json.load(open(sys.argv[1], encoding="utf-8")))
except Exception:
    sys.exit(1)
sys.exit(0 if state["version"] == 1 else 1)
PY
then
    pass "IPsec-Profil-State gueltig ($(jq -r '.proposals|length' "$IPsec_PROFILE_STATE") Proposals, $(jq -r '.profiles|length' "$IPsec_PROFILE_STATE") Profile)"
else
    fail "IPsec-Profil-State ipsec-profiles.json fehlt/ungueltig"
fi
PKI_STATUS=$(/usr/local/sbin/scutarius-root pki-status 2>/dev/null || true)
if jq -e '.ok == true and (.summary | type == "object")' <<<"$PKI_STATUS" >/dev/null 2>&1; then
    pass "PKI-Status ueber Root-Helfer (Zertifikate $(jq -r '.summary.certificates' <<<"$PKI_STATUS"))"
else
    fail "PKI-Status ueber Root-Helfer fehlerhaft"
fi
S2S_ENABLED=$(jq -r '[.connections[]? | select(.enabled == true)] | length' "$IPSEC_STATE" 2>/dev/null || echo 0)
if [[ ${S2S_ENABLED:-0} -gt 0 ]]; then
    if swanctl --list-conns >/tmp/swanctl-s2s.txt 2>/dev/null && grep -q "IKE" /tmp/swanctl-s2s.txt; then
        pass "strongSwan-Verbindungen geladen (swanctl --list-conns)"
    else
        fail "strongSwan-Verbindungen nicht geladen"
    fi
    rm -f /tmp/swanctl-s2s.txt
else
    pass "keine aktiven S2S-Verbindungen konfiguriert"
fi

section "Dynamic DNS"
DDNS_STATE=/etc/scutarius/ddns.json
if [[ -f $DDNS_STATE ]] && /opt/scutarius/venv/bin/python - "$DDNS_STATE" <<'PY'
import json, sys
sys.path.insert(0, "/opt/scutarius/app")
import ddns
try:
    state = ddns.normalize_state(json.load(open(sys.argv[1], encoding="utf-8")))
except Exception:
    sys.exit(1)
sys.exit(0 if state["version"] == 1 else 1)
PY
then
    pass "Dynamic-DNS-State gueltig ($(jq -r '.entries|length' "$DDNS_STATE") Eintraege)"
else
    fail "Dynamic-DNS-State ddns.json fehlt/ungueltig"
fi
if [[ -f /etc/systemd/system/scutarius-ddns.service && -f /etc/systemd/system/scutarius-ddns.timer ]]; then
    pass "Dynamic-DNS-Units installiert"
else
    fail "Dynamic-DNS-Units fehlen"
fi
if systemctl is-enabled --quiet scutarius-ddns.timer; then
    pass "Dynamic-DNS-Timer aktiviert"
else
    fail "Dynamic-DNS-Timer nicht aktiviert"
fi
if systemctl is-active --quiet scutarius-ddns.timer; then
    pass "Dynamic-DNS-Timer laeuft"
else
    fail "Dynamic-DNS-Timer nicht aktiv"
fi
DDNS_STATUS=$(/usr/local/sbin/scutarius-root ddns-status 2>/dev/null || true)
if jq -e '.ok == true and (.summary | type == "object")' <<<"$DDNS_STATUS" >/dev/null 2>&1; then
    pass "Dynamic-DNS-Status ueber Root-Helfer ($(jq -r '.summary.entries' <<<"$DDNS_STATUS") Eintraege, $(jq -r '.summary.enabled' <<<"$DDNS_STATUS") aktiv)"
else
    fail "Dynamic-DNS-Status ueber Root-Helfer fehlerhaft"
fi
if command -v curl >/dev/null 2>&1; then
    pass "curl vorhanden"
else
    fail "curl fehlt"
fi

section "Konfigurations-Backups"
if [[ -d /etc/scutarius/backups ]] && [[ $(stat -c '%a %U' /etc/scutarius/backups 2>/dev/null) = "700 root" ]]; then
    pass "Backup-Verzeichnis /etc/scutarius/backups vorhanden (0700 root)"
else
    fail "Backup-Verzeichnis /etc/scutarius/backups fehlt oder falsche Rechte"
fi
BACKUP_LIST=$(/usr/local/sbin/scutarius-root config-backup-list 2>/dev/null || true)
if jq -e '.ok == true and (.backups | type == "array")' <<<"$BACKUP_LIST" >/dev/null 2>&1; then
    BACKUP_COUNT=$(jq -r '.backups | length' <<<"$BACKUP_LIST")
    pass "Konfigurations-Backups ueber Root-Helfer listbar (${BACKUP_COUNT} Archive)"
    if [[ $BACKUP_COUNT -gt 0 ]]; then
        FIRST_BACKUP=$(jq -r '.backups[0].id' <<<"$BACKUP_LIST")
        FIRST_READ=$(/usr/local/sbin/scutarius-root config-backup-read "$FIRST_BACKUP" 2>/dev/null || true)
        if jq -e '.ok == true and (.content_b64 | type == "string") and (.summary | type == "object")' <<<"$FIRST_READ" >/dev/null 2>&1; then
            pass "Neuestes Backup lesbar + validiert (${FIRST_BACKUP})"
        else
            fail "Neuestes Backup nicht lesbar/validiert (${FIRST_BACKUP})"
        fi
    fi
else
    fail "Konfigurations-Backups ueber Root-Helfer fehlerhaft"
fi
if printf '{"content_b64":""}' | /usr/local/sbin/scutarius-root config-backup-inspect 2>/dev/null | jq -e '.ok == false' >/dev/null 2>&1; then
    pass "Backup-Pruefung lehnt leeres Archiv ab"
else
    fail "Backup-Pruefung akzeptiert leeres Archiv"
fi
if /usr/local/sbin/scutarius-root config-backup-read "../etc/passwd" 2>/dev/null | jq -e '.ok == false' >/dev/null 2>&1; then
    pass "Backup-Download lehnt Traversal-ID ab"
else
    fail "Backup-Download akzeptiert Traversal-ID"
fi

section "Multi-WAN"
MW_STATE=/etc/scutarius/multiwan.json
if [[ -f $MW_STATE ]] && jq -e '.version == 1 and (.mode == "failover" or .mode == "balance") and (.providers | type == "array")' "$MW_STATE" >/dev/null 2>&1; then
    pass "Multi-WAN-State gueltig (Modus $(jq -r '.mode' "$MW_STATE"), $(jq -r '.providers|length' "$MW_STATE") Provider)"
else
    fail "Multi-WAN-State multiwan.json fehlt/ungueltig"
fi
if [[ -x /usr/local/sbin/scutarius-multiwan-apply ]] && bash -n /usr/local/sbin/scutarius-multiwan-apply >/dev/null 2>&1; then
    pass "Multi-WAN-Skript vorhanden und syntaktisch gueltig"
else
    fail "Multi-WAN-Skript fehlt oder syntaktisch ungueltig"
fi
if [[ -f /etc/systemd/system/scutarius-multiwan.service && -f /etc/systemd/system/scutarius-multiwan.timer ]]; then
    pass "Multi-WAN-Systemd-Units installiert"
else
    fail "Multi-WAN-Systemd-Units fehlen"
fi
if systemctl is-enabled --quiet scutarius-multiwan.timer; then
    pass "Multi-WAN-Timer aktiviert"
else
    fail "Multi-WAN-Timer nicht aktiviert"
fi
if systemctl is-active --quiet scutarius-multiwan.timer; then
    pass "Multi-WAN-Timer laeuft"
else
    fail "Multi-WAN-Timer nicht aktiv"
fi
MW_STATUS=$(/usr/local/sbin/scutarius-root multiwan-status 2>/dev/null || true)
if jq -e '.ok == true and (.summary | type == "object") and (.runtime | type == "object")' <<<"$MW_STATUS" >/dev/null 2>&1; then
    pass "Multi-WAN-Status ueber Root-Helfer (Modus $(jq -r '.summary.mode' <<<"$MW_STATUS"), Provider $(jq -r '.summary.providers' <<<"$MW_STATUS"))"
else
    fail "Multi-WAN-Status ueber Root-Helfer fehlerhaft"
fi
MW_PROVIDERS=$(jq -r '.providers|length' "$MW_STATE" 2>/dev/null || echo 0)
if [[ ${MW_PROVIDERS:-0} -gt 0 ]]; then
    if nft list table inet fw_multiwan >/dev/null 2>&1; then
        pass "Multi-WAN-nft-Tabelle aktiv"
    else
        warn "Multi-WAN-nft-Tabelle nicht aktiv (kein aktiver Provider?)"
    fi
    if ip rule show | grep -qE 'fwmark 0x[0-9a-f]+' || ip rule show | grep -qE 'from [0-9.]+ lookup 1[0-9][0-9]'; then
        pass "Multi-WAN-Policy-Routing (ip rules) aktiv"
    else
        warn "Multi-WAN-Policy-Routing nicht gefunden"
    fi
fi

section "Ueberwachung"
MON_STATE=/etc/scutarius/monitoring.json
if [[ -f $MON_STATE ]] && jq -e '.version == 1 and (.snmp | type == "object") and (.syslog | type == "object") and (.webhook | type == "object")' "$MON_STATE" >/dev/null 2>&1; then
    pass "Monitoring-State gueltig (SNMP=$(jq -r '.snmp.enabled' "$MON_STATE"), Syslog-Ziele=$(jq -r '(.syslog.targets // []) | length' "$MON_STATE"), Webhook=$(jq -r '.webhook.enabled' "$MON_STATE"))"
else
    fail "Monitoring-State monitoring.json fehlt/ungueltig"
fi
if /opt/scutarius/venv/bin/python - "$MON_STATE" <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, "/opt/scutarius/app")
import monitoring
try:
    state = monitoring.normalize_state(json.load(open(sys.argv[1], encoding="utf-8")))
except Exception:
    sys.exit(1)
snmp_path = Path(monitoring.SNMP_CONF_FILE)
syslog_path = Path(monitoring.SYSLOG_CONF_FILE)
if not snmp_path.exists() or snmp_path.read_text(encoding="utf-8") != monitoring.render_snmpd_conf(state):
    sys.exit(1)
if monitoring.syslog_enabled(state):
    if not syslog_path.exists() or syslog_path.read_text(encoding="utf-8") != monitoring.render_syslog_conf(state):
        sys.exit(1)
elif syslog_path.exists():
    sys.exit(1)
sys.exit(0)
PY
then
    pass "SNMP-/Syslog-Konfiguration synchron zu monitoring.json"
else
    fail "SNMP-/Syslog-Konfiguration nicht synchron zu monitoring.json"
fi
if [[ -f /etc/snmp/snmpd.conf ]] && [[ $(stat -c '%a %U:%G' /etc/snmp/snmpd.conf 2>/dev/null) = "640 root:Debian-snmp" ]]; then
    pass "SNMP-Konfiguration /etc/snmp/snmpd.conf (0640 root:Debian-snmp)"
else
    fail "SNMP-Konfiguration /etc/snmp/snmpd.conf fehlt oder falsche Rechte"
fi
if systemctl is-active --quiet rsyslog; then
    pass "rsyslog aktiv"
else
    fail "rsyslog nicht aktiv"
fi
MON_STATUS=$(/usr/local/sbin/scutarius-root monitoring-status 2>/dev/null || true)
if jq -e '.ok == true and (.summary | type == "object") and (.services | type == "object")' <<<"$MON_STATUS" >/dev/null 2>&1; then
    pass "Monitoring-Status ueber Root-Helfer (snmpd=$(jq -r '.services.snmpd' <<<"$MON_STATUS"), rsyslog=$(jq -r '.services.rsyslog' <<<"$MON_STATUS"))"
else
    fail "Monitoring-Status ueber Root-Helfer fehlerhaft"
fi
SNMP_ENABLED=$(jq -r '.snmp.enabled' "$MON_STATE" 2>/dev/null || echo false)
if [[ "$SNMP_ENABLED" = "true" ]]; then
    if systemctl is-active --quiet snmpd; then
        pass "snmpd aktiv"
    else
        fail "snmpd trotz enabled=true nicht aktiv"
    fi
    if grep -Fq 'udp dport 161 accept comment "snmp"' <<<"$RULESET"; then
        pass "SNMP-Firewallfreigabe UDP 161 in nftables vorhanden"
    else
        fail "SNMP-Firewallfreigabe UDP 161 fehlt"
    fi
else
    if systemctl is-active --quiet snmpd; then
        fail "snmpd laeuft trotz enabled=false"
    else
        pass "snmpd deaktiviert (enabled=false)"
    fi
    if grep -Fq 'udp dport 161 accept comment "snmp"' <<<"$RULESET"; then
        fail "SNMP-Firewallfreigabe trotz enabled=false vorhanden"
    else
        pass "keine SNMP-Firewallfreigabe (enabled=false)"
    fi
fi
if [[ -x /usr/bin/snmpget && -x /usr/sbin/snmpd ]]; then
    pass "SNMP-Werkzeuge installiert (snmpd/snmpget)"
else
    fail "SNMP-Werkzeuge fehlen (snmpd/snmp)"
fi

section "DNS-Filter"
DNSF_STATE=/etc/scutarius/dns-filter.json
DNSF_CONF=/etc/dnsmasq.d/scutarius-filter.conf
if [[ -f $DNSF_STATE ]] && jq -e '.version == 1 and (.enabled | type == "boolean") and (.mode == "nullip" or .mode == "nxdomain") and (.custom_block | type == "array") and (.custom_allow | type == "array") and (.sources | type == "array")' "$DNSF_STATE" >/dev/null 2>&1; then
    pass "DNS-Filter-State gueltig (enabled=$(jq -r '.enabled' "$DNSF_STATE"), mode=$(jq -r '.mode' "$DNSF_STATE"), $(jq -r '.custom_block|length' "$DNSF_STATE") Custom-Blocks, $(jq -r '.custom_allow|length' "$DNSF_STATE") Allow, $(jq -r '.sources|length' "$DNSF_STATE") Quellen)"
else
    fail "DNS-Filter-State dns-filter.json fehlt/ungueltig"
fi
if [[ -f $DNSF_CONF ]] && [[ $(stat -c '%a %U' "$DNSF_CONF" 2>/dev/null) = "644 root" ]]; then
    pass "DNS-Filter-Drop-in /etc/dnsmasq.d/scutarius-filter.conf vorhanden (0644 root)"
else
    fail "DNS-Filter-Drop-in /etc/dnsmasq.d/scutarius-filter.conf fehlt oder falsche Rechte"
fi
if dnsmasq --test -C "$DNSF_CONF" >/dev/null 2>&1; then
    pass "DNS-Filter-Konfiguration syntaktisch gueltig (dnsmasq --test)"
else
    fail "DNS-Filter-Konfiguration ungueltig (dnsmasq --test)"
fi
if /opt/scutarius/venv/bin/python - "$DNSF_STATE" "$DNSF_CONF" <<'PY'
import json, sys
sys.path.insert(0, "/opt/scutarius/app")
import dnsfilter
try:
    state = dnsfilter.normalize_state(json.load(open(sys.argv[1], encoding="utf-8")))
    expected = dnsfilter.render_filter_conf(state)
    actual = open(sys.argv[2], encoding="utf-8").read()
except Exception:
    sys.exit(1)
sys.exit(0 if expected == actual else 1)
PY
then
    pass "DNS-Filter-Drop-in synchron zu dns-filter.json"
else
    fail "DNS-Filter-Drop-in nicht synchron zu dns-filter.json"
fi
DNSF_STATUS=$(/usr/local/sbin/scutarius-root dns-filter-status 2>/dev/null || true)
if jq -e '.ok == true and (.summary | type == "object") and (.summary.effective_blocked | type == "number")' <<<"$DNSF_STATUS" >/dev/null 2>&1; then
    pass "DNS-Filter-Status ueber Root-Helfer (dnsmasq=$(jq -r '.dnsmasq' <<<"$DNSF_STATUS"), wirksam=$(jq -r '.summary.effective_blocked' <<<"$DNSF_STATUS"), Quellen-Domains=$(jq -r '.summary.source_domains' <<<"$DNSF_STATUS"))"
else
    fail "DNS-Filter-Status ueber Root-Helfer fehlerhaft"
fi
if systemctl is-active --quiet dnsmasq; then
    pass "dnsmasq aktiv (DNS-Filter wirksam)"
elif [[ "$CLUSTER_ENABLED" == "true" && "$CLUSTER_MASTER" == "false" ]]; then
    pass "dnsmasq im Cluster-Standby deaktiviert (DNS-Filter erst auf dem Master)"
else
    warn "dnsmasq nicht aktiv (DNS-Filter greift erst bei aktivem DHCP/DNS)"
fi
if [[ -f /etc/systemd/system/dnsmasq.service.d/10-scutarius-startlimit.conf ]] \
    && grep -q '^StartLimitIntervalSec=0' /etc/systemd/system/dnsmasq.service.d/10-scutarius-startlimit.conf; then
    pass "dnsmasq Start-Limit deaktiviert (Drop-in)"
else
    fail "dnsmasq Start-Limit Drop-in fehlt"
fi

section "IP-Blocklisten"
BL_STATE=/etc/scutarius/blocklists.json
if [[ -f $BL_STATE ]] && jq -e '.version == 1 and (.lists | type == "array")' "$BL_STATE" >/dev/null 2>&1; then
    pass "Blocklisten-State gueltig ($(jq -r '.lists | length' "$BL_STATE") Listen, $(jq -r '.lists | map(.enabled) | map(select(. == true)) | length' "$BL_STATE") aktiv)"
else
    fail "Blocklisten-State blocklists.json fehlt/ungueltig"
fi
if systemctl is-enabled --quiet scutarius-blocklists.timer 2>/dev/null; then
    pass "Blocklisten-Update-Timer aktiviert (scutarius-blocklists.timer)"
else
    fail "Blocklisten-Update-Timer scutarius-blocklists.timer fehlt/deaktiviert"
fi
if [[ -f /etc/systemd/system/scutarius-blocklists.service ]] && [[ -f /etc/systemd/system/scutarius-blocklists.timer ]]; then
    pass "Blocklisten-systemd-Units vorhanden"
else
    fail "Blocklisten-systemd-Units fehlen"
fi
if jq -e '[.lists[]? | select(.enabled == true) | .entries[]?] | length > 0' "$BL_STATE" >/dev/null 2>&1; then
    if grep -qE '^[[:space:]]*set bl_ipv' /etc/nftables.conf 2>/dev/null; then
        pass "Blocklisten-Sets bl_ipv4/bl_ipv6 im nftables-Regelsatz vorhanden"
    else
        fail "Blocklisten-Eintraege aktiv, aber keine bl_-Sets in /etc/nftables.conf"
    fi
fi

section "Geo-IP-Filter"
GEO_STATE=/etc/scutarius/geoip.json
if [[ -f $GEO_STATE ]] && jq -e '.version == 1 and (.countries | type == "array") and (.feeds | type == "object")' "$GEO_STATE" >/dev/null 2>&1; then
    pass "Geo-IP-State gueltig ($(jq -r '.countries | length' "$GEO_STATE") Laender, $(jq -r '.enabled' "$GEO_STATE") aktiv)"
else
    fail "Geo-IP-State geoip.json fehlt/ungueltig"
fi
if systemctl is-enabled --quiet scutarius-geoip.timer 2>/dev/null; then
    pass "Geo-IP-Update-Timer aktiviert (scutarius-geoip.timer)"
else
    fail "Geo-IP-Update-Timer scutarius-geoip.timer fehlt/deaktiviert"
fi
if [[ -f /etc/systemd/system/scutarius-geoip.service ]] && [[ -f /etc/systemd/system/scutarius-geoip.timer ]]; then
    pass "Geo-IP-systemd-Units vorhanden"
else
    fail "Geo-IP-systemd-Units fehlen"
fi
if jq -e '.enabled == true and ([.countries[]?] | length) > 0' "$GEO_STATE" >/dev/null 2>&1; then
    if grep -qE '^[[:space:]]*set geo_ipv' /etc/nftables.conf 2>/dev/null; then
        pass "Geo-IP-Sets geo_ipv4/geo_ipv6 im nftables-Regelsatz vorhanden"
    else
        fail "Geo-IP aktiv, aber keine geo_-Sets in /etc/nftables.conf"
    fi
fi

section "Sprachumschaltung und Version"
if [[ -f /opt/scutarius/app/i18n.py ]] && [[ -f /opt/scutarius/app/i18n_catalog.py ]] \
    && grep -q 'templates_for' /opt/scutarius/app/main.py 2>/dev/null \
    && grep -q 'LANGUAGE_COOKIE' /opt/scutarius/app/i18n.py 2>/dev/null; then
    pass "WebGUI-Sprachumschaltung DE/EN installiert"
else
    fail "WebGUI-Sprachumschaltung DE/EN fehlt"
fi
APP_VERSION=$(sed -nE 's/^PRODUCT_VERSION = "([^"]+)"/\1/p' /opt/scutarius/app/config.py 2>/dev/null | head -1 | tr -d '\r')
if [[ "$APP_VERSION" =~ ^0\.8\.[0-9]+$ ]]; then
    pass "Produktversion ${APP_VERSION} aktiv"
else
    fail "Produktversion 0.8.x nicht gefunden (${APP_VERSION:-unbekannt})"
fi
if jq -e '.version == 1 and (.lists | length) >= 4 and ([.lists[] | select(.enabled == true)] | length) == 0' "$BL_STATE" >/dev/null 2>&1; then
    pass "Standard-Blocklisten deaktiviert vorkonfiguriert ($(jq -r '.lists | length' "$BL_STATE") Vorlagen)"
fi

section "Diagnose / Skripte / Netwatch"
for tool in nmap conntrack tcpdump mtr dig ping journalctl; do
    if command -v "$tool" >/dev/null 2>&1; then
        pass "Tool ${tool} installiert"
    else
        fail "Tool ${tool} fehlt"
    fi
done
if systemctl is-active --quiet cron; then
    pass "cron-Dienst aktiv"
else
    fail "cron-Dienst nicht aktiv"
fi
if [[ -f /etc/scutarius/scripts.json ]] && jq -e '.version == 1 and (.scripts | type == "array") and (.jobs | type == "array")' /etc/scutarius/scripts.json >/dev/null 2>&1; then
    pass "Skript-State gueltig ($(jq -r '.scripts | length' /etc/scutarius/scripts.json) Skripte, $(jq -r '.jobs | length' /etc/scutarius/scripts.json) Cron-Jobs)"
else
    fail "Skript-State scripts.json fehlt/ungueltig"
fi
if [[ -f /etc/scutarius/netwatch.json ]] && jq -e '.version == 1 and (.monitors | type == "array")' /etc/scutarius/netwatch.json >/dev/null 2>&1; then
    pass "Netwatch-State gueltig ($(jq -r '.monitors | length' /etc/scutarius/netwatch.json) Monitore)"
else
    fail "Netwatch-State netwatch.json fehlt/ungueltig"
fi
SCRIPT_SYNC_FAIL=0
while IFS= read -r sid; do
    [[ -n "$sid" ]] || continue
    script_file="/usr/local/sbin/scutarius-script-${sid}"
    if [[ ! -x "$script_file" ]]; then
        fail "Skriptdatei ${script_file} fehlt/nicht ausfuehrbar"
        SCRIPT_SYNC_FAIL=1
    elif ! bash -n "$script_file" >/dev/null 2>&1; then
        fail "Skriptdatei ${script_file} syntaktisch ungueltig"
        SCRIPT_SYNC_FAIL=1
    fi
done < <(jq -r '.scripts[]?.id // empty' /etc/scutarius/scripts.json 2>/dev/null)
[[ $SCRIPT_SYNC_FAIL -eq 0 ]] && pass "Alle verwalteten Skriptdateien vorhanden und syntaktisch gueltig"
if [[ -f /etc/cron.d/scutarius-scripts ]] && [[ $(stat -c '%a %U' /etc/cron.d/scutarius-scripts 2>/dev/null) = "644 root" ]]; then
    pass "Cron-Datei /etc/cron.d/scutarius-scripts vorhanden (0644 root)"
else
    fail "Cron-Datei /etc/cron.d/scutarius-scripts fehlt oder falsche Rechte"
fi
CRON_SYNC_FAIL=0
while IFS= read -r sid; do
    [[ -n "$sid" ]] || continue
    if ! grep -q "script-run ${sid} cron" /etc/cron.d/scutarius-scripts 2>/dev/null; then
        fail "Aktiver Cron-Job fuer Skript ${sid} fehlt in /etc/cron.d/scutarius-scripts"
        CRON_SYNC_FAIL=1
    fi
done < <(jq -r '.jobs[]? | select(.enabled != false) | .script_id' /etc/scutarius/scripts.json 2>/dev/null)
[[ $CRON_SYNC_FAIL -eq 0 ]] && pass "Cron-Jobs synchron zu scripts.json"
if [[ -f /etc/systemd/system/scutarius-netwatch.service && -f /etc/systemd/system/scutarius-netwatch.timer ]]; then
    pass "Netwatch-Systemd-Units installiert"
else
    fail "Netwatch-Systemd-Units fehlen"
fi
if systemctl is-enabled --quiet scutarius-netwatch.timer; then
    pass "Netwatch-Timer aktiviert"
else
    fail "Netwatch-Timer nicht aktiviert"
fi
if systemctl is-active --quiet scutarius-netwatch.timer; then
    pass "Netwatch-Timer laeuft"
else
    fail "Netwatch-Timer nicht aktiv"
fi
if [[ -f /etc/systemd/system/scutarius-vpnlog.service && -f /etc/systemd/system/scutarius-vpnlog.timer ]]; then
    pass "VPN-Session-Log-Systemd-Units installiert"
else
    fail "VPN-Session-Log-Systemd-Units fehlen"
fi
if systemctl is-active --quiet scutarius-vpnlog.timer; then
    pass "VPN-Session-Log-Timer laeuft"
else
    fail "VPN-Session-Log-Timer nicht aktiv"
fi
if /usr/local/sbin/scutarius-root torch-data 2>/dev/null | jq -e '.ok == true and (.interfaces | type == "object") and (.flows | type == "array")' >/dev/null 2>&1; then
    pass "Torch-Daten (Interfaces/Conntrack) ueber Root-Helfer abrufbar"
else
    fail "Torch-Daten ueber Root-Helfer fehlerhaft"
fi
if printf '{"kind":"shell","target":"id"}' | /usr/local/sbin/scutarius-root terminal-run 2>/dev/null | jq -e '.ok == false' >/dev/null 2>&1; then
    pass "Terminal-Allowlist blockiert unbekannte Befehle"
else
    fail "Terminal-Allowlist akzeptiert unbekannte Befehle"
fi
if [[ -f /var/log/scutarius/audit.log ]]; then
    pass "Audit-Log vorhanden"
else
    fail "Audit-Log fehlt"
fi
if [[ -f /var/log/scutarius/vpn.log ]]; then
    pass "VPN-Log vorhanden"
else
    fail "VPN-Log fehlt"
fi
if sudo -u syslog cat /var/log/scutarius/vpn.log >/dev/null 2>&1; then
    pass "VPN-Log fuer rsyslog lesbar"
else
    fail "VPN-Log fuer rsyslog nicht lesbar"
fi

section "System"
if [[ -f /etc/scutarius/schema.json ]] && jq -e '.version >= 29' /etc/scutarius/schema.json >/dev/null 2>&1; then
    pass "State-Schema migriert (version $(jq -r '.version' /etc/scutarius/schema.json))"
else
    fail "State-Schema-Migration fehlt"
fi
if [[ -f /etc/scutarius/ntp.json ]] && jq -e '.servers' /etc/scutarius/ntp.json >/dev/null 2>&1; then
    pass "NTP-Zustand ntp.json vorhanden"
else
    fail "NTP-Zustand ntp.json fehlt"
fi
if systemctl is-active --quiet chrony; then
    pass "chrony aktiv"
else
    fail "chrony nicht aktiv"
fi
if chronyd -p -f /etc/chrony/chrony.conf >/dev/null 2>&1; then
    pass "chrony-Konfiguration validiert"
else
    fail "chrony-Konfiguration ungueltig"
fi
if [[ -f /var/log/scutarius/audit.log ]]; then
    pass "Audit-Log vorhanden"
else
    fail "Audit-Log fehlt"
fi
if [[ -d /etc/scutarius/certificates ]] && [[ $(stat -c '%a %U' /etc/scutarius/certificates) = "700 root" ]]; then
    pass "Zertifikatsspeicher root-geschuetzt (0700)"
else
    warn "Zertifikatsspeicher /etc/scutarius/certificates nicht 0700 root"
fi
if jq -e 'to_entries | any(.value.role == "admin")' /etc/scutarius/users.json >/dev/null 2>&1; then
    pass "GUI-Benutzer mit Rollen vorhanden (mind. 1 Admin)"
else
    fail "kein GUI-Admin mit Rolle in users.json"
fi
if /usr/local/sbin/scutarius-root dashboard-data 2>/dev/null | jq -e '.ok == true and (.net | length) > 0 and (.processes | length) > 0' >/dev/null 2>&1; then
    pass "Dashboard-Telemetrie (Root-Helper) liefert Daten"
else
    fail "Dashboard-Telemetrie fehlerhaft"
fi

section "Resolver"
if [[ -f /etc/resolv.conf && ! -L /etc/resolv.conf ]] && grep -qE '^nameserver[[:space:]]+' /etc/resolv.conf; then
    pass "Resolver: /etc/resolv.conf ist statisch ($(grep -cE '^nameserver' /etc/resolv.conf) Nameserver, kein systemd-resolved-Stub)"
else
    fail "Resolver: /etc/resolv.conf fehlt, ist ein Symlink oder enthaelt keine Nameserver"
fi
if systemctl is-active --quiet systemd-resolved.service 2>/dev/null || systemctl is-active --quiet systemd-resolved.socket 2>/dev/null; then
    fail "Resolver: systemd-resolved laeuft noch"
else
    pass "Resolver: systemd-resolved.service/.socket inaktiv"
fi
RESOLVED_ENABLED="$(systemctl is-enabled systemd-resolved.service 2>&1 || true)"
if [[ -f /etc/tmpfiles.d/systemd-resolve.conf ]] && grep -q "masked" <<<"$RESOLVED_ENABLED"; then
    pass "Resolver: systemd-resolved.service maskiert + tmpfiles-Override vorhanden"
else
    fail "Resolver: systemd-resolved.service nicht maskiert oder tmpfiles-Override fehlt"
fi

section "WebGUI"
code=$(curl -ks -o /dev/null -w '%{http_code}' --max-time 10 "https://${MGMT_IP}:${GUI_PORT}/login" || true)
code=${code:-000}
if [[ $code = 200 ]]; then pass "GUI antwortet (HTTP 200)"; else fail "GUI HTTP $code"; fi
FONT_WOFF2=$(find /opt/scutarius/app/static/fonts -maxdepth 1 -type f -name '*.woff2' 2>/dev/null | wc -l)
if [[ -f /opt/scutarius/app/static/style.css ]] && [[ "$FONT_WOFF2" -ge 8 ]] \
    && grep -q '/static/fonts/' /opt/scutarius/app/static/style.css 2>/dev/null \
    && grep -q 'Fira Sans' /opt/scutarius/app/static/style.css 2>/dev/null \
    && grep -q 'Fira Code' /opt/scutarius/app/static/style.css 2>/dev/null \
    && ! grep -q 'fonts.googleapis' /opt/scutarius/app/static/style.css 2>/dev/null; then
    pass "Lokale Fira-Schriften gebuendelt (${FONT_WOFF2} WOFF2, offline)"
else
    fail "Lokale Fira-Schriften oder Stylesheet-Referenzen fehlen"
fi
LISTEN=$(ss -ltn 2>/dev/null || true)
GUI_EXTERNAL=$(jq -r '((.gui_access_enabled == true) and ((.gui_access_ips // []) | length > 0))' /etc/scutarius/config.json 2>/dev/null || echo false)
if [[ "$GUI_EXTERNAL" == "true" ]]; then
    if grep -qE "0\.0\.0\.0:${GUI_PORT}|\*:${GUI_PORT}|\[::\]:${GUI_PORT}" <<<"$LISTEN"; then
        pass "GUI lauscht fuer konfigurierten externen Zugriff auf Port ${GUI_PORT} (Firewall beschraenkt auf gui_access_ips)"
    else
        fail "Externer GUI-Zugriff aktiv, aber kein Wildcard-Listener auf Port ${GUI_PORT}"
    fi
    if grep -q 'comment "gui access"' /etc/nftables.conf 2>/dev/null; then
        pass "GUI-Firewall-Regeln fuer erlaubte WAN-Quell-IPs vorhanden"
    else
        fail "Externer GUI-Zugriff aktiv, aber keine gui-access-Regeln in /etc/nftables.conf"
    fi
else
    if grep -q "${MGMT_IP}:${GUI_PORT}" <<<"$LISTEN"; then
        pass "GUI lauscht nur auf ${MGMT_IP}:${GUI_PORT}"
    else
        warn "Listener ${MGMT_IP}:${GUI_PORT} nicht gefunden"
    fi
    if grep -qE "0\.0\.0\.0:${GUI_PORT}|\*:${GUI_PORT}" <<<"$LISTEN"; then
        fail "GUI lauscht auf allen Interfaces!"
    fi
fi

section "SSH-Haertung"
SSHD_CFG=$(sshd -T 2>/dev/null || true)
SSH_PASSWORD_AUTH=$(jq -r 'if .password_auth == true then "yes" else "no" end' /etc/scutarius/ssh.json 2>/dev/null || echo no)
if grep -qi "^passwordauthentication ${SSH_PASSWORD_AUTH}" <<<"$SSHD_CFG"; then
    if [[ "$SSH_PASSWORD_AUTH" = "yes" ]]; then
        pass "Passwort-Login aktiv (in der WebGUI erlaubt)"
    else
        pass "Passwort-Login deaktiviert (nur Schluessel)"
    fi
else
    fail "SSH-Passwort-Login weicht von ssh.json ab (erwartet: ${SSH_PASSWORD_AUTH})"
fi
if grep -qi '^permitrootlogin no' <<<"$SSHD_CFG"; then pass "Root-Login deaktiviert"; else fail "Root-Login erlaubt"; fi
if [[ -f /etc/ssh/sshd_config.d/00-fw01.conf ]]; then pass "SSH-Drop-in 00-fw01.conf vorhanden"; else fail "SSH-Drop-in 00-fw01.conf fehlt"; fi

section "Zusammenfassung"
printf '  Fehler: %s   Warnungen: %s\n' "$FAILED" "$WARNED"
if [[ $FAILED -eq 0 ]]; then
    printf '  %sAlles wesentliche laeuft.%s\n' "$C_OK" "$C_OFF"
    exit 0
else
    printf '  %sBitte die FAIL-Zeilen pruefen.%s\n' "$C_BAD" "$C_OFF"
    exit 1
fi
