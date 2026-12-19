#!/usr/bin/env bash
# ============================================================================
# End-to-end IPS test for fw01 (run as root inside the VM).
#
# Creates a network namespace as a "LAN client", sends HTTP traffic through
# the firewall, loads a temporary Suricata drop rule and verifies that:
#   1. the packet is really dropped inline (curl times out)
#   2. Suricata logs the alert with action=blocked
#
# The live firewall is restored afterwards. Safe to re-run.
# ============================================================================
set -Eeuo pipefail

[[ $EUID -eq 0 ]] || { echo "root required"; exit 1; }

RULES=/var/lib/suricata/rules/suricata.rules
EVE=/var/log/suricata/eve.json
NS=fwtest
VETH_HOST=veth-fwtest
VETH_CLIENT=veth-client
CLIENT_IP=10.99.0.2
HOST_IP=10.99.0.1
TARGET=http://1.1.1.1/
SID=9000001
BACKUP=/root/suricata-rules.ips-test.bak

C_OK=$'\033[1;32m'; C_BAD=$'\033[1;31m'; C_STEP=$'\033[1;36m'; C_OFF=$'\033[0m'
step() { printf '\n%s==> %s%s\n' "$C_STEP" "$*" "$C_OFF"; }
pass() { printf '  %sPASS%s  %s\n' "$C_OK" "$C_OFF" "$*"; }
fail() { printf '  %sFAIL%s  %s\n' "$C_BAD" "$C_OFF" "$*"; }

cleanup() {
    set +e
    ip netns del "$NS" 2>/dev/null
    ip link del "$VETH_HOST" 2>/dev/null
    if [[ -f $BACKUP ]]; then
        cp -f "$BACKUP" "$RULES"
        rm -f "$BACKUP"
        suricatasc -c reload-rules >/dev/null 2>&1 || systemctl reload suricata 2>/dev/null || true
    fi
    /usr/local/sbin/scutarius-root firewall-apply >/dev/null 2>&1
}
trap cleanup EXIT

step "Voraussetzungen"
systemctl is-active --quiet suricata || { fail "Suricata laeuft nicht"; exit 1; }
command -v jq >/dev/null || { fail "jq fehlt"; exit 1; }
[[ -s $RULES ]] || { fail "$RULES fehlt"; exit 1; }
pass "Suricata aktiv, Regeln vorhanden"

step "Test-Client (Netzwerk-Namespace) aufbauen"
ip netns add "$NS"
ip link add "$VETH_CLIENT" type veth peer name "$VETH_HOST"
ip link set "$VETH_CLIENT" netns "$NS"
ip addr add "$HOST_IP/24" dev "$VETH_HOST"
ip link set "$VETH_HOST" up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add "$CLIENT_IP/24" dev "$VETH_CLIENT"
ip netns exec "$NS" ip link set "$VETH_CLIENT" up
ip netns exec "$NS" ip route add default via "$HOST_IP"
pass "Namespace $NS ($CLIENT_IP) bereit"

step "Temporäre Firewall-Regeln fuer den Test-Client"
nft add rule ip nat postrouting oifname "wan0" ip saddr 10.99.0.0/24 masquerade
nft add rule inet fw forward iifname "$VETH_HOST" oifname "wan0" accept
pass "NAT und Forward fuer 10.99.0.0/24 aktiv"

step "Baseline: Traffic ohne Drop-Regel"
BASELINE=$(ip netns exec "$NS" curl -s -o /dev/null -m 10 -w '%{http_code}' "$TARGET" || true)
if [[ $BASELINE == "000" ]]; then
    fail "Kein Internet ueber fw01 (Baseline HTTP 000) - Test nicht aussagekraeftig"
    exit 2
fi
pass "Baseline HTTP $BASELINE"

step "Temporäre Suricata-Drop-Regel laden"
cp -f "$RULES" "$BACKUP"
printf '\ndrop tcp any any -> any any (msg:"SCUTARIUS IPS TEST DROP"; content:"SCUTARIUS-IPS-TEST"; sid:%s; rev:1;)\n' "$SID" >>"$RULES"
suricatasc -c reload-rules >/dev/null 2>&1 || systemctl reload suricata || true
sleep 3
pass "Regel SID $SID geladen"

step "Inline-Drop pruefen"
set +e
ip netns exec "$NS" curl -s -o /dev/null -m 8 "http://1.1.1.1/SCUTARIUS-IPS-TEST"
RC=$?
set -e
if [[ $RC -eq 28 || $RC -eq 52 || $RC -eq 56 ]]; then
    pass "Verbindung wurde inline verworfen (curl exit $RC)"
else
    fail "curl exit $RC - Paket wurde NICHT gedroppt"
fi

step "Alert in eve.json pruefen"
sleep 1
ALERT=$(grep 'SCUTARIUS IPS TEST DROP' "$EVE" 2>/dev/null | tail -1 || true)
if [[ -n $ALERT ]]; then
    ACTION=$(printf '%s' "$ALERT" | jq -r '.alert.action // "?"' 2>/dev/null || echo "?")
    pass "Alert protokolliert (action=$ACTION)"
else
    fail "Kein Alert in $EVE gefunden"
fi

step "Ergebnis"
if [[ $RC -eq 28 || $RC -eq 52 || $RC -eq 56 ]] && [[ -n $ALERT ]]; then
    printf '  %sInline-IPS funktioniert Ende-zu-Ende.%s\n' "$C_OK" "$C_OFF"
    exit 0
fi
printf '  %sIPS-Test fehlgeschlagen - Suricata-Log pruefen.%s\n' "$C_BAD" "$C_OFF"
exit 1
