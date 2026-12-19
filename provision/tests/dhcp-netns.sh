#!/usr/bin/env bash
# ============================================================================
# DHCP/DNS end-to-end test for fw01 without a second VM.
#
# Creates a veth pair, attaches one end to the bridge, runs busybox udhcpc in
# a network namespace, verifies lease, gateway and DNS, and pings the gateway.
#
# Usage: sudo bash dhcp-netns.sh [bridge] [expected-gateway]
# Default bridge: br0. Cleanup is automatic.
# ============================================================================
set -Eeuo pipefail

BRIDGE="${1:-br0}"
[[ $EUID -eq 0 ]] || { echo "root required"; exit 1; }

VETH_HOST="veth-fwtest"
VETH_CLIENT="veth-dhcptest"
NS="scutarius-dhcp-test"
SCRIPT="/tmp/scutarius-udhcpc-test.sh"
DNSFILE="/tmp/scutarius-dhcp-dns-test"

C_OK=$'\033[1;32m'; C_BAD=$'\033[1;31m'; C_STEP=$'\033[1;36m'; C_OFF=$'\033[0m'
step() { printf '\n%s==> %s%s\n' "$C_STEP" "$*" "$C_OFF"; }
pass() { printf '  %sPASS%s  %s\n' "$C_OK" "$C_OFF" "$*"; }
fail() { printf '  %sFAIL%s  %s\n' "$C_BAD" "$C_OFF" "$*"; }

cleanup() {
    set +e
    ip netns del "$NS" 2>/dev/null
    ip link del "$VETH_HOST" 2>/dev/null
    rm -f "$SCRIPT" "$DNSFILE"
}
trap cleanup EXIT

step "Voraussetzungen"
ip link show "$BRIDGE" >/dev/null 2>&1 || { fail "Bridge $BRIDGE fehlt"; exit 1; }
systemctl is-active --quiet dnsmasq || { fail "dnsmasq laeuft nicht"; exit 1; }
command -v busybox >/dev/null || { fail "busybox fehlt"; exit 1; }

ADDR=$(ip -4 -o addr show dev "$BRIDGE" | awk '{print $4}' | head -1)
[[ -n $ADDR ]] || { fail "Bridge hat keine IPv4-Adresse"; exit 1; }
GW="${ADDR%/*}"
PREFIX="${GW%.*}"
pass "Bridge $BRIDGE = $ADDR, erwartetes Gateway $GW"

step "Test-Client (veth + Network Namespace)"
cleanup
ip link add "$VETH_HOST" type veth peer name "$VETH_CLIENT"
ip link set "$VETH_HOST" master "$BRIDGE"
ip link set "$VETH_HOST" up
ip netns add "$NS"
ip link set "$VETH_CLIENT" netns "$NS"
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip link set "$VETH_CLIENT" up
pass "Namespace $NS bereit"

cat >"$SCRIPT" <<'EOF'
#!/bin/sh
# udhcpc event script: configure address, route and record DNS
[ "$1" = "bound" ] || exit 0
ip addr flush dev "$interface" scope global 2>/dev/null || true
ip addr add "$ip/$mask" dev "$interface"
if [ -n "$router" ]; then
    ip route add default via "$router" dev "$interface"
fi
echo "$dns" > /tmp/scutarius-dhcp-dns-test
EOF
chmod 755 "$SCRIPT"

step "DHCP-Lease anfordern"
LEASE=$(ip netns exec "$NS" timeout 25 busybox udhcpc \
    -i "$VETH_CLIENT" -f -q -n -s "$SCRIPT" 2>&1 || true)
printf '%s\n' "$LEASE" | sed 's/^/    /'
IP=$(printf '%s\n' "$LEASE" | sed -n 's/.*lease of \([0-9.]*\).*/\1/p' | tail -1)
if [[ -z $IP ]]; then
    fail "Kein Lease erhalten"
    exit 1
fi
if [[ $IP != ${PREFIX}.* ]]; then
    fail "Lease $IP liegt nicht im erwarteten Netz ${PREFIX}.0/24"
    exit 1
fi
pass "Lease erhalten: $IP"

step "Konfiguration im Client pruefen"
CLIENT_ADDR=$(ip netns exec "$NS" ip -4 -o addr show dev "$VETH_CLIENT" | awk '{print $4}')
[[ $CLIENT_ADDR == "$IP/"* ]] && pass "Adresse $CLIENT_ADDR gesetzt" || fail "Adresse nicht gesetzt ($CLIENT_ADDR)"

ROUTE=$(ip netns exec "$NS" ip route show default)
[[ $ROUTE == *"via $GW"* ]] && pass "Default-Route via $GW" || fail "Default-Route fehlt: $ROUTE"

if [[ -f $DNSFILE ]] && grep -q "$GW" "$DNSFILE"; then
    pass "DNS-Server $GW per DHCP erhalten"
else
    fail "DNS-Server nicht erhalten ($(cat "$DNSFILE" 2>/dev/null || echo '-'))"
fi

if ip netns exec "$NS" ping -c1 -W2 "$GW" >/dev/null 2>&1; then
    pass "Gateway $GW pingbar"
else
    fail "Gateway $GW nicht pingbar"
fi

DNS_OK=0
DNS_OUT=$(ip netns exec "$NS" timeout 15 busybox nslookup example.com "$GW" 2>&1 || true)
if grep -qi 'Address' <<<"$DNS_OUT"; then
    DNS_OK=1
    pass "DNS-Aufloesung ueber $GW funktioniert"
else
    fail "DNS-Aufloesung ueber $GW fehlgeschlagen"
    printf '%s\n' "$DNS_OUT" | sed 's/^/    /'
fi

OUT_OK=0
if ip netns exec "$NS" ping -c1 -W3 1.1.1.1 >/dev/null 2>&1; then
    OUT_OK=1
    pass "DMZ-Outbound ins Internet funktioniert (NAT/Forward)"
else
    fail "DMZ-Outbound ins Internet fehlgeschlagen"
fi

V6_OK=0
GW6_CIDR=$(ip -6 -o addr show dev "$BRIDGE" scope global 2>/dev/null | awk '{print $4}' | head -1)
if [[ -n $GW6_CIDR ]]; then
    GW6="${GW6_CIDR%/*}"
    PREFIX6="${GW6_CIDR#*/}"
    TEST6=$(python3 -c "import ipaddress;n=ipaddress.ip_interface('$GW6_CIDR').network;print(n.network_address + 2)")
    ip netns exec "$NS" ip -6 addr add "$TEST6/$PREFIX6" dev "$VETH_CLIENT"
    ip netns exec "$NS" ip -6 route add default via "$GW6" dev "$VETH_CLIENT"
    if ip netns exec "$NS" ping -6 -c1 -W2 "$GW6" >/dev/null 2>&1; then
        V6_OK=1
        pass "IPv6-Gateway $GW6 pingbar"
    else
        fail "IPv6-Gateway $GW6 nicht pingbar"
    fi
else
    pass "kein IPv6 auf $BRIDGE konfiguriert (uebersprungen)"
    V6_OK=1
fi

step "Ergebnis"
if [[ $CLIENT_ADDR == "$IP/"* ]] && [[ $ROUTE == *"via $GW"* ]] && grep -q "$GW" "$DNSFILE" 2>/dev/null && [[ $DNS_OK -eq 1 ]] && [[ $OUT_OK -eq 1 ]] && [[ $V6_OK -eq 1 ]]; then
    printf '  %sDHCP/DNS funktionieren Ende-zu-Ende.%s\n' "$C_OK" "$C_OFF"
    exit 0
fi
printf '  %sDHCP/DNS-Test fehlgeschlagen.%s\n' "$C_BAD" "$C_OFF"
exit 1
