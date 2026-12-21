#!/usr/bin/env bash
# ============================================================================
# Scutarius provisioning - runs as root on Ubuntu 26.04 LTS.
# Installs and configures: nftables, Suricata IPS, WireGuard, strongSwan,
# OpenConnect (ocserv), the Scutarius WebGUI, SSH hardening, fail2ban,
# logging and updates.
#
# There are NO built-in default passwords or default VPN users. ADMIN_PASS may
# be supplied via environment; otherwise a strong random value is generated for
# a first installation and printed once at the end. WireGuard and IPsec are
# disabled by default until configured in the WebGUI (IPSEC_PSK optionally
# supplied via environment for automation).
# ============================================================================
set -Eeuo pipefail

export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a
export LANG=C.UTF-8

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
SRC="${SCUTARIUS_SRC:-$REPO_ROOT}"

LAN_IF="${LAN_IF:-lan0}"
WAN_IF="${WAN_IF:-wan0}"
LAN_IP="${LAN_IP:-192.168.56.10}"
LAN_NET="${LAN_NET:-192.168.56.0/24}"
WG_NET="${WG_NET:-10.10.0.0/24}"
WG_PORT="${WG_PORT:-51820}"
IPSEC_POOL="${IPSEC_POOL:-10.20.0.0/24}"
IPSEC_PSK="${IPSEC_PSK:-}"
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASS="${ADMIN_PASS:-}"
GUI_PORT="${GUI_PORT:-8443}"
SITE_HOSTNAME="${SCUTARIUS_HOSTNAME:-fw01}"
SITE_FQDN="${SCUTARIUS_FQDN:-${SITE_HOSTNAME}.lan}"

C_OK=$'\033[1;32m'; C_WARN=$'\033[1;33m'; C_ERR=$'\033[1;31m'; C_STEP=$'\033[1;36m'; C_OFF=$'\033[0m'
step() { printf '\n%s==> %s%s\n' "$C_STEP" "$*" "$C_OFF"; }
ok()   { printf '    %sOK%s  %s\n' "$C_OK" "$C_OFF" "$*"; }
warn() { printf '    %s!!%s  %s\n' "$C_WARN" "$C_OFF" "$*"; }
die()  { printf '\n%sFEHLER: %s%s\n' "$C_ERR" "$*" "$C_OFF" >&2; exit 1; }
wait_active() {
    local unit="$1" timeout="${2:-40}" i
    for ((i = 0; i < timeout; i += 2)); do
        systemctl is-active --quiet "$unit" && return 0
        sleep 2
    done
    return 1
}
trap 'die "Abbruch in Zeile $LINENO: $BASH_COMMAND"' ERR

apt_lock_busy() {
    local lock
    for lock in /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock; do
        [[ -e "$lock" ]] || continue
        if ! flock -n "$lock" true 2>/dev/null; then
            return 0
        fi
    done
    return 1
}

wait_apt_lock() {
    local limit="${1:-180}" waited=0
    while apt_lock_busy; do
        if (( waited >= limit )); then
            warn "APT-/DPKG-Lock ist seit ${limit}s belegt - bitte laufende Paket-Updates abwarten"
            return 1
        fi
        if (( waited % 15 == 0 )); then
            warn "Warte auf laufende APT-/DPKG-Transaktion (${waited}s)..."
        fi
        sleep 2
        waited=$((waited + 2))
    done
    return 0
}

random_secret() {
    openssl rand -hex 24
}
validate_secret() {
    local label="$1" value="$2"
    (( ${#value} >= 8 )) || die "$label muss mindestens 8 Zeichen lang sein"
    if [[ "$value" == *[[:cntrl:]]* ]]; then
        die "$label darf keine Steuerzeichen enthalten"
    fi
}

usage() {
    cat <<'EOF'
Scutarius Installer (Ubuntu 26.04 LTS, als root/sudo ausfuehren)

Aufruf:
  sudo bash provision/install.sh [Optionen]

Ohne Optionen startet auf einem Terminal (Konsole/SSH -t) automatisch der
interaktive Konsolen-Assistent. Bei nicht-interaktivem Aufruf (Pipe/Cron) werden
die Umgebungsvariablen bzw. Standardwerte verwendet.

Optionen:
  -i, --interactive       Assistent erzwingen (auch bei umgeleitetem stdin)
      --non-interactive   Keine Abfragen; Werte aus Umgebung/Standard verwenden
  -n, --dry-run           Nur Eingaben pruefen und Zusammenfassung anzeigen
      --backup-only       Nur Pre-Installations-Backup der Konfiguration erstellen
      --update            Bestehende Installation aktualisieren (Konfiguration,
                          Benutzer, Zertifikate und States bleiben erhalten;
                          keine interaktiven Abfragen)
  -h, --help              Diese Hilfe anzeigen

Wichtige Umgebungsvariablen:
  WAN_IF LAN_IF LAN_IP LAN_NET GUI_PORT
  SCUTARIUS_HOSTNAME SCUTARIUS_FQDN
  WG_NET WG_PORT ADMIN_USER ADMIN_PASS IPSEC_PSK
  SCUTARIUS_INTERACTIVE=auto|1|0

Vor jeder Installation wird automatisch ein Pre-Installations-Backup unter
/var/backups/scutarius/preinstall-<zeitstempel>.tar.gz (0600 root) erstellt.
EOF
}

INTERACTIVE_MODE="${SCUTARIUS_INTERACTIVE:-auto}"
DRY_RUN=0
BACKUP_ONLY=0
UPDATE_MODE=0
MGMT_IP=""
for arg in "$@"; do
    case "$arg" in
        -i|--interactive) INTERACTIVE_MODE=1 ;;
        --non-interactive|--auto|-y) INTERACTIVE_MODE=0 ;;
        -n|--dry-run) DRY_RUN=1 ;;
        --backup-only) BACKUP_ONLY=1 ;;
        --update) UPDATE_MODE=1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unbekannte Option: $arg (siehe --help)" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "install.sh muss als root laufen"
[[ -d "$SRC/provision" ]] || die "Provisioning-Bundle fehlt unter $SRC"
[[ -f "$SCRIPT_DIR/console_wizard.sh" ]] || die "provision/console_wizard.sh fehlt neben install.sh"
# shellcheck source=provision/console_wizard.sh
source "$SCRIPT_DIR/console_wizard.sh"

if [[ $UPDATE_MODE -eq 1 ]]; then
    if [[ ! -s /etc/scutarius/config.json || ! -s /etc/scutarius/users.json ]]; then
        die "Keine bestehende Scutarius-Installation gefunden (/etc/scutarius/config.json und users.json erforderlich) - ohne --update installieren."
    fi
    load_existing_config
    INTERACTIVE_MODE=0
    printf '\n%sUpdate-Modus: bestehende Scutarius-Installation erkannt.%s\n' "$C_STEP" "$C_OFF"
fi

case "${INTERACTIVE_MODE,,}" in
    1|yes|true|on) WIZARD=1 ;;
    0|no|false|off) WIZARD=0 ;;
    auto)
        if [[ -t 0 && -t 1 ]]; then WIZARD=1; else WIZARD=0; fi
        ;;
    *) die "SCUTARIUS_INTERACTIVE muss auto, 1 oder 0 sein" ;;
esac

if [[ $BACKUP_ONLY -eq 1 ]]; then
    create_preinstall_backup
    printf 'Pre-Installations-Backup: %s\n' "$PREINSTALL_BACKUP"
    exit 0
fi

if [[ $WIZARD -eq 1 ]]; then
    wizard_run
else
    if ! wiz_validate_all; then
        die "Konfiguration ungueltig (Details oben)."
    fi
    if [[ $UPDATE_MODE -eq 1 ]]; then
        wiz_print_update_summary
    else
        wiz_print_summary
    fi
fi
GUI_IP="${MGMT_IP:-$LAN_IP}"

if [[ $DRY_RUN -eq 1 ]]; then
    if [[ $UPDATE_MODE -eq 1 ]]; then
        printf 'Dry-Run (Update): keine Pakete installiert und keine Dateien geaendert.\n'
    else
        printf 'Dry-Run: keine Pakete installiert und keine Dateien geaendert.\n'
    fi
    exit 0
fi

create_preinstall_backup
if [[ $UPDATE_MODE -eq 0 && "$BOOTSTRAP_NETPLAN" -eq 1 ]]; then
    wizard_apply_bootstrap_netplan
fi
if [[ $UPDATE_MODE -eq 0 ]]; then
    if ! wiz_iface_has_ip "$LAN_IF" "$LAN_IP"; then
        if [[ "$BOOTSTRAP_NETPLAN" -eq 1 ]]; then
            sleep 2
        fi
    fi
    if ! wiz_iface_has_ip "$LAN_IF" "$LAN_IP"; then
        die "LAN-IP $LAN_IP ist auf $LAN_IF nicht aktiv - bitte Netzwerk konfigurieren (z. B. Bootstrap-Netzplan) und Installer erneut starten."
    fi
else
    if ! wiz_iface_has_ip "$LAN_IF" "$LAN_IP"; then
        warn "LAN-IP $LAN_IP ist auf $LAN_IF derzeit nicht aktiv - Update wird fortgesetzt"
    fi
fi

USERS_EXISTED=0
if [[ -s /etc/scutarius/users.json ]]; then USERS_EXISTED=1; fi

# After a host suspend the VM clock may lag behind and chrony only slews by
# default. Step it once before apt-get update so repository dates validate.
if command -v chronyc >/dev/null 2>&1 && systemctl is-active --quiet chrony; then
    chronyc makestep >/dev/null 2>&1 || true
fi

# ---------------------------------------------------------------------------
step "Pakete installieren (nftables, Suricata, strongSwan, WireGuard, OpenConnect, Python)"
wait_apt_lock 180 || die "APT-/DPKG-Lock belegt - bitte unattended-upgrades/apt abwarten und Installer erneut starten"
apt-get update -qq
# Suricata/fail2ban live in "universe". Make sure it is enabled (deb822).
if ! apt-cache show suricata >/dev/null 2>&1; then
    warn "suricata nicht gefunden - aktiviere universe"
    if [[ -f /etc/apt/sources.list.d/ubuntu.sources ]]; then
        sed -i -E 's/^Components:.*/Components: main restricted universe multiverse/' \
            /etc/apt/sources.list.d/ubuntu.sources
    fi
    apt-get update -qq
fi
apt-get install -y -qq --no-install-recommends \
    nftables suricata suricata-update strongswan \
    libcharon-extra-plugins python3-systemd \
    wireguard-tools python3-venv python3-pip python3-dev build-essential \
    ocserv dnsmasq busybox libnss-extrausers libpam-modules python3-ldap3 \
    jq curl rsync fail2ban iptables unattended-upgrades chrony openssl \
    ca-certificates logrotate keepalived ethtool frr \
    bind9-dnsutils nmap conntrack tcpdump mtr-tiny iputils-ping \
    snmpd snmp radvd kea-dhcp6-server isc-dhcp-client certbot >/dev/null
ok "Pakete installiert"
# mstpd provides RSTP (mstpd/mstpctl/bridge-stp) for Linux bridges. The small
# pinned Ubuntu package is bundled because it is not in the resolute index.
if ! command -v mstpd >/dev/null 2>&1 || ! command -v mstpctl >/dev/null 2>&1; then
    MSTPD_DEB="$SRC/provision/vendor/mstpd_0.2.0-2_amd64.deb"
    [[ -f "$MSTPD_DEB" ]] || die "mstpd-Paket fehlt: $MSTPD_DEB"
    apt-get install -y -qq "$MSTPD_DEB" >/dev/null || die "mstpd konnte nicht installiert werden"
fi
if [[ -x /usr/sbin/mstpd && -x /usr/sbin/mstpctl && -x /usr/sbin/bridge-stp ]]; then
    ok "mstpd/mstpctl installiert (RSTP verfuegbar)"
else
    warn "mstpd/bridge-stp Helfer unvollstaendig - RSTP nicht verfuegbar"
fi
systemctl disable --now ufw 2>/dev/null || true

# Secrets are never hardcoded. Generate a strong admin password when not
# provided; IPsec PSK is optional and IPsec stays disabled without config.
if [[ -z "$ADMIN_PASS" ]]; then
    ADMIN_PASS="$(random_secret)"
    ADMIN_PASS_GENERATED=1
else
    ADMIN_PASS_GENERATED=0
fi
if [[ -n "$IPSEC_PSK" ]]; then
    validate_secret IPSEC_PSK "$IPSEC_PSK"
fi
validate_secret ADMIN_PASS "$ADMIN_PASS"
SHOW_ADMIN_PASS=0
if [[ $ADMIN_PASS_GENERATED -eq 1 && $USERS_EXISTED -eq 0 ]]; then SHOW_ADMIN_PASS=1; fi

# ---------------------------------------------------------------------------
# One-time migration from the former internal product name. The legacy name
# is assembled at runtime so the new tree contains no old brand identifiers.
LEGACY="$(printf 'fw%s' dash)"
LEGACY_STATE="/etc/$LEGACY"
LEGACY_OPT="/opt/$LEGACY"
LEGACY_LOG="/var/log/$LEGACY"
if [[ -d "$LEGACY_STATE" || -d "$LEGACY_OPT" || -d "$LEGACY_LOG" || -x "/usr/local/sbin/$LEGACY-root" ]]; then
    step "Bestand vom frueheren Branding uebernehmen"
    shopt -s nullglob
    for unit_file in /etc/systemd/system/${LEGACY}*.service /etc/systemd/system/${LEGACY}*.timer; do
        unit=$(basename "$unit_file")
        systemctl disable --now "$unit" >/dev/null 2>&1 || true
    done
    shopt -u nullglob

    # Rename account/group without changing UID/GID; stop old services first.
    if getent group "$LEGACY" >/dev/null 2>&1 && ! getent group scutarius >/dev/null 2>&1; then
        groupmod -n scutarius "$LEGACY"
    fi
    if id -u "$LEGACY" >/dev/null 2>&1 && ! id -u scutarius >/dev/null 2>&1; then
        usermod -l scutarius -d /opt/scutarius "$LEGACY"
    fi

    if [[ -d "$LEGACY_OPT" ]]; then
        if [[ ! -e /opt/scutarius ]]; then
            mv "$LEGACY_OPT" /opt/scutarius
        else
            rsync -a "$LEGACY_OPT/" /opt/scutarius/
            rm -rf "$LEGACY_OPT"
        fi
    fi
    if [[ -d "$LEGACY_LOG" ]]; then
        if [[ ! -e /var/log/scutarius ]]; then
            mv "$LEGACY_LOG" /var/log/scutarius
        else
            rsync -a "$LEGACY_LOG/" /var/log/scutarius/
            rm -rf "$LEGACY_LOG"
        fi
    fi
    if [[ -d "$LEGACY_STATE" ]]; then
        if [[ ! -e /etc/scutarius ]]; then
            mv "$LEGACY_STATE" /etc/scutarius
        else
            rsync -a "$LEGACY_STATE/" /etc/scutarius/
            rm -rf "$LEGACY_STATE"
        fi
    fi

    # Move generated configuration that must remain active until re-applied.
    rename_if_old() {
        local old="$1" new="$2"
        [[ -e "$old" ]] || return 0
        if [[ ! -e "$new" ]]; then
            mv "$old" "$new"
        else
            rm -f "$old"
        fi
    }
    rename_if_old "/etc/netplan/60-${LEGACY}.yaml" "/etc/netplan/60-scutarius.yaml"
    rename_if_old "/etc/dnsmasq.d/${LEGACY}.conf" "/etc/dnsmasq.d/scutarius.conf"
    rename_if_old "/etc/dnsmasq.d/${LEGACY}-filter.conf" "/etc/dnsmasq.d/scutarius-filter.conf"
    rename_if_old "/etc/chrony/conf.d/${LEGACY}.conf" "/etc/chrony/conf.d/scutarius.conf"
    rename_if_old "/etc/chrony/sources.d/${LEGACY}.sources" "/etc/chrony/sources.d/scutarius.sources"
    rename_if_old "/etc/chrony/${LEGACY}-disabled" "/etc/chrony/scutarius-disabled"
    rename_if_old "/etc/rsyslog.d/60-${LEGACY}-remote.conf" "/etc/rsyslog.d/60-scutarius-remote.conf"
    rename_if_old "/etc/swanctl/conf.d/30-${LEGACY}-s2s.conf" "/etc/swanctl/conf.d/30-scutarius-s2s.conf"
    rename_if_old "/etc/swanctl/conf.d/50-${LEGACY}-s2s-secrets.conf" "/etc/swanctl/conf.d/50-scutarius-s2s-secrets.conf"
    rename_if_old "/etc/suricata/rules/${LEGACY}-custom.rules" "/etc/suricata/rules/scutarius-custom.rules"
    rename_if_old "/etc/fail2ban/filter.d/${LEGACY}.conf" "/etc/fail2ban/filter.d/scutarius.conf"
    rename_if_old "/etc/logrotate.d/${LEGACY}" "/etc/logrotate.d/scutarius"

    # Remove stale units, helpers, timers, drop-ins, cron and sudoers entries.
    rm -rf /etc/systemd/system/${LEGACY}*
    rm -f /etc/swanctl/conf.d/20-connections.conf \
          /etc/systemd/system/timers.target.wants/${LEGACY}-*.timer \
          /etc/systemd/system/multi-user.target.wants/${LEGACY}.service \
          /etc/systemd/system/dnsmasq.service.d/10-${LEGACY}-startlimit.conf \
          /etc/systemd/system/ocserv.service.d/10-${LEGACY}-startlimit.conf \
          /etc/systemd/system/frr.service.d/10-${LEGACY}-startlimit.conf \
          /etc/sudoers.d/80-${LEGACY} \
          /etc/cron.d/${LEGACY}-scripts \
          /usr/local/sbin/${LEGACY} /usr/local/sbin/${LEGACY}-* \
          /etc/wireguard/.${LEGACY}-*.conf \
          /etc/suricata/rules/${LEGACY}-*.rules \
          /run/${LEGACY}-* /run/.${LEGACY}-*

    # Refresh embedded legacy paths in generated configs/state (CA config, PAM,
    # Suricata); these are regenerated again below where applicable.
    for cfgfile in /etc/scutarius/pki/ca/ca.cnf /etc/pam.d/ocserv /etc/suricata/suricata.yaml /etc/fail2ban/jail.local; do
        if [[ -f "$cfgfile" ]]; then
            sed -i "s/${LEGACY}/scutarius/g" "$cfgfile"
        fi
    done

    # Rename configuration backup archives to the new prefix.
    shopt -s nullglob
    for old in /etc/scutarius/backups/${LEGACY}-config-*.tar.gz; do
        base=$(basename "$old")
        mv "$old" "/etc/scutarius/backups/scutarius-config-${base#${LEGACY}-config-}"
    done
    shopt -u nullglob
    for dir in /etc/swanctl/x509 /etc/swanctl/private; do
        shopt -s nullglob
        for old in "$dir"/${LEGACY}-*; do
            base=$(basename "$old")
            mv "$old" "$dir/scutarius-${base#${LEGACY}-}"
        done
        shopt -u nullglob
    done
    chown -R scutarius:scutarius /etc/scutarius /var/log/scutarius 2>/dev/null || true
    systemctl daemon-reload
    ok "Daten, Dienste und Konfiguration auf Scutarius umgestellt"
fi

# ---------------------------------------------------------------------------
step "IP-Forwarding und Kernel-Haertung"
cat >/etc/sysctl.d/99-fw01.conf <<EOF
# fw01 gateway
net.ipv4.ip_forward = 1
net.ipv4.conf.all.src_valid_mark = 1
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv6.conf.all.forwarding = 1
EOF
sysctl --system >/dev/null
ok "ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)"

# ---------------------------------------------------------------------------
step "Benutzer und Verzeichnisse"
if ! id -u scutarius >/dev/null 2>&1; then
    useradd --system --home /opt/scutarius --shell /usr/sbin/nologin scutarius
fi
usermod -aG adm scutarius
install -d -o scutarius -g scutarius -m 0750 /etc/scutarius /var/log/scutarius
install -d -m 0755 /opt/scutarius
install -d -m 0755 /etc/swanctl/conf.d
install -d -m 0700 /etc/wireguard
install -d -o root -g root -m 0755 /var/lib/extrausers
# NSS extrausers provides group bindings for OpenConnect users without
# touching /etc/passwd or /etc/group.
python3 - <<'PY'
from pathlib import Path
path = Path("/etc/nsswitch.conf")
lines = path.read_text().splitlines()
out = []
for line in lines:
    key = line.split(":", 1)[0]
    if key in ("passwd", "group"):
        rest = line.split(":", 1)[1].split()
        if "extrausers" not in rest:
            idx = rest.index("files") + 1 if "files" in rest else len(rest)
            rest.insert(idx, "extrausers")
        line = f"{key}: " + " ".join(rest)
    out.append(line)
path.write_text("\n".join(out) + "\n")
PY
ok "Benutzer scutarius angelegt (NSS extrausers fuer VPN-Gruppen aktiv)"

# ---------------------------------------------------------------------------
step "WebGUI installieren"
if [[ $UPDATE_MODE -eq 1 && -x /opt/scutarius/venv/bin/pip ]]; then
    rm -rf /opt/scutarius/app
    cp -a "$SRC/webgui/app" /opt/scutarius/app
    cp -a "$SRC/webgui/requirements.txt" /opt/scutarius/requirements.txt
    if ! /opt/scutarius/venv/bin/pip install --quiet --disable-pip-version-check --no-cache-dir \
            -r /opt/scutarius/requirements.txt; then
        warn "Abhaengigkeits-Update fehlgeschlagen - pruefe Kernpakete ohne QR-Support"
        /opt/scutarius/venv/bin/pip install --quiet --disable-pip-version-check --no-cache-dir \
            "fastapi>=0.115,<1.0" "uvicorn>=0.30,<1.0" "jinja2>=3.1,<4.0" "python-multipart>=0.0.9,<1.0" \
            || die "WebGUI-Abhaengigkeiten konnten nicht installiert werden"
    fi
    ok "WebGUI-Code aktualisiert und Python-Abhaengigkeiten geprueft (bestehende venv beibehalten)"
else
    rm -rf /opt/scutarius/app /opt/scutarius/venv
    cp -a "$SRC/webgui/app" /opt/scutarius/app
    cp -a "$SRC/webgui/requirements.txt" /opt/scutarius/requirements.txt
    python3 -m venv /opt/scutarius/venv
    if ! /opt/scutarius/venv/bin/pip install --quiet --disable-pip-version-check --no-cache-dir \
            -r /opt/scutarius/requirements.txt; then
        warn "Vollinstallation fehlgeschlagen - installiere Kernpakete ohne QR-Support"
        /opt/scutarius/venv/bin/pip install --quiet --disable-pip-version-check --no-cache-dir \
            "fastapi>=0.115,<1.0" "uvicorn>=0.30,<1.0" "jinja2>=3.1,<4.0" "python-multipart>=0.0.9,<1.0" \
            || die "WebGUI-Abhaengigkeiten konnten nicht installiert werden"
    fi
    ok "Python-Abhaengigkeiten installiert"
fi

# --- initial state (root, then chown) --------------------------------------
LAN_IF="$LAN_IF" WAN_IF="$WAN_IF" LAN_IP="$LAN_IP" LAN_NET="$LAN_NET" \
WG_NET="$WG_NET" WG_PORT="$WG_PORT" IPSEC_POOL="$IPSEC_POOL" IPSEC_PSK="$IPSEC_PSK" \
SITE_HOSTNAME="$SITE_HOSTNAME" SITE_FQDN="$SITE_FQDN" GUI_PORT="$GUI_PORT" \
/opt/scutarius/venv/bin/python - <<'PY'
import ipaddress, json, os, secrets
from pathlib import Path

state = Path("/etc/scutarius")
state.mkdir(parents=True, exist_ok=True)

cfg = {
    "site_name": os.environ.get("SITE_HOSTNAME") or "fw01",
    "hostname": os.environ.get("SITE_HOSTNAME") or "fw01",
    "fqdn": os.environ.get("SITE_FQDN") or "fw01.lan",
    "wan_if": os.environ["WAN_IF"],
    "lan_if": os.environ["LAN_IF"],
    "lan_ip": os.environ["LAN_IP"],
    "lan_net": os.environ["LAN_NET"],
    "management_interface": os.environ["LAN_IF"],
    "management_ip": os.environ["LAN_IP"],
    "gui_port": int(os.environ.get("GUI_PORT") or 8443),
    "wg_endpoint": os.environ["LAN_IP"],
    "wg_net": os.environ["WG_NET"],
    "wg_port": int(os.environ["WG_PORT"]),
    "ipsec_pool": os.environ["IPSEC_POOL"],
}

def write_if_missing(name, text):
    path = state / name
    if not path.exists():
        path.write_text(text)

# Never overwrite existing rules/peers/keys when re-provisioning.
write_if_missing("config.json", json.dumps(cfg, indent=2) + "\n")
# Fill management keys introduced with the Interfaces feature.
existing = {}
try:
    existing = json.loads((state / "config.json").read_text())
    if not isinstance(existing, dict):
        existing = {}
    existing.setdefault("management_ip", os.environ["LAN_IP"])
    existing.setdefault("management_interface", os.environ["LAN_IF"])
    existing.setdefault("gui_port", int(os.environ.get("GUI_PORT") or 8443))
    existing.setdefault("lan_ip", os.environ["LAN_IP"])
    (state / "config.json").write_text(json.dumps(existing, indent=2) + "\n")
except (OSError, ValueError):
    pass
write_if_missing("input-rules.json", "[]\n")
write_if_missing("port-forwards.json", "[]\n")
write_if_missing("address-lists.json", '{"lists": []}\n')
import sys as _sys
_sys.path.insert(0, "/opt/scutarius/app")
import routing as _routing
import qos as _qos
import openconnect as _openconnect
import interfaces as _interfaces
import suricata as _suricata
import automation as _automation
import dnsfilter as _dnsfilter
import monitoring as _monitoring
import multiwan as _multiwan
import acme as _acme
import pbr as _pbr
import ipsecprofiles as _ipsecprofiles
import ddns as _ddns
import kernelroutes as _kernelroutes
import wireguard as _wireguard
import configbackup as _configbackup
import blocklists as _blocklists
_wg_default = _wireguard.default_state(cfg)
for _iface in _wg_default.get("interfaces", []):
    _iface["enabled"] = False
write_if_missing("wireguard.json", json.dumps(_wg_default, indent=2) + "\n")
write_if_missing("backup-schedule.json", json.dumps(_configbackup.default_schedule(), indent=2) + "\n")
write_if_missing("routing.json", json.dumps(_routing.default_routing(), indent=2) + "\n")
write_if_missing("qos.json", json.dumps(_qos.default_qos(), indent=2) + "\n")
write_if_missing("openconnect-radius.json", json.dumps(_openconnect.default_radius_settings(), indent=2) + "\n")
write_if_missing("openconnect-totp.json", json.dumps(_openconnect.default_totp_state(), indent=2) + "\n")
# Seed Suricata with the actually configured WAN interface (real NIC names
# like enp1s0 differ from the legacy "wan0" default on fresh installs), then
# repair an existing IPS state that still carries a non-configured/default IDS
# interface so firewall-apply cannot fail during provisioning.
_wan_if_sur = str(existing.get("wan_if") or cfg.get("wan_if") or "wan0").strip().lower()
write_if_missing(
    "suricata.json",
    json.dumps(_suricata.default_state(_wan_if_sur), indent=2) + "\n",
)
_known_sur_ifaces = []
for _name in (
    existing.get("wan_if"),
    existing.get("lan_if"),
    cfg.get("wan_if"),
    cfg.get("lan_if"),
):
    _n = str(_name or "").strip().lower()
    if _n and _n != "lo" and _n not in _known_sur_ifaces:
        _known_sur_ifaces.append(_n)
try:
    for _item in _interfaces.inventory():
        if _item.get("kind") == "loopback":
            continue
        _n = str(_item.get("name") or "").strip().lower()
        if _n and _n not in _known_sur_ifaces:
            _known_sur_ifaces.append(_n)
except Exception:
    pass
_sur_state_path = state / "suricata.json"
if _sur_state_path.exists():
    try:
        _sur_raw = json.loads(_sur_state_path.read_text())
        _sur_norm = _suricata.normalize_state(_sur_raw, _known_sur_ifaces)
    except Exception:
        pass
    else:
        if _sur_norm != _sur_raw:
            _sur_state_path.write_text(json.dumps(_sur_norm, indent=2) + "\n")
write_if_missing("scripts.json", json.dumps(_automation.default_scripts_state(), indent=2) + "\n")
write_if_missing("netwatch.json", json.dumps(_automation.default_netwatch_state(), indent=2) + "\n")
write_if_missing("dns-filter.json", json.dumps(_dnsfilter.default_state(), indent=2) + "\n")
write_if_missing("blocklists.json", json.dumps(_blocklists.default_state(), indent=2) + "\n")
write_if_missing("monitoring.json", json.dumps(_monitoring.default_state(), indent=2) + "\n")
write_if_missing("multiwan.json", json.dumps(_multiwan.default_state(), indent=2) + "\n")
write_if_missing("acme.json", json.dumps(_acme.default_state(), indent=2) + "\n")
write_if_missing("pbr.json", json.dumps(_pbr.default_state(), indent=2) + "\n")
write_if_missing("ipsec-profiles.json", json.dumps(_ipsecprofiles.default_state(), indent=2) + "\n")
write_if_missing("ddns.json", json.dumps(_ddns.default_state(), indent=2) + "\n")
write_if_missing("kernel-routes.json", json.dumps(_kernelroutes.default_state(), indent=2) + "\n")
write_if_missing("ipsec.json", json.dumps({"psk": os.environ["IPSEC_PSK"]}) + "\n")
write_if_missing(
    "openconnect.json",
    json.dumps(
        {
            "enabled": True,
            "port": 443,
            "network": "10.30.0.0/24",
            "ipv6_network": "",
            "dns": ["1.1.1.1", "9.9.9.9"],
            "full_tunnel": True,
            "max_clients": 16,
            "max_same_clients": 2,
        },
        indent=2,
    )
    + "\n",
)
# Default VPN group + LDAP/AD defaults (never overwrite existing state).
try:
    oc_cfg = json.loads((state / "openconnect.json").read_text())
except (OSError, ValueError):
    oc_cfg = {}
try:
    base_net = ipaddress.ip_network(str(oc_cfg.get("network") or "10.30.0.0/24"), strict=False)
    if base_net.version == 4 and base_net.prefixlen <= 28:
        default_pool = str(next(base_net.subnets(new_prefix=28)))
    else:
        default_pool = str(base_net)
except (ValueError, StopIteration):
    default_pool = "10.30.0.0/28"
write_if_missing(
    "openconnect-groups.json",
    json.dumps(
        {
            "groups": [
                {
                    "id": "default",
                    "label": "Standard",
                    "description": "Standard-VPN-Gruppe",
                    "network": default_pool,
                    "ipv6_network": "",
                    "full_tunnel": bool(oc_cfg.get("full_tunnel", True)),
                    "routes": [],
                    "no_routes": [],
                    "dns": [],
                    "filter_default": "allow",
                    "filter_rules": [],
                    "ldap_groups": [],
                    "radius_groups": [],
                    "totp_required": False,
                    "fixed": True,
                }
            ]
        },
        indent=2,
    )
    + "\n",
)
write_if_missing(
    "openconnect-ldap.json",
    json.dumps(
        {
            "enabled": False,
            "server": "",
            "port": 389,
            "encryption": "starttls",
            "verify_tls": True,
            "ca_cert": "",
            "bind_dn": "",
            "bind_password": "",
            "base_dn": "",
            "user_filter": "(&(objectClass=inetOrgPerson)(uid={username}))",
            "group_filter": "(|(member={dn})(uniqueMember={dn})(memberUid={username}))",
            "group_base_dn": "",
            "default_group": "",
            "user_groups": {},
        },
        indent=2,
    )
    + "\n",
)
write_if_missing(
    "ntp.json",
    json.dumps(
        {
            "client_enabled": True,
            "servers": ["ntp.ubuntu.com"],
            "pool_mode": True,
            "nts": False,
            "server_enabled": False,
            "allow": [],
            "local_stratum": 0,
        },
        indent=2,
    )
    + "\n",
)
write_if_missing("secret.key", secrets.token_hex(32) + "\n")

# Migrate the old input/port-forward state to the new filter/NAT model once.
def read_list(name):
    try:
        value = json.loads((state / name).read_text())
        return value if isinstance(value, list) else []
    except (OSError, ValueError):
        return []

if not (state / "filter-chains.json").exists():
    (state / "filter-chains.json").write_text("[]\n")
if not (state / "filter-rules.json").exists():
    converted = []
    for old in read_list("input-rules.json"):
        converted.append(
            {
                "id": str(old.get("id") or ""),
                "chain": "input",
                "action": "accept",
                "target": "",
                "proto": old.get("proto", "tcp"),
                "source": old.get("source", ""),
                "dest": "",
                "dport": old.get("port", ""),
                "desc": old.get("desc", ""),
                "enabled": True,
            }
        )
    (state / "filter-rules.json").write_text(json.dumps(converted, indent=2) + "\n")
if not (state / "nat-rules.json").exists():
    dstnat = []
    for old in read_list("port-forwards.json"):
        dstnat.append(
            {
                "id": str(old.get("id") or ""),
                "proto": old.get("proto", "tcp"),
                "iif": os.environ["WAN_IF"],
                "ext_port": old.get("ext_port", ""),
                "int_ip": old.get("int_ip", ""),
                "int_port": old.get("int_port", ""),
                "desc": old.get("desc", ""),
                "enabled": True,
            }
        )
    (state / "nat-rules.json").write_text(
        json.dumps({"srcnat": [], "dstnat": dstnat}, indent=2) + "\n"
    )
PY

ADMIN_USER="$ADMIN_USER" ADMIN_PASS="$ADMIN_PASS" /opt/scutarius/venv/bin/python - <<'PY'
import json, os, sys
from pathlib import Path
sys.path.insert(0, "/opt/scutarius/app")
import security
path = Path("/etc/scutarius/users.json")
if not path.exists():
    import time
    users = {
        os.environ["ADMIN_USER"]: {
            "hash": security.hash_password(os.environ["ADMIN_PASS"]),
            "role": "admin",
            "created": int(time.time()),
        }
    }
    path.write_text(json.dumps(users, indent=2) + "\n")
PY

chown -R scutarius:scutarius /etc/scutarius
if [[ -d /etc/scutarius/pki ]]; then
    # CA/issued keys are root-only and must survive re-provisioning.
    chown -R root:root /etc/scutarius/pki
    find /etc/scutarius/pki -type d -exec chmod 0700 {} +
    find /etc/scutarius/pki -type f -exec chmod 0600 {} +
    [[ -f /etc/scutarius/pki/ca/ca.crt ]] && chmod 0644 /etc/scutarius/pki/ca/ca.crt
    [[ -f /etc/scutarius/pki/ca/ca.cnf ]] && chmod 0644 /etc/scutarius/pki/ca/ca.cnf
    [[ -f /etc/scutarius/pki/ca/ca.crl ]] && chmod 0644 /etc/scutarius/pki/ca/ca.crl
fi
chmod 0750 /etc/scutarius
chmod 0600 /etc/scutarius/*.json /etc/scutarius/secret.key
install -d -o root -g root -m 0700 /etc/scutarius/backups
install -d -o root -g root -m 0700 /etc/scutarius/certificates
if ! runuser -u scutarius -- /opt/scutarius/venv/bin/python /opt/scutarius/app/migrations.py >/tmp/scutarius-migrate.log 2>&1; then
    cat /tmp/scutarius-migrate.log
    die "State-Migration fehlgeschlagen"
fi
ok "Zustand, Admin-Benutzer und Schema-Migration abgeschlossen"

# --- TLS -------------------------------------------------------------------
install -d -o scutarius -g scutarius -m 0750 /etc/scutarius/tls
if [[ ! -s /etc/scutarius/tls/cert.pem || ! -s /etc/scutarius/tls/key.pem ]]; then
    openssl req -x509 -newkey rsa:3072 -sha256 -days 825 -nodes \
        -keyout /etc/scutarius/tls/key.pem -out /etc/scutarius/tls/cert.pem \
        -subj "/CN=${SITE_HOSTNAME}" -addext "subjectAltName=IP:${LAN_IP},DNS:${SITE_HOSTNAME},DNS:${SITE_FQDN}" >/dev/null 2>&1
fi
chown scutarius:scutarius /etc/scutarius/tls/*.pem
chmod 0600 /etc/scutarius/tls/key.pem
ok "Self-signed TLS-Zertifikat vorhanden"

# --- root helper + sudoers --------------------------------------------------
for script in scutarius-root scutarius-serve scutarius-netrollback scutarius-ctl scutarius-vpn-auth; do
    install -m 0755 -o root -g root "$SRC/provision/helper/$script" "/usr/local/sbin/$script"
done
cat >/etc/sudoers.d/80-scutarius <<'EOF'
# scutarius web GUI: only the fixed, root-owned helper script may run as root
scutarius ALL=(root) NOPASSWD: /usr/local/sbin/scutarius-root
EOF
chmod 0440 /etc/sudoers.d/80-scutarius
visudo -cf /etc/sudoers.d/80-scutarius >/dev/null
ok "Root-Helper installiert"

if ! /usr/local/sbin/scutarius-root config-backup-apply < /etc/scutarius/backup-schedule.json > /tmp/backup-schedule-apply.json 2>/tmp/backup-schedule-apply.err; then
    cat /tmp/backup-schedule-apply.json /tmp/backup-schedule-apply.err 2>/dev/null || true
    die "Backup-Zeitplan konnte nicht angewendet werden"
fi
if ! jq -e '.ok == true' /tmp/backup-schedule-apply.json >/dev/null; then
    cat /tmp/backup-schedule-apply.json
    die "Backup-Zeitplan ungueltig"
fi
ok "Backup-Zeitplan bereit (Aktiviert=$(jq -r '.schedule.enabled' /tmp/backup-schedule-apply.json), Timer=$(jq -r '.timer' /tmp/backup-schedule-apply.json))"

if [[ -f /etc/scutarius/interfaces.json ]] && jq -e '.adopted == true' /etc/scutarius/interfaces.json >/dev/null 2>&1; then
    if ! /usr/local/sbin/scutarius-root interfaces-l2-regenerate | tee /tmp/scutarius-l2-regenerate.json | jq -e '.ok == true' >/dev/null; then
        cat /tmp/scutarius-l2-regenerate.json
        die "L2-Helfer/Service konnte nicht regeneriert werden"
    fi
    ok "L2-Helfer regeneriert (scutarius-l2.service aktiv)"
else
    ok "L2-Helfer wartet auf die erste Uebernahme der Netzwerkkonfiguration in der WebGUI"
fi

# ---------------------------------------------------------------------------
step "FRR (BGP/OSPF/OSPFv3/staticd) und QoS (tc) initialisieren"
if [[ -f /etc/frr/daemons ]]; then
    tmp=$(mktemp)
    grep -vE '^(bgpd|ospfd|ospf6d|staticd)=' /etc/frr/daemons >"$tmp" || true
    for daemon in bgpd ospfd ospf6d staticd; do
        printf '%s=yes\n' "$daemon" >>"$tmp"
    done
    cat "$tmp" >/etc/frr/daemons
    rm -f "$tmp"
fi
systemctl enable frr >/dev/null 2>&1
systemctl reset-failed frr >/dev/null 2>&1 || true
systemctl restart frr
wait_active frr 30 || die "FRR startet nicht"
if ! /usr/local/sbin/scutarius-root routing-apply | tee /tmp/routing-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/routing-apply.json
    die "FRR-Konfiguration konnte nicht angewendet werden"
fi
if ! /usr/local/sbin/scutarius-root qos-apply | tee /tmp/qos-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/qos-apply.json
    die "QoS-Konfiguration konnte nicht angewendet werden"
fi
ok "FRR aktiv (bgpd, ospfd, ospf6d, staticd) und QoS-Dienst eingerichtet"

# ---------------------------------------------------------------------------
step "nftables-Regelsatz anwenden"
if ! /usr/local/sbin/scutarius-root firewall-apply | tee /tmp/fw-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/fw-apply.json
    die "nftables-Regeln konnten nicht angewendet werden"
fi
systemctl enable nftables >/dev/null 2>&1
systemctl restart nftables
wait_active nftables 20 || die "nftables.service startet nicht"
ok "Regelsatz aktiv (Policy: INPUT/FORWARD DROP, NAT fuer LAN/WG/IPsec)"

# --- dnsmasq is installed but disabled until DHCP/DNS is enabled in the GUI --
install -d -m 0755 /etc/dnsmasq.d
if [[ ! -f /etc/dnsmasq.d/scutarius.conf ]]; then
    printf '# fw01 dnsmasq - managed by scutarius (DHCP menu / DNS)\n' \
        >/etc/dnsmasq.d/scutarius.conf
fi
DNS_ACTIVE=0
if [[ -f /etc/scutarius/interfaces.json ]]; then
    DNS_ACTIVE=$(jq -r '[.interfaces[]? | select((.dhcp_server.enabled == true) or (.dns.enabled == true))] | length' \
        /etc/scutarius/interfaces.json 2>/dev/null || echo 0)
fi
if [[ ${DNS_ACTIVE:-0} -gt 0 ]]; then
    systemctl enable dnsmasq >/dev/null 2>&1 || true
    systemctl restart dnsmasq || warn "dnsmasq startet nicht - DHCP/DNS in der GUI pruefen"
    ok "dnsmasq aktiv (DHCP/DNS im Zustand konfiguriert)"
else
    systemctl disable --now dnsmasq >/dev/null 2>&1 || true
    ok "dnsmasq installiert (deaktiviert, bis DHCP/DNS in der GUI aktiviert wird)"
fi

# ---------------------------------------------------------------------------
step "Suricata als Inline-IPS konfigurieren"
SURI_YAML=/etc/suricata/suricata.yaml
[[ -f $SURI_YAML ]] || die "suricata.yaml fehlt"
sed -i -E 's|^([[:space:]]*)HOME_NET:.*|\1HOME_NET: "[192.168.56.0/24,10.10.0.0/24,10.20.0.0/24,10.30.0.0/24]"|' "$SURI_YAML"
grep -qE '^[[:space:]]*HOME_NET:' "$SURI_YAML" || die "HOME_NET konnte nicht gesetzt werden"
if ! grep -qE '^nfq:' "$SURI_YAML"; then
    printf '\nnfq:\n  - fail-open: yes\n' >>"$SURI_YAML"
fi
sed -i -E 's|^([[:space:]]*)default-log-dir:.*|\1default-log-dir: /var/log/suricata/|' "$SURI_YAML" || true
sed -i -E 's|^([[:space:]]*)default-rule-path:.*|\1default-rule-path: /var/lib/suricata/rules|' "$SURI_YAML" || true
grep -qE '^[[:space:]]*default-rule-path:' "$SURI_YAML" \
    || printf '\ndefault-rule-path: /var/lib/suricata/rules\n' >>"$SURI_YAML"

# Phase 6: include the scutarius custom rule file in suricata.yaml (idempotent)
# and render disable.conf from the persisted SID-disable state.
/opt/scutarius/venv/bin/python - <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, "/opt/scutarius/app")
import suricata
yaml_path = Path(suricata.SURICATA_YAML)
text = yaml_path.read_text(encoding="utf-8")
new = suricata.ensure_custom_rule_file(text)
if new != text:
    yaml_path.write_text(new, encoding="utf-8")
custom = Path(suricata.CUSTOM_RULES_FILE)
custom.parent.mkdir(parents=True, exist_ok=True)
if not custom.exists():
    custom.write_text(suricata.render_custom_rules(suricata.default_state()), encoding="utf-8")
state_path = Path("/etc/scutarius/suricata.json")
state = suricata.default_state()
if state_path.exists():
    try:
        state = suricata.normalize_state(json.loads(state_path.read_text(encoding="utf-8")))
    except Exception:
        state = suricata.default_state()
disable_path = Path(suricata.DISABLE_CONF_FILE)
disable_path.write_text(suricata.render_disable_conf(state), encoding="utf-8")
drop_path = Path(suricata.DROP_CONF_FILE)
drop_path.write_text(suricata.render_drop_conf(state), encoding="utf-8")
PY
chown root:root "$SURI_YAML" /etc/suricata/rules/scutarius-custom.rules /etc/suricata/disable.conf /etc/suricata/drop.conf
chmod 0644 "$SURI_YAML" /etc/suricata/rules/scutarius-custom.rules /etc/suricata/disable.conf /etc/suricata/drop.conf

install -D -m 0644 "$SRC/provision/systemd/suricata-override.conf" \
    /etc/systemd/system/suricata.service.d/override.conf
systemctl daemon-reload

SURI_UPDATE_ARGS=()
[[ -f /etc/suricata/disable.conf ]] && SURI_UPDATE_ARGS+=(--disable-conf /etc/suricata/disable.conf)
[[ -f /etc/suricata/drop.conf ]] && SURI_UPDATE_ARGS+=(--drop-conf /etc/suricata/drop.conf)
if suricata-update "${SURI_UPDATE_ARGS[@]}" >/tmp/suricata-update.log 2>&1; then
    ok "Regelsatz aktualisiert ($(grep -c '' /var/lib/suricata/rules/suricata.rules 2>/dev/null || echo '?') Regeln)"
else
    warn "suricata-update fehlgeschlagen - siehe /tmp/suricata-update.log"
fi
RULE_DIR=$(sed -nE 's|^[[:space:]]*default-rule-path:[[:space:]]*"?([^"]+)"?[[:space:]]*$|\1|p' "$SURI_YAML" | head -1)
RULE_DIR=${RULE_DIR:-/var/lib/suricata/rules}
if [[ ! -s "$RULE_DIR/suricata.rules" ]]; then
    warn "Keine Suricata-Regeln vorhanden - lege Platzhalter an (IPS laeuft ohne Signaturen)"
    install -d -m 0755 "$RULE_DIR"
    printf '# no rules downloaded yet\n' >"$RULE_DIR/suricata.rules"
fi

timeout 300 suricata -T -c "$SURI_YAML" >/tmp/suricata-test.log 2>&1 \
    || die "Suricata-Konfiguration ungueltig: $(tail -5 /tmp/suricata-test.log)"
ok "Konfiguration validiert"

systemctl enable suricata >/dev/null 2>&1
systemctl restart suricata
if wait_active suricata 60; then
    ok "Suricata laeuft auf NFQUEUE 0"
else
    journalctl -u suricata -n 30 --no-pager || true
    die "Suricata startet nicht"
fi
if ! /usr/local/sbin/scutarius-root suricata-apply | tee /tmp/suricata-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/suricata-apply.json
    die "Suricata-Modus/Custom-Regeln konnten nicht angewendet werden"
fi
ok "Suricata-Modus/Custom-Regeln angewendet (mode=$(jq -r '.mode' /tmp/suricata-apply.json), Regeln=$(jq -r '.custom_rules' /tmp/suricata-apply.json))"

# ---------------------------------------------------------------------------
step "WireGuard einrichten"
WG_ENABLED_COUNT=$(jq -r '[.interfaces[]? | select(.enabled == true)] | length' /etc/scutarius/wireguard.json 2>/dev/null || echo 0)
if [[ "${WG_ENABLED_COUNT:-0}" -gt 0 ]]; then
    if [[ ! -s /etc/wireguard/server.key ]]; then
        umask 077
        wg genkey >/etc/wireguard/server.key
    fi
    chmod 0600 /etc/wireguard/server.key
    wg pubkey </etc/wireguard/server.key >/etc/scutarius/wg-server.pub
    chown scutarius:scutarius /etc/scutarius/wg-server.pub
    chmod 0644 /etc/scutarius/wg-server.pub
fi

if ! /usr/local/sbin/scutarius-root wg-apply | tee /tmp/wg-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/wg-apply.json
    die "WireGuard-Konfiguration konnte nicht angewendet werden"
fi
if [[ "$(jq -r '.active | length' /tmp/wg-apply.json)" -gt 0 ]]; then
    ok "WireGuard aktiv ($(jq -r '.active | map(.name + ":" + (.port | tostring)) | join(", ")' /tmp/wg-apply.json))"
else
    ok "WireGuard deaktiviert (Standard; Aktivierung/Konfiguration in der WebGUI)"
fi

# ---------------------------------------------------------------------------
step "strongSwan (Site-to-Site VTI, route-based) einrichten"
# No prefabricated / roadwarrior connections; only generated S2S connections.
rm -f /etc/swanctl/conf.d/20-connections.conf
install -D -m 0644 -o root -g root "$SRC/provision/strongswan/scutarius.conf" \
    /etc/strongswan.d/scutarius.conf
# Ubuntu does not always include conf.d/*.conf from the main swanctl.conf.
touch /etc/swanctl/swanctl.conf
if ! grep -qE '^[[:space:]]*include[[:space:]]+conf\.d/\*\.conf' /etc/swanctl/swanctl.conf; then
    printf '\ninclude conf.d/*.conf\n' >>/etc/swanctl/swanctl.conf
fi
systemctl disable --now strongswan-starter >/dev/null 2>&1 || true
if ! /usr/local/sbin/scutarius-root ipsec-psk-apply | tee /tmp/ipsec-psk-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/ipsec-psk-apply.json
    die "IPsec-PSK/Status konnte nicht angewendet werden"
fi
if ! /usr/local/sbin/scutarius-root ipsec-s2s-apply | tee /tmp/ipsec-s2s-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/ipsec-s2s-apply.json
    die "Site-to-Site-Konfiguration konnte nicht angewendet werden"
fi
if [[ "$(jq -r '.enabled // false' /tmp/ipsec-psk-apply.json)" = "true" ]]; then
    ok "strongSwan aktiv (nur Site-to-Site: $(jq -r '.enabled' /tmp/ipsec-s2s-apply.json) Verbindung(en), VTI $(jq -r '(.vti // []) | join(",")' /tmp/ipsec-s2s-apply.json))"
else
    ok "IPsec deaktiviert (Standard; Konfiguration in der WebGUI)"
fi

# ---------------------------------------------------------------------------
step "OpenConnect (ocserv) einrichten"
install -d -o root -g ocserv -m 0750 /etc/ocserv/ssl
if [[ ! -s /etc/ocserv/ssl/server.crt || ! -s /etc/ocserv/ssl/server.key ]]; then
    openssl req -x509 -newkey rsa:3072 -sha256 -days 825 -nodes \
        -keyout /etc/ocserv/ssl/server.key -out /etc/ocserv/ssl/server.crt \
        -subj "/CN=fw01" -addext "subjectAltName=DNS:fw01,IP:${LAN_IP}" >/dev/null 2>&1
fi
chown root:ocserv /etc/ocserv/ssl/server.crt /etc/ocserv/ssl/server.key
chmod 0640 /etc/ocserv/ssl/server.crt /etc/ocserv/ssl/server.key
# No default OpenConnect user is created; local users are managed in the WebGUI.
if [[ ! -e /etc/ocserv/ocpasswd ]]; then
    install -m 0640 -o root -g ocserv /dev/null /etc/ocserv/ocpasswd
else
    chown root:ocserv /etc/ocserv/ocpasswd
    chmod 0640 /etc/ocserv/ocpasswd
fi
if ! /usr/local/sbin/scutarius-root ocserv-apply | tee /tmp/ocserv-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/ocserv-apply.json
    die "OpenConnect-Konfiguration konnte nicht angewendet werden"
fi
if systemctl is-active --quiet ocserv; then
    ok "OpenConnect aktiv (ocserv, Port $(jq -r '.port // 443' /etc/scutarius/openconnect.json)/tcp+udp)"
else
    ok "OpenConnect installiert (in der GUI deaktiviert)"
fi

# ---------------------------------------------------------------------------
step "NTP (chrony) initialisieren"
if ! /usr/local/sbin/scutarius-root ntp-apply | tee /tmp/ntp-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/ntp-apply.json
    die "NTP-Konfiguration konnte nicht angewendet werden"
fi
wait_active chrony 20 || die "chrony startet nicht"
ok "NTP aktiv (chrony, Quellen aus /etc/scutarius/ntp.json)"

# ---------------------------------------------------------------------------
step "DNS-Filter (Phase 8)"
install -d -m 0755 /etc/systemd/system/dnsmasq.service.d
install -m 0644 -o root -g root "$SRC/provision/systemd/dnsmasq-startlimit.conf" \
    /etc/systemd/system/dnsmasq.service.d/10-scutarius-startlimit.conf
systemctl daemon-reload
if ! /usr/local/sbin/scutarius-root dns-filter-apply | tee /tmp/dnsfilter-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/dnsfilter-apply.json
    die "DNS-Filter konnte nicht angewendet werden"
fi
ok "DNS-Filter bereit (enabled=$(jq -r '.enabled' /tmp/dnsfilter-apply.json), mode=$(jq -r '.mode' /tmp/dnsfilter-apply.json), Sperrdomains=$(jq -r '.effective_blocked' /tmp/dnsfilter-apply.json))"

# ---------------------------------------------------------------------------
step "Ueberwachung (Phase 9)"
if ! printf '{}' | /usr/local/sbin/scutarius-root monitoring-apply | tee /tmp/monitoring-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/monitoring-apply.json
    die "Ueberwachung konnte nicht angewendet werden"
fi
ok "Ueberwachung bereit (SNMP=$(jq -r '.summary.snmp_enabled' /tmp/monitoring-apply.json), Remote-Syslog=$(jq -r '.summary.syslog_enabled' /tmp/monitoring-apply.json), Webhook=$(jq -r '.summary.webhook_enabled' /tmp/monitoring-apply.json))"

# ---------------------------------------------------------------------------
step "Multi-WAN (Phase 11)"
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-multiwan.service" \
    /etc/systemd/system/scutarius-multiwan.service
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-multiwan.timer" \
    /etc/systemd/system/scutarius-multiwan.timer
systemctl daemon-reload
if ! /usr/local/sbin/scutarius-root multiwan-apply | tee /tmp/multiwan-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/multiwan-apply.json
    die "Multi-WAN konnte nicht angewendet werden"
fi
ok "Multi-WAN bereit (Modus $(jq -r '.mode' /tmp/multiwan-apply.json), Provider aktiv: $(jq -r '.active | join(",")' /tmp/multiwan-apply.json))"

# ---------------------------------------------------------------------------
step "IP-Blocklisten (Phase 40)"
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-blocklists.service" \
    /etc/systemd/system/scutarius-blocklists.service
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-blocklists.timer" \
    /etc/systemd/system/scutarius-blocklists.timer
systemctl daemon-reload
systemctl enable --now scutarius-blocklists.timer >/dev/null 2>&1 || true
if [[ -f /etc/scutarius/blocklists.json ]]; then
    jq -e '.version == 1 and (.lists | type == "array")' /etc/scutarius/blocklists.json >/dev/null 2>&1 \
        || die "blocklists.json ungueltig"
fi
ok "Blocklisten-State bereit, taeglicher Update-Timer scutarius-blocklists.timer aktiv"

# ---------------------------------------------------------------------------
step "Lets Encrypt / ACME (Phase 14)"
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-acme-renew.service" \
    /etc/systemd/system/scutarius-acme-renew.service
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-acme-renew.timer" \
    /etc/systemd/system/scutarius-acme-renew.timer
systemctl daemon-reload
if ! /usr/local/sbin/scutarius-root acme-apply | tee /tmp/acme-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/acme-apply.json
    die "ACME-Renewal-Timer konnte nicht angewendet werden"
fi
ok "ACME-Renewal-Timer aktiv (Zertifikat: $(jq -r '.summary.cert_exists' /tmp/acme-apply.json))"

# ---------------------------------------------------------------------------
step "Policy-Routing (Phase 15)"
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-pbr.service" \
    /etc/systemd/system/scutarius-pbr.service
systemctl daemon-reload
if ! /usr/local/sbin/scutarius-root pbr-apply | tee /tmp/pbr-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/pbr-apply.json
    die "Policy-Routing konnte nicht angewendet werden"
fi
ok "Policy-Routing bereit ($(jq -r '.summary.rules' /tmp/pbr-apply.json) Regeln, $(jq -r '.summary.enabled' /tmp/pbr-apply.json) aktiv)"

# ---------------------------------------------------------------------------
step "Dynamic DNS (Phase 18)"
if ! /usr/local/sbin/scutarius-root ddns-apply | tee /tmp/ddns-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/ddns-apply.json
    die "Dynamic DNS konnte nicht angewendet werden"
fi
ok "Dynamic DNS bereit ($(jq -r '.summary.entries' /tmp/ddns-apply.json) Eintraege, Timer $(jq -r '.timer' /tmp/ddns-apply.json))"

# ---------------------------------------------------------------------------
step "Kernel-Routen (Phase 20)"
if ! /usr/local/sbin/scutarius-root kernel-routes-apply | tee /tmp/kernel-routes-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/kernel-routes-apply.json
    die "Kernel-Routen konnten nicht angewendet werden"
fi
ok "Kernel-Routen bereit ($(jq -r '.applied' /tmp/kernel-routes-apply.json) aktiv, Dienst $(jq -r '.service' /tmp/kernel-routes-apply.json))"

# ---------------------------------------------------------------------------
step "Skripte/Cron und Netwatch (Phase 7)"
install -d -o root -g scutarius -m 0750 /var/log/scutarius
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-netwatch.service" \
    /etc/systemd/system/scutarius-netwatch.service
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-netwatch.timer" \
    /etc/systemd/system/scutarius-netwatch.timer
systemctl daemon-reload
if ! /usr/local/sbin/scutarius-root scripts-apply | tee /tmp/scripts-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/scripts-apply.json
    die "Skripte/Cron konnten nicht angewendet werden"
fi
if ! /usr/local/sbin/scutarius-root netwatch-apply | tee /tmp/netwatch-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/netwatch-apply.json
    die "Netwatch konnte nicht angewendet werden"
fi
ok "Skripte/Cron bereit ($(jq -r '.scripts' /tmp/scripts-apply.json) Skripte, $(jq -r '.jobs' /tmp/scripts-apply.json) Jobs), Netwatch-Timer aktiv"

# ---------------------------------------------------------------------------
step "WebGUI-Dienst starten"
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius.service" /etc/systemd/system/scutarius.service
systemctl daemon-reload
systemctl enable scutarius >/dev/null 2>&1
systemctl restart scutarius
wait_active scutarius 40 || {
    journalctl -u scutarius -n 30 --no-pager || true
    die "scutarius startet nicht"
}
ok "WebGUI laeuft auf https://${GUI_IP}:${GUI_PORT}"

# ---------------------------------------------------------------------------
step "SSH haerten, fail2ban, Logs und Updates"
# 00- prefix is important: sshd uses the FIRST value it sees, and cloud-init
# may drop a 50-cloud-init.conf with "PasswordAuthentication yes".
cat >/etc/ssh/sshd_config.d/00-fw01.conf <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
MaxAuthTries 4
EOF
sshd -t
# Ubuntu 26.04 uses ssh.socket activation: without an active SSH connection
# ssh.service is inactive and "systemctl reload ssh" fails. Reload only a
# running daemon; with ssh.socket active the next connection reads the new
# configuration automatically.
if systemctl is-active --quiet ssh.service; then
    if systemctl reload ssh.service >/dev/null 2>&1; then
        :
    elif systemctl try-restart ssh.service >/dev/null 2>&1; then
        :
    else
        warn "SSH-Konfiguration geschrieben, aber ssh.service konnte nicht neu geladen werden"
    fi
    ok "SSH: nur noch Schluessel-Authentifizierung (ssh.service neu geladen)"
elif systemctl is-active --quiet sshd.service; then
    if systemctl reload sshd.service >/dev/null 2>&1; then
        :
    elif systemctl try-restart sshd.service >/dev/null 2>&1; then
        :
    else
        warn "SSH-Konfiguration geschrieben, aber sshd.service konnte nicht neu geladen werden"
    fi
    ok "SSH: nur noch Schluessel-Authentifizierung (sshd.service neu geladen)"
elif systemctl is-active --quiet ssh.socket; then
    ok "SSH: nur noch Schluessel-Authentifizierung (ssh.socket aktiv; neue Konfiguration gilt ab der naechsten Verbindung)"
else
    if systemctl enable --now ssh.socket >/dev/null 2>&1; then
        ok "SSH: nur noch Schluessel-Authentifizierung (ssh.socket aktiviert)"
    elif systemctl enable --now ssh.service >/dev/null 2>&1; then
        ok "SSH: nur noch Schluessel-Authentifizierung (ssh.service aktiviert)"
    else
        warn "SSH-Konfiguration geschrieben (sshd -t ok), aber weder ssh.service noch ssh.socket ist aktiv"
    fi
fi

install -m 0644 "$SRC/provision/fail2ban/scutarius.conf" /etc/fail2ban/filter.d/scutarius.conf
install -m 0644 "$SRC/provision/fail2ban/jail.local" /etc/fail2ban/jail.local
touch /var/log/scutarius/auth.log /var/log/scutarius/audit.log
chown scutarius:adm /var/log/scutarius/auth.log /var/log/scutarius/audit.log
chmod 0640 /var/log/scutarius/auth.log /var/log/scutarius/audit.log
systemctl enable fail2ban >/dev/null 2>&1
systemctl restart fail2ban
ok "fail2ban aktiv (sshd + WebGUI)"

install -m 0644 "$SRC/provision/logrotate/scutarius" /etc/logrotate.d/scutarius
systemctl enable chrony >/dev/null 2>&1 || true

cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
systemctl enable unattended-upgrades >/dev/null 2>&1 || true
ok "Unattended-Upgrades aktiviert"

# ---------------------------------------------------------------------------
OC_ENABLED_SHOW=$(jq -r '.enabled // false' /etc/scutarius/openconnect.json 2>/dev/null || echo false)
OC_PORT_SHOW=$(jq -r '.port // 443' /etc/scutarius/openconnect.json 2>/dev/null || echo 443)

step "Abschlusspruefung"
FAILED=0
check() {
    local label="$1"; shift
    if "$@" >/dev/null 2>&1; then ok "$label"; else warn "FEHLGESCHLAGEN: $label"; FAILED=1; fi
}
WG_ACTIVE_COUNT=$(jq -r '[.interfaces[]? | select(.enabled == true)] | length' /etc/scutarius/wireguard.json 2>/dev/null || echo 0)
IPSEC_ACTIVE_SHOW=$(jq -r 'if ((.psk // "") | length) > 0 or ((.connections // []) | length) > 0 then "true" else "false" end' /etc/scutarius/ipsec.json 2>/dev/null || echo false)
check "nftables aktiv"        systemctl is-active --quiet nftables
check "Suricata aktiv"        systemctl is-active --quiet suricata
if [[ "${WG_ACTIVE_COUNT:-0}" -gt 0 ]]; then
    check "WireGuard aktiv"   systemctl is-active --quiet wg-quick@wg0
else
    check "WireGuard deaktiviert (Standard)" bash -c '! systemctl is-active --quiet wg-quick@wg0'
fi
if [[ "${IPSEC_ACTIVE_SHOW:-false}" = "true" ]]; then
    check "strongSwan aktiv"  systemctl is-active --quiet strongswan
else
    check "IPsec deaktiviert (Standard)" bash -c '! systemctl is-active --quiet strongswan'
fi
check "WebGUI aktiv"          systemctl is-active --quiet scutarius
check "IP-Forwarding"         test "$(cat /proc/sys/net/ipv4/ip_forward)" = "1"
check "GUI HTTPS antwortet"   curl -ksf --max-time 10 "https://${GUI_IP}:${GUI_PORT}/healthz"
SUR_MODE_INSTALL=$(jq -r '.mode // "ips"' /etc/scutarius/suricata.json 2>/dev/null || echo ips)
if [[ "$SUR_MODE_INSTALL" = "ids" ]]; then
    check "nftables ohne Queue (IDS)" bash -c "! nft list ruleset | grep -q 'queue flags bypass to 0'"
else
    check "nftables Queue-Regel"  bash -c "nft list ruleset | grep -q 'queue flags bypass to 0'"
fi
check "NAT-Masquerade"        bash -c "nft list ruleset | grep -q masquerade"
if [[ "$OC_ENABLED_SHOW" = "true" ]]; then
    check "OpenConnect aktiv" systemctl is-active --quiet ocserv
    check "OpenConnect Port ${OC_PORT_SHOW}/tcp" bash -c "nft list ruleset | grep -q 'tcp dport ${OC_PORT_SHOW} accept'"
    check "OpenConnect Port ${OC_PORT_SHOW}/udp" bash -c "nft list ruleset | grep -q 'udp dport ${OC_PORT_SHOW} accept'"
fi
check "OpenConnect Gruppen/PAM" bash -c "test -x /usr/local/sbin/scutarius-vpn-auth && grep -q 'scutarius-vpn-auth' /etc/pam.d/ocserv && test -s /etc/ocserv/config-per-group/vpn-default && grep -qE '^passwd:.*extrausers' /etc/nsswitch.conf"
check "NTP/chrony aktiv"        systemctl is-active --quiet chrony
check "State-Schema migriert"   bash -c "jq -e '.version >= 21' /etc/scutarius/schema.json"
check "DNS-Filter-State"         jq -e '.version == 1 and (.enabled | type == "boolean") and (.mode == "nullip" or .mode == "nxdomain") and (.custom_block | type == "array") and (.custom_allow | type == "array") and (.sources | type == "array")' /etc/scutarius/dns-filter.json
check "DNS-Filter-Drop-in"       bash -c "test -f /etc/dnsmasq.d/scutarius-filter.conf && dnsmasq --test -C /etc/dnsmasq.d/scutarius-filter.conf"
check "Blocklisten-State"        jq -e '.version == 1 and (.lists | type == "array")' /etc/scutarius/blocklists.json
check "Blocklisten-Update-Timer" systemctl is-enabled --quiet scutarius-blocklists.timer
check "Suricata-Drop-conf"       test -f /etc/suricata/drop.conf
check "Monitoring-State"         jq -e '.version == 1 and (.snmp | type == "object") and (.syslog | type == "object") and (.webhook | type == "object")' /etc/scutarius/monitoring.json
check "Monitoring-Status"        bash -c "/usr/local/sbin/scutarius-root monitoring-status | jq -e '.ok == true and (.summary | type == \"object\")' >/dev/null"
check "MultiWAN-State"           jq -e '.version == 1 and (.mode == "failover" or .mode == "balance") and (.providers | type == "array")' /etc/scutarius/multiwan.json
check "MultiWAN-Status"          bash -c "/usr/local/sbin/scutarius-root multiwan-status | jq -e '.ok == true and (.summary | type == \"object\")' >/dev/null"
check "PKI-State"                jq -e '.version == 1 and (.certificates | type == "array")' /etc/scutarius/pki.json
check "PKI-Status"               bash -c "/usr/local/sbin/scutarius-root pki-status | jq -e '.ok == true and (.summary | type == \"object\")' >/dev/null"
check "IPsec-S2S-State"          jq -e '.version == 2 and (.connections | type == "array")' /etc/scutarius/ipsec.json
check "IPsec-Profile-State"       jq -e '.version == 1 and (.proposals | type == "array") and (.profiles | type == "array")' /etc/scutarius/ipsec-profiles.json
check "DDNS-State"                jq -e '.version == 1 and (.entries | type == "array")' /etc/scutarius/ddns.json
check "Dynamic-DNS-Timer aktiv"   systemctl is-active --quiet scutarius-ddns.timer
check "Kernel-Routen-State"       jq -e '.version == 1 and (.routes | type == "array")' /etc/scutarius/kernel-routes.json
check "Kernel-Routen-Dienst"      systemctl is-enabled --quiet scutarius-kernel-routes.service
check "WireGuard-State"           jq -e '.version == 2 and (.interfaces | type == "array") and (.peers | type == "array")' /etc/scutarius/wireguard.json
check "Backup-Zeitplan-State"      jq -e '.version == 1 and (.enabled | type == "boolean") and (.interval_hours >= 1 and .interval_hours <= 168) and (.retention_keep >= 1 and .retention_keep <= 1000)' /etc/scutarius/backup-schedule.json
check "Backup-Zeitplan-Status"     bash -c "/usr/local/sbin/scutarius-root config-backup-status | jq -e '.ok == true and (.schedule | type == \"object\")' >/dev/null"
check "Backup-Timer-Units"         bash -c "test -f /etc/systemd/system/scutarius-config-backup.service && test -f /etc/systemd/system/scutarius-config-backup.timer"
check "ACME-State"               jq -e '.version == 1 and (.domains | type == "array") and (.targets | type == "object")' /etc/scutarius/acme.json
check "ACME-Status"              bash -c "/usr/local/sbin/scutarius-root acme-status | jq -e '.ok == true and (.summary | type == \"object\")' >/dev/null"
check "certbot vorhanden"        command -v certbot
check "PBR-State"                jq -e '.version == 1 and (.rules | type == "array")' /etc/scutarius/pbr.json
check "PBR-Status"               bash -c "/usr/local/sbin/scutarius-root pbr-status | jq -e '.ok == true and (.summary | type == \"object\")' >/dev/null"
check "Cron-Dienst aktiv"       systemctl is-active --quiet cron
check "Netwatch-Timer aktiv"    systemctl is-active --quiet scutarius-netwatch.timer
check "Skript/Cron-State"       jq -e '.version == 1 and (.scripts | type == "array") and (.jobs | type == "array")' /etc/scutarius/scripts.json
check "Netwatch-State"          jq -e '.version == 1 and (.monitors | type == "array")' /etc/scutarius/netwatch.json
check "Diagnose-Tools"          bash -c "command -v nmap && command -v conntrack && command -v tcpdump && command -v mtr && command -v dig && command -v ping"
check "Audit-Log vorhanden"     test -f /var/log/scutarius/audit.log
check "keepalived installiert"  command -v keepalived
check "mstpd/mstpctl fuer RSTP" bash -c "command -v mstpd && command -v mstpctl && test -x /usr/sbin/bridge-stp"
check "ethtool installiert"     command -v ethtool
check "FRR aktiv"               systemctl is-active --quiet frr
check "FRR-Daemons laufen"      bash -c "pgrep -x bgpd && pgrep -x ospfd && pgrep -x ospf6d && pgrep -x staticd"
check "FRR-Konfiguration"       bash -c "vtysh -C -f /etc/frr/frr.conf"
check "QoS-Dienst aktiv"        systemctl is-active --quiet scutarius-qos
check "QoS-Helfer vorhanden"    test -x /usr/local/sbin/scutarius-qos-apply

cat >/etc/motd <<EOF

  fw01 - Firewall / Router / VPN Gateway
  ---------------------------------------
  WebGUI : https://${GUI_IP}:${GUI_PORT}
  GUI    : ${ADMIN_USER}
  SSH    : fwadmin
  LAN    : ${LAN_IF} ${LAN_IP} (${LAN_NET})
  WAN    : ${WAN_IF}
  VPN    : WireGuard/IPsec (Standard aus, Konfiguration in der WebGUI) | OpenConnect TCP/UDP ${OC_PORT_SHOW}
  IDS/IPS: Suricata inline (NFQUEUE 0)

EOF

printf '\n'
if [[ $UPDATE_MODE -eq 1 ]]; then
    if [[ $FAILED -eq 0 ]]; then
        printf '%sUpdate erfolgreich.%s\n\n' "$C_OK" "$C_OFF"
    else
        printf '%sUpdate mit Warnungen beendet - siehe oben.%s\n\n' "$C_WARN" "$C_OFF"
    fi
elif [[ $FAILED -eq 0 ]]; then
    printf '%sProvisioning erfolgreich.%s\n\n' "$C_OK" "$C_OFF"
else
    printf '%sProvisioning mit Warnungen beendet - siehe oben.%s\n\n' "$C_WARN" "$C_OFF"
fi
printf '  WebGUI : https://%s:%s  (Benutzer: %s' "$GUI_IP" "$GUI_PORT" "$ADMIN_USER"
if [[ $SHOW_ADMIN_PASS -eq 1 ]]; then
    printf ' / generiertes Passwort: %s' "$ADMIN_PASS"
fi
printf ')\n'
if [[ "${WG_ACTIVE_COUNT:-0}" -gt 0 ]]; then
    printf '  WireGuard         : aktiv (Endpoint %s:%s)\n' "$LAN_IP" "$WG_PORT"
else
    printf '  WireGuard         : deaktiviert (Standard; Aktivierung/Konfiguration in der WebGUI)\n'
fi
if [[ "${IPSEC_ACTIVE_SHOW:-false}" = "true" ]]; then
    printf '  IPsec             : aktiv (Site-to-Site, VTI/Policy pro Verbindung)\n'
else
    printf '  IPsec             : deaktiviert (Standard; Konfiguration in der WebGUI)\n'
fi
if [[ "$OC_ENABLED_SHOW" = "true" ]]; then
    printf '  OpenConnect       : https://<WAN-IP>:%s  (keine Standard-Benutzer; Konten in der WebGUI anlegen)\n' "$OC_PORT_SHOW"
fi
if [[ $SHOW_ADMIN_PASS -eq 1 ]]; then
    printf '  Hinweis: Generierte Geheimnisse werden nur jetzt angezeigt. Bitte sicher speichern und danach aendern.\n'
fi
if [[ -n "${PREINSTALL_BACKUP:-}" ]]; then
    printf '  Backup vor Installation: %s\n' "$PREINSTALL_BACKUP"
fi
printf '\n'
