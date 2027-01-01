#!/usr/bin/env bash
# ============================================================================
# Scutarius provisioning - runs as root on Ubuntu 26.04 LTS.
# Installs and configures: nftables, Suricata IDS/IPS, FRR (BGP/OSPF/OSPFv3,
# static routes), WireGuard, strongSwan, OpenConnect (ocserv), OpenVPN,
# Kea/dnsmasq, chrony, QoS, fail2ban, the Scutarius WebGUI, SSH hardening,
# logging and updates.
#
# There are NO built-in default passwords or default VPN users. ADMIN_PASS may
# be supplied via environment; otherwise a strong random value is generated for
# a first installation and printed once at the end. WireGuard, IPsec, OpenVPN
# and OpenConnect are disabled by default until configured in the WebGUI
# (IPSEC_PSK optionally supplied via environment for automation).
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
trap 'die "$(t "Abbruch in Zeile $LINENO: $BASH_COMMAND" "Aborted at line $LINENO: $BASH_COMMAND")"' ERR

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
            warn "$(t "APT-/DPKG-Lock ist seit ${limit}s belegt - bitte laufende Paket-Updates abwarten" "APT/DPKG lock has been held for ${limit}s - wait for running package updates")"
            return 1
        fi
        if (( waited % 15 == 0 )); then
            warn "$(t "Warte auf laufende APT-/DPKG-Transaktion (${waited}s)..." "Waiting for running APT/DPKG transaction (${waited}s)...")"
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
    (( ${#value} >= 8 )) || die "$(t "$label muss mindestens 8 Zeichen lang sein" "$label must be at least 8 characters long")"
    if [[ "$value" == *[[:cntrl:]]* ]]; then
        die "$(t "$label darf keine Steuerzeichen enthalten" "$label must not contain control characters")"
    fi
}

# Installer language: English by default, German with --de.
LANG_DE=0
for _arg in "$@"; do
    case "$_arg" in
        --de|--deutsch) LANG_DE=1 ;;
        --en|--english) LANG_DE=0 ;;
    esac
done
unset _arg

# t DE EN prints the message in the selected installer language.
t() {
    if [[ "$LANG_DE" -eq 1 ]]; then
        printf '%s' "$1"
    else
        printf '%s' "$2"
    fi
}

usage() {
    if [[ "$LANG_DE" -eq 1 ]]; then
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
      --de                Deutsche Ausgabe verwenden (Standard: Englisch)
      --en                Englische Ausgabe verwenden (Standard)
  -h, --help              Diese Hilfe anzeigen

Wichtige Umgebungsvariablen:
  WAN_IF LAN_IF LAN_IP LAN_NET GUI_PORT
  SCUTARIUS_HOSTNAME SCUTARIUS_FQDN
  WG_NET WG_PORT ADMIN_USER ADMIN_PASS IPSEC_PSK
  SCUTARIUS_INTERACTIVE=auto|1|0

Vor jeder Installation wird automatisch ein Pre-Installations-Backup unter
/var/backups/scutarius/preinstall-<zeitstempel>.tar.gz (0600 root) erstellt.
EOF
    else
        cat <<'EOF'
Scutarius installer (Ubuntu 26.04 LTS, run as root/sudo)

Usage:
  sudo bash provision/install.sh [options]

Without options an interactive console wizard starts automatically on a
terminal (console/SSH -t). In non-interactive mode (pipe/cron) environment
variables or defaults are used.

Options:
  -i, --interactive       Force the wizard (even with redirected stdin)
      --non-interactive   No prompts; use environment values/defaults
  -n, --dry-run           Validate inputs and show the summary only
      --backup-only       Only create the pre-install configuration backup
      --update            Update an existing installation (configuration,
                          users, certificates and states are preserved;
                          no interactive prompts)
      --de                Use German output (default: English)
      --en                Use English output (default)
  -h, --help              Show this help

Important environment variables:
  WAN_IF LAN_IF LAN_IP LAN_NET GUI_PORT
  SCUTARIUS_HOSTNAME SCUTARIUS_FQDN
  WG_NET WG_PORT ADMIN_USER ADMIN_PASS IPSEC_PSK
  SCUTARIUS_INTERACTIVE=auto|1|0

Before every installation a pre-install backup is created automatically under
/var/backups/scutarius/preinstall-<timestamp>.tar.gz (0600 root).
EOF
    fi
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
        --de|--deutsch) LANG_DE=1 ;;
        --en|--english) LANG_DE=0 ;;
        -h|--help) usage; exit 0 ;;
        *) die "$(t "Unbekannte Option: $arg (siehe --help)" "Unknown option: $arg (see --help)")" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "$(t "install.sh muss als root laufen" "install.sh must be run as root")"
[[ -d "$SRC/provision" ]] || die "$(t "Provisioning-Bundle fehlt unter $SRC" "Provisioning bundle is missing under $SRC")"
[[ -f "$SCRIPT_DIR/console_wizard.sh" ]] || die "$(t "provision/console_wizard.sh fehlt neben install.sh" "provision/console_wizard.sh is missing next to install.sh")"
# shellcheck source=provision/console_wizard.sh
source "$SCRIPT_DIR/console_wizard.sh"

if [[ $UPDATE_MODE -eq 1 ]]; then
    if [[ ! -s /etc/scutarius/config.json || ! -s /etc/scutarius/users.json ]]; then
        die "$(t "Keine bestehende Scutarius-Installation gefunden (/etc/scutarius/config.json und users.json erforderlich) - ohne --update installieren." "No existing Scutarius installation found (/etc/scutarius/config.json and users.json required) - install without --update.")"
    fi
    load_existing_config
    INTERACTIVE_MODE=0
    printf '\n%s%s%s\n' "$C_STEP" "$(t "Update-Modus: bestehende Scutarius-Installation erkannt." "Update mode: existing Scutarius installation detected.")" "$C_OFF"
fi

case "${INTERACTIVE_MODE,,}" in
    1|yes|true|on) WIZARD=1 ;;
    0|no|false|off) WIZARD=0 ;;
    auto)
        if [[ -t 0 && -t 1 ]]; then WIZARD=1; else WIZARD=0; fi
        ;;
    *) die "$(t "SCUTARIUS_INTERACTIVE muss auto, 1 oder 0 sein" "SCUTARIUS_INTERACTIVE must be auto, 1 or 0")" ;;
esac

if [[ $BACKUP_ONLY -eq 1 ]]; then
    create_preinstall_backup
    printf '%s: %s\n' "$(t "Pre-Installations-Backup" "Pre-install backup")" "$PREINSTALL_BACKUP"
    exit 0
fi

if [[ $WIZARD -eq 1 ]]; then
    wizard_run
else
    if ! wiz_validate_all; then
        die "$(t "Konfiguration ungueltig (Details oben)." "Invalid configuration (details above).")"
    fi
    if [[ $UPDATE_MODE -eq 1 ]]; then
        wiz_print_update_summary
    else
        wiz_print_summary
    fi
fi
if [[ "$DEDICATED_MGMT" -eq 1 && -n "$MGMT_IPV4" ]]; then
    MGMT_IP="${MGMT_IPV4%%/*}"
fi
GUI_IP="${MGMT_IP:-$LAN_IP}"

if [[ $DRY_RUN -eq 1 ]]; then
    if [[ $UPDATE_MODE -eq 1 ]]; then
        printf '%s\n' "$(t "Dry-Run (Update): keine Pakete installiert und keine Dateien geaendert." "Dry run (update): no packages installed and no files changed.")"
    else
        printf '%s\n' "$(t "Dry-Run: keine Pakete installiert und keine Dateien geaendert." "Dry run: no packages installed and no files changed.")"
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
        die "$(t "LAN-IP $LAN_IP ist auf $LAN_IF nicht aktiv - bitte Netzwerk konfigurieren (z. B. Bootstrap-Netzplan) und Installer erneut starten." "LAN IP $LAN_IP is not active on $LAN_IF - configure networking (e.g. bootstrap netplan) and restart the installer.")"
    fi
else
    if ! wiz_iface_has_ip "$LAN_IF" "$LAN_IP"; then
        warn "$(t "LAN-IP $LAN_IP ist auf $LAN_IF derzeit nicht aktiv - Update wird fortgesetzt" "LAN IP $LAN_IP is currently not active on $LAN_IF - update will continue")"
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
step "$(t "Pakete installieren (nftables, Suricata, strongSwan, WireGuard, OpenConnect, Python)" "Install packages (nftables, Suricata, strongSwan, WireGuard, OpenConnect, Python)")"
wait_apt_lock 180 || die "$(t "APT-/DPKG-Lock belegt - bitte unattended-upgrades/apt abwarten und Installer erneut starten" "APT/DPKG lock is busy - wait for unattended-upgrades/apt and restart the installer")"
apt-get update -qq
# Suricata/fail2ban live in "universe". Make sure it is enabled (deb822).
if ! apt-cache show suricata >/dev/null 2>&1; then
    warn "$(t "suricata nicht gefunden - aktiviere universe" "suricata not found - enabling universe")"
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
    openvpn jq curl rsync fail2ban iptables unattended-upgrades chrony openssl conntrackd \
    ca-certificates logrotate keepalived ethtool frr \
    bind9-dnsutils nmap conntrack tcpdump mtr-tiny iputils-ping \
    snmpd snmp radvd kea-dhcp6-server ndppd isc-dhcp-client certbot >/dev/null
ok "$(t "Pakete installiert" "Packages installed")"
# mstpd provides RSTP (mstpd/mstpctl/bridge-stp) for Linux bridges. The small
# pinned Ubuntu package is bundled because it is not in the resolute index.
if ! command -v mstpd >/dev/null 2>&1 || ! command -v mstpctl >/dev/null 2>&1; then
    MSTPD_DEB="$SRC/provision/vendor/mstpd_0.2.0-2_amd64.deb"
    [[ -f "$MSTPD_DEB" ]] || die "$(t "mstpd-Paket fehlt: $MSTPD_DEB" "mstpd package missing: $MSTPD_DEB")"
    apt-get install -y -qq "$MSTPD_DEB" >/dev/null || die "$(t "mstpd konnte nicht installiert werden" "mstpd could not be installed")"
fi
if [[ -x /usr/sbin/mstpd && -x /usr/sbin/mstpctl && -x /usr/sbin/bridge-stp ]]; then
    ok "$(t "mstpd/mstpctl installiert (RSTP verfuegbar)" "mstpd/mstpctl installed (RSTP available)")"
else
    warn "$(t "mstpd/bridge-stp Helfer unvollstaendig - RSTP nicht verfuegbar" "mstpd/bridge-stp helpers incomplete - RSTP unavailable")"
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
    step "$(t "Bestand vom frueheren Branding uebernehmen" "Migrate data from previous branding")"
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
    ok "$(t "Daten, Dienste und Konfiguration auf Scutarius umgestellt" "Data, services and configuration migrated to Scutarius")"
fi

# ---------------------------------------------------------------------------
step "$(t "IP-Forwarding und Kernel-Haertung" "IP forwarding and kernel hardening")"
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
net.netfilter.nf_conntrack_acct = 1
EOF
modprobe nf_conntrack >/dev/null 2>&1 || true
sysctl --system >/dev/null
ok "$(t "ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)" "ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)")"

# ---------------------------------------------------------------------------
step "$(t "Benutzer und Verzeichnisse" "Users and directories")"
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
ok "$(t "Benutzer scutarius angelegt (NSS extrausers fuer VPN-Gruppen aktiv)" "User scutarius created (NSS extrausers enabled for VPN groups)")"

# ---------------------------------------------------------------------------
step "$(t "WebGUI installieren" "Install WebGUI")"
if [[ $UPDATE_MODE -eq 1 && -x /opt/scutarius/venv/bin/pip ]]; then
    rm -rf /opt/scutarius/app
    cp -a "$SRC/webgui/app" /opt/scutarius/app
    cp -a "$SRC/webgui/requirements.txt" /opt/scutarius/requirements.txt
    if ! /opt/scutarius/venv/bin/pip install --quiet --disable-pip-version-check --no-cache-dir \
            -r /opt/scutarius/requirements.txt; then
        warn "$(t "Abhaengigkeits-Update fehlgeschlagen - pruefe Kernpakete ohne QR-Support" "Dependency update failed - trying core packages without QR support")"
        /opt/scutarius/venv/bin/pip install --quiet --disable-pip-version-check --no-cache-dir \
            "fastapi>=0.115,<1.0" "uvicorn>=0.30,<1.0" "jinja2>=3.1,<4.0" "python-multipart>=0.0.9,<1.0" \
            || die "$(t "WebGUI-Abhaengigkeiten konnten nicht installiert werden" "WebGUI dependencies could not be installed")"
    fi
    ok "$(t "WebGUI-Code aktualisiert und Python-Abhaengigkeiten geprueft (bestehende venv beibehalten)" "WebGUI code updated and Python dependencies checked (existing venv kept)")"
else
    rm -rf /opt/scutarius/app /opt/scutarius/venv
    cp -a "$SRC/webgui/app" /opt/scutarius/app
    cp -a "$SRC/webgui/requirements.txt" /opt/scutarius/requirements.txt
    python3 -m venv /opt/scutarius/venv
    if ! /opt/scutarius/venv/bin/pip install --quiet --disable-pip-version-check --no-cache-dir \
            -r /opt/scutarius/requirements.txt; then
        warn "$(t "Vollinstallation fehlgeschlagen - installiere Kernpakete ohne QR-Support" "Full installation failed - installing core packages without QR support")"
        /opt/scutarius/venv/bin/pip install --quiet --disable-pip-version-check --no-cache-dir \
            "fastapi>=0.115,<1.0" "uvicorn>=0.30,<1.0" "jinja2>=3.1,<4.0" "python-multipart>=0.0.9,<1.0" \
            || die "$(t "WebGUI-Abhaengigkeiten konnten nicht installiert werden" "WebGUI dependencies could not be installed")"
    fi
    ok "$(t "Python-Abhaengigkeiten installiert" "Python dependencies installed")"
fi

# --- initial state (root, then chown) --------------------------------------
LAN_IF="$LAN_IF" WAN_IF="$WAN_IF" LAN_IP="$LAN_IP" LAN_NET="$LAN_NET" \
WG_NET="$WG_NET" WG_PORT="$WG_PORT" IPSEC_PSK="$IPSEC_PSK" \
SITE_HOSTNAME="$SITE_HOSTNAME" SITE_FQDN="$SITE_FQDN" GUI_PORT="$GUI_PORT" \
SCUTARIUS_INSTALL_FORM="$(install_form_json)" \
/opt/scutarius/venv/bin/python - <<'PY'
import ipaddress, json, os, secrets, sys
from pathlib import Path

state = Path("/etc/scutarius")
state.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, "/opt/scutarius/app")
import installer as _installer
import interfaces as _interfaces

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
    "gui_access_enabled": False,
    "gui_access_ips": [],
    "wg_endpoint": os.environ["LAN_IP"],
    "wg_net": os.environ["WG_NET"],
    "wg_port": int(os.environ["WG_PORT"]),
}

def write_if_missing(name, text):
    path = state / name
    if not path.exists():
        path.write_text(text)

# Fresh installs build the adopted interfaces state (topology, DHCP, DNS)
# from the console installer answers so the WebGUI no longer needs a
# first-run wizard. Existing adopted state is always preserved.
try:
    _install_form = json.loads(os.environ.get("SCUTARIUS_INSTALL_FORM") or "{}")
except ValueError:
    _install_form = {}
if not isinstance(_install_form, dict):
    _install_form = {}
_if_path = state / "interfaces.json"
try:
    _existing_if = json.loads(_if_path.read_text())
except (OSError, ValueError):
    _existing_if = None
_built_state = None
if not (isinstance(_existing_if, dict) and _existing_if.get("adopted")):
    try:
        _built = _installer.build_state(_install_form, None, _interfaces.inventory(), cfg)
    except Exception as exc:  # noqa: BLE001 - abort provisioning with clear message
        print("Interfaces state could not be built: " + str(exc), file=sys.stderr)
        sys.exit(1)
    cfg.update(_built.get("config_updates") or {})
    _built_state = _built["state"]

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
if _built_state is not None:
    write_if_missing("interfaces.json", json.dumps(_built_state, indent=2) + "\n")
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
import sshconfig as _sshconfig
import wireguard as _wireguard
import configbackup as _configbackup
import blocklists as _blocklists
import geoip as _geoip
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
write_if_missing("geoip.json", json.dumps(_geoip.default_state(), indent=2) + "\n")
write_if_missing("monitoring.json", json.dumps(_monitoring.default_state(), indent=2) + "\n")
write_if_missing("multiwan.json", json.dumps(_multiwan.default_state(), indent=2) + "\n")
write_if_missing("acme.json", json.dumps(_acme.default_state(), indent=2) + "\n")
write_if_missing("pbr.json", json.dumps(_pbr.default_state(), indent=2) + "\n")
write_if_missing("ipsec-profiles.json", json.dumps(_ipsecprofiles.default_state(), indent=2) + "\n")
write_if_missing("ddns.json", json.dumps(_ddns.default_state(), indent=2) + "\n")
write_if_missing("kernel-routes.json", json.dumps(_kernelroutes.default_state(), indent=2) + "\n")
write_if_missing("ssh.json", json.dumps(_sshconfig.default_state(), indent=2) + "\n")
write_if_missing("ipsec.json", json.dumps({"psk": os.environ["IPSEC_PSK"]}) + "\n")
write_if_missing(
    "openconnect.json",
    json.dumps(
        {
            "enabled": False,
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
if [[ -d /etc/scutarius/cluster ]]; then
    # Cluster key material and sync history are root-only.
    chown root:root /etc/scutarius/cluster
    chmod 0700 /etc/scutarius/cluster
    [[ -f /etc/scutarius/cluster/id_ed25519 ]] && chown root:root /etc/scutarius/cluster/id_ed25519 && chmod 0600 /etc/scutarius/cluster/id_ed25519
    [[ -f /etc/scutarius/cluster/id_ed25519.pub ]] && chown root:root /etc/scutarius/cluster/id_ed25519.pub && chmod 0644 /etc/scutarius/cluster/id_ed25519.pub
    [[ -f /etc/scutarius/cluster/known_hosts ]] && chown root:root /etc/scutarius/cluster/known_hosts && chmod 0600 /etc/scutarius/cluster/known_hosts
    if [[ -d /etc/scutarius/cluster/history ]]; then
        chown -R root:root /etc/scutarius/cluster/history
        chmod 0700 /etc/scutarius/cluster/history
    fi
fi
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
    die "$(t "State-Migration fehlgeschlagen" "State migration failed")"
fi
ok "$(t "Zustand, Admin-Benutzer und Schema-Migration abgeschlossen" "State, admin user and schema migration completed")"

# --- TLS -------------------------------------------------------------------
install -d -o scutarius -g scutarius -m 0750 /etc/scutarius/tls
if [[ ! -s /etc/scutarius/tls/cert.pem || ! -s /etc/scutarius/tls/key.pem ]]; then
    openssl req -x509 -newkey rsa:3072 -sha256 -days 825 -nodes \
        -keyout /etc/scutarius/tls/key.pem -out /etc/scutarius/tls/cert.pem \
        -subj "/CN=${SITE_HOSTNAME}" -addext "subjectAltName=IP:${LAN_IP},DNS:${SITE_HOSTNAME},DNS:${SITE_FQDN}" >/dev/null 2>&1
fi
chown scutarius:scutarius /etc/scutarius/tls/*.pem
chmod 0600 /etc/scutarius/tls/key.pem
ok "$(t "Self-signed TLS-Zertifikat vorhanden" "Self-signed TLS certificate present")"

# --- root helper + sudoers --------------------------------------------------
for script in scutarius-root scutarius-serve scutarius-netrollback scutarius-ctl scutarius-vpn-auth scutarius-openvpn-auth scutarius-vrrp-check scutarius-vrrp-notify scutarius-vrrp-notify-stop; do
    install -m 0755 -o root -g root "$SRC/provision/helper/$script" "/usr/local/sbin/$script"
done
cat >/etc/sudoers.d/80-scutarius <<'EOF'
# scutarius web GUI: only the fixed, root-owned helper script may run as root
scutarius ALL=(root) NOPASSWD: /usr/local/sbin/scutarius-root
EOF
chmod 0440 /etc/sudoers.d/80-scutarius
visudo -cf /etc/sudoers.d/80-scutarius >/dev/null
cat >/etc/sudoers.d/81-scutarius-cluster <<'EOF'
# scutarius cluster: restricted peer sync entry point (forced SSH command)
fwadmin ALL=(root) NOPASSWD: /usr/local/sbin/scutarius-root cluster-receive
EOF
chmod 0440 /etc/sudoers.d/81-scutarius-cluster
visudo -cf /etc/sudoers.d/81-scutarius-cluster >/dev/null
ok "$(t "Root-Helper installiert" "Root helper installed")"
# conntrackd is only used by cluster mode; keep it stopped unless cluster is enabled.
if [[ ! -f /etc/scutarius/cluster.json ]] || ! jq -e '.enabled == true' /etc/scutarius/cluster.json >/dev/null 2>&1; then
    systemctl disable --now conntrackd >/dev/null 2>&1 || true
fi

if ! /usr/local/sbin/scutarius-root config-backup-apply < /etc/scutarius/backup-schedule.json > /tmp/backup-schedule-apply.json 2>/tmp/backup-schedule-apply.err; then
    cat /tmp/backup-schedule-apply.json /tmp/backup-schedule-apply.err 2>/dev/null || true
    die "$(t "Backup-Zeitplan konnte nicht angewendet werden" "Backup schedule could not be applied")"
fi
if ! jq -e '.ok == true' /tmp/backup-schedule-apply.json >/dev/null; then
    cat /tmp/backup-schedule-apply.json
    die "$(t "Backup-Zeitplan ungueltig" "Backup schedule invalid")"
fi
ok "$(t "Backup-Zeitplan bereit (Aktiviert=$(jq -r '.schedule.enabled' /tmp/backup-schedule-apply.json), Timer=$(jq -r '.timer' /tmp/backup-schedule-apply.json))" "Backup schedule ready (enabled=$(jq -r '.schedule.enabled' /tmp/backup-schedule-apply.json), timer=$(jq -r '.timer' /tmp/backup-schedule-apply.json))")"

install -d -m 0755 /etc/systemd/network
install -m 0644 -o root -g root "$SRC/provision/systemd/99-scutarius-unmanaged.network" \
    /etc/systemd/network/99-scutarius-unmanaged.network
if systemctl is-active --quiet systemd-networkd 2>/dev/null; then
    networkctl reload >/dev/null 2>&1 || true
fi
ok "$(t "Unkonfigurierte NICs bleiben unmanaged (kein DHCP/Default-Route)" "Unconfigured NICs stay unmanaged (no DHCP/default route)")"

if [[ $UPDATE_MODE -eq 0 && -f /etc/scutarius/interfaces.json ]] \
        && jq -e '.adopted == true' /etc/scutarius/interfaces.json >/dev/null 2>&1; then
    step "$(t "Netzwerk, Firewall und DHCP/DNS aus Installationsangaben anwenden" "Apply network, firewall and DHCP/DNS from installer answers")"
    if ! /usr/local/sbin/scutarius-root interfaces-apply-initial \
            | tee /tmp/scutarius-net-initial.json | jq -e '.ok == true' >/dev/null; then
        cat /tmp/scutarius-net-initial.json
        die "$(t "Netzwerkkonfiguration konnte nicht angewendet werden" "Network configuration could not be applied")"
    fi
    ok "$(t "Netzwerk- und DHCP/DNS-Konfiguration aktiv (interfaces.json uebernommen)" "Network and DHCP/DNS configuration active (interfaces.json adopted)")"
fi

if [[ -f /etc/scutarius/interfaces.json ]] && jq -e '.adopted == true' /etc/scutarius/interfaces.json >/dev/null 2>&1; then
    if ! /usr/local/sbin/scutarius-root interfaces-l2-regenerate | tee /tmp/scutarius-l2-regenerate.json | jq -e '.ok == true' >/dev/null; then
        cat /tmp/scutarius-l2-regenerate.json
        die "$(t "L2-Helfer/Service konnte nicht regeneriert werden" "L2 helper/service could not be regenerated")"
    fi
    ok "$(t "L2-Helfer regeneriert (scutarius-l2.service aktiv)" "L2 helper regenerated (scutarius-l2.service active)")"
else
    ok "$(t "L2-Helfer wartet auf die erste Uebernahme der Netzwerkkonfiguration in der WebGUI" "L2 helper waits for the first network configuration adoption in the WebGUI")"
fi

# systemd-resolved auf Appliances nicht verwendet: maskieren und /etc/resolv.conf
# statisch aus den konfigurierten DNS-Upstreams schreiben.
step "$(t "systemd-resolved deaktivieren und /etc/resolv.conf schreiben" "Disable systemd-resolved and write /etc/resolv.conf")"
if ! /usr/local/sbin/scutarius-root resolver-apply | tee /tmp/scutarius-resolver.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/scutarius-resolver.json
    die "$(t "Resolver-Konfiguration (/etc/resolv.conf) fehlgeschlagen" "Resolver configuration (/etc/resolv.conf) failed")"
fi
RESOLVER_NS="$(jq -r '.nameservers | join(", ")' /tmp/scutarius-resolver.json)"
ok "$(t "systemd-resolved deaktiviert/maskiert; /etc/resolv.conf nutzt $RESOLVER_NS" "systemd-resolved disabled/masked; /etc/resolv.conf uses $RESOLVER_NS")"

# ---------------------------------------------------------------------------
step "$(t "FRR (BGP/OSPF/OSPFv3/staticd) und QoS (tc) initialisieren" "Initialize FRR (BGP/OSPF/OSPFv3/staticd) and QoS (tc)")"
if ! /usr/local/sbin/scutarius-root routing-apply | tee /tmp/routing-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/routing-apply.json
    die "$(t "FRR-Konfiguration konnte nicht angewendet werden" "FRR configuration could not be applied")"
fi
if [[ "$(jq -r '.needed // false' /tmp/routing-apply.json)" == "true" ]]; then
    FRR_ACTIVE_DAEMONS="$(jq -r '.daemons | join(", ")' /tmp/routing-apply.json)"
    systemctl is-active --quiet frr \
        || die "$(t "FRR startet nicht" "FRR does not start")"
    ok "$(t "FRR aktiv (Daemons: ${FRR_ACTIVE_DAEMONS})" "FRR active (daemons: ${FRR_ACTIVE_DAEMONS})")"
else
    if systemctl is-active --quiet frr; then
        die "$(t "FRR laeuft trotz leerer Routing-Konfiguration" "FRR is running despite empty routing configuration")"
    fi
    ok "$(t "FRR deaktiviert (keine aktive Routing-Konfiguration)" "FRR disabled (no active routing configuration)")"
fi
if ! /usr/local/sbin/scutarius-root qos-apply | tee /tmp/qos-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/qos-apply.json
    die "$(t "QoS-Konfiguration konnte nicht angewendet werden" "QoS configuration could not be applied")"
fi
ok "$(t "FRR-Bedarf ermittelt und QoS-Dienst eingerichtet" "FRR demand determined and QoS service configured")"

# ---------------------------------------------------------------------------
step "$(t "nftables-Regelsatz anwenden" "Apply nftables ruleset")"
if ! /usr/local/sbin/scutarius-root firewall-apply | tee /tmp/fw-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/fw-apply.json
    die "$(t "nftables-Regeln konnten nicht angewendet werden" "nftables rules could not be applied")"
fi
systemctl enable nftables >/dev/null 2>&1
systemctl restart nftables
wait_active nftables 20 || die "$(t "nftables.service startet nicht" "nftables.service does not start")"
ok "$(t "Regelsatz aktiv (Policy: INPUT/FORWARD DROP, NAT fuer LAN/WG/VPN-Clients; IPsec-Policy-Netze ausgenommen)" "Ruleset active (policy: INPUT/FORWARD DROP, NAT for LAN/WG/VPN clients; IPsec policy nets excluded)")"

# --- dnsmasq is installed but disabled until DHCP/DNS is enabled in the GUI --
install -d -m 0755 /etc/dnsmasq.d
if [[ ! -f /etc/dnsmasq.d/scutarius.conf ]]; then
    printf '# fw01 dnsmasq - managed by scutarius (DHCP menu / DNS)\n' \
        >/etc/dnsmasq.d/scutarius.conf
fi
CLUSTER_ENABLED=0
CLUSTER_STANDBY=0
if [[ -f /etc/scutarius/cluster.json ]] && jq -e '.enabled == true' /etc/scutarius/cluster.json >/dev/null 2>&1; then
    CLUSTER_ENABLED=1
    CLUSTER_ROLE_JSON=$(/usr/local/sbin/scutarius-root cluster-role 2>/dev/null || true)
    if jq -e '.ok == true and .enabled == true and .master == false' <<<"$CLUSTER_ROLE_JSON" >/dev/null 2>&1; then
        CLUSTER_STANDBY=1
    fi
fi
DNS_ACTIVE=0
if [[ -f /etc/scutarius/interfaces.json ]]; then
    DNS_ACTIVE=$(jq -r '[.interfaces[]? | select((.dhcp_server.enabled == true) or (.dns.enabled == true))] | length' \
        /etc/scutarius/interfaces.json 2>/dev/null || echo 0)
fi
if [[ ${DNS_ACTIVE:-0} -gt 0 ]]; then
    if [[ ${CLUSTER_STANDBY:-0} -eq 1 ]]; then
        systemctl disable --now dnsmasq >/dev/null 2>&1 || true
        ok "$(t "dnsmasq im Cluster-Standby deaktiviert (Master-only-Dienst)" "dnsmasq disabled on cluster standby (master-only service)")"
    else
        systemctl enable dnsmasq >/dev/null 2>&1 || true
        systemctl restart dnsmasq || warn "$(t "dnsmasq startet nicht - DHCP/DNS in der GUI pruefen" "dnsmasq does not start - check DHCP/DNS in the GUI")"
        ok "$(t "dnsmasq aktiv (DHCP/DNS im Zustand konfiguriert)" "dnsmasq active (DHCP/DNS configured in state)")"
    fi
else
    systemctl disable --now dnsmasq >/dev/null 2>&1 || true
    ok "$(t "dnsmasq installiert (deaktiviert, bis DHCP/DNS in der GUI aktiviert wird)" "dnsmasq installed (disabled until DHCP/DNS is enabled in the GUI)")"
fi

# ---------------------------------------------------------------------------
step "$(t "Suricata als Inline-IPS konfigurieren" "Configure Suricata as inline IPS")"
SURI_YAML=/etc/suricata/suricata.yaml
[[ -f $SURI_YAML ]] || die "$(t "suricata.yaml fehlt" "suricata.yaml is missing")"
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
import monitoring
yaml_path = Path(suricata.SURICATA_YAML)
text = yaml_path.read_text(encoding="utf-8")
state_dir = Path("/etc/scutarius")
def _load_state_json(name):
    try:
        return json.loads((state_dir / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
home_networks = suricata.collect_home_networks(
    _load_state_json("interfaces.json"),
    cfg=_load_state_json("config.json"),
    wireguard_state=_load_state_json("wireguard.json"),
    openconnect_state=_load_state_json("openconnect.json"),
    openconnect_groups=_load_state_json("openconnect-groups.json"),
    openvpn_state=_load_state_json("openvpn.json"),
    ipsec_state=_load_state_json("ipsec.json"),
)
if not home_networks:
    print("No internal networks for Suricata HOME_NET", file=sys.stderr)
    sys.exit(1)
try:
    monitoring_state = monitoring.normalize_state(_load_state_json("monitoring.json") or {})
except Exception:
    monitoring_state = monitoring.default_state()
new = suricata.update_home_net(text, home_networks)
new = suricata.update_af_packet(
    new,
    suricata.live_capture_interfaces(),
    monitoring.syslog_bpf_filter(monitoring_state),
)
new = suricata.ensure_custom_rule_file(new)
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
grep -qE '^[[:space:]]*HOME_NET:' "$SURI_YAML" || die "$(t "HOME_NET konnte nicht gesetzt werden" "HOME_NET could not be set")"
chown root:root "$SURI_YAML" /etc/suricata/rules/scutarius-custom.rules /etc/suricata/disable.conf /etc/suricata/drop.conf
chmod 0644 "$SURI_YAML" /etc/suricata/rules/scutarius-custom.rules /etc/suricata/disable.conf /etc/suricata/drop.conf

install -D -m 0644 "$SRC/provision/systemd/suricata-override.conf" \
    /etc/systemd/system/suricata.service.d/override.conf
install -D -m 0644 "$SRC/provision/systemd/suricata.service" \
    /etc/systemd/system/suricata.service
systemctl daemon-reload

SURI_UPDATE_ARGS=()
[[ -f /etc/suricata/disable.conf ]] && SURI_UPDATE_ARGS+=(--disable-conf /etc/suricata/disable.conf)
[[ -f /etc/suricata/drop.conf ]] && SURI_UPDATE_ARGS+=(--drop-conf /etc/suricata/drop.conf)
if suricata-update "${SURI_UPDATE_ARGS[@]}" >/tmp/suricata-update.log 2>&1; then
    ok "$(t "Regelsatz aktualisiert ($(grep -c '' /var/lib/suricata/rules/suricata.rules 2>/dev/null || echo '?') Regeln)" "Ruleset updated ($(grep -c '' /var/lib/suricata/rules/suricata.rules 2>/dev/null || echo '?') rules)")"
else
    warn "$(t "suricata-update fehlgeschlagen - siehe /tmp/suricata-update.log" "suricata-update failed - see /tmp/suricata-update.log")"
fi
RULE_DIR=$(sed -nE 's|^[[:space:]]*default-rule-path:[[:space:]]*"?([^"]+)"?[[:space:]]*$|\1|p' "$SURI_YAML" | head -1)
RULE_DIR=${RULE_DIR:-/var/lib/suricata/rules}
if [[ ! -s "$RULE_DIR/suricata.rules" ]]; then
    warn "$(t "Keine Suricata-Regeln vorhanden - lege Platzhalter an (IPS laeuft ohne Signaturen)" "No Suricata rules present - creating placeholder (IPS runs without signatures)")"
    install -d -m 0755 "$RULE_DIR"
    printf '# no rules downloaded yet\n' >"$RULE_DIR/suricata.rules"
fi

timeout 900 suricata -T -c "$SURI_YAML" >/tmp/suricata-test.log 2>&1 \
    || die "$(t "Suricata-Konfiguration ungueltig: $(tail -5 /tmp/suricata-test.log)" "Suricata configuration invalid: $(tail -5 /tmp/suricata-test.log)")"
ok "$(t "Konfiguration validiert" "Configuration validated")"

systemctl enable suricata >/dev/null 2>&1
systemctl restart suricata
if wait_active suricata 60; then
    ok "$(t "Suricata laeuft auf NFQUEUE 0" "Suricata is running on NFQUEUE 0")"
else
    journalctl -u suricata -n 30 --no-pager || true
    die "$(t "Suricata startet nicht" "Suricata does not start")"
fi
if ! /usr/local/sbin/scutarius-root suricata-apply | tee /tmp/suricata-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/suricata-apply.json
    die "$(t "Suricata-Modus/Custom-Regeln konnten nicht angewendet werden" "Suricata mode/custom rules could not be applied")"
fi
ok "$(t "Suricata-Modus/Custom-Regeln angewendet (mode=$(jq -r '.mode' /tmp/suricata-apply.json), Regeln=$(jq -r '.custom_rules' /tmp/suricata-apply.json))" "Suricata mode/custom rules applied (mode=$(jq -r '.mode' /tmp/suricata-apply.json), rules=$(jq -r '.custom_rules' /tmp/suricata-apply.json))")"

# ---------------------------------------------------------------------------
step "$(t "WireGuard einrichten" "Configure WireGuard")"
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
    die "$(t "WireGuard-Konfiguration konnte nicht angewendet werden" "WireGuard configuration could not be applied")"
fi
if [[ "$(jq -r '.active | length' /tmp/wg-apply.json)" -gt 0 ]]; then
    ok "$(t "WireGuard aktiv ($(jq -r '.active | map(.name + ":" + (.port | tostring)) | join(", ")' /tmp/wg-apply.json))" "WireGuard active ($(jq -r '.active | map(.name + ":" + (.port | tostring)) | join(", ")' /tmp/wg-apply.json))")"
else
    ok "$(t "WireGuard deaktiviert (Standard; Aktivierung/Konfiguration in der WebGUI)" "WireGuard disabled (default; enable/configure in the WebGUI)")"
fi

# ---------------------------------------------------------------------------
step "$(t "strongSwan (Site-to-Site VTI, route-based) einrichten" "Configure strongSwan (site-to-site VTI, route-based)")"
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
    die "$(t "IPsec-PSK/Status konnte nicht angewendet werden" "IPsec PSK/status could not be applied")"
fi
if ! /usr/local/sbin/scutarius-root ipsec-s2s-apply | tee /tmp/ipsec-s2s-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/ipsec-s2s-apply.json
    die "$(t "Site-to-Site-Konfiguration konnte nicht angewendet werden" "Site-to-site configuration could not be applied")"
fi
if [[ "$(jq -r '.enabled // false' /tmp/ipsec-psk-apply.json)" = "true" ]]; then
    ok "$(t "strongSwan aktiv (nur Site-to-Site: $(jq -r '.enabled' /tmp/ipsec-s2s-apply.json) Verbindung(en), VTI $(jq -r '(.vti // []) | join(",")' /tmp/ipsec-s2s-apply.json))" "strongSwan active (site-to-site only: $(jq -r '.enabled' /tmp/ipsec-s2s-apply.json) connection(s), VTI $(jq -r '(.vti // []) | join(",")' /tmp/ipsec-s2s-apply.json))")"
else
    ok "$(t "IPsec deaktiviert (Standard; Konfiguration in der WebGUI)" "IPsec disabled (default; configure in the WebGUI)")"
fi

# ---------------------------------------------------------------------------
step "$(t "OpenConnect (ocserv) einrichten" "Configure OpenConnect (ocserv)")"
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
    die "$(t "OpenConnect-Konfiguration konnte nicht angewendet werden" "OpenConnect configuration could not be applied")"
fi
if systemctl is-active --quiet ocserv; then
    ok "$(t "OpenConnect aktiv (ocserv, Port $(jq -r '.port // 443' /etc/scutarius/openconnect.json)/tcp+udp)" "OpenConnect active (ocserv, port $(jq -r '.port // 443' /etc/scutarius/openconnect.json)/tcp+udp)")"
else
    ok "$(t "OpenConnect deaktiviert (Standard; Aktivierung/Konfiguration in der WebGUI)" "OpenConnect disabled (default; enable/configure in the WebGUI)")"
fi

# ---------------------------------------------------------------------------
step "$(t "OpenVPN einrichten" "Configure OpenVPN")"
install -d -m 0700 -o root -g root /etc/openvpn/scutarius
for unit in scutarius-openvpn-user.service scutarius-openvpn-s2s-server.service 'scutarius-openvpn-client@.service' scutarius-openvpn-firewall.service; do
    install -m 0644 -o root -g root "$SRC/provision/systemd/$unit" "/etc/systemd/system/$unit"
done
# Earlier releases created OpenVPN user-VPN enabled by default. On upgrade,
# turn the untouched default off again (keep it if accounts, peers, clients or
# site-to-site connections exist).
if [[ -f /etc/scutarius/openvpn.json ]]; then
    /usr/bin/python3 - <<'PY'
import json, os, tempfile
from pathlib import Path
state = Path("/etc/scutarius")
path = state / "openvpn.json"
try:
    data = json.loads(path.read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(0)
if not isinstance(data, dict):
    raise SystemExit(0)
uv = data.get("user_vpn") if isinstance(data.get("user_vpn"), dict) else {}
s2s = data.get("s2s") if isinstance(data.get("s2s"), dict) else {}
def entry_count(name, key):
    try:
        raw = json.loads((state / name).read_text(encoding="utf-8"))
        value = raw.get(key) if isinstance(raw, dict) else None
        return len(value) if isinstance(value, (list, dict)) else 0
    except Exception:
        return 0
if (
    uv.get("enabled") is True
    and not s2s.get("enabled")
    and entry_count("openvpn-users.json", "users") == 0
    and entry_count("openvpn-s2s.json", "peers") == 0
    and entry_count("openvpn-s2s.json", "clients") == 0
):
    uv["enabled"] = False
    data["user_vpn"] = uv
    st = path.stat()
    fd, tmp_name = tempfile.mkstemp(dir=str(state), prefix=".tmp-openvpn-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        os.chmod(tmp_name, st.st_mode & 0o777)
        try:
            os.chown(tmp_name, st.st_uid, st.st_gid)
        except OSError:
            pass
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
PY
fi
systemctl daemon-reload
systemctl enable scutarius-openvpn-firewall.service >/dev/null 2>&1 || true
if ! /usr/local/sbin/scutarius-root openvpn-apply | tee /tmp/openvpn-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/openvpn-apply.json
    warn "$(t "OpenVPN konnte nicht vollstaendig angewendet werden" "OpenVPN could not be fully applied")"
fi
if systemctl is-active --quiet scutarius-openvpn-user.service; then
    ok "$(t "OpenVPN User-VPN aktiv (Port $(jq -r '.user_vpn.port // 1194' /etc/scutarius/openvpn.json)/$(jq -r '.user_vpn.proto // "udp"' /etc/scutarius/openvpn.json))" "OpenVPN User-VPN active (port $(jq -r '.user_vpn.port // 1194' /etc/scutarius/openvpn.json), $(jq -r '.user_vpn.proto // "udp"' /etc/scutarius/openvpn.json))")"
else
    ok "$(t "OpenVPN installiert (in der GUI deaktiviert)" "OpenVPN installed (disabled in the GUI)")"
fi

# ---------------------------------------------------------------------------
step "$(t "NTP (chrony) initialisieren" "Initialize NTP (chrony)")"
if ! /usr/local/sbin/scutarius-root ntp-apply | tee /tmp/ntp-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/ntp-apply.json
    die "$(t "NTP-Konfiguration konnte nicht angewendet werden" "NTP configuration could not be applied")"
fi
wait_active chrony 20 || die "$(t "chrony startet nicht" "chrony does not start")"
ok "$(t "NTP aktiv (chrony, Quellen aus /etc/scutarius/ntp.json)" "NTP active (chrony, sources from /etc/scutarius/ntp.json)")"

# ---------------------------------------------------------------------------
step "$(t "DNS-Filter einrichten" "Configure DNS filter")"
install -d -m 0755 /etc/systemd/system/dnsmasq.service.d
install -m 0644 -o root -g root "$SRC/provision/systemd/dnsmasq-startlimit.conf" \
    /etc/systemd/system/dnsmasq.service.d/10-scutarius-startlimit.conf
systemctl daemon-reload
if ! /usr/local/sbin/scutarius-root dns-filter-apply | tee /tmp/dnsfilter-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/dnsfilter-apply.json
    die "$(t "DNS-Filter konnte nicht angewendet werden" "DNS filter could not be applied")"
fi
ok "$(t "DNS-Filter bereit (enabled=$(jq -r '.enabled' /tmp/dnsfilter-apply.json), mode=$(jq -r '.mode' /tmp/dnsfilter-apply.json), Sperrdomains=$(jq -r '.effective_blocked' /tmp/dnsfilter-apply.json))" "DNS filter ready (enabled=$(jq -r '.enabled' /tmp/dnsfilter-apply.json), mode=$(jq -r '.mode' /tmp/dnsfilter-apply.json), blocked domains=$(jq -r '.effective_blocked' /tmp/dnsfilter-apply.json))")"

# ---------------------------------------------------------------------------
step "$(t "Ueberwachung einrichten" "Configure monitoring")"
if ! printf '{}' | /usr/local/sbin/scutarius-root monitoring-apply | tee /tmp/monitoring-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/monitoring-apply.json
    die "$(t "Ueberwachung konnte nicht angewendet werden" "Monitoring could not be applied")"
fi
ok "$(t "Ueberwachung bereit (SNMP=$(jq -r '.summary.snmp_enabled' /tmp/monitoring-apply.json), Remote-Syslog=$(jq -r '.summary.syslog_enabled' /tmp/monitoring-apply.json), Webhook=$(jq -r '.summary.webhook_enabled' /tmp/monitoring-apply.json))" "Monitoring ready (SNMP=$(jq -r '.summary.snmp_enabled' /tmp/monitoring-apply.json), remote syslog=$(jq -r '.summary.syslog_enabled' /tmp/monitoring-apply.json), webhook=$(jq -r '.summary.webhook_enabled' /tmp/monitoring-apply.json))")"

# ---------------------------------------------------------------------------
step "$(t "Multi-WAN einrichten" "Configure Multi-WAN")"
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-multiwan.service" \
    /etc/systemd/system/scutarius-multiwan.service
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-multiwan.timer" \
    /etc/systemd/system/scutarius-multiwan.timer
systemctl daemon-reload
if ! /usr/local/sbin/scutarius-root multiwan-apply | tee /tmp/multiwan-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/multiwan-apply.json
    die "$(t "Multi-WAN konnte nicht angewendet werden" "Multi-WAN could not be applied")"
fi
ok "$(t "Multi-WAN bereit (Modus $(jq -r '.mode' /tmp/multiwan-apply.json), Provider aktiv: $(jq -r '.active | join(",")' /tmp/multiwan-apply.json))" "Multi-WAN ready (mode $(jq -r '.mode' /tmp/multiwan-apply.json), active providers: $(jq -r '.active | join(",")' /tmp/multiwan-apply.json))")"

# ---------------------------------------------------------------------------
step "$(t "Geo-IP-Filter einrichten" "Configure Geo-IP filter")"
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-geoip.service" \
    /etc/systemd/system/scutarius-geoip.service
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-geoip.timer" \
    /etc/systemd/system/scutarius-geoip.timer
systemctl daemon-reload
systemctl enable --now scutarius-geoip.timer >/dev/null 2>&1 || true
if [[ -f /etc/scutarius/geoip.json ]]; then
    jq -e '.version == 1 and (.countries | type == "array")' /etc/scutarius/geoip.json >/dev/null 2>&1 \
        || die "$(t "geoip.json ungueltig" "geoip.json is invalid")"
fi
ok "$(t "Geo-IP-State bereit, taeglicher Update-Timer scutarius-geoip.timer aktiv" "Geo-IP state ready, daily update timer scutarius-geoip.timer active")"

step "$(t "IP-Blocklisten einrichten" "Configure IP blocklists")"
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-blocklists.service" \
    /etc/systemd/system/scutarius-blocklists.service
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-blocklists.timer" \
    /etc/systemd/system/scutarius-blocklists.timer
systemctl daemon-reload
systemctl enable --now scutarius-blocklists.timer >/dev/null 2>&1 || true
if [[ -f /etc/scutarius/blocklists.json ]]; then
    jq -e '.version == 1 and (.lists | type == "array")' /etc/scutarius/blocklists.json >/dev/null 2>&1 \
        || die "$(t "blocklists.json ungueltig" "blocklists.json is invalid")"
fi
ok "$(t "Blocklisten-State bereit, taeglicher Update-Timer scutarius-blocklists.timer aktiv" "Blocklist state ready, daily update timer scutarius-blocklists.timer active")"

# ---------------------------------------------------------------------------
step "$(t "Let's Encrypt / ACME einrichten" "Configure Let's Encrypt / ACME")"
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-acme-renew.service" \
    /etc/systemd/system/scutarius-acme-renew.service
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-acme-renew.timer" \
    /etc/systemd/system/scutarius-acme-renew.timer
systemctl daemon-reload
if ! /usr/local/sbin/scutarius-root acme-apply | tee /tmp/acme-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/acme-apply.json
    die "$(t "ACME-Renewal-Timer konnte nicht angewendet werden" "ACME renewal timer could not be applied")"
fi
ok "$(t "ACME-Renewal-Timer aktiv (Zertifikat: $(jq -r '.summary.cert_exists' /tmp/acme-apply.json))" "ACME renewal timer active (certificate: $(jq -r '.summary.cert_exists' /tmp/acme-apply.json))")"

# ---------------------------------------------------------------------------
step "$(t "Policy-Routing einrichten" "Configure policy routing")"
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-pbr.service" \
    /etc/systemd/system/scutarius-pbr.service
systemctl daemon-reload
if ! /usr/local/sbin/scutarius-root pbr-apply | tee /tmp/pbr-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/pbr-apply.json
    die "$(t "Policy-Routing konnte nicht angewendet werden" "Policy routing could not be applied")"
fi
ok "$(t "Policy-Routing bereit ($(jq -r '.summary.rules' /tmp/pbr-apply.json) Regeln, $(jq -r '.summary.enabled' /tmp/pbr-apply.json) aktiv)" "Policy routing ready ($(jq -r '.summary.rules' /tmp/pbr-apply.json) rules, $(jq -r '.summary.enabled' /tmp/pbr-apply.json) active)")"

# ---------------------------------------------------------------------------
step "$(t "Dynamic DNS einrichten" "Configure Dynamic DNS")"
if ! /usr/local/sbin/scutarius-root ddns-apply | tee /tmp/ddns-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/ddns-apply.json
    die "$(t "Dynamic DNS konnte nicht angewendet werden" "Dynamic DNS could not be applied")"
fi
ok "$(t "Dynamic DNS bereit ($(jq -r '.summary.entries' /tmp/ddns-apply.json) Eintraege, Timer $(jq -r '.timer' /tmp/ddns-apply.json))" "Dynamic DNS ready ($(jq -r '.summary.entries' /tmp/ddns-apply.json) entries, timer $(jq -r '.timer' /tmp/ddns-apply.json))")"

# ---------------------------------------------------------------------------
step "$(t "Kernel-Routen einrichten" "Configure kernel routes")"
if ! /usr/local/sbin/scutarius-root kernel-routes-apply | tee /tmp/kernel-routes-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/kernel-routes-apply.json
    die "$(t "Kernel-Routen konnten nicht angewendet werden" "Kernel routes could not be applied")"
fi
ok "$(t "Kernel-Routen bereit ($(jq -r '.applied' /tmp/kernel-routes-apply.json) aktiv, Dienst $(jq -r '.service' /tmp/kernel-routes-apply.json))" "Kernel routes ready ($(jq -r '.applied' /tmp/kernel-routes-apply.json) active, service $(jq -r '.service' /tmp/kernel-routes-apply.json))")"

# ---------------------------------------------------------------------------
step "$(t "Skripte/Cron und Netwatch einrichten" "Configure scripts/cron and Netwatch")"
install -d -o root -g scutarius -m 0751 /var/log/scutarius
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-netwatch.service" \
    /etc/systemd/system/scutarius-netwatch.service
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-netwatch.timer" \
    /etc/systemd/system/scutarius-netwatch.timer
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-vpnlog.service" \
    /etc/systemd/system/scutarius-vpnlog.service
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius-vpnlog.timer" \
    /etc/systemd/system/scutarius-vpnlog.timer
systemctl daemon-reload
systemctl enable --now scutarius-vpnlog.timer >/dev/null 2>&1 || true
if ! /usr/local/sbin/scutarius-root scripts-apply | tee /tmp/scripts-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/scripts-apply.json
    die "$(t "Skripte/Cron konnten nicht angewendet werden" "Scripts/cron could not be applied")"
fi
if ! /usr/local/sbin/scutarius-root netwatch-apply | tee /tmp/netwatch-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/netwatch-apply.json
    die "$(t "Netwatch konnte nicht angewendet werden" "Netwatch could not be applied")"
fi
ok "$(t "Skripte/Cron bereit ($(jq -r '.scripts' /tmp/scripts-apply.json) Skripte, $(jq -r '.jobs' /tmp/scripts-apply.json) Jobs), Netwatch-Timer aktiv" "Scripts/cron ready ($(jq -r '.scripts' /tmp/scripts-apply.json) scripts, $(jq -r '.jobs' /tmp/scripts-apply.json) jobs), Netwatch timer active")"

# ---------------------------------------------------------------------------
step "$(t "WebGUI-Dienst starten" "Start WebGUI service")"
install -m 0644 -o root -g root "$SRC/provision/systemd/scutarius.service" /etc/systemd/system/scutarius.service
systemctl daemon-reload
systemctl enable scutarius >/dev/null 2>&1
systemctl restart scutarius
wait_active scutarius 40 || {
    journalctl -u scutarius -n 30 --no-pager || true
    die "$(t "scutarius startet nicht" "scutarius does not start")"
}
ok "$(t "WebGUI laeuft auf https://${GUI_IP}:${GUI_PORT}" "WebGUI is running at https://${GUI_IP}:${GUI_PORT}")"

# ---------------------------------------------------------------------------
step "$(t "SSH konfigurieren, fail2ban, Logs und Updates" "Configure SSH, fail2ban, logs and updates")"
# SSH access policy is managed in the WebGUI (System -> SSH) and persisted in
# /etc/scutarius/ssh.json. The root helper renders 00-fw01.conf (first match
# wins over cloud-init drop-ins), validates with `sshd -t`, reloads a running
# ssh.service/sshd.service or leaves ssh.socket activation to the next login.
if ! /usr/local/sbin/scutarius-root ssh-apply | tee /tmp/ssh-apply.json | jq -e '.ok == true' >/dev/null; then
    cat /tmp/ssh-apply.json
    die "$(t "SSH-Konfiguration konnte nicht angewendet werden" "SSH configuration could not be applied")"
fi
SSH_AUTH_MODE=$(jq -r '.auth_mode // "key"' /tmp/ssh-apply.json)
if [[ "$SSH_AUTH_MODE" = "password" ]]; then
    ok "$(t "SSH: Passwort- und Schluessel-Authentifizierung aktiv (in der WebGUI konfiguriert)" "SSH: password and key authentication active (configured in the WebGUI)")"
else
    ok "$(t "SSH: nur Schluessel-Authentifizierung aktiv (Standard)" "SSH: key-only authentication active (default)")"
fi

install -m 0644 "$SRC/provision/fail2ban/scutarius.conf" /etc/fail2ban/filter.d/scutarius.conf
install -m 0644 "$SRC/provision/fail2ban/jail.local" /etc/fail2ban/jail.local
touch /var/log/scutarius/auth.log /var/log/scutarius/audit.log /var/log/scutarius/vpn.log
chown scutarius:adm /var/log/scutarius/auth.log /var/log/scutarius/audit.log /var/log/scutarius/vpn.log
chmod 0640 /var/log/scutarius/auth.log /var/log/scutarius/audit.log /var/log/scutarius/vpn.log
find /var/log/scutarius -maxdepth 1 -type f -name '*.log' -exec chgrp adm {} + 2>/dev/null || true
systemctl enable fail2ban >/dev/null 2>&1
systemctl restart fail2ban
ok "$(t "fail2ban aktiv (sshd + WebGUI)" "fail2ban active (sshd + WebGUI)")"

install -m 0644 "$SRC/provision/logrotate/scutarius" /etc/logrotate.d/scutarius
systemctl enable chrony >/dev/null 2>&1 || true

cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
systemctl enable unattended-upgrades >/dev/null 2>&1 || true
ok "$(t "Unattended-Upgrades aktiviert" "Unattended upgrades enabled")"

# ---------------------------------------------------------------------------
OC_ENABLED_SHOW=$(jq -r '.enabled // false' /etc/scutarius/openconnect.json 2>/dev/null || echo false)
OC_PORT_SHOW=$(jq -r '.port // 443' /etc/scutarius/openconnect.json 2>/dev/null || echo 443)

step "$(t "Abschlusspruefung" "Final verification")"
FAILED=0
check() {
    local label="$1"; shift
    if "$@" >/dev/null 2>&1; then ok "$label"; else warn "$(t "FEHLGESCHLAGEN: $label" "FAILED: $label")"; FAILED=1; fi
}
WG_ACTIVE_COUNT=$(jq -r '[.interfaces[]? | select(.enabled == true)] | length' /etc/scutarius/wireguard.json 2>/dev/null || echo 0)
IPSEC_ACTIVE_SHOW=$(jq -r 'if ((.psk // "") | length) > 0 or ((.connections // []) | length) > 0 then "true" else "false" end' /etc/scutarius/ipsec.json 2>/dev/null || echo false)
check "$(t "nftables aktiv" "nftables active")"        systemctl is-active --quiet nftables
check "$(t "Suricata aktiv" "Suricata active")"        systemctl is-active --quiet suricata
if [[ "${WG_ACTIVE_COUNT:-0}" -gt 0 ]]; then
    check "$(t "WireGuard aktiv" "WireGuard active")"   systemctl is-active --quiet wg-quick@wg0
else
    check "$(t "WireGuard deaktiviert (Standard)" "WireGuard disabled (default)")" bash -c '! systemctl is-active --quiet wg-quick@wg0'
fi
if [[ "${IPSEC_ACTIVE_SHOW:-false}" = "true" ]]; then
    check "$(t "strongSwan aktiv" "strongSwan active")"  systemctl is-active --quiet strongswan
else
    check "$(t "IPsec deaktiviert (Standard)" "IPsec disabled (default)")" bash -c '! systemctl is-active --quiet strongswan'
fi
check "$(t "WebGUI aktiv" "WebGUI active")"          systemctl is-active --quiet scutarius
check "$(t "IP-Forwarding" "IP forwarding")"         test "$(cat /proc/sys/net/ipv4/ip_forward)" = "1"
check "$(t "GUI HTTPS antwortet" "GUI HTTPS responds")"   curl -ksf --max-time 10 "https://${GUI_IP}:${GUI_PORT}/healthz"
SUR_MODE_INSTALL=$(jq -r '.mode // "ips"' /etc/scutarius/suricata.json 2>/dev/null || echo ips)
if [[ "$SUR_MODE_INSTALL" = "ids" ]]; then
    check "$(t "nftables ohne Queue (IDS)" "nftables without queue (IDS)")" bash -c "! nft list ruleset | grep -q 'queue flags bypass to 0'"
else
    check "$(t "nftables Queue-Regel" "nftables queue rule")"  bash -c "nft list ruleset | grep -q 'queue flags bypass to 0'"
fi
check "$(t "NAT-Masquerade" "NAT masquerade")"        bash -c "nft list ruleset | grep -q masquerade"
if [[ "$OC_ENABLED_SHOW" = "true" ]]; then
    check "$(t "OpenConnect aktiv" "OpenConnect active")" systemctl is-active --quiet ocserv
    check "$(t "OpenConnect Port ${OC_PORT_SHOW}/tcp" "OpenConnect port ${OC_PORT_SHOW}/tcp")" bash -c "nft list ruleset | grep -q 'tcp dport ${OC_PORT_SHOW} accept'"
    check "$(t "OpenConnect Port ${OC_PORT_SHOW}/udp" "OpenConnect port ${OC_PORT_SHOW}/udp")" bash -c "nft list ruleset | grep -q 'udp dport ${OC_PORT_SHOW} accept'"
else
    check "$(t "OpenConnect deaktiviert (Standard)" "OpenConnect disabled (default)")" bash -c '! systemctl is-active --quiet ocserv'
fi
check "$(t "OpenConnect Gruppen/PAM" "OpenConnect groups/PAM")" bash -c "test -x /usr/local/sbin/scutarius-vpn-auth && grep -q 'scutarius-vpn-auth' /etc/pam.d/ocserv && test -s /etc/ocserv/config-per-group/vpn-default && grep -qE '^passwd:.*extrausers' /etc/nsswitch.conf"
OVPN_STATE=/etc/scutarius/openvpn.json
OVPN_UV_ENABLED=$(jq -r '.user_vpn.enabled // false' "$OVPN_STATE" 2>/dev/null || echo false)
OVPN_UV_PORT=$(jq -r '.user_vpn.port // 1194' "$OVPN_STATE" 2>/dev/null || echo 1194)
OVPN_UV_PROTO=$(jq -r '.user_vpn.proto // "udp"' "$OVPN_STATE" 2>/dev/null || echo udp)
OVPN_S2S_ENABLED=$(jq -r '.s2s.enabled // false' "$OVPN_STATE" 2>/dev/null || echo false)
OVPN_S2S_PORT=$(jq -r '.s2s.port // 1195' "$OVPN_STATE" 2>/dev/null || echo 1195)
OVPN_S2S_PROTO=$(jq -r '.s2s.proto // "udp"' "$OVPN_STATE" 2>/dev/null || echo udp)
check "$(t "OpenVPN installiert" "OpenVPN installed")" command -v openvpn
check "$(t "OpenVPN Auth-Helfer" "OpenVPN auth helper")" test -x /usr/local/sbin/scutarius-openvpn-auth
check "$(t "OpenVPN-State" "OpenVPN state")" jq -e '.version == 1 and (.user_vpn | type == "object") and (.s2s | type == "object")' "$OVPN_STATE"
check "$(t "OpenVPN-Status" "OpenVPN status")" bash -c "/usr/local/sbin/scutarius-root openvpn-status | jq -e '.ok == true and (.settings | type == \"object\")' >/dev/null"
check "$(t "OpenVPN-PKI/Konfiguration" "OpenVPN PKI/configuration")" bash -c "test -s /etc/openvpn/scutarius/user-vpn.conf && test -s /etc/openvpn/scutarius/ca.crt && test -s /etc/openvpn/scutarius/tls-crypt.key && test -s /etc/openvpn/scutarius/dh.pem"
if [[ "$OVPN_UV_ENABLED" = "true" ]]; then
    check "$(t "OpenVPN User-VPN aktiv" "OpenVPN User-VPN active")" systemctl is-active --quiet scutarius-openvpn-user.service
    check "$(t "OpenVPN User-Port ${OVPN_UV_PORT}/${OVPN_UV_PROTO}" "OpenVPN user port ${OVPN_UV_PORT}/${OVPN_UV_PROTO}")" bash -c "nft list ruleset | grep -q '${OVPN_UV_PROTO} dport ${OVPN_UV_PORT} accept'"
else
    check "$(t "OpenVPN User-VPN deaktiviert (Standard)" "OpenVPN User-VPN disabled (default)")" bash -c '! systemctl is-active --quiet scutarius-openvpn-user.service'
fi
if [[ "$OVPN_S2S_ENABLED" = "true" ]]; then
    check "$(t "OpenVPN Site-to-Site aktiv" "OpenVPN Site-to-Site active")" systemctl is-active --quiet scutarius-openvpn-s2s-server.service
    check "$(t "OpenVPN S2S-Port ${OVPN_S2S_PORT}/${OVPN_S2S_PROTO}" "OpenVPN S2S port ${OVPN_S2S_PORT}/${OVPN_S2S_PROTO}")" bash -c "nft list ruleset | grep -q '${OVPN_S2S_PROTO} dport ${OVPN_S2S_PORT} accept'"
else
    check "$(t "OpenVPN Site-to-Site deaktiviert (Standard)" "OpenVPN Site-to-Site disabled (default)")" bash -c '! systemctl is-active --quiet scutarius-openvpn-s2s-server.service'
fi
check "$(t "NTP/chrony aktiv" "NTP/chrony active")"        systemctl is-active --quiet chrony
check "$(t "State-Schema migriert" "State schema migrated")"   bash -c "jq -e '.version >= 29' /etc/scutarius/schema.json"
check "$(t "DNS-Filter-State" "DNS filter state")"         jq -e '.version == 1 and (.enabled | type == "boolean") and (.mode == "nullip" or .mode == "nxdomain") and (.custom_block | type == "array") and (.custom_allow | type == "array") and (.sources | type == "array")' /etc/scutarius/dns-filter.json
check "$(t "DNS-Filter-Drop-in" "DNS filter drop-in")"       bash -c "test -f /etc/dnsmasq.d/scutarius-filter.conf && dnsmasq --test -C /etc/dnsmasq.d/scutarius-filter.conf"
check "$(t "Blocklisten-State" "Blocklist state")"        jq -e '.version == 1 and (.lists | type == "array")' /etc/scutarius/blocklists.json
check "$(t "Geo-IP-State" "Geo-IP state")"                jq -e '.version == 1 and (.countries | type == "array")' /etc/scutarius/geoip.json
check "$(t "Geo-IP-Update-Timer" "Geo-IP update timer")"  systemctl is-enabled --quiet scutarius-geoip.timer
check "$(t "Blocklisten-Update-Timer" "Blocklist update timer")" systemctl is-enabled --quiet scutarius-blocklists.timer
check "$(t "Suricata-Drop-conf" "Suricata drop.conf")"       test -f /etc/suricata/drop.conf
check "$(t "Monitoring-State" "Monitoring state")"         jq -e '.version == 1 and (.snmp | type == "object") and (.syslog | type == "object") and (.webhook | type == "object")' /etc/scutarius/monitoring.json
check "$(t "Monitoring-Status" "Monitoring status")"        bash -c "/usr/local/sbin/scutarius-root monitoring-status | jq -e '.ok == true and (.summary | type == \"object\")' >/dev/null"
check "$(t "MultiWAN-State" "Multi-WAN state")"           jq -e '.version == 1 and (.mode == "failover" or .mode == "balance") and (.providers | type == "array")' /etc/scutarius/multiwan.json
check "$(t "MultiWAN-Status" "Multi-WAN status")"          bash -c "/usr/local/sbin/scutarius-root multiwan-status | jq -e '.ok == true and (.summary | type == \"object\")' >/dev/null"
check "$(t "PKI-State" "PKI state")"                jq -e '.version == 1 and (.certificates | type == "array")' /etc/scutarius/pki.json
check "$(t "PKI-Status" "PKI status")"               bash -c "/usr/local/sbin/scutarius-root pki-status | jq -e '.ok == true and (.summary | type == \"object\")' >/dev/null"
check "$(t "IPsec-S2S-State" "IPsec S2S state")"          jq -e '.version == 2 and (.connections | type == "array")' /etc/scutarius/ipsec.json
check "$(t "IPsec-Profile-State" "IPsec profile state")"       jq -e '.version == 1 and (.proposals | type == "array") and (.profiles | type == "array")' /etc/scutarius/ipsec-profiles.json
check "$(t "DDNS-State" "DDNS state")"                jq -e '.version == 1 and (.entries | type == "array")' /etc/scutarius/ddns.json
check "$(t "Dynamic-DNS-Timer aktiv" "Dynamic DNS timer active")"   systemctl is-active --quiet scutarius-ddns.timer
check "$(t "Kernel-Routen-State" "Kernel route state")"       jq -e '.version == 1 and (.routes | type == "array")' /etc/scutarius/kernel-routes.json
check "$(t "Kernel-Routen-Dienst" "Kernel route service")"      systemctl is-enabled --quiet scutarius-kernel-routes.service
check "$(t "WireGuard-State" "WireGuard state")"           jq -e '.version == 2 and (.interfaces | type == "array") and (.peers | type == "array")' /etc/scutarius/wireguard.json
check "$(t "Backup-Zeitplan-State" "Backup schedule state")"      jq -e '.version == 1 and (.enabled | type == "boolean") and (.interval_hours >= 1 and .interval_hours <= 168) and (.retention_keep >= 1 and .retention_keep <= 1000)' /etc/scutarius/backup-schedule.json
check "$(t "Backup-Zeitplan-Status" "Backup schedule status")"     bash -c "/usr/local/sbin/scutarius-root config-backup-status | jq -e '.ok == true and (.schedule | type == \"object\")' >/dev/null"
check "$(t "Backup-Timer-Units" "Backup timer units")"         bash -c "test -f /etc/systemd/system/scutarius-config-backup.service && test -f /etc/systemd/system/scutarius-config-backup.timer"
check "$(t "Resolver (/etc/resolv.conf)" "Resolver (/etc/resolv.conf)")" bash -c "test -f /etc/resolv.conf && ! test -L /etc/resolv.conf && grep -q '^nameserver ' /etc/resolv.conf && ! systemctl is-active --quiet systemd-resolved"
check "$(t "ACME-State" "ACME state")"               jq -e '.version == 1 and (.domains | type == "array") and (.targets | type == "object")' /etc/scutarius/acme.json
check "$(t "ACME-Status" "ACME status")"              bash -c "/usr/local/sbin/scutarius-root acme-status | jq -e '.ok == true and (.summary | type == \"object\")' >/dev/null"
check "$(t "certbot vorhanden" "certbot present")"        command -v certbot
check "$(t "PBR-State" "PBR state")"                jq -e '.version == 1 and (.rules | type == "array")' /etc/scutarius/pbr.json
check "$(t "PBR-Status" "PBR status")"               bash -c "/usr/local/sbin/scutarius-root pbr-status | jq -e '.ok == true and (.summary | type == \"object\")' >/dev/null"
check "$(t "Cron-Dienst aktiv" "Cron service active")"       systemctl is-active --quiet cron
check "$(t "Netwatch-Timer aktiv" "Netwatch timer active")"    systemctl is-active --quiet scutarius-netwatch.timer
check "$(t "Skript/Cron-State" "Script/cron state")"       jq -e '.version == 1 and (.scripts | type == "array") and (.jobs | type == "array")' /etc/scutarius/scripts.json
check "$(t "Netwatch-State" "Netwatch state")"          jq -e '.version == 1 and (.monitors | type == "array")' /etc/scutarius/netwatch.json
check "$(t "Diagnose-Tools" "Diagnostic tools")"          bash -c "command -v nmap && command -v conntrack && command -v tcpdump && command -v mtr && command -v dig && command -v ping"
check "$(t "Audit-Log vorhanden" "Audit log present")"     test -f /var/log/scutarius/audit.log
check "$(t "keepalived installiert" "keepalived installed")"  command -v keepalived
check "$(t "mstpd/mstpctl fuer RSTP" "mstpd/mstpctl for RSTP")" bash -c "command -v mstpd && command -v mstpctl && test -x /usr/sbin/bridge-stp"
check "$(t "ethtool installiert" "ethtool installed")"     command -v ethtool
if [[ "$(jq -r '.needed // false' /tmp/routing-apply.json 2>/dev/null)" == "true" ]]; then
    check "$(t "FRR aktiv" "FRR active")"               systemctl is-active --quiet frr
    check "$(t "FRR-Daemons laufen" "FRR daemons running")"      bash -c 'for d in $(jq -r ".daemons[]" /tmp/routing-apply.json); do pgrep -x "$d" >/dev/null || exit 1; done'
else
    check "$(t "FRR deaktiviert (keine Routing-Konfiguration)" "FRR disabled (no routing configuration)")" bash -c '! systemctl is-active --quiet frr && ! systemctl is-enabled --quiet frr'
fi
check "$(t "FRR-Konfiguration" "FRR configuration")"       bash -c "vtysh -C -f /etc/frr/frr.conf"
check "$(t "QoS-Dienst aktiv" "QoS service active")"        systemctl is-active --quiet scutarius-qos
check "$(t "QoS-Helfer vorhanden" "QoS helper present")"    test -x /usr/local/sbin/scutarius-qos-apply
if [[ ${CLUSTER_ENABLED:-0} -eq 1 ]]; then
    if /usr/local/sbin/scutarius-root cluster-vrrp-notify >/tmp/cluster-vrrp-notify.json 2>/tmp/cluster-vrrp-notify.err; then
        ok "$(t "Cluster-Dienste an VRRP-Rolle angepasst" "Cluster services reconciled with VRRP role")"
    else
        warn "$(t "Cluster-Dienstabgleich nach Update fehlgeschlagen" "Cluster service reconcile after update failed")"
    fi
fi

cat >/etc/motd <<EOF

  fw01 - Firewall / Router / VPN Gateway
  ---------------------------------------
  WebGUI : https://${GUI_IP}:${GUI_PORT}
  GUI    : ${ADMIN_USER}
  SSH    : fwadmin
  LAN    : ${LAN_IF} ${LAN_IP} (${LAN_NET})
  WAN    : ${WAN_IF}
  VPN    : WireGuard/IPsec/OpenVPN/OpenConnect (Standard aus, Konfiguration in der WebGUI)
  IDS/IPS: Suricata inline (NFQUEUE 0)

EOF

printf '\n'
if [[ $UPDATE_MODE -eq 1 ]]; then
    if [[ $FAILED -eq 0 ]]; then
        printf '%s%s%s\n\n' "$C_OK" "$(t "Update erfolgreich." "Update successful.")" "$C_OFF"
    else
        printf '%s%s%s\n\n' "$C_WARN" "$(t "Update mit Warnungen beendet - siehe oben." "Update finished with warnings - see above.")" "$C_OFF"
    fi
elif [[ $FAILED -eq 0 ]]; then
    printf '%s%s%s\n\n' "$C_OK" "$(t "Provisioning erfolgreich." "Provisioning successful.")" "$C_OFF"
else
    printf '%s%s%s\n\n' "$C_WARN" "$(t "Provisioning mit Warnungen beendet - siehe oben." "Provisioning finished with warnings - see above.")" "$C_OFF"
fi
printf '  %s : https://%s:%s  (%s: %s' "$(t "WebGUI" "WebGUI")" "$GUI_IP" "$GUI_PORT" "$(t "Benutzer" "user")" "$ADMIN_USER"
if [[ $SHOW_ADMIN_PASS -eq 1 ]]; then
    printf ' / %s: %s' "$(t "generiertes Passwort" "generated password")" "$ADMIN_PASS"
fi
printf ')\n'
if [[ "${WG_ACTIVE_COUNT:-0}" -gt 0 ]]; then
    printf '  %s: %s\n' "$(t "WireGuard         " "WireGuard         ")" "$(t "aktiv (Endpoint $LAN_IP:$WG_PORT)" "active (endpoint $LAN_IP:$WG_PORT)")"
else
    printf '  %s: %s\n' "$(t "WireGuard         " "WireGuard         ")" "$(t "deaktiviert (Standard; Aktivierung/Konfiguration in der WebGUI)" "disabled (default; enable/configure in the WebGUI)")"
fi
if [[ "${IPSEC_ACTIVE_SHOW:-false}" = "true" ]]; then
    printf '  %s: %s\n' "$(t "IPsec             " "IPsec             ")" "$(t "aktiv (Site-to-Site, VTI/Policy pro Verbindung)" "active (site-to-site, VTI/policy per connection)")"
else
    printf '  %s: %s\n' "$(t "IPsec             " "IPsec             ")" "$(t "deaktiviert (Standard; Konfiguration in der WebGUI)" "disabled (default; configure in the WebGUI)")"
fi
if [[ "$OC_ENABLED_SHOW" = "true" ]]; then
    printf '  %s: %s\n' "$(t "OpenConnect       " "OpenConnect       ")" "$(t "https://<WAN-IP>:$OC_PORT_SHOW  (keine Standard-Benutzer; Konten in der WebGUI anlegen)" "https://<WAN-IP>:$OC_PORT_SHOW  (no default users; create accounts in the WebGUI)")"
else
    printf '  %s: %s\n' "$(t "OpenConnect       " "OpenConnect       ")" "$(t "deaktiviert (Standard; Aktivierung/Konfiguration in der WebGUI)" "disabled (default; enable/configure in the WebGUI)")"
fi
OVPN_UV_STATE_DE="aus"
OVPN_UV_STATE_EN="off"
if [[ "${OVPN_UV_ENABLED:-false}" = "true" ]]; then OVPN_UV_STATE_DE="aktiv"; OVPN_UV_STATE_EN="active"; fi
OVPN_S2S_STATE_DE="aus"
OVPN_S2S_STATE_EN="off"
if [[ "${OVPN_S2S_ENABLED:-false}" = "true" ]]; then OVPN_S2S_STATE_DE="aktiv"; OVPN_S2S_STATE_EN="active"; fi
if [[ "$OVPN_UV_STATE_DE" = "aktiv" || "$OVPN_S2S_STATE_DE" = "aktiv" ]]; then
    if systemctl is-active --quiet scutarius-openvpn-user.service || systemctl is-active --quiet scutarius-openvpn-s2s-server.service; then
        printf '  %s: %s\n' "$(t "OpenVPN           " "OpenVPN           ")" "$(t "aktiv (User-VPN ${OVPN_UV_PORT}/${OVPN_UV_PROTO}: ${OVPN_UV_STATE_DE}; Site-to-Site: ${OVPN_S2S_STATE_DE})" "active (user VPN ${OVPN_UV_PORT}/${OVPN_UV_PROTO}: ${OVPN_UV_STATE_EN}; site-to-site: ${OVPN_S2S_STATE_EN})")"
    else
        printf '  %s: %s\n' "$(t "OpenVPN           " "OpenVPN           ")" "$(t "aktiviert, aber Dienst nicht aktiv (in der WebGUI pruefen)" "enabled, but service not active (check in the WebGUI)")"
    fi
else
    printf '  %s: %s\n' "$(t "OpenVPN           " "OpenVPN           ")" "$(t "deaktiviert (Standard; Aktivierung/Konfiguration in der WebGUI)" "disabled (default; enable/configure in the WebGUI)")"
fi
if [[ $SHOW_ADMIN_PASS -eq 1 ]]; then
    printf '  %s\n' "$(t "Hinweis: Generierte Geheimnisse werden nur jetzt angezeigt. Bitte sicher speichern und danach aendern." "Note: generated secrets are shown only now. Store them safely and change them afterwards.")"
fi
if [[ -n "${PREINSTALL_BACKUP:-}" ]]; then
    printf '  %s: %s\n' "$(t "Backup vor Installation" "Pre-install backup")" "$PREINSTALL_BACKUP"
fi
printf '\n'
