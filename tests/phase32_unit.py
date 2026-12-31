"""Phase 32 unit tests: interactive console installer and pre-install backup."""

from __future__ import annotations

import re
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
install_text = (repo / "provision" / "install.sh").read_text(encoding="utf-8")
wizard_path = repo / "provision" / "console_wizard.sh"
wizard_text = wizard_path.read_text(encoding="utf-8") if wizard_path.exists() else ""
readme = (repo / "README.md").read_text(encoding="utf-8")
FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


check("console wizard file exists", wizard_path.is_file() and len(wizard_text) > 3000)
check(
    "install.sh supports --help, --interactive, --non-interactive, --dry-run, --backup-only",
    all(
        token in install_text
        for token in (
            "usage() {",
            "--interactive",
            "--non-interactive",
            "--dry-run",
            "--backup-only",
            "-h|--help",
            'SCUTARIUS_INTERACTIVE:-auto',
            'source "$SCRIPT_DIR/console_wizard.sh"',
        )
    ),
)
check(
    "auto interactive only on a real terminal (tty stdin/stdout)",
    'if [[ -t 0 && -t 1 ]]; then WIZARD=1; else WIZARD=0; fi' in install_text
    and "SCUTARIUS_INTERACTIVE muss auto, 1 oder 0 sein" in install_text,
)
check(
    "installer runs wizard or validates non-interactive env before any backup/install",
    "if [[ $WIZARD -eq 1 ]]; then\n    wizard_run\nelse\n    if ! wiz_validate_all; then" in install_text
    and "create_preinstall_backup" in install_text
    and "wizard_apply_bootstrap_netplan" in install_text
    and "if [[ $DRY_RUN -eq 1 ]]; then" in install_text,
)
check(
    "hostname/FQDN are configurable and used in initial config/TLS",
    'SITE_HOSTNAME="${SCUTARIUS_HOSTNAME:-fw01}"' in install_text
    and 'SITE_FQDN="${SCUTARIUS_FQDN:-${SITE_HOSTNAME}.lan}"' in install_text
    and 'SITE_HOSTNAME="$SITE_HOSTNAME" SITE_FQDN="$SITE_FQDN" GUI_PORT="$GUI_PORT"' in install_text
    and '"hostname": os.environ.get("SITE_HOSTNAME") or "fw01"' in install_text
    and '"fqdn": os.environ.get("SITE_FQDN") or "fw01.lan"' in install_text
    and 'DNS:${SITE_HOSTNAME},DNS:${SITE_FQDN}' in install_text,
)
check(
    "wizard asks hostname/FQDN, WAN/LAN interfaces, LAN IP/net, GUI port, admin (no WG/IPsec prompts)",
    all(
        token in wizard_text
        for token in (
            'wiz_pick_interface "$(t "WAN-Interface" "WAN interface")"',
            'wiz_pick_interface "$(t "LAN-Interface" "LAN interface")"',
            "LAN-IPv4 mit Prefix",
            "LAN-IPv6 mit Prefix",
            "Management-Interface",
            "Bridge-Name",
            "DHCP-Start-IP",
            "DHCP-End-IP",
            "DHCP-Lease-Zeit",
            "DNS-Server auf dem LAN-Interface",
            "DNS-Upstream-Server",
            "HTTPS-Port der WebGUI",
            "Admin-Benutzername",
            "Admin-Passwort fuer",
            "wiz_print_summary",
            "wiz_check_ssh_key",
            "Installation jetzt starten?",
        )
    )
    and "WireGuard-Netz (privates IPv4-CIDR)" not in wizard_text
    and "WireGuard-UDP-Port" not in wizard_text
    and "Globaler IPsec-PSK" not in wizard_text
    and 'name="WireGuard"' not in wizard_text,
)
check(
    "wizard detects existing interfaces and offers numbered/name selection",
    "wiz_iface_names()" in wizard_text
    and "wiz_list_ifaces()" in wizard_text
    and "WAN- und LAN-Interface muessen verschieden sein" in wizard_text
    and "Erkannte Netzwerk-Interfaces" in wizard_text
    and "[Default-Route]" in wizard_text,
)
check(
    "interactive validation rejects bad values with clear messages",
    "Ungueltiger Hostname" in wizard_text
    and "Ungueltiger FQDN" in wizard_text
    and "LAN-IP $LAN_IP liegt nicht in LAN-Netz" in wizard_text
    and "GUI-Port muss zwischen 1024 und 65535 liegen" in wizard_text
    and "WireGuard-Netz: $WG_NET" in wizard_text
    and "Mindestens 8 Zeichen erforderlich" in wizard_text
    and "Eingaben stimmen nicht ueberein" in wizard_text,
)
check(
    "wizard offers optional bootstrap netplan when LAN IP is not active",
    "Bootstrap-Netzplan jetzt schreiben und anwenden" in wizard_text
    and "WAN-Interface $WAN_IF per DHCPv4 konfigurieren?" in wizard_text
    and "install_form_json()" in wizard_text
    and "install_form_json" in install_text
    and "interfaces-apply-initial" in install_text
    and "wizard_apply_bootstrap_netplan()" in wizard_text
    and "netplan generate" in wizard_text
    and "netplan apply" in wizard_text
    and "netplan-${ts}" in wizard_text
    and "SSH_CONNECTION" in wizard_text,
)
check(
    "secrets are read hidden, confirmed and never defaulted; summary shows default-off VPNs",
    "read -r -s first" in wizard_text
    and "read -r -s second" in wizard_text
    and "leer = automatisch erzeugen" in wizard_text
    and "Passwort wird zufaellig erzeugt" in wizard_text
    and "kein Standardbenutzer" in wizard_text
    and '$(t "WireGuard             " "WireGuard             ")' in wizard_text
    and "Standard deaktiviert (bestehende Konfiguration bleibt erhalten)" in wizard_text
    and "Standard deaktiviert bis Konfiguration in der WebGUI" in wizard_text
    and "WireGuard, IPsec, OpenVPN und OpenConnect sind standardmaessig deaktiviert" in wizard_text
    and "Standard deaktiviert bis Konfiguration in der WebGUI (kein Standardbenutzer, Konten dort anlegen)" in wizard_text,
)
check(
    "pre-install backup collects state, PKI, VPN, network and system configs",
    "create_preinstall_backup()" in wizard_text
    and "/var/backups/scutarius/preinstall-${stamp}.tar.gz" in wizard_text
    and "umask 077" in wizard_text
    and "chmod 0600" in wizard_text
    and "preinstall-latest.tar.gz" in wizard_text
    and all(
        token in wizard_text
        for token in (
            "etc/scutarius etc/netplan etc/wireguard etc/swanctl",
            "etc/strongswan.d etc/ocserv",
            "etc/surica",
            "var/lib/extrausers",
            "etc/ssh etc/hosts etc/hostname",
            "/usr/local/sbin/scutarius-*",
            "etc/systemd/system/scutarius-config-backup.service",
        )
    ),
)
check(
    "installer prints backup hint/location and backup-only output",
    "Pre-Installations-Backup: $file" in wizard_text
    and "Pre-Installations-Backup" in install_text
    and "Pre-install backup" in install_text
    and "Backup vor Installation" in install_text
    and "Pre-Installations-Backup" in wizard_text
    and "Pre-install backup" in wizard_text,
)
check(
    "SSH key warning before disabling password login",
    "Kein SSH-Public-Key gefunden" in wizard_text
    and "Trotzdem ohne SSH-Key fortfahren?" in wizard_text
    and "Abgebrochen: bitte zuerst einen SSH-Public-Key hinterlegen" in wizard_text,
)
check(
    "README documents simple interactive install, backup and non-interactive mode",
    "sudo bash provision/install.sh" in readme
    and "interaktiv" in readme.lower()
    and "/var/backups/scutarius/" in readme
    and "--backup-only" in readme
    and "--non-interactive" in readme
    and "preinstall-latest.tar.gz" in readme,
)
check(
    "no hardcoded default password or OpenConnect default user added",
    "OC_USER" not in install_text
    and "OC_PASS" not in install_text
    and "vpnuser" not in install_text
    and "admin123" not in install_text.lower()
    and "password123" not in install_text.lower(),
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 32 unit tests passed.")
