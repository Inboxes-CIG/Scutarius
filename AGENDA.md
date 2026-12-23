# Scutarius - Agenda

Stand: nach Phase 63 (Version 0.8.23; Patch-Versionierung: nur die letzte Stelle wird erhöht; IPv6-OpenConnect + Routing-Filter + DHCP/DNS-Umbau + IDS-/Interface-/Installer-Update + Blocklisten/Regelkategorien + Deutsch/Englisch + Geo-IP/Mehrfach-WAN-IPs/OpenConnect-Bind-IP)

## Offen

- [ ] Aktuell keine offenen Punkte aus der bisherigen Agenda.

## Erledigt

- **Phase 28 - WireGuard-Feinschliff**: Schlüsselrotation pro Interface/Peer,
  JSON-Import/Export, Read-only ohne Schlüssel/Konfigurationen.
- **Phase 29 - Backup & Restore**: optional zeitgesteuerte Backups per
  Systemd-Timer und Retention-Policy.
- **Phase 30 - IPsec**: nur Site-to-Site/LAN-to-LAN, kein Roadwarrior und keine
  vorgefertigten Verbindungen; pro Verbindung VTI (route-based) oder
  Policy-based wählbar.
- **Phase 31 - OpenConnect**: kein Standard-/Default-Benutzer mehr.
- **Phase 32 - Installer**: interaktiver Konsolen-Assistent (ohne WireGuard-/IPsec-Abfragen), optionaler Bootstrap-Netzplan und automatisches Pre-Installations-Backup.
- **Phase 33 - VPN-Standard aus**: WireGuard und IPsec sind nach Neuinstallation deaktiviert, bis sie in der WebGUI konfiguriert werden; bestehende Konfigurationen bleiben erhalten.
- **Phase 34 - OpenConnect IPv6**: optionales globales IPv6-ULA-Netz und automatische/eigene IPv6-Pools pro Gruppe, IPv6-Routen/-DNS/-Filter inkl. ICMPv6 sowie NAT66 für VPN-Clients ins WAN.
- **Phase 35 - BGP-/OSPF-Filter**: Prefix-Listen direkt pro BGP-Neighbor eingehend/ausgehend sowie OSPFv2-/OSPFv3-Area-Filter (in/out) zum Steuern der zwischen Areas annoncierten Netze.
- **Phase 36 - Installer-Fix**: Suricata-Initialzustand nutzt das konfigurierte WAN-Interface (kein festes `wan0`); alte IPS-Zustände werden repariert, `firewall-apply` blockiert nicht mehr bei inaktivem IDS-Interface.
- **Phase 37 - SSH-Fix**: SSH-Härtung lädt nur einen aktiven `ssh.service` neu; bei socket-aktiviertem SSH (`ssh.socket`, Ubuntu 26.04) wird die neue Konfiguration bei der nächsten Verbindung gelesen. `verify.sh` akzeptiert Service oder Socket.
- **Phase 38 - DHCP/DNS-Umbau**: eigener DHCP-Menüpunkt mit Tabs für DHCPv4, IPv6/SLAAC, statische und aktuelle Leases (dnsmasq + Kea); DNS-Server pro Interface unter DNS; Interface-Editor ohne DHCP/DNS-Konfiguration.
- **Phase 39 - IDS-Alerts, Interface-Namen und Installer-Update**: eigener Alerts-Tab mit Filter nach Aktion/Quelle/Ziel, SID und Interface-Fallback; optionale Anzeigenamen/Aliase pro Interface plus Firewall-Auswahl mit Zone/Typ; `install.sh --update` aktualisiert bestehende Installationen ohne Abfragen und bewahrt Konfiguration, Benutzer, Zertifikate und States.
- **Phase 40 - IP-Blocklisten und Regelkategorien**: Blocklisten-Seite mit HTTP/HTTPS-Feeds (Vorlagen FireHOL/Spamhaus/Feodo), automatischem nftables-Drop in Input/Forward/Output und täglichem Update-Timer; Suricata-Regelkategorien mit Drop-Overrides über `suricata-update --drop-conf`.
- **Phase 41 - Deutsch/Englisch, Umlaut-Fix und Standard-Blocklisten**: Installer standardmäßig Englisch, `--de` für Deutsch; WebGUI-Umschaltung DE/EN inkl. Login; korrekte UTF-8-Umlaute; übliche Blocklisten deaktiviert vorkonfiguriert (Migration Schema 23); Produktversion 0.8.1 mit Patch-Versionierung.
- **Phase 42 - Virtuelle NICs / virtio (Proxmox/KVM)**: Der L2-Helfer prüft vor `ethtool -s ... autoneg on`, ob die NIC Autonegotiation unterstützt; bei virtio (`ens18`) wird der Aufruf übersprungen statt die Ersteinrichtung abzubrechen. Produktversion 0.8.2.
- **Phase 43 - Geo-IP, mehrere WAN-IPs, OpenConnect-Bind-IP, Installer-Topologie/DHCP/DNS und Default-Firewall**: Geo-IP-Länderfilter mit ipdeny-Feeds, nftables-Sets und täglichem Timer; mehrere IPv4-/IPv6-Adressen pro Interface inkl. DHCP-Kombination und Auswahl `name: IP` in Firewall/NAT (DNAT optional mit `ext_ip`); OpenConnect wahlweise an eine WAN-IP gebunden (`listen-host`, Port auf anderen WAN-IPs frei); der Konsolen-Installer fragt die komplette Erststart-Topologie plus DHCPv4 und DNS ab, übernimmt `interfaces.json` und wendet Netplan/Firewall/dnsmasq an (GUI-Ersteinrichtungsassistent entfernt); eigene Basis-Default-Firewall; Produktversion 0.8.3.
- **Phase 44 - Standardregeln einzeln in der GUI und Geo-IP-Komfortfunktion**: Default-Firewallregeln sind einzelne, bearbeitbare Regeln in der Filter-Tabelle (Badge Standard, Wiederherstellen-Button, neue Felder ICMP-Typen/Hop-Limit/HIP/@bad_ipv6, feste Hook-Positionen, Schema 25); Geo-IP lädt fehlende Feeds beim Speichern automatisch und zeigt Warnhinweise bei deaktiviertem Filter/fehlenden Netzen. Produktversion 0.8.4.
- **Phase 45 - Geo-IP-Ländersuche und Suricata-Systemd-Warnung**: Suchfeld filtert nach deutschen/englischen Ländernamen und ISO-Code mit lokalisierten Namen und Leerhinweis; statische Assets mit Versions-Query; lokale Suricata-Unit ohne PIDFile beseitigt die wiederholte /var/run-Warnung bei daemon-reload (Installer, Root-Helfer, Backups). Produktversion 0.8.5.
- **Phase 46 - Let's Encrypt mit aktivem Port-80-DNAT**: Ausstellung/Erneuerung pausiert passende TCP/80-DNAT-Regeln automatisch in der Live-Firewall, setzt temporär Input-Accept für HTTP-01 und stellt danach den unveränderten Firewall-State wieder her; GUI-Meldungen und PKI-Seite dokumentieren das. Produktversion 0.8.6.
- **Phase 47 - systemd-resolved deaktivieren und /etc/resolv.conf verwalten**: systemd-resolved.service/.socket werden gestoppt/deaktiviert/maskiert, tmpfiles-Override verhindert den Stub-Symlink, /etc/resolv.conf wird statisch aus WAN-DNS bzw. DNS-Upstreams geschrieben; Installer/Update, Netzwerk-Apply und verify.sh integriert. Produktversion 0.8.7.
- **Phase 48 - Aufbereitete Suricata-EVE-Ansicht**: neuer EVE-Log-Tab mit 300 neuesten Events aus eve.json (ohne stats, stats gezielt), typspezifischen Zusammenfassungen, Filtern nach Typ/Quelle/Ziel/Volltext und aufklappbarem Roh-JSON; rückwärts lesender Tail-Reader mit Stats-Skip und 64-MB-Limit auch für Alerts. Produktversion 0.8.8.
- **Phase 49 - OpenConnect-Gruppenfilter und DNS-Zugriff**: Gruppen-Filterregeln zusätzlich in der Input-Chain (Firewall-eigene Dienste wie DNS UDP/TCP 53); dnsmasq bindet bei aktivem OpenConnect an vpns* und wird bei jedem OpenConnect-Apply aktualisiert; GUI-Hinweis. Produktversion 0.8.9.
- **Phase 50 - Suricata-Start auf langsamen CPUs**: Ready-Timeout von 50 s auf 300 s erhöht (Env SCUTARIUS_SURICATA_READY_TIMEOUT, 30–1800 s), Log-Tail per Seek, längere Timeouts für suricata -T/update/reload/Web-Apply; 100 % CPU beim Regelladen ist normal. Produktversion 0.8.10.
- **Phase 51 - FQDN statt fw01 und eigener TOTP-Tab**: TOTP-Issuer (`<FQDN> VPN`), RADIUS-NAS-ID, Site-to-Site-Lokale-ID und PKI-CA-Prefill nutzen die konfigurierte FQDN; OpenConnect-Tabs RADIUS und TOTP getrennt (alte auth-URLs kompatibel). Produktversion 0.8.11.
- **Phase 52 - Geo-IP-Allowlist**: Geo-IP-Modus Blocklist/Allowlist; Allowlist lässt nur ausgewählte Länder zu und nimmt private/LAN-/VPN-/Link-Local-Netze aus; Fail-open je IP-Familie ohne Feed, GUI-Moduswahl/Status/Warnung, Mindestanforderung Land bei aktiver Allowlist. Produktversion 0.8.12.
- **Phase 53 - Externer GUI-Zugriff und Block-Log**: System-Tab GUI-Zugriff mit Quell-IP/CIDR-Allowlist für WAN (nftables WAN-Accepts, Listener nur bei aktivem Zugriff auf 0.0.0.0/::, Neustart bei Moduswechsel); Block-Log unter /logs?tab=blocks mit nftables-Drop-/Regel-Logging (ratenbegrenzt) und Grund-Anzeige. Produktversion 0.8.13.
- **Phase 54 - Geo-IP-Whitelist**: Einzelne IPv4/IPv6-IPs/CIDRs (max. 256, kein /0) immer vom Geo-IP-Drop ausnehmen (Blocklist/Allowlist, Quelle/Ziel), nftables-Sets geo_whitelist_ipv4/ipv6, GUI-Textfeld/Status, Persistenz und Audit. Produktversion 0.8.14.
- **Phase 55 - Geo-IP nur für eingehende Verbindungen**: Geo-IP Blocklist/Allowlist prüft nur eingehende neue Verbindungen anhand der Quell-IP (ct state new) in input/forward; keine Ziel-/Output-Filterung, ausgehende Verbindungen/Replies bleiben unberührt; Whitelist/Lokalausnahmen bleiben. Produktversion 0.8.15.
- **Phase 56 - GUI-Update**: System-Tab Update mit Versionsprüfung gegen GitHub main, sicherem Archiv-Download/-Extraktion, Hintergrundinstallation per transienter systemd-Unit (install.sh --update), Status/Log/Auto-Refresh und Audit. Produktversion 0.8.16.
- **Phase 57 - Torch/Conntrack**: nf_conntrack_acct persistent und zur Laufzeit aktiviert, laengerer conntrack-Timeout und /proc/net/nf_conntrack-Fallback, Parser mit Paket-/Byte-Zaehlern. Produktversion 0.8.17.
- **Phase 58 - Benutzer-Add-Panel an der Tabelle**: + Hinzufügen-Button bei System/Benutzer & Rollen in die Tabellenkarte oberhalb der Tabelle verschoben, Formular klappt direkt darüber auf; separate Button-Karte entfernt. Produktversion 0.8.18.
- **Phase 59 - Audit-Log eigener Tab**: Audit-Log als eigener System-Tab mit aufbereiteter Tabelle (Zeit, Benutzer, Bereich, Aktion/Label, IP, Details), Suche/Zeilenauswahl, Parser/Kategorien; Steuerung nur noch Reboot/Shutdown. Produktversion 0.8.19.
- **Phase 60 - UI-/Diagnose-Verbesserungen**: Sonne/Mond-Theme, DHCPv4-Optionen (DNS/NTP/Gateway/Domain/MTU) pro Interface, Audit-Tab unter Logs, Dienst/Journal/Syslog-Logs mit Regex-Filter/Follow/Ladeanzeige, Suricata-Blocks im Block-Log, Torch-Filter (Interface/IP/Port/Proto/Limit) + JS-Fix, IP-Scan-Tabelle mit NetBIOS-Namen. Produktversion 0.8.20.
- **Phase 61 - Optionaler NDP-Proxy für Shared-/64**: IPv6-Server-Option pro Interface mit WAN-Upstream-Auswahl (oder Auto), `ndppd`-Managed-Service/Configtest/Backup/Restore, Netplan-`/128`-Adressen + Link-Scope-Routen, Validierung der Shared-/64-Überlappung, Statusanzeige im DHCP-Tab. Produktversion 0.8.21.
- **Phase 62 - Eigene Beschreibungen der Standardregeln**: Default-Regeln ohne `defconf:`-Präfix und ohne MikroTik-Formulierungen, eigene klare Beschreibungen; Migration Schema 26 aktualisiert bestehende Default-Texte und bewahrt eigene Anpassungen/Benutzerregeln. Produktversion 0.8.22.
- **Phase 63 - Firewall IPv4/IPv6 und Live-Kernel-Routen**: Links dreistufiges Firewall-Menü (Firewall → IPv4/IPv6 → Filter/NAT/Adresslisten), Filterregeln/Adresslisten nach Familie getrennt, familienübergreifendes gefiltertes Umsortieren, IPv6-NAT-Hinweis; unter Routing → Kernel-Routen zusätzliche schreibgeschützte Live-Tabelle der aktuellen main-Routen inkl. dynamischer Routen (DHCP/RA/BGP/OSPF/FRR), Multipath und verwaltet/System/dynamisch-Badges. Produktversion 0.8.23.

Die umgesetzten Phasen 0–63 sind in [docs/OPERATIONS.md](docs/OPERATIONS.md),
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) und
[docs/CAPABILITIES.md](docs/CAPABILITIES.md) dokumentiert.
