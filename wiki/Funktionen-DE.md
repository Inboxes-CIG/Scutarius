# Funktionen (Deutsch)

[English](Features-EN) · [Installation](Installation-DE) · [Zum Wiki-Start](Home)

Scutarius ist eine Linux-Firewall-, Router- und VPN-Appliance mit eigener
HTTPS-WebGUI für Ubuntu 26.04 LTS. Die WebGUI ist nur im LAN/Management
erreichbar, nie direkt am WAN.

![Scutarius Dashboard](assets/dashboard.png)

## Bereiche

| Bereich | Kurzüberblick |
|---|---|
| Firewall / NAT | nftables, Zonen, Filter-Chains/-Regeln (inkl. erweiterter Protokolle wie SCTP/GRE/ESP/AH/IGMP/PIM/VRRP/HIP und freier IP-Protokollnummer, TCP-Flags gesetzt/nicht gesetzt, Rate-Limit mit optionalem Burst), Adresslisten, **IP-Blocklisten** und **Geo-IP-Länderfilter** mit Auto-Drop und täglichem Update-Timer (übliche Listen deaktiviert vorkonfiguriert), **Menü nach IPv4/IPv6 getrennt (Firewall → IPv4/IPv6 → Filter/NAT/Adresslisten)**, Source-/Destination-NAT (IPv4, optional WAN-IP-gebunden; kein NAT66), **eingebaute Basis-Default-Regeln als einzelne, bearbeitbare Regeln in der Filter-Tabelle (Forward-invalid/established und WAN-Drop mit Quell-Zone WAN, kein HIP-Default, kein pauschales `untracked`-Accept)**, IPv4/IPv6 |
| Interfaces / L2 | Physische Interfaces, VLANs, Bridges, Bonds/LACP, VXLAN, VRRP, MTU, MAC-Override, **mehrere IPv4-/IPv6-Adressen pro Interface** (z. B. mehrere WAN-IPs) |
| IP-Adressen / DHCP / Dienste | Statische Adressen, DHCPv4/v6, SLAAC; eigener **DHCP**-Menüpunkt (DHCPv4-Server, IPv6/SLAAC inkl. optionalem NDP-Proxy für Shared-/64, statische und aktuelle Leases mit dnsmasq/Kea), **DNS** mit DNS-Server pro Interface |
| Routing | FRR mit BGP (Prefix-Listen in/out pro Neighbor, **BGP-Filter über Route-Maps** mit Inline-Prefix/`ge`/`le`, Prefix-/Community-Listen und OR über Sequenzen, **next-hop-self**), OSPF/OSPFv3 (Area-Filter in/out), statische Routen, Policy-Routing, Kernel-Routen inkl. schreibgeschützter Live-Anzeige der aktuellen main-Routen (auch dynamisch/DHCP/RA/BGP/OSPF) |
| Multi-WAN / QoS | Bis zu acht Provider, Failover/Balance, Health-Checks, HTB-QoS |
| WireGuard | Mehrere Interfaces, Peers, Schlüsselrotation, Import/Export — **standardmäßig deaktiviert** |
| IPsec | Nur Site-to-Site/LAN-to-LAN, pro Verbindung **VTI** oder **Policy-based** — **standardmäßig deaktiviert** |
| OpenVPN (Standard aus) | User-VPN (IPv4 + IPv6, ohne Client-Zertifikate, Benutzername/Passwort + optional TOTP, eigene Benutzer, `.ovpn`-Download) und Site-to-Site (Server + ausgehende Clients mit Zertifikaten) |
| OpenConnect | TLS/DTLS-VPN — **standardmäßig deaktiviert**, **optionale Bind-IP** (`listen-host`, Port z. B. 443 nur auf einer WAN-IP), Gruppen mit IPv4-/optionalem IPv6-Pool, IPv6-Routen/DNS/Filter, NAT66, LDAP/AD, RADIUS, TOTP, keine Standardbenutzer |
| IDS/IPS & PKI | Suricata mit Custom-Regeln, Alerts-Tab, **EVE-Log-Tab** (aufbereitete Events aus eve.json inkl. Roh-JSON) und **Regelkategorie-Drop-Overrides**; interne CA, Zertifikate, ACME/Let's Encrypt (pausiert aktive Port-80-DNAT-Regeln automatisch und stellt sie danach wieder her) |
| System | Rollen (`admin`/`operator`/`readonly`), Audit-Log, NTP, Backups mit Timer/Retention, **fünf Themes** (Refined Flat Ops, Nightwatch, Daylight, Ironclad, Terra) mit Hell/Dunkel-Variante unter **System → Darstellung**, **WebGUI Deutsch/Englisch** umschaltbar; `systemd-resolved` deaktiviert, `/etc/resolv.conf` statisch aus den DNS-Upstreams |

## Wichtige Standards bei Neuinstallation

- **Keine Standardpasswörter und keine Standard-VPN-Benutzer.**
- **Installer standardmäßig englisch**, mit `--de` deutsch; die WebGUI ist
  standardmäßig deutsch und lässt sich oben rechts auf **EN** umschalten.
- **WireGuard, IPsec, OpenVPN und OpenConnect sind deaktiviert**, bis sie in der
  WebGUI konfiguriert werden. Der Installer fragt dafür keine Einstellungen ab.
  OpenConnect hat keinen Standardbenutzer und lauscht erst nach der Aktivierung
  standardmäßig auf TCP/UDP 443.
- Die Firewall-Basisregeln enthalten **kein pauschales `untracked`-Accept**;
  die System-Masquerade nimmt nur `remote_ts`-Netze aktivierter Policy-IPsec-
  Verbindungen aus (kein Legacy-`ipsec_pool`).
- Vor jeder Installation wird ein **Pre-Installations-Backup** unter
  `/var/backups/scutarius/` erstellt.
- Übliche IP-Blocklisten (FireHOL Level 1, Spamhaus DROP/DROPv6, abuse.ch
  Feodo Tracker) sind deaktiviert vorkonfiguriert und werden erst nach dem
  Aktivieren und **Quellen aktualisieren** wirksam.
- Der **Konsolen-Installer** fragt Topologie inkl. IPv4/IPv6 sowie DHCPv4 und DNS ab und übernimmt sie direkt; ein GUI-Ersteinrichtungsassistent existiert nicht mehr.
- **Geo-IP** ist standardmäßig deaktiviert und wird nach Länderauswahl, Aktivieren und **Geo-IP-Einstellungen speichern** wirksam; fehlende Feeds werden automatisch geladen, **Geo-IP aktualisieren** lädt manuell neu. Die Ländersuche filtert nach deutschen/englischen Namen und ISO-Code.
- Siehe [Installation](Installation-DE) für den Ablauf.

## Weiterführende Seiten

- [WireGuard](WireGuard-DE)
- [IPsec](IPsec-DE)
- [OpenConnect](OpenConnect-DE)
- [Backup und Wiederherstellung](Backup-und-Restore-DE)
- [Betrieb und Fehlerbehebung](Betrieb-DE)
