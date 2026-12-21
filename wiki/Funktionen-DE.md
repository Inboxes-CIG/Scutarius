# Funktionen (Deutsch)

[English](Features-EN.md) · [Installation](Installation-DE.md) · [Zum Wiki-Start](Home.md)

Scutarius ist eine Linux-Firewall-, Router- und VPN-Appliance mit eigener
HTTPS-WebGUI für Ubuntu 26.04 LTS. Die WebGUI ist nur im LAN/Management
erreichbar, nie direkt am WAN.

![Scutarius Dashboard](assets/dashboard.png)

## Bereiche

| Bereich | Kurzüberblick |
|---|---|
| Firewall / NAT | nftables, Zonen, Filter-Chains/-Regeln, Adresslisten, **IP-Blocklisten** mit Auto-Drop und täglichem Update-Timer (übliche Listen deaktiviert vorkonfiguriert), Source-/Destination-NAT, IPv4/IPv6 |
| Interfaces / L2 | Physische Interfaces, VLANs, Bridges, Bonds/LACP, VXLAN, VRRP, MTU, MAC-Override |
| IP-Adressen / DHCP / Dienste | Statische Adressen, DHCPv4/v6, SLAAC; eigener **DHCP**-Menüpunkt (DHCPv4-Server, IPv6/SLAAC, statische und aktuelle Leases mit dnsmasq/Kea), **DNS** mit DNS-Server pro Interface |
| Routing | FRR mit BGP (Prefix-Listen in/out pro Neighbor), OSPF/OSPFv3 (Area-Filter in/out), statische Routen, Policy-Routing, Kernel-Routen |
| Multi-WAN / QoS | Bis zu acht Provider, Failover/Balance, Health-Checks, HTB-QoS |
| WireGuard | Mehrere Interfaces, Peers, Schlüsselrotation, Import/Export — **standardmäßig deaktiviert** |
| IPsec | Nur Site-to-Site/LAN-to-LAN, pro Verbindung **VTI** oder **Policy-based** — **standardmäßig deaktiviert** |
| OpenConnect | TLS/DTLS-VPN, Gruppen mit IPv4-/optionalem IPv6-Pool, IPv6-Routen/DNS/Filter, NAT66, LDAP/AD, RADIUS, TOTP, keine Standardbenutzer |
| IDS/IPS & PKI | Suricata mit Custom-Regeln, Alerts-Tab und **Regelkategorie-Drop-Overrides**; interne CA, Zertifikate, ACME/Let's Encrypt |
| System | Rollen (`admin`/`operator`/`readonly`), Audit-Log, NTP, Backups mit Timer/Retention, **WebGUI Deutsch/Englisch** umschaltbar |

## Wichtige Standards bei Neuinstallation

- **Keine Standardpasswörter und keine Standard-VPN-Benutzer.**
- **Installer standardmäßig englisch**, mit `--de` deutsch; die WebGUI ist
  standardmäßig deutsch und lässt sich oben rechts auf **EN** umschalten.
- **WireGuard und IPsec sind deaktiviert**, bis sie in der WebGUI
  konfiguriert werden. Der Installer fragt dafür keine Einstellungen ab.
- Vor jeder Installation wird ein **Pre-Installations-Backup** unter
  `/var/backups/scutarius/` erstellt.
- Übliche IP-Blocklisten (FireHOL Level 1, Spamhaus DROP/DROPv6, abuse.ch
  Feodo Tracker) sind deaktiviert vorkonfiguriert und werden erst nach dem
  Aktivieren und **Quellen aktualisieren** wirksam.
- Siehe [Installation](Installation-DE.md) für den Ablauf.

## Weiterführende Seiten

- [WireGuard](WireGuard-DE.md)
- [IPsec](IPsec-DE.md)
- [OpenConnect](OpenConnect-DE.md)
- [Backup und Wiederherstellung](Backup-und-Restore-DE.md)
- [Betrieb und Fehlerbehebung](Betrieb-DE.md)
