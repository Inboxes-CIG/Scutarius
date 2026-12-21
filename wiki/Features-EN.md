# Features (English)

[Deutsch](Funktionen-DE.md) · [Installation](Installation-EN.md) · [Wiki home](Home.md)

Scutarius is a Linux firewall, router, and VPN appliance with its own HTTPS
web GUI for Ubuntu 26.04 LTS. The web GUI is reachable only from the
LAN/management network, never directly from the WAN.

![Scutarius dashboard](assets/dashboard.png)

## Areas

| Area | Brief overview |
|---|---|
| Firewall / NAT | nftables, zones, filter chains/rules, address lists, **IP blocklists** with automatic drop and daily update timer (common feeds preconfigured but disabled), source/destination NAT, IPv4/IPv6 |
| Interfaces / L2 | Physical interfaces, VLANs, bridges, bonds/LACP, VXLAN, VRRP, MTU, MAC override |
| IP addresses / DHCP / services | Static addresses, DHCPv4/v6, SLAAC; dedicated **DHCP** menu (DHCPv4 server, IPv6/SLAAC, static and current leases via dnsmasq/Kea), **DNS** with DNS server per interface |
| Routing | FRR with BGP (prefix lists inbound/outbound per neighbor), OSPF/OSPFv3 (area filters in/out), static routes, policy routing, kernel routes |
| Multi-WAN / QoS | Up to eight providers, failover/balance, health checks, HTB QoS |
| WireGuard | Multiple interfaces, peers, key rotation, import/export — **disabled by default** |
| IPsec | Site-to-site/LAN-to-LAN only, per connection **VTI** or **policy-based** — **disabled by default** |
| OpenConnect | TLS/DTLS VPN, groups with IPv4/optional IPv6 pools, IPv6 routes/DNS/filters, NAT66, LDAP/AD, RADIUS, TOTP, no default users |
| IDS/IPS & PKI | Suricata with custom rules, alerts tab and **rule category drop overrides**; internal CA, certificates, ACME/Let's Encrypt |
| System | Roles (`admin`/`operator`/`readonly`), audit log, NTP, backups with timer/retention, **bilingual German/English web GUI** |

## Important defaults on a fresh installation

- **No default passwords and no default VPN users.**
- **The installer is English by default**, with `--de` for German; the web GUI
  is German by default and can be switched to **EN** at the top right.
- **WireGuard and IPsec are disabled** until configured in the web GUI. The
  installer does not ask for their settings.
- A **pre-installation backup** is created under `/var/backups/scutarius/`
  before every installation.
- Common IP blocklists (FireHOL Level 1, Spamhaus DROP/DROPv6, abuse.ch
  Feodo Tracker) are preconfigured disabled and only take effect after enabling
  them and clicking **Refresh sources**.
- See [Installation](Installation-EN.md) for the procedure.

## Further pages

- [WireGuard](WireGuard-EN.md)
- [IPsec](IPsec-EN.md)
- [OpenConnect](OpenConnect-EN.md)
- [Backup and Restore](Backup-and-Restore-EN.md)
- [Operations and Troubleshooting](Operations-EN.md)
