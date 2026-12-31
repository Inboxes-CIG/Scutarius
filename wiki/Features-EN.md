# Features (English)

[Deutsch](Funktionen-DE) · [Installation](Installation-EN) · [Wiki home](Home)

Scutarius is a Linux firewall, router, and VPN appliance with its own HTTPS
web GUI for Ubuntu 26.04 LTS. The web GUI is reachable only from the
LAN/management network, never directly from the WAN.

![Scutarius dashboard](assets/dashboard.png)

## Areas

| Area | Brief overview |
|---|---|
| Firewall / NAT | nftables, zones, filter chains/rules (incl. extended protocols such as SCTP/GRE/ESP/AH/IGMP/PIM/VRRP/HIP and custom IP protocol number, TCP flags set/not set, rate limit with optional burst), address lists, **IP blocklists** and **Geo-IP country filter** with automatic drop and daily update timer (common feeds preconfigured but disabled), **IPv4/IPv6-separated menu (Firewall → IPv4/IPv6 → Filter/NAT/Address lists)**, source/destination NAT (IPv4, optionally WAN-IP-bound; no NAT66), **built-in baseline default rules as individual editable rows in the filter table (forward invalid/established and WAN drop use source zone WAN, no HIP default, no blanket `untracked` accept)**, IPv4/IPv6 |
| Interfaces / L2 | Physical interfaces, VLANs, bridges, bonds/LACP, VXLAN, VRRP, MTU, MAC override, **multiple IPv4/IPv6 addresses per interface** (e.g. several WAN IPs) |
| IP addresses / DHCP / services | Static addresses, DHCPv4/v6, SLAAC; dedicated **DHCP** menu (DHCPv4 server, IPv6/SLAAC incl. optional NDP proxy for shared /64, static and current leases via dnsmasq/Kea), **DNS** with DNS server per interface |
| Routing | FRR with BGP (prefix lists inbound/outbound per neighbor, **BGP filters via route maps** with inline prefix/`ge`/`le`, prefix/community lists and OR via sequences, **next-hop-self**), OSPF/OSPFv3 (area filters in/out), static routes, policy routing, kernel routes incl. read-only live view of current main-table routes (also dynamic/DHCP/RA/BGP/OSPF) |
| Multi-WAN / QoS | Up to eight providers, failover/balance, health checks, HTB QoS |
| WireGuard | Multiple interfaces, peers, key rotation, import/export — **disabled by default** |
| IPsec | Site-to-site/LAN-to-LAN only, per connection **VTI** or **policy-based** — **disabled by default** |
| OpenVPN (disabled by default) | User VPN (IPv4 + IPv6, no client certificates, username/password + optional TOTP, separate users, `.ovpn` download) and site-to-site (server + outgoing clients with certificates) |
| OpenConnect | TLS/DTLS VPN — **disabled by default**, **optional bind IP** (`listen-host`, e.g. port 443 only on one WAN IP), groups with IPv4/optional IPv6 pools, IPv6 routes/DNS/filters, NAT66, LDAP/AD, RADIUS, TOTP, no default users |
| IDS/IPS & PKI | Suricata with custom rules, alerts tab, **EVE log tab** (prepared events from eve.json incl. raw JSON) and **rule category drop overrides**; internal CA, certificates, ACME/Let's Encrypt (automatically suspends active port-80 DNAT rules and restores them afterwards) |
| System | Roles (`admin`/`operator`/`readonly`), audit log, NTP, backups with timer/retention, **five themes** (Refined Flat Ops, Nightwatch, Daylight, Ironclad, Terra) with light/dark mode under **System → Appearance**, **bilingual German/English web GUI**; `systemd-resolved` disabled, `/etc/resolv.conf` written statically from DNS upstreams |

## Important defaults on a fresh installation

- **No default passwords and no default VPN users.**
- **The installer is English by default**, with `--de` for German; the web GUI
  is German by default and can be switched to **EN** at the top right.
- **WireGuard, IPsec, OpenVPN and OpenConnect are disabled** until configured in
  the web GUI. The installer does not ask for their settings. OpenConnect has no
  default user and only listens on TCP/UDP 443 after it is enabled.
- The built-in firewall baseline contains **no blanket `untracked` accept**; system
  masquerade only exempts `remote_ts` networks of enabled policy-based IPsec
  connections (no legacy `ipsec_pool`).
- A **pre-installation backup** is created under `/var/backups/scutarius/`
  before every installation.
- Common IP blocklists (FireHOL Level 1, Spamhaus DROP/DROPv6, abuse.ch
  Feodo Tracker) are preconfigured disabled and only take effect after enabling
  them and clicking **Refresh sources**.
- The **console installer** asks for topology incl. IPv4/IPv6, DHCPv4 and DNS and adopts them directly; there is no GUI first-run wizard anymore.
- **Geo-IP** is disabled by default and takes effect after selecting countries, enabling it and clicking **Save Geo-IP settings**; missing feeds are loaded automatically and **Update Geo-IP** refreshes them manually. Country search matches German/English names and ISO codes.
- See [Installation](Installation-EN) for the procedure.

## Further pages

- [WireGuard](WireGuard-EN)
- [IPsec](IPsec-EN)
- [OpenConnect](OpenConnect-EN)
- [Backup and Restore](Backup-and-Restore-EN)
- [Operations and Troubleshooting](Operations-EN)
