# Scutarius by Inboxes

**English** | [Deutsch](README.md) · [Wiki (EN)](https://github.com/Inboxes-CIG/Scutarius/wiki/Installation-EN) · [Wiki (DE)](https://github.com/Inboxes-CIG/Scutarius/wiki/Installation-DE)

**Scutarius** is a Linux firewall, router, and VPN appliance with its own
HTTPS web GUI. It builds on **Ubuntu 26.04 LTS** and provisions nftables,
Suricata, FRR, WireGuard, strongSwan, OpenConnect (ocserv), dnsmasq, Kea,
chrony, fail2ban, and the web interface as a centrally managed appliance.

- **Product:** Scutarius by Inboxes
- **Version:** `0.8.57` (patch versioning: only the last digit is incremented)
- **Target system:** Ubuntu 26.04 LTS Server (amd64)
- **WebGUI:** reachable only from the LAN/management network, never directly from the WAN

> **No default passwords or default users:** The admin password is **not**
> hardcoded in the installer; on first provisioning a strong random value is
> generated and printed once at the end, unless `ADMIN_PASS` was supplied. No
> OpenConnect user is created automatically. WireGuard, IPsec, OpenVPN and
> OpenConnect are disabled by default and are configured in the web GUI first;
> an IPsec PSK is not generated automatically. On later provisioning runs,
> existing users, configurations, and secrets are preserved.

![Scutarius dashboard](wiki/assets/dashboard.png)

---

## Features

| Area | Scope |
|---|---|
| **Firewall / NAT** | nftables with zones (`wan`, `lan`, `dmz`, `mgmt`, and custom zones), filter chains and rules (interface, source/destination network, protocol incl. SCTP/GRE/ESP/AH/IGMP/PIM/VRRP/HIP and custom IP protocol number, port/range, connection state, TCP flags set/not set, rate limit with optional burst, logging, address lists), custom chains with jump targets, address lists (IPv4/IPv6), **IP blocklists** from HTTP/HTTPS sources (automatic drop rules in `input`/`forward`/`output`, daily update timer, FireHOL/Spamhaus/Feodo templates; common feeds preconfigured but disabled), **Geo-IP country filter** (ipdeny.com, nftables sets, daily timer; **blocklist** to block or **allowlist** to permit only selected countries while excluding private/LAN/VPN networks; applies only to **new incoming connections** (source country), outgoing connections remain unaffected; **IP whitelist** for always-allowed individual source IPs/CIDRs in both modes; missing feeds are loaded automatically when saving, country search by German/English name and ISO code), **block log** (`/logs?tab=blocks`, nftables drops with reason/source/destination/ports from the kernel journal, search, rate limiting), **Firewall family switch inside the page** (one flat Firewall entry in the sidebar; IPv4/IPv6 as a segmented control and Filter/NAT/Address lists as tabs; filter rules/address lists of the selected family, NAT IPv4-only with a note on IPv6); source NAT/masquerade and destination NAT/port forwards (optionally bound to a specific WAN IP), IPv4 and IPv6, **built-in baseline default rules** (`bad_ipv6`, invalid/established, ICMP/ICMPv6/traceroute/DHCPv6, WAN drop without DSTNAT; forward invalid/established and WAN drop use source zone WAN; no HIP default, no blanket `untracked` accept) as individual editable rows in the filter table (including a restore button); source/destination/NAT fields offer the configured WAN addresses as `name: IP` suggestions |
| **Interfaces / L2** | Physical interfaces, VLANs, bridges (STP/RSTP, priority, VLAN filtering, PVID/Ethertype), bonds (LACP, monitoring, hash policy), VXLAN, VRRP (keepalived), **multiple IPv4/IPv6 addresses per interface** (e.g. several WAN IPs), speed/duplex/autonegotiation, pause, MTU, MAC override, ARP modes, loop protection, optional display name/alias per interface (e.g. `wan0`/`lan0`) |
| **IP addresses / DHCP / services** | Static IPv4/IPv6 addresses, DHCPv4 client, DHCPv6, SLAAC, gateways and DNS per interface, dedicated **DHCP** menu with tabs for DHCPv4 server per interface, IPv6 server (SLAAC/DHCPv6, radvd/Kea, optional **NDP proxy** for a shared `/64` from WAN), static DHCP leases and current leases (dnsmasq/Kea), DNS forwarding and DNS server per interface under **DNS**, static DNS records (A/AAAA/CNAME) |
| **Routing** | FRR with BGP (IPv4/IPv6, neighbors, networks, redistribution, prefix lists applied directly inbound/outbound per neighbor, BGP filters via route maps incl. inline prefix/ge/le and next-hop-self), OSPFv2/OSPFv3 (incl. per-area prefix-list filters in/out), static routes, prefix and community lists, route maps, policy-based routing (rules by interface/source/destination/port to provider or gateway tables), kernel routes in the `main` table including default routes plus **live view of current kernel routes** (including dynamic routes such as DHCP/RA/BGP/OSPF, read-only) |
| **Multi-WAN / QoS** | Up to eight WAN providers with priority/weight, failover and load balancing, health checks (ping/TCP/link), provider tables and connmark policy routing, NAT per egress; QoS with HTB egress shaping, classes/priorities/ceilings, flower filters, and ingress rate limits |
| **WireGuard** | Multiple WireGuard interfaces (`wg0` to `wg999`, network, port, endpoint, DNS, optional MTU 576-65535), public/private key management per interface, key rotation by button (interface and peer), JSON import/export of the full configuration, read-only view without keys/configurations, peers with allowed IPs, full or split tunnel, custom DNS servers, preshared key, optional peer key pair, client configuration, and QR code. **Disabled by default** until enabled/configured in the web GUI. |
| **IPsec (strongSwan)** | Site-to-site/LAN-to-LAN tunnels only (no roadwarrior, no prefabricated connections); per connection choose **VTI (route-based)** with its own VTI interface, mark, and automatic routes, or **Policy-based** via traffic selectors; PSK or certificates from the PKI, IKEv1/IKEv2, reusable IKE/ESP proposals and connection profiles, live status including VTI. **Disabled by default** until configured in the web GUI. |
| **OpenConnect (ocserv)** | **Disabled by default.** AnyConnect-compatible TLS/DTLS VPN server, **optional bind IP** (`listen-host`, e.g. port 443 only on one WAN IP while another WAN IP uses port 443 via DNAT), group filter rules also for traffic to the firewall itself (e.g. DNS on `vpns*`), local users with groups (including renaming; no prefabricated default users), RADIUS client with Filter-Id/Class and group mapping, LDAP/Active Directory, editable LDAP/AD and RADIUS mappings and TOTP entries, TOTP as a second factor per group (QR/otpauth), split-tunnel/DNS/filter policies per VPN group for IPv4 and optional IPv6 (ULA pools, automatic /64 per group, /128 per client, IPv6 routes/DNS/filters incl. ICMPv6 and NAT66 to the WAN), active sessions, and server status |
| **OpenVPN** | **Disabled by default.** Dedicated user VPN (IPv4 + IPv6, no client certificates, username/password + optional TOTP, separate user management, `.ovpn` download) and site-to-site (server with peer certificates/`.ovpn`, outgoing clients with certificates); integrated into firewall/dashboard/diagnostics/backup/installer. DNS filter updates very large sources as a background job with status/progress and automatic 429/5xx retry. |
| **IDS / IPS** | Suricata inline via NFQUEUE 0 (IPS, drop rules) or AF_PACKET/alert-only (IDS), switchable in the GUI, custom rules with syntax and collision checks, rule updates, disabling base SIDs including search/notes, **rule categories with drop overrides** (`suricata-update --drop-conf`), dedicated **Alerts** tab filterable by action/source/destination with SID/rule number and interface display (derived from source/destination subnets under NFQUEUE), **EVE log** tab with prepared events of all types (alerts, DNS, HTTP, TLS, flow, netflow, anomalies, files, SSH, SMTP, FTP, DHCP, stats), filters and expandable raw JSON |
| **DNS / Dynamic DNS** | Shared **DNS** menu with DNS server (global upstreams, DNS server per interface, static records), DNS filter (blocklists with null-IP/NXDOMAIN, sources, allowlist overrides), and Dynamic DNS (DuckDNS, DynDNS2/No-IP, IPv64.net, custom URL with auth) |
| **Diagnostics / automation** | Allowlist-based diagnostic terminal (ping, MTR, DNS, routes, interfaces, nftables, WireGuard, conntrack, journalctl), nmap scans, packet capture, Torch/conntrack flows, managed scripts, cron jobs, and Netwatch monitors with up/down triggers |
| **Monitoring** | Read-only SNMP agent (v2c, allowed networks, automatic firewall allowance), remote syslog (UDP/TCP; outgoing rsyslog traffic excluded from firewall logging and Suricata) including the **Scutarius Custos (sender)** target type with Custos tags, facilities and disk queues, webhook alerts with optional secret header on Netwatch and script events |
| **Certificates / PKI** | Certificate store, internal CA for issuing/revoking certificates (including CSR and CRL), assignment to WebGUI/OpenConnect, ACME/Let's Encrypt via certbot (HTTP-01, staging/production, automatic renewal; active port-80 DNAT rules are briefly suspended during issuance/renewal and restored afterwards) |
| **System / administration** | **Five themes** (Refined Flat Ops, Nightwatch, Daylight, Ironclad, Terra) with **light/dark mode** under **System → Appearance** plus header quick picker; **GUI update** (System → Update: check against GitHub `main`, background installation with status/log and pre-installation backup); **External GUI access** for individual source IPs/CIDRs via WAN (nftables permits WAN interfaces only; listener binds all interfaces only while enabled); disables/masks `systemd-resolved` and writes a static `/etc/resolv.conf` from the configured DNS upstreams; **console installer** asks for hostname/FQDN, WAN/management/LAN topology (optional dedicated MGMT, optional bridge), IPv4/IPv6, **DHCPv4 server** and **DNS**, and writes the adopted network state; no GUI first-run wizard is needed; **bilingual German/English web GUI** (DE/EN switch, German default), roles (`admin`, `operator`, `readonly`), audit log, account/password changes, NTP client/server (chrony), reboot/shutdown, configuration backups as validated `.tar.gz` archives with manifest/SHA-256 including restore and automatic pre-restore backup, optional scheduled backups via a systemd timer with retention policy, hostname/version in the header |
| **Cluster** | 2-node active/passive cluster with VRRP (VRRPv2/v3, IPv4/IPv6, unicast, health checks, track interfaces, manual master switch), master-authoritative configuration sync via SSH/manifest incl. secrets, shared zones/static DHCP/DNS data, DHCP lease sync (dnsmasq/Kea), fail2ban ban sync (bidirectional, persistent, unban wins), conntrackd over a dedicated sync network, GUI on LAN VIP + node IPs, read-only standby GUI, split-brain warning; VPN sessions are not migrated (reconnect) |
| **Security / operation** | SSH hardening (key-only by default, switchable to password + key in the GUI; no root login), fail2ban for SSH and the web GUI, unattended upgrades, log rotation, hardened system services, root helper with a fixed allowlist and sudoers restriction |

Open items and planned extensions are listed in [AGENDA.md](AGENDA.md) (German).
The full feature reference is available in
[docs/CAPABILITIES.md](docs/CAPABILITIES.md) (German), internal relationships in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (German), operational details in
[docs/OPERATIONS.md](docs/OPERATIONS.md) (German), and the version history in
[CHANGELOG.md](CHANGELOG.md) (German). The [English wiki](https://github.com/Inboxes-CIG/Scutarius/wiki/Home)
provides installation and operating guides in German and English (the same
content is versioned in the repository under `wiki/`).

---

## Installation on a fresh Ubuntu 26.04 LTS

Requirements:

- Freshly installed **Ubuntu Server 26.04 LTS** (amd64) with a `sudo` user
- At least **two network cards**: WAN (internet) and LAN/management
- Internet access during installation (package repositories)
- An **SSH public key** must be present for the Linux user; the installer
  disables SSH password login by default (switchable to password + key in the
  WebGUI under **System → SSH**)
- Adapt the example values below (`wan0`/`lan0`, `192.168.10.10/24`) to your
  own environment

### 1. Determine network cards and MAC addresses

```bash
ip -br link
ip -br addr
```

Note the two desired cards, for example:

- WAN card: `AA:BB:CC:DD:EE:01` (receives internet via DHCP)
- LAN card: `AA:BB:CC:DD:EE:02` (receives the static management/LAN IP)

### 2. Install Scutarius (one-command installer)

Requirement: Ubuntu 26.04 LTS (amd64) with `curl` and `bash` (on a fresh Ubuntu
Server install them with `sudo apt-get update && sudo apt-get install -y curl ca-certificates`
if needed). The script downloads the current source archive from GitHub,
extracts it to a temporary directory and starts `provision/install.sh`:

```bash
curl -fsSL https://raw.githubusercontent.com/Inboxes-CIG/Scutarius/main/get.sh -o /tmp/get.sh
sudo bash /tmp/get.sh
```

On an existing installation `get.sh` detects the saved configuration and
automatically adds `--update` (configuration, users and certificates are
preserved). Installer options can be appended directly, e.g.
`sudo bash /tmp/get.sh --de`, `--interactive`, `--non-interactive`, `--dry-run`
or `--help`.

Alternative with a Git checkout:

```bash
sudo apt-get update
sudo apt-get install -y git ca-certificates
sudo git clone https://github.com/Inboxes-CIG/Scutarius.git /opt/scutarius-src
cd /opt/scutarius-src
sudo bash provision/install.sh
```

On a terminal (console or `ssh -t`) the **interactive console installer**
starts automatically. It shows the detected network interfaces and asks, with
sensible defaults:

1. Hostname and FQDN
2. WAN interface and addressing (DHCPv4 or static IPv4/IPv6 incl. gateways)
3. LAN/management: optional dedicated management interface with IPv4/IPv6,
   optional LAN bridge (name, automatic or manual members), LAN interface and
   LAN IPv4/IPv6
4. DHCPv4 server on LAN (enabled/disabled, start/end IP, lease)
5. DNS server on LAN (enabled/disabled, upstream servers)
6. WebGUI port
7. Admin user and optional admin password (entered hidden and confirmed only
   when entered manually; empty = generate a strong random password)

If the LAN IP is not active yet, the installer can optionally write and apply
a bootstrap netplan (WAN, management, bridge and LAN addresses; existing
netplan files are backed up first; default is No over SSH, Yes on the local
console). After installation Scutarius adopts these settings as
`interfaces.json` and applies netplan, firewall and dnsmasq (DHCP/DNS).

**WireGuard, IPsec, OpenVPN and OpenConnect are not asked about in the
installer** and are **disabled by default** after a fresh installation until
configured in the web GUI. WireGuard uses prepared default values
(`10.10.0.0/24`, UDP `51820`), but is only started when enabled/configured in
the GUI. IPsec stays disabled (no strongSwan service, no firewall allowance for
500/4500/ESP/AH) until a global PSK or a site-to-site connection is configured
in the GUI; an IPsec PSK is no longer generated automatically. OpenVPN stays
disabled (user VPN and site-to-site) until configured in the GUI. OpenConnect
stays disabled (no ocserv service, no firewall allowance for the configured
port) until enabled under **OpenConnect → Server**; there is no default user.
Existing configurations are preserved on re-provisioning.

The installer then shows a summary and asks before starting. Before every
installation it automatically creates a **pre-installation backup** of the
existing configuration:

```text
/var/backups/scutarius/preinstall-<YYYYMMDD-HHMMSS>.tar.gz
/var/backups/scutarius/preinstall-latest.tar.gz  (symlink to the newest backup)
```

The archive is `0600 root:root` and includes, among other things,
`/etc/scutarius` including PKI/keys/TLS, `/etc/netplan`, WireGuard,
strongSwan/swanctl, ocserv, Suricata, FRR, chrony, fail2ban, SSH configuration,
systemd unit files, `/var/lib/extrausers`, and the Scutarius helpers. It is
also created on non-interactive runs. It contains secrets and must be stored
safely.

Useful options:

```bash
sudo bash provision/install.sh --backup-only       # create backup only, install nothing
sudo bash provision/install.sh --dry-run           # validate input + summary, change nothing
sudo bash provision/install.sh --interactive       # force the wizard
sudo bash provision/install.sh --non-interactive   # no prompts (environment/defaults)
sudo bash provision/install.sh --update            # update an existing installation
sudo bash provision/install.sh --de                # German output (default: English)
sudo bash provision/install.sh --help              # help
```

The installer is **English by default**; `--de` switches help, wizard, summary
and final checks to German (`--en` switches back to English).

`--update` detects an existing installation via `/etc/scutarius/config.json`
and `users.json`, reads hostname, interfaces and addresses from the saved
configuration (no prompts; conflicting environment variables are ignored),
creates a pre-installation backup, and updates packages, web GUI code, helpers
and systemd services. Configuration, users, certificates and states are
preserved; the existing Python venv is reused. Without an existing
installation `--update` stops with a clear message.

Provisioning takes about 5–15 minutes, installs all packages, and configures
services, firewall, VPNs, the web GUI, SSH hardening, fail2ban, and updates. No
default OpenConnect user is created; OpenConnect is disabled by default and is
enabled and configured in the web GUI first. WireGuard, IPsec and OpenVPN are
also disabled by default and configured in the web GUI first; IPsec is set up
exclusively for site-to-site/LAN-to-LAN.

### 3. Non-interactive invocation (automation)

With non-interactive invocation (pipe/cron or `--non-interactive`) no questions
are asked; values come from environment variables or defaults. The LAN IP must
already be active on the LAN interface. The pre-installation backup is still
created automatically.

```bash
sudo env \
  WAN_IF=wan0 \
  LAN_IF=lan0 \
  LAN_IP=192.168.10.10 \
  LAN_NET=192.168.10.0/24 \
  bash provision/install.sh --non-interactive
```

Important variables: `WAN_IF`, `LAN_IF`, `LAN_IP`, `LAN_NET`,
`LAN_IPV4`, `LAN_IPV6`, `WAN_DHCP4`, `WAN_ADDRESS4`, `WAN_ADDRESS6`,
`WAN_GATEWAY`, `WAN_GATEWAY6`, `DEDICATED_MGMT`, `MGMT_IF`, `MGMT_IPV4`,
`MGMT_IPV6`, `CREATE_BRIDGE`, `BRIDGE_NAME`, `BRIDGE_AUTO`, `BRIDGE_MEMBERS`,
`DHCP_ENABLED`, `DHCP_START`, `DHCP_END`, `DHCP_LEASE`, `DNS_ENABLED`,
`DNS_UPSTREAM`, `GUI_PORT`, `SCUTARIUS_HOSTNAME`, `SCUTARIUS_FQDN`, `WG_NET`,
`WG_PORT`, `ADMIN_USER`, `ADMIN_PASS`, `IPSEC_PSK` (optional; without it
IPsec stays disabled);
`SCUTARIUS_INTERACTIVE=auto|1|0` controls the wizard. Without `ADMIN_PASS`, a
random admin password is generated and shown **once at the end** of the
installation. `WG_NET`/`WG_PORT` change the prepared WireGuard default values;
WireGuard is only activated in the web GUI.

### 4. First sign-in

1. Open `https://192.168.10.10:8443` in the browser (replace the example IP with
   your own `LAN_IP`).
2. Accept the initial certificate warning; the self-signed TLS certificate can
   later be replaced via the GUI with your own/ACME certificate.
3. Sign in with `ADMIN_USER` (default `admin`) and the generated or supplied
   password.
4. Change the password immediately under **Account / Password**. The web GUI is German by default; use **DE/EN** at the top right to switch the entire interface (the choice is stored in the browser).
5. Network, management, LAN, DHCPv4 and DNS were already configured and
   adopted by the console installer; the former GUI first-run wizard has been
   removed. `/installer` redirects to **Interfaces**. Changes to addresses
   (including additional WAN IPs), DHCP, DNS and zones are made directly in
   **Interfaces**, **DHCP** and **DNS**.
6. All further settings (VLANs/bridges/bonds, firewall/NAT incl. Geo-IP,
   routing, VPNs, IPS, monitoring, PKI) are made in the web GUI.

### 5. First VPN access

- **OpenConnect:** disabled by default. Under **OpenConnect → Server**, tick
  **OpenConnect server active** and save; ocserv then listens on
  `https://<WAN-IP-or-DDNS>:443` by default. There is no default user; create
  the first local user in the GUI under **OpenConnect → Local users** (group
  `default`). Optionally choose a **bind IP** under **OpenConnect → Server**;
  ocserv then listens only on that WAN address, leaving the same port
  (e.g. 443) free on another WAN IP for DNAT. Manage additional users and
  groups under **OpenConnect → Local users** and **Groups**; **Active sessions**
  has its own tab. The optional **group selection in client** (`select-group`
  in `ocserv.conf`) makes the client ask for a VPN group when connecting;
  without activation the user is assigned automatically to their group. IPv6
  is optional: set a global ULA network (e.g. `fd30::/48`, empty = off) under
  **OpenConnect → Server**; each group automatically receives a `/64` from it
  (a custom `/64` is possible) and uses IPv6 routes, DNS, and filter rules
  including `icmpv6`.
- **IPsec:** site-to-site/LAN-to-LAN only (no roadwarrior, no prefabricated
  connections), disabled by default. In the GUI under **IPsec**, create a
  connection and choose per connection **VTI (route-based)** or
  **Policy-based**; use a per-connection or global PSK (set in the GUI, or
  supplied via `IPSEC_PSK` for automation) or certificates from the PKI.
- **WireGuard:** disabled by default. In the GUI under **WireGuard**, enable
  an interface (or create one) and create peers; client configurations and QR
  codes are generated there.

---

## Operation

Important paths and services:

| Path / service | Purpose |
|---|---|
| `/opt/scutarius/app`, `/opt/scutarius/venv` | Web GUI and Python environment |
| `/etc/scutarius/` | State, configuration, keys, backups, PKI (root/scutarius, 0600/0750) |
| `/var/backups/scutarius/` | Pre-installation backups (`0600 root:root`) |
| `/etc/netplan/60-scutarius.yaml` | Netplan configuration managed by Scutarius |
| `/var/log/scutarius/` | Audit and auth logs |
| `scutarius` | Web GUI (systemd, listens only on the management/LAN address) |
| `nftables`, `suricata`, `dnsmasq`, `frr`, `scutarius-*` | Network and security services |
| `strongswan`, `ocserv`, `wg-quick@wg0` (and further `wg-quick@wgN`) | IPsec/OpenConnect/WireGuard — **disabled by default**, active only after configuration in the web GUI |

```bash
sudo systemctl status scutarius
sudo journalctl -u scutarius -f
sudo tail -f /var/log/scutarius/audit.log
```

**Security:**

- There are no hardcoded default passwords; generated secrets are printed only
  on first generation and should be stored safely and changed in the GUI.
- SSH password login is disabled after provisioning (`PasswordAuthentication no`,
  `PermitRootLogin no`). The mode **Key only** or **Password + key** can be
  configured in the WebGUI under **System → SSH**; root login stays disabled.
- The web GUI binds exclusively to the management/LAN address, never to the
  WAN interface.
- Before productive use: replace the TLS certificate, change the admin
  password, check VPN access, and create a configuration backup in the GUI.

---

## Project structure

```
provision/          Installation script, root helper, systemd units, package assets
webgui/             FastAPI application, templates, and static files
docs/               Architecture, operations, and feature reference (German)
AGENDA.md           Open items and next steps (German)
CHANGELOG.md        Version history (German)
scripts/            Development/test aids (not for production)
tests/              Unit and live tests of the development environment
vm/                 Autoinstall template of the development environment
```

See [LICENSE](LICENSE) for license and terms of use.
