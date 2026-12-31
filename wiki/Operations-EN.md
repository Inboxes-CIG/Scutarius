# Operations and Troubleshooting (English)

[Deutsch](Betrieb-DE) · [Installation](Installation-EN) · [Wiki home](Home)

![Interfaces page](assets/interfaces.png)

## Important paths and services

| Path / service | Purpose |
|---|---|
| `/opt/scutarius/app`, `/opt/scutarius/venv` | Web GUI and Python environment |
| `/etc/scutarius/` | State, configuration, keys, PKI, backups |
| `/var/backups/scutarius/` | Pre-installation backups (`0600 root:root`) |
| `/etc/scutarius/backups/` | Configuration backups (0600 root) |
| `/etc/netplan/60-scutarius.yaml` | Netplan configuration managed by Scutarius |
| `/var/log/scutarius/` | Audit and auth logs |
| `scutarius` | Web GUI (management/LAN address only) |
| `nftables`, `suricata`, `dnsmasq`, `frr` | Network and security services |
| `strongswan`, `ocserv`, `wg-quick@wg0` | IPsec/OpenConnect/WireGuard — **disabled by default**, active only after configuration in the web GUI |

## Basic checks

```bash
sudo systemctl status scutarius
sudo journalctl -u scutarius -f
sudo tail -f /var/log/scutarius/audit.log
sudo systemctl is-active nftables suricata
sudo nft list ruleset | head -100
```

The screenshot above is from the development VM; on a fresh installation
WireGuard/IPsec/OpenConnect are initially recognisable as disabled on the
dashboard and the corresponding VPN port rules are absent.

## Web GUI design system and Firewall reference

- The web GUI uses a shared design system with semantic light/dark tokens
  (spacing, typography, surfaces, a small accent palette, status colours),
  consistent inline SVG icons instead of emojis, and reusable components for
  buttons, status badges, forms, tables, tabs, native dialogs, side drawers,
  feedback/banners and toasts. There is no SPA framework or CDN dependency.
- The **Firewall page** is migrated as the reference: unified page header with
  title, description, status meta and actions; link tabs with server-side
  fallback; filter bars with search and filters; tables with sorting, sticky
  headers, result counts, empty states and consistent row actions. Chain,
  filter, NAT and address-list forms open in accessible native dialogs
  (`?dialog=…` and `edit_*` URLs remain the no-JavaScript fallback).
- **Consolidation**: There is exactly one stylesheet (`style.css`) with flat
  slate/graphite surfaces, 1px separators, clear typography and an electric
  blue accent; gradients, glows, backdrop blur and decorative animations are
  gone. The sidebar has one flat Firewall entry; IPv4/IPv6 and
  Filter/NAT/Address lists are switched inside the Firewall page.
- **Themes**: Five selectable designs with a light and dark variant each (Refined Flat Ops, Nightwatch, Daylight, Ironclad, Terra) share the single stylesheet; Fira Sans/Fira Code remain locally bundled.
- **Refined Flat Ops (0.8.58)**: Fira Sans (UI) and Fira Code (data) are
  bundled as local WOFF2 files (SIL OFL) and work offline. Sidebar with
  scrollable navigation and fixed user footer, page header with icon tile,
  terminal panels, tab counts and form columns are consistent
  across all specialist pages; duplicate header badges and redundant
  subtitles were removed, and the login is a plain card without extra copy.
- **Migrated pages**: Firewall, OpenConnect (including LDAP/RADIUS/TOTP and
  group rules), Dashboard, Interfaces (including the interface add assistant,
  VRRP and zones), IDS/IPS, Logs, Blocklists, Geo-IP, Multi-WAN, QoS, Account,
  WireGuard, IPsec, DHCP, DNS, Scripts & Cron, Diagnostics, System and Routing
  use the shared page header, dialogs/drawers, link tabs, filter bars and table
  components. All `<details class="add-rule">` add panels are gone; dialogs and
  drawers open via `?dialog=…` without JavaScript, and tables scroll
  horizontally on small screens.
- **Interactions**: native dialogs/drawers with Esc, focus return and unsaved-
  change protection; full-screen on smartphones; confirmation dialogs name the
  concrete object; native `alert`/`confirm` calls are gone. Pending network
  changes show a prominent banner with token, expiry, live remaining-time
  countdown and confirm/immediate rollback actions. Logs pause follow mode on
  manual scrolling and offer “Show new entries”.

- **VPN logs & services**: WireGuard has **Interfaces**, **Peers** and
  **Connection log** tabs; OpenConnect has a **Connection log** tab. A 15 s
  timer records logins/logouts with source IP, group/peer and duration. The
  dashboard shows one consolidated VPN services card (WireGuard peers /
  OpenConnect clients) plus recent VPN connections; TUN/WireGuard/VXLAN
  interfaces (`vpns0`, `wg0`) are shown as `up`.
- **Interfaces/Firewall/Routing/DNS/QoS/Syslog**: zones table, tab-synced
  header actions, firewall rule tabs (Basic/Source & destination/Protocol &
  ports/Advanced), static kernel routes first, DNS filter without size/domain
  limits (incl. dnsmasq lists), QoS with protocol/port filters, remote syslog
  with multiple targets and per-target source selection, and Scripts & Cron
  with three tabs.

- **2-node cluster (0.8.58)**: Under **System → Cluster**, two Scutarius nodes can run as an active/passive cluster: VRRP VIPs (IPv4/IPv6, unicast, health checks, track interfaces, manual master switch), master-authoritative shared configuration sync via SSH (cluster key, host pinning, manifest/SHA-256, history/rollback), DHCP lease sync (dnsmasq/Kea), fail2ban ban sync (bidirectional, persistent, unban wins), conntrackd over a dedicated sync network, GUI on LAN VIP + node IPs, read-only standby GUI and split-brain warning. VPN sessions are not migrated (reconnect); configuration/keys are replicated. The cluster UI also starts the rolling update (update standby, switch master, update old master). A step-by-step guide for setting up and testing two nodes is in `docs/CLUSTER-SETUP.md`.
- **Scutarius Custos sender under rsyslog (0.8.58)**: Under **System → Monitoring → Remote syslog**, the target type **Scutarius Custos (sender)** can be selected. It forwards Suricata `eve.json`, `audit.log`, `auth.log` and filtered `kern.log` with Custos tags/facilities and dedicated disk queues via TCP (default 514) to the Custos receiver; sources can be selected individually.
- **WebGUI texts & rsyslog exclusion (0.8.58)**: The WebGUI texts no longer claim the GUI is reachable on LAN/VPN (footer/login cleaned up, dashboard shows **LAN/Management only**; VPN access requires an explicit firewall rule). Outgoing rsyslog traffic is excluded from firewall logging and Suricata (output bypass for UID `syslog`, IPS NFQUEUE bypass, IDS BPF filter on target ports) to avoid a log loop.
- **Firewall defaults with WAN zone & lists without extra scroll (0.8.58)**: The default rules **Forward invalid**, **established** and **Block WAN traffic** use source zone **WAN** (the WAN drop as one IPv4/IPv6 pair for all WAN interfaces); the HIP default rules were removed (HIP remains selectable as a protocol for custom rules). Migration schema 29 updates existing defaults. The tables under **Filter** and **srcnat**/**dstnat** grow with their content instead of creating an additional vertical scroll area.
- **OpenConnect disabled by default (0.8.58)**: After a fresh installation OpenConnect is disabled; ocserv does not run and the firewall does not open an OpenConnect port. Enable and configure it under **OpenConnect → Server** (checkbox **OpenConnect server active**), local users under **Local users**; existing OpenConnect configurations are preserved on updates.
- **Firewall rules – Phase 86 (0.8.58)**: Filter rules additionally support SCTP, GRE, ESP, AH, IGMP (IPv4 only), PIM, VRRP and custom IP protocol numbers 0–255; TCP flags can be selected as set/not set and an optional rate limit (packets per second/minute/hour/day, optional burst) can be configured. Excess traffic is evaluated by subsequent rules.
- **Default rules without blanket untracked accept – Phase 88 (0.8.58)**: The built-in `Allow untracked input traffic` and `Allow untracked forwarded traffic` rules (`ct state untracked accept`) were removed; migration schema 28 removes them from existing installations as well. `untracked` remains selectable as a connection state for custom rules.
- **Firewall NAT without legacy IPsec pool – Phase 87 (0.8.58)**: System masquerade now only exempts `remote_ts` networks of enabled policy-based IPsec connections; the old `10.20.0.0/24` (`ipsec_pool`) default is no longer used. Multi-WAN, Suricata `HOME_NET`, WireGuard/interface reservations, installer/wizard and the NAT system row no longer reference it; old `ipsec_pool` keys in `config.json` are ignored.
- **BGP filters & next-hop-self – Phase 89 (0.8.58)**: Route maps act as BGP filter chains with inline prefix (CIDR, optional `ge`/`le`), prefix/community lists, AND per sequence, OR via multiple permit sequences and implicit deny at the end; IPv4/IPv6 family validation, editable/movable sequences, `next-hop-self` per neighbor.
- **Theme selection (0.8.58)**: Under **System → Appearance** five themes (Refined Flat Ops, Nightwatch, Daylight, Ironclad, Terra) can be selected in dark or light mode; the header quick picker switches the theme, sun/moon switches the mode. Selection is stored browser-locally.
- **UI cleanup (0.8.58)**: The stat strips below the page header were removed on all subpages; tab bars are back at the top directly under the page header. Dashboard and login are unchanged.
- **UI update "Refined Flat Ops" (0.8.58)**: Unified slate/electric blue design with locally bundled Fira Sans/Fira Code fonts (offline, SIL OFL); refined sidebar, page header, cards, tables, forms, tabs, dialogs/drawers, status badges and terminal panels on all specialist pages; simplified login and cleaned-up page headers.
- **OpenConnect protection & log (0.8.58)**: **OpenConnect → Server** lets
  you configure brute-force protection (default: enabled, 5 failed attempts,
  15 minute IP lock per source IP); the PAM helper keeps state in
  `/etc/scutarius/vpn-auth-state.json`. Failed logins appear in the
  **Connection log** with the attempted username, source IP, reason and lock
  time; active IP locks can be lifted there. Each row in **Active sessions**
  has a **Disconnect** button.
- **Mobile menu (0.8.58)**: Below 900 px a menu button in the top bar opens
  the navigation as a drawer (close via X, scrim, Escape or after selection);
  menu items are no longer expanded at the top.

- **TOTP QR code (0.8.58)**: In the **TOTP** table the **QR code** button
  opens a dialog per entry with a large QR code, username, description and
  otpauth URI; the table stays compact.

- **Ubuntu system updates (0.8.58)**: Under **System → Update** the WebGUI
  shows available Ubuntu and security updates, `unattended-upgrades` state and
  a reboot hint. **Check for Ubuntu updates** runs `apt-get update` and
  `apt list --upgradable`; **Install Ubuntu updates** runs
  `apt-get dist-upgrade` non-interactively in the background (log/status, auto
  refresh, mutual exclusion with Scutarius updates).

- **Password hashes (0.8.58)**: When creating/editing local OpenConnect
  users, an existing hash can be stored instead of a password (`pbkdf2`,
  `nt-encrypted`, `encrypted`; optionally with a binding username for
  `encrypted`). Hashes are kept separately as root-only data and never shown;
  setting a password, renaming and deleting keep the entry in sync.

- **IPsec & TOTP & large DNS lists (0.8.58)**: IKE/ESP proposals are
  separate lists; the proposal dialog builds combinations with a builder and
  keeps them ordered. Start actions are labelled Auto/Always-On/Receiver,
  MOBIKE/Mobility. An OpenConnect TOTP secret enforces 2FA automatically.
  Very large DNS sources are streamed and processed as files.

- **OpenVPN, background DNS and IPsec UI (0.8.58)**: New **OpenVPN** menu
  with **user VPN** (IPv4 + IPv6, no client certificates, username + password,
  optional TOTP, separate user management with static IPs, `.ovpn` download) and
  **site-to-site** (server with peer certificates and peer `.ovpn`, outgoing
  clients with certificates). **Refresh sources** in the DNS filter starts a
  background job that continues without the web GUI, shows progress and retries
  automatically on HTTP 429/5xx. The IPsec builder shows real action icons;
  **Add ESP** selects ESP and resets the dialog.

- **Per-connection IPsec PSK & OpenVPN off by default (0.8.58)**: A dedicated
  PSK per site-to-site connection is now bound to both peer IDs and reliably
  preferred over the global shared PSK; editing keeps it (checkbox to remove).
  OpenVPN is disabled by default and the UI shows **User VPN off**;
  installer/updater include OpenVPN in the final status.

- **CPU temperature on the dashboard (0.8.58)**: The dashboard reads the
  CPU temperature from sysfs (hwmon/thermal, e.g. coretemp, k10temp or
  x86_pkg_temp) and shows it in the CPU card with the sensor name; without a
  sensor the row stays hidden. Live refresh every 2 seconds.

- **IPsec active tab & unified VPN log (0.8.58)**: Under **IPsec**, the tab
  **Active connections & SAs** shows active IKE SAs and child SAs with traffic
  selectors, counters, lifetimes and mode/VTI. The **VPN log**
  (`/logs?tab=vpn`, file `/var/log/scutarius/vpn.log`) combines setup and
  teardown of all VPN services (WireGuard, OpenConnect, OpenVPN user VPN,
  OpenVPN site-to-site/clients, IPsec) including reason and duration in one
  dedicated log. rsyslog forwarding can be selected under **System → Monitoring**
  with the source **VPN connection log**.

- **Configurable SSH login (0.8.58)**: Under **System → SSH** you can choose
  between **SSH key only** (default) and **password login in addition to SSH
  keys**; root login stays disabled. The selection is stored in
  `/etc/scutarius/ssh.json`, generates `/etc/ssh/sshd_config.d/00-fw01.conf`,
  is validated with `sshd -t` and reloads `ssh.service`/`sshd.service` (with
  `ssh.socket` it applies to the next connection). Installer/update keep the
  GUI selection.

- **Firewall rules with source and destination zone (0.8.58)**: In the filter
  rule dialog under **Source & destination** you can choose a **source zone**
  and a **destination zone**; zones are mapped from `interfaces.json` to their
  L3 interfaces (`iifname`/`oifname` sets, excluding bridge/bond slaves). Zone
  and interface cannot be combined on the same side; the table shows zone
  badges.

- **Simplified installation path (0.8.58)**: Instead of a Git checkout, run
  `curl -fsSL https://raw.githubusercontent.com/Inboxes-CIG/Scutarius/main/get.sh -o /tmp/get.sh` and `sudo bash /tmp/get.sh`. `get.sh` downloads the current source archive, extracts
  it temporarily and starts the installer; existing installations are
  automatically updated with `--update` unless a mode flag is given.

- **IPsec partner without fixed IP (0.8.58)**: Site-to-site connections can be
  created as a dynamic responder (`remote_addrs = %any`): checkbox **No fixed
  remote IP – partner initiates connection**, IKEv2 + policy-based + receiver
  + MOBIKE, required remote ID and explicit networks.

- **Dynamic Suricata HOME_NET (0.8.58)**: Suricata derives its internal
  networks automatically from `/etc/scutarius/interfaces.json` (all L3
  interfaces outside zone `wan`, IPv4/IPv6, excluding bridge/bond slaves) plus
  enabled WireGuard, OpenConnect/group and OpenVPN pools, local OpenVPN S2S
  networks and IPsec `local_ts`. Remote partner networks and
  wildcards (`0.0.0.0/0`, `::/0`) are never added. Changes to interface
  IPs/networks or VPN settings update `/etc/suricata/suricata.yaml` after
  `suricata -T` validation and a Suricata restart; failures and rollbacks
  restore the previous `HOME_NET`. Installer and `verify.sh` use the same
  derivation.

- **Suricata local traffic & IDS on all interfaces (0.8.58)**: In IPS mode the
  nftables chains `ips_input`/`ips_output` queue local input/output traffic
  except loopback into NFQUEUE 0 in addition to `ips` (forward); drop/reject
  blocks inline and `queue flags bypass` remains as fail-open. In IDS mode the
  option **All interfaces (except loopback)** (`ids_interface=all`) starts
  Suricata with `--af-packet` and an automatically maintained `af-packet` list
  in `suricata.yaml` (no `lo`, no bridge ports/bond slaves, unique
  `cluster-id`). Interface/VPN changes update the list.

- **IPsec policy protection & FRR on demand (0.8.58)**: Policy-based IPsec
  connections are allowed on the WAN interface only for packets actually
  decrypted by IPsec (`ipsec in`) and per connection limited to
  `remote_ts` → `local_ts` (IPv4 and IPv6); spoofed plaintext packets with a
  source IP from `remote_ts` are rejected. FRR now runs only when static routes
  or BGP/OSPF/OSPFv3 are enabled and enables `bgpd`/`ospfd`/`ospf6d` on demand
  (`staticd` is always started by FRR when the service runs); prefix/community
  lists and route maps alone do not start the service. Disabling the last
  routing configuration stops and disables `frr.service`.

## DHCP, DNS and current leases

- **DHCP** is a dedicated menu (`/dhcp`) with the tabs **DHCPv4 server**,
  **IPv6 server (SLAAC/DHCPv6)**, **Static leases** and **Current leases**.
  The IPv6 server optionally supports an **NDP proxy (shared /64)** with a WAN
  upstream selection when the WAN router provides the /64 on-link.
- The **Current leases** tab shows active IPv4 leases from
  `/var/lib/misc/dnsmasq.leases` and IPv6 leases from
  `/var/lib/kea/kea-leases6.csv` including interface, hostname, expiry and
  remaining time. Expired entries and historical Kea records (state != 0) are
  hidden; **Refresh** reloads the page.
- **DNS server per interface** is enabled under **DNS → DNS server**. The
  interface editor no longer configures DHCP/DNS and preserves existing
  settings when saving.
- Console check:

```bash
sudo /usr/local/sbin/scutarius-root dhcp-leases | jq .
sudo cat /var/lib/misc/dnsmasq.leases
sudo cat /var/lib/kea/kea-leases6.csv
```

## Geo-IP filter: blocklist and allowlist

- **Blocklist**: selected countries are blocked for **new incoming connections** (source country; outgoing connections remain unaffected).
- **Allowlist**: new incoming connections are permitted only from selected countries;
  all other public source IPs are dropped; outgoing connections remain unaffected.
  Private/LAN/VPN/link-local networks stay exempt.
- **Geo-IP whitelist**: individual IPs/CIDRs (max. 256, no `/0`) are never dropped by Geo-IP in blocklist or allowlist mode (incoming source IPs); applies to Geo-IP only, not IP blocklists.
- Allowlist rules take effect per IP family only once networks are loaded
  (fail-open, no lockout); missing feeds are downloaded automatically when
  saving. In allowlist mode DNS/NTP/update targets must also be in selected
  countries.

## External GUI access and block log

- **System → GUI access** allows the WebGUI for individual source IPs/CIDRs via
  WAN (IPv4/IPv6, no `0.0.0.0/0` or `::/0`). The firewall opens the GUI port
  only on WAN interfaces for these sources; the WebGUI binds all interfaces only
  while enabled. Toggling restarts the WebGUI briefly (about 2 s); list changes
  apply immediately.
- **Logs → Block log** (`/logs?tab=blocks`) shows blocked packets from the
  kernel journal with reason (blocklist, Geo-IP, OpenConnect groups, default
  rules, policy, filter rule logging), source/destination/ports and search.
  Automatic drops are rate-limited to 60 entries/minute per rule.

## GUI update

Under **System → Update** the web GUI can check GitHub (`Inboxes-CIG/Scutarius`, branch `main`) for a newer version and install it. The update runs in the background, shows status and log, creates a pre-installation backup and preserves configuration; the page refreshes automatically while running.

## IDS alerts and speaking interface names

- On `/ids`, the **Alerts** tab groups Suricata events and can be filtered by
  **action**, **source** and **destination** (IP, CIDR or text). The table
  shows the **SID/rule number** (incl. revision), action, signature, separate
  IP/port columns and the interface.
- Suricata often omits `in_iface` in EVE events in NFQUEUE/IPS mode. Scutarius
  derives the interface from the source (then destination) subnet of the
  configured interfaces; `*` marks such a derived value.
- The interface editor accepts an optional **display name** per interface
  (e.g. `wan0` or `lan0` instead of `enp1s0`). Firewall selects also show zone
  and type, e.g. `lan0 (LAN)` or `br0 (DMZ, Bridge)`.

## Geo-IP country filter

- **Geo-IP** (`/geoip`, sidebar **Security → Geo-IP**): select countries and
  click **Save Geo-IP settings**; missing country feeds are loaded automatically
  and the firewall is reapplied. **Update Geo-IP** refreshes the feeds manually. The root helper
  downloads aggregated IPv4/IPv6 feeds from `ipdeny.com` and applies nftables
  sets `geo_ipv4`/`geo_ipv6` with drop rules. The timer
  `scutarius-geoip.timer` refreshes feeds daily. Geo-IP is disabled by default;
  The search box filters live by German/English country name and ISO code
  (e.g. "Deutschland", "Germany", "DE").
  If the filter is disabled, no countries are selected or no networks are
  loaded yet, the page shows a clear warning. Private/reserved networks are ignored. Selection changes are applied to the
  firewall on save; new networks are loaded on update.
- **Multiple WAN IPs** are configured in the interface editor under
  **Interfaces** as additional IPv4/IPv6 addresses (also in addition to DHCP).
  Firewall and NAT forms offer them as `name: IP` suggestions; DNAT can
  optionally bind to a specific WAN destination IP (`ext_ip`).
- **OpenConnect bind IP**: optionally select a WAN address under
  **OpenConnect → Server** so ocserv and the firewall allowance only use that
  IP and the port remains free on other WAN IPs.

## Default firewall rules

- The built-in default rules (invalid/established/related,
  ICMP/ICMPv6, traceroute, DHCPv6 client, bad-IPv6 drops, hop-limit 1,
  WAN drop without DSTNAT) are shown as **individual rows with a "Standard"
  badge** in the filter table under **Firewall → IPv4/IPv6 → Filter**.
  **Forward invalid**, **established** and **Block WAN traffic** are limited to
  source zone **WAN** by default; the WAN drop applies as one IPv4/IPv6 pair
  for all WAN interfaces. There is no HIP default rule anymore (HIP remains
  selectable as a protocol for custom rules). Each rule belongs to exactly
  **one** address family (`ipv4` or `ipv6`); mixed rules no longer exist. Each
  family view shows only the rules and address lists of its family (default
  rules split into IPv4 original and IPv6 copy); NAT is available under IPv4
  only and IPv6 is routed (no NAT66). They can be disabled, edited and removed;
  **Restore default rules** adds missing rules without overwriting custom
  changes. The Filter and NAT tables grow with their content and do not create
  an additional vertical scroll block.

- **Routing → Kernel routes**: besides managed persistent routes, the tab
  shows a read-only **current main-table** table from `ip -j -4/-6 route show
  table main`, including dynamic routes (DHCP, RA, BGP/OSPF/FRR), connected
  and multipath routes, with managed/system/dynamic badges.

### Suricata log warning

- The local unit `/etc/systemd/system/suricata.service` replaces Ubuntu's
  vendor unit and avoids its repeated systemd warning about
  `PIDFile= ... /var/run/...` on every `daemon-reload`.

## Let's Encrypt and active port-80 NAT rules

- During certificate issuance or renewal, active DNAT rules for TCP port 80
  (firewall/NAT or legacy port forwards) are briefly suspended automatically
  so HTTP-01 reaches the local certbot. Scutarius restores the original
  rules afterwards automatically.

## Appliance DNS resolver

- Scutarius disables and masks `systemd-resolved.service` and
  `systemd-resolved.socket` and writes `/etc/resolv.conf` statically from the
  configured DNS upstreams (or WAN DNS servers, max. 3 nameservers). The
  installer sets this up for fresh installs and `--update`; every network
  apply refreshes the file. `verify.sh` checks the state.

## Suricata IPS/IDS scope

- **IPS (NFQUEUE 0)** inspects forwarded traffic **and** local firewall
  input/output traffic (e.g. GUI, SSH, DNS, VPN endpoints), excluding loopback
  in both directions. Drop/reject blocks inline; the firewall policy remains
  active in addition. If Suricata fails or no listener is present,
  `queue flags bypass to 0` provides fail-open behaviour. A faulty drop rule
  can also block management access – keep a second SSH session/console ready
  during changes.
- **IDS (AF_PACKET, alerts only)** can monitor a single interface or **All
  interfaces (except loopback)**. With `all`, Suricata uses the automatically
  maintained `af-packet` list in `/etc/suricata/suricata.yaml` (system
  interfaces without `lo`, bridge ports and bond slaves, unique `cluster-id`
  per interface); interface/VPN changes update the list and restart the
  service.
- Verification: `sudo bash provision/verify.sh` checks
  `IPS: lokaler Input-/Output-Traffic in NFQUEUE eingebunden`,
  `Suricata AF_PACKET-Interfaces synchron` and, if applicable,
  `IDS: AF_PACKET auf allen Interfaces`.

## Suricata HOME_NET

- `HOME_NET` in `/etc/suricata/suricata.yaml` is maintained automatically by
  Scutarius and recalculated from the current state on every interface apply,
  on VPN apply paths and during install/update.
- It includes all L3 interfaces outside zone `wan` (IPv4 and IPv6, excluding
  bridge ports/bond slaves), enabled WireGuard interfaces, enabled OpenConnect
  pools including group networks, enabled OpenVPN pools and local S2S networks,
  `local_ts` of enabled IPsec connections.
  Remote partner networks (`remote_ts`, OpenVPN remote networks), wildcards and
  link-local/loopback ranges are excluded; contained subnets are collapsed.
- After a change the root helper validates the candidate YAML with
  `suricata -T`, writes the file and restarts Suricata. On failure or network
  rollback the previous `HOME_NET` is restored. Manual edits to the `HOME_NET`
  line are overwritten on apply/update.
- Verification: `sudo bash provision/verify.sh` reports
  **Suricata HOME_NET synchron (Interfaces + VPN)**. Show the current value:
  `sudo grep -n HOME_NET /etc/suricata/suricata.yaml`.

## Suricata EVE log

- Under **IDS / IPS → EVE log**, the newest events from
  `/var/log/suricata/eve.json` are shown in a prepared view (alerts, DNS,
  HTTP, TLS, flow, netflow, anomalies, files, DHCP, SSH, SMTP, FTP, stats).
  Filter by event type, source, destination and full-text search; raw JSON
  can be expanded per event. Stats are hidden by default (selectable).

## IP blocklists and Suricata rule categories

- **Blocklists** (`/blocklists`, sidebar **Security → Blocklists**): manage
  HTTP/HTTPS IP lists (IPv4/IPv6), toggle them and load with **Refresh
  sources**; FireHOL Level 1, Spamhaus DROP/DROPv6 and abuse.ch Feodo Tracker
  are preconfigured **disabled** (migration schema 23 seeds them when the list
  is empty). Active lists are rendered as nftables sets
  `bl_ipv4`/`bl_ipv6` with automatic drop rules in `input`/`forward`/`output`;
  private/loopback/link-local networks are ignored. The timer
  `scutarius-blocklists.timer` updates daily. Console:
  ```bash
  sudo /usr/local/sbin/scutarius-root blocklist-update | jq .
  sudo cat /etc/scutarius/blocklists.json
  sudo nft list table inet fw | grep -E 'set bl_|@bl_'
  ```
- **Rule categories** (`/ids` → **Rule categories**): select active base
  categories (e.g. `ET MALWARE`, `ET CNC`, `ET EXPLOIT`); they are written to
  `/etc/suricata/drop.conf` and applied via `suricata-update --drop-conf`.
  Only effective in IPS mode; changes regenerate the base offline and restart
  Suricata (~15–20 s). Treat `ET POLICY`, `ET INFO`, `ET SCAN`, `ET HUNTING`
  and `ET ADWARE_PUP` with caution due to false positives.

## German/English and versioning

- **Installer**: English is the default; `--de` switches to German and `--en`
  back to English (`sudo bash provision/install.sh --update --de`).
- **WebGUI**: Use **DE/EN** at the top right or on the login page to switch the
  whole interface; the selection is stored in the browser. German is the default.
- **Virtual NICs (Proxmox/KVM/virtio)**: the L2 helper checks whether the NIC
  supports autonegotiation before calling `ethtool -s ... autoneg on` and
  skips the call on `virtio_net` (e.g. `ens18`).
- **Version**: currently **0.8.58**; until further notice only the last digit is
  incremented (`0.8.7` → `0.8.58` ...).

## Update an existing installation

```bash
sudo bash provision/install.sh --update           # updates packages/code/helpers/services
sudo bash provision/install.sh --update --dry-run # validate only, change nothing
```

`--update` detects the existing installation, reads the saved configuration
(no prompts), creates a backup, and preserves configuration, users,
certificates and states.

## Common problems

### Current leases stay empty

- Is `dnsmasq` or `kea-dhcp6-server` running? `systemctl status dnsmasq kea-dhcp6-server`
- Is DHCP enabled on the interface and was the change confirmed through
  **Interfaces → Preview and apply**?
- Does the lease file contain active entries? Expired entries and historical
  Kea rows (state != 0) are intentionally hidden.
  `sudo /usr/local/sbin/scutarius-root dhcp-leases | jq .` shows sources and
  service status.

### Web GUI not reachable

- Is `scutarius` running? `systemctl status scutarius`
- Does it listen only on the management/LAN IP? `ss -tlnp | grep 8443`
- Is the LAN IP from the installer the reachable management
  IP? The wizard stores `config.json` (`management_ip`, `gui_port`); a service
  restart applies it.
- Check the firewall in the LAN (management zones allow SSH/GUI).

### WireGuard is inactive

Normal after a fresh installation. Enable the interface in the GUI; then check:

```bash
sudo wg show
sudo systemctl status wg-quick@wg0
sudo journalctl -u wg-quick@wg0 -n 50 --no-pager
```

### Installer stops with "ssh.service is not active, cannot reload"

Ubuntu 26.04 uses socket-activated SSH (`ssh.socket`); without an active SSH
connection `ssh.service` is inactive and `systemctl reload ssh` fails. The
current installer only reloads a running service and otherwise accepts
`ssh.socket`; the new `sshd_config` is read on the next SSH connection. Update
the repository and re-run `sudo bash provision/install.sh`.

### Installer stops with "IDS-Interface 'wan0' is not configured"

This error occurred on older installers when the real NIC names (e.g.
`enp1s0`) differ from `wan0`. The installer now seeds `suricata.json` with the
configured WAN interface and repairs existing IPS state on the next run; in IPS
mode the IDS capture interface is inactive anyway. Update the repository and
re-run `sudo bash provision/install.sh`.

### strongSwan is inactive

Normal after a fresh installation. Save a global PSK in the GUI or create a
site-to-site connection; then check:

```bash
sudo swanctl --list-conns
sudo swanctl --list-sas
sudo ip -d link show type vti
sudo /usr/local/sbin/scutarius-root ipsec-status
systemctl status strongswan
```

### OpenConnect login fails

- Is OpenConnect enabled under **OpenConnect → Server** and is ocserv running
  (`systemctl status ocserv`)?
- Does the user exist in `/etc/ocserv/ocpasswd` and in the right group?
- Are PAM/extrausers in sync? Run `ocserv-apply` via the GUI.
- Check the group's TOTP requirement and the user's secret.
- Logs: `journalctl -u ocserv -f`, `journalctl -t scutarius-vpn-auth`.

### No generated passwords were shown after the installer

Generated values are shown only once at the end. Admin users can be reset in
the GUI (System → Users); the IPsec PSK is set in the GUI under **IPsec**.

## Security notes

- No default passwords; store generated secrets safely and change them in
  the GUI.
- After provisioning SSH is key-only by default (`PasswordAuthentication no`,
  `PermitRootLogin no`); **System → SSH** optionally allows password + key
  (root login stays disabled).
- The web GUI never binds to the WAN.
- Before productive use replace TLS, change the admin password, check VPN
  access, and create a configuration backup (see
  [Backup and Restore](Backup-and-Restore-EN)).
