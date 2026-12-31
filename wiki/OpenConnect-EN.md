# OpenConnect (English)

[Deutsch](OpenConnect-DE) · [Installation](Installation-EN) · [Wiki home](Home)

![OpenConnect page](assets/openconnect.png)

![OpenConnect group with IPv6 pool](assets/openconnect-group.png)

The screenshots are from the development VM with IPv6 enabled (no keys/secrets visible).

## Default state and first user

OpenConnect is **disabled** after a fresh installation: while nothing is
configured, no ocserv service runs and the firewall does not open an OpenConnect
port. There is **no default user**. The installer creates no local OpenConnect
user and no default password. Set up the service as follows:

1. **OpenConnect → Server → Global settings**: tick **OpenConnect server
   active** and save. Only then does ocserv start and listen on TCP/UDP 443 by
   default; the firewall opens the port in the WAN.
2. **OpenConnect → Local users**: set name, group `default`, and password
   (at least 8 characters).
3. Connect to `https://<WAN-IP-or-DDNS>:443` with OpenConnect/AnyConnect.

   Optionally choose a **bind IP** under **OpenConnect → Server → Global
   settings**: ocserv then listens only on that WAN address
   (`listen-host`), and the firewall opens the port only for that
   destination IP. This leaves the same port (e.g. 443) free on another
   WAN IP, for example for a DNAT forward.
4. Manage further users, groups, active sessions, and auth sources in the
   **Local users**, **Active sessions**, **Groups**, **LDAP / AD**,
   **RADIUS**, and **TOTP** tabs.

Existing users are preserved on re-provisioning. The screenshot shows data
from the development VM; on a fresh installation the user list is empty
initially.

## Groups

- Each group has its own IPv4 pool and optionally its own IPv6 pool
  (default group `default`, cannot be deleted).
- Per group: full/split tunnel, IPv4/IPv6 routes, `no-route` exceptions, DNS
  (IPv4/IPv6), filter rules (default action + rules incl. `icmpv6`),
  LDAP/RADIUS mapping, and optional TOTP requirement.
- Local users are stored in `/etc/ocserv/ocpasswd`
  (`user:vpn-<group>:hash`); the group controls pool, split tunnel, DNS, and
  filters.

## Optional: client group selection

By default every user is automatically assigned to their configured group;
the client does not ask for a group. Under **OpenConnect → Server → Global
settings** the option **Show group selection in client (optional)** can be
enabled:

- The GUI then writes `select-group = vpn-<id>[<label>]` per VPN group into
  `/etc/ocserv/ocserv.conf`; the client offers all groups when connecting.
  Without the option no `select-group` is written.
- With selection enabled, the PAM helper additionally adds the user as a
  member of all selectable groups in `/var/lib/extrausers/group` so
  `getgrouplist()` accepts the chosen group. If selection is disabled again,
  the helper removes these supplementary memberships.
- **TOTP note:** as soon as any selectable group requires TOTP, the helper
  requires TOTP for all logins while selection is enabled, so the TOTP
  requirement cannot be bypassed by switching groups.

## Edit and reorder group filter rules

In the **Groups** tab, when editing a group, the group's filter rules are
shown below the group form:

- **Edit**: each rule has **Edit**; action (`accept`/`drop`/`reject`),
  protocol, destination, port/range, description, and **rule active** can be
  changed.
- **Reorder**: drag the row by the `⋮⋮` handle or use `▲`/`▼`. The order is
  saved immediately and applies to rule evaluation (before the general VPN
  rules).
- **Add/delete**: as before via the **Add group** button in the side drawer
  and **Delete**; the group form (create/edit) opens as a right-hand side
  drawer while preserving existing routes. Changes are checked with `ocserv -t`
  and applied immediately.

## IPv6

IPv6 is optional and disabled by default:

1. **OpenConnect → Server → Global settings**: enter a ULA network in
   *Global IPv6 VPN network*, e.g. `fd30::/48` (prefix `/48`–`/64`, empty =
   IPv6 off). DNS servers may be IPv4 and/or IPv6.
2. Each group automatically receives the next free `/64` from this network
   (`fd30::/64`, `fd30:0:0:1::/64`, …). The group form allows a custom ULA
   `/64` (or `/48`–`/112`) inside the global network.
3. Set IPv6 split routes, `no-route` exceptions and IPv6 DNS per group (split
   tunnel without routes automatically includes internal IPv4 and IPv6
   networks).
4. Filter rules: destination may be an IPv4 or IPv6 CIDR/IP; protocol `icmpv6`
   applies to IPv6 only, `icmp` to IPv4 only. Rules without a destination apply
   to both families; default deny drops IPv4 and IPv6.
5. Each client receives an IPv6 address (`/128`); IPv6 traffic to the WAN is
   masqueraded via NAT66 (`table ip6 nat`).

```bash
sudo grep -E 'ipv6-network|ipv6-subnet-prefix' /etc/ocserv/ocserv.conf
sudo cat /etc/ocserv/config-per-group/vpn-default
sudo nft list ruleset | grep -E 'table ip6 nat|ip6 saddr'
sudo occtl -s /run/ocserv-occtl.socket show users
```

## Editing

- Local users: change group and optional new password; optionally set a
  **new username** (updates `ocpasswd`, `extrausers`, and an existing TOTP
  entry).
- LDAP/AD and RADIUS mappings: edit username and VPN group (case-insensitive
  duplicate check).
- TOTP entries: edit username, description, and optionally a new secret
  (empty = keep the existing secret).

## Authentication

- **Local:** `ocpasswd` + PAM helper (`scutarius-vpn-auth`), including
  optional client group selection (`select-group`, `group_select`).
- **LDAP/AD:** bind test in the GUI; groups can be mapped explicitly or via
  the default group.
- **RADIUS:** client with Filter-Id/Class and explicit user mappings.
- **TOTP:** second factor per group (SHA1/6 digits/30 s); take over the
  secret as QR code/otpauth from the GUI. TOTP secrets are intentionally not
  shown as a screenshot in this documentation.

## Checks

```bash
sudo systemctl status ocserv
sudo occtl -s /run/ocserv-occtl.socket show users
sudo cat /etc/ocserv/ocpasswd
sudo journalctl -u ocserv -f
```
