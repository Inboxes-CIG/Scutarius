# OpenConnect (English)

[Deutsch](OpenConnect-DE.md) · [Installation](Installation-EN.md) · [Wiki home](Home.md)

![OpenConnect page](assets/openconnect.png)

## Default state and first user

There is **no default user**. The installer creates no local OpenConnect user
and no default password. Create the first user in the GUI:

1. **OpenConnect → Server → Users**: set name, group `default`, and password
   (at least 8 characters).
2. Connect to `https://<WAN-IP-or-DDNS>:443` with OpenConnect/AnyConnect.
3. Manage further users, groups, and auth sources in the **Groups**,
   **LDAP / AD**, and **RADIUS & TOTP** tabs.

Existing users are preserved on re-provisioning. The screenshot shows data
from the development VM; on a fresh installation the user list is empty
initially.

## Groups

- Each group has its own IPv4 pool (default group `default`, cannot be
  deleted).
- Per group: full/split tunnel, routes, `no-route` exceptions, DNS, filter
  rules (default action + rules), LDAP/RADIUS mapping, and optional TOTP
  requirement.
- Local users are stored in `/etc/ocserv/ocpasswd`
  (`user:vpn-<group>:hash`); the group controls pool, split tunnel, DNS, and
  filters.

## Editing

- Local users: change group and optional new password; optionally set a
  **new username** (updates `ocpasswd`, `extrausers`, and an existing TOTP
  entry).
- LDAP/AD and RADIUS mappings: edit username and VPN group (case-insensitive
  duplicate check).
- TOTP entries: edit username, description, and optionally a new secret
  (empty = keep the existing secret).

## Authentication

- **Local:** `ocpasswd` + PAM helper (`scutarius-vpn-auth`).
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
