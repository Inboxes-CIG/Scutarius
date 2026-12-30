# IPsec (English)

[Deutsch](IPsec-DE.md) · [Installation](Installation-EN.md) · [Wiki home](Home.md)

![IPsec page](assets/ipsec.png)

## Default state

**IPsec is disabled after a fresh installation.** There is no roadwarrior
configuration, no prefabricated connections, and no automatically generated
PSK. Without a global PSK and without site-to-site connections, strongSwan
stays stopped/disabled; the firewall does not open ports 500/4500, ESP, or AH
and creates no VTI/policy rules. Existing configurations remain active on
re-provisioning. There is no legacy `ipsec_pool` (formerly `10.20.0.0/24`)
anymore; masquerade only exempts `remote_ts` networks of enabled policy
connections.

## Site-to-site / LAN-to-LAN only

In the GUI under **IPsec**, choose the mode per connection:

### VTI (route-based)

- Own VTI interface per active connection (default `vti-<name>`, max. 15
  characters, optionally set manually).
- Unique mark/key in the range 50000–59999; in strongSwan as
  `mark_in`/`mark_out`.
- Remote networks (`remote_ts`) are installed automatically as routes via the
  VTI interface (`ip route replace`).
- `disable_policy=1` is set; the firewall allows LAN ↔ `vti-*`.
- The remote host must be reachable via IPv4 or DNS with an A record.
- Disabling/deleting removes the interface and routes.

### Policy-based

- No VTI interface and no mark lines; strongSwan uses the traffic-selector
  policies (`local_ts`/`remote_ts`).
- The firewall allows inbound traffic on the WAN interface only if it was
  actually decrypted by IPsec (`ipsec in`) and matches the traffic-selector
  pairs: source in `remote_ts`, destination in `local_ts` (IPv4 and IPv6).
  Spoofed plaintext packets with a source IP from `remote_ts` are rejected.
  Remote networks (IPv4) remain excluded from masquerade (also in the
  Multi-WAN script).
- Suitable when the peer also works policy-based.

## Configuration

1. Open **IPsec** in the GUI.
2. Optionally save a global PSK (activates IPsec and firewall rules).
3. **Site-to-Site → + Add**: name, **mode (VTI/policy-based)**, optional VTI
   interface/mark, remote host/ID, local ID, IKEv1/v2, authentication
   (per-connection/global PSK or certificates from the PKI), proposals,
   traffic-selector networks, DPD, and MOBIKE.
4. Applying generates `/etc/swanctl/conf.d/30-scutarius-s2s.conf` + secrets,
   reconciles VTI interfaces/routes, loads strongSwan, and applies the
   firewall. Errors roll back configuration and files.

Reusable IKE/ESP proposals and profiles are available in the
**Proposals & Profiles** tab.

## Active connections and SAs

The **Active connections & SAs** tab on `/ipsec` shows the currently
established IKE SAs (connection, state, version, local/remote identity and
address, establishment time, rekey, proposal, mode/VTI) and the active child
SAs (state, mode/proposal, traffic selectors, installation time, rekey/expiry,
byte/packet counters). The view is read from `swanctl --list-sas` when the page
is opened or reloaded. IPsec connection setup and teardown are recorded in the
shared **VPN log** (`/logs?tab=vpn`, file `/var/log/scutarius/vpn.log`).

## Partners without a fixed IP (dynamic / %any)

In the site-to-site connection form, enable **No fixed remote IP – partner
initiates connection (dynamic / %any)**. The remote host field is no longer
needed; the appliance acts as responder and accepts the partner's IKEv2
connections (`remote_addrs = %any`).

Requirements and rules:

- **IKEv2**, **policy-based** mode (VTI requires a fixed remote IP), start
  action **Receiver** and MOBIKE are enforced automatically.
- **Remote ID** is required and must match the partner identity (with PSK the
  secret is bound to local ID and remote ID).
- **Local and remote networks** must be specified explicitly; `0.0.0.0/0` and
  `::/0` are not allowed.
- The appliance's WAN address (fixed IP or DNS name) must be reachable for the
  partner. The firewall opens UDP 500/4500 and ESP/AH; remote networks are
  allowed only for IPsec-decrypted traffic and within the traffic selectors
  (`remote_ts` → `local_ts`, IPv4/IPv6) and excluded from NAT.
- **Security**: `%any` accepts IKE from any WAN source IP – use a strong
  per-connection PSK or certificates from the PKI.

## Checks

```bash
sudo jq '.connections[] | {name, mode, vti_if, mark, remote_host, enabled}' /etc/scutarius/ipsec.json
sudo cat /etc/swanctl/conf.d/30-scutarius-s2s.conf
sudo swanctl --list-conns
sudo swanctl --list-sas
sudo ip -d link show type vti
ip route show | grep vti
sudo /usr/local/sbin/scutarius-root ipsec-status
systemctl is-active strongswan
```
