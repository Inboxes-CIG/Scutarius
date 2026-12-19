# WireGuard (English)

[Deutsch](WireGuard-DE.md) · [Installation](Installation-EN.md) · [Wiki home](Home.md)

![WireGuard page](assets/wireguard.png)

## Default state

**WireGuard is disabled after a fresh installation.** The installer does not
ask for WireGuard settings. `wg0` is created only as a disabled base
configuration with the default values (`10.10.0.0/24`, UDP `51820`);
`wg-quick@wg0` does not run, there is no firewall allowance and no WireGuard
forward rules. Existing configurations remain unchanged and active on
re-provisioning.

## Enable and configure

1. Open **WireGuard** in the web GUI.
2. Enable an interface or create a new one (`wg0`…`wg999`: own network, UDP
   port, endpoint, optional MTU 576–65535).
3. Create peers with name, interface, full or split tunnel, optional
   preshared key, and optional own key pair. Client addresses are allocated
   automatically.
4. Download the client configuration or scan the QR code with the WireGuard
   app.

On activation, keys are generated, `/etc/wireguard/<name>.conf` and key files
are written, `wg-quick@<name>` is started, and firewall/NAT are updated.

## Features

- Multiple interfaces with their own networks, ports, and endpoints; `wg0` is
  the default interface and cannot be deleted.
- Per interface: set public/private keys or keep existing keys; a private key
  alone derives the public key.
- **Rotate keys** by button for interface and peer (existing client
  configurations must then be re-imported).
- **JSON import/export** of the full configuration including keys (exports
  contain secrets – store them safely).
- Per peer: full tunnel (`0.0.0.0/0`, `::/0`) or split tunnel with custom
  networks/DNS; the VPN network is added automatically.
- **Read-only roles** see no key fields, client configurations, QR codes,
  export/import, or change actions; the config download is denied.

## Manual checks

```bash
sudo wg show
sudo wg show wg0 dump
sudo cat /etc/wireguard/wg0.conf
sudo systemctl status wg-quick@wg0
sudo nft list ruleset | grep 51820
```
