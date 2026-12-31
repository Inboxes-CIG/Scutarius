# Installation (English)

[Deutsch](Installation-DE) · [Feature overview](Features-EN) · [Wiki home](Home)

## Requirements

- Freshly installed **Ubuntu Server 26.04 LTS** (amd64) with a `sudo` user
- At least **two network cards**: WAN (internet) and LAN/management
- Internet access during installation
- An **SSH public key** for the Linux user, because the installer disables
  SSH password login by default (switchable in the web GUI under **System → SSH**)
- Knowledge of the MAC addresses and IP addresses of the intended interfaces

> **No default passwords and no default VPN users.** The admin password is
> generated randomly and shown only once at the end of the installation,
> unless `ADMIN_PASS` was supplied. No OpenConnect user is created.
> **WireGuard, IPsec, OpenVPN and OpenConnect are disabled after a fresh
> installation** and are configured in the web GUI first.

## 1. Quick installation with get.sh

First determine the interfaces and MAC addresses:

```bash
ip -br link
ip -br addr
```

Then run the one-command installer (requires only `curl` and `bash`, no Git):

```bash
curl -fsSL https://raw.githubusercontent.com/Inboxes-CIG/Scutarius/main/get.sh -o /tmp/get.sh
sudo bash /tmp/get.sh
```

`get.sh` downloads the current source archive from GitHub, extracts it to a
temporary directory and starts `provision/install.sh` with all passed options.
On an existing installation it automatically adds `--update` (configuration,
users and certificates are preserved), e.g. `sudo bash /tmp/get.sh --de` or
`--help`.

### Alternative: Git checkout

```bash
sudo apt-get update
sudo apt-get install -y git ca-certificates
sudo git clone --branch main https://github.com/Inboxes-CIG/Scutarius.git /opt/scutarius-src
cd /opt/scutarius-src
sudo bash provision/install.sh
```

## 2. Interactive installer

The installer output is **English by default**; `--de` (e.g.
`sudo bash provision/install.sh --de`) switches help, wizard and output to
German (`--en` switches back to English).

On a console or via `ssh -t` the wizard starts automatically. It shows the
detected interfaces (state, MAC, IPv4, default route) and asks for:

1. Hostname and FQDN (default `fw01` / `fw01.lan`)
2. WAN interface and addressing: DHCPv4 or static IPv4/IPv6 with optional
   gateways
3. LAN/management: optional dedicated management interface (IPv4/IPv6),
   optional LAN bridge (name, automatic or manual members), LAN interface and
   LAN IPv4/IPv6
4. DHCPv4 server on LAN (enabled/disabled, start/end IP, lease)
5. DNS server on LAN (enabled/disabled, upstream servers)
6. WebGUI port (default 8443)
7. Admin user and optional admin password (hidden input; empty = generate
   randomly)

If the LAN IP is not active yet, the installer can optionally write and apply
a bootstrap netplan (WAN, management, bridge, LAN). Existing netplan files are
backed up first; the default is No over SSH and Yes on the local console.

After installation Scutarius adopts these settings as `interfaces.json` and
applies netplan, firewall and dnsmasq (DHCP/DNS). The former GUI first-run
wizard has been removed; `/installer` redirects to **Interfaces**.

**WireGuard, IPsec, OpenVPN and OpenConnect are not asked about.** WireGuard is
created with the default values (`10.10.0.0/24`, UDP `51820`) but stays
**disabled**. IPsec also stays **disabled**; no PSK is generated automatically.
OpenVPN stays disabled (user VPN and site-to-site). **OpenConnect** stays
disabled (no ocserv service, no firewall allowance for the configured port)
and has no default user (create accounts in the web GUI). All four services are
configured in the web GUI first.

After the questions, the installer shows a summary and asks for confirmation.
It also warns if no SSH public key was found.

![Interactive console installer](assets/installer.png)

## 3. Automatic pre-installation backup

Before every installation a backup is created automatically:

```text
/var/backups/scutarius/preinstall-<YYYYMMDD-HHMMSS>.tar.gz
/var/backups/scutarius/preinstall-latest.tar.gz
```

The archive is `0600 root:root` and includes, among other things,
`/etc/scutarius` (state, PKI, TLS, keys), netplan, WireGuard,
strongSwan/swanctl, ocserv, Suricata, FRR, chrony, fail2ban, SSH
configuration, systemd unit files, `/var/lib/extrausers`, and the Scutarius
helpers. It contains secrets and must be stored safely.

Create only a backup without installing:

```bash
sudo bash provision/install.sh --backup-only
```

## 4. Non-interactive invocation

For automation there are no prompts; values come from the environment:

```bash
sudo env \
  WAN_IF=wan0 \
  LAN_IF=lan0 \
  LAN_IP=192.168.10.10 \
  LAN_NET=192.168.10.0/24 \
  bash provision/install.sh --non-interactive
```

Important variables: `WAN_IF`, `LAN_IF`, `LAN_IP`, `LAN_NET`, `GUI_PORT`,
`SCUTARIUS_HOSTNAME`, `SCUTARIUS_FQDN`, `WG_NET`, `WG_PORT`, `ADMIN_USER`,
`ADMIN_PASS`, `IPSEC_PSK` (optional; without it IPsec stays disabled),
`SCUTARIUS_INTERACTIVE=auto|1|0`.

More options:

```bash
sudo bash provision/install.sh --dry-run       # validate + summary only
sudo bash provision/install.sh --interactive   # force the wizard
sudo bash provision/install.sh --update        # update an existing installation
sudo bash provision/install.sh --de            # German output (default: English)
sudo bash provision/install.sh --help          # help
```

`--update` detects an existing installation via `/etc/scutarius/config.json`
and `users.json`, uses the saved network/host values without prompts, creates
a pre-installation backup, and updates packages, web GUI code, helpers and
services. Configuration, users, certificates and states are preserved; the
existing venv is reused. Without an installation, `--update` stops with a
clear message.

Provisioning takes about 5–15 minutes. On later runs existing users,
configurations, and secrets are preserved.

## 5. First sign-in

1. Open `https://<LAN-IP>:8443` in the browser and accept the self-signed
   certificate warning.

   ![Web GUI sign-in page](assets/login.png)

2. Sign in with `admin` and the generated or supplied password.
3. Change the password immediately under **Account / Password**.
4. Network, management, LAN, DHCPv4 and DNS were already configured by the
   console installer. There is no GUI first-run wizard anymore; changes to
   addresses (including additional WAN IPs), DHCP, DNS and zones are made
   directly under **Interfaces**, **DHCP** and **DNS**.
5. All further settings are made in the web GUI.

## 6. After installation

- **OpenConnect:** under **OpenConnect → Server**, tick **OpenConnect server
  active** and save; only then does ocserv listen on TCP/UDP 443 by default and
  the firewall open the port. Then create the first local user under
  **OpenConnect → Local users** (group `default`).
- **WireGuard:** enable/configure an interface in the GUI and create peers –
  see [WireGuard](WireGuard-EN).
- **IPsec:** create a site-to-site connection in the GUI and choose per
  connection **VTI** or **policy-based** – see [IPsec](IPsec-EN).
- **OpenVPN:** enable and configure user VPN or site-to-site in the GUI
  (disabled by default).
