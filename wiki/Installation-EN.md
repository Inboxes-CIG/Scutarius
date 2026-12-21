# Installation (English)

[Deutsch](Installation-DE.md) · [Feature overview](Features-EN.md) · [Wiki home](Home.md)

## Requirements

- Freshly installed **Ubuntu Server 26.04 LTS** (amd64) with a `sudo` user
- At least **two network cards**: WAN (internet) and LAN/management
- Internet access during installation
- An **SSH public key** for the Linux user, because the installer disables
  SSH password login at the end
- Knowledge of the MAC addresses and IP addresses of the intended interfaces

> **No default passwords and no default VPN users.** The admin password is
> generated randomly and shown only once at the end of the installation,
> unless `ADMIN_PASS` was supplied. No OpenConnect user is created.
> **WireGuard and IPsec are disabled after a fresh installation** and are
> configured in the web GUI first.

## 1. Get the repository and start the installer

First determine the interfaces and MAC addresses:

```bash
ip -br link
ip -br addr
```

Then get the repository and start the interactive console installer:

```bash
sudo apt-get update
sudo apt-get install -y git ca-certificates
sudo git clone --branch main https://github.com/Inboxes-CIG/Scutarius.git /opt/scutarius-src
cd /opt/scutarius-src
sudo bash provision/install.sh
```

Current version: **0.8.2** (from now on only the last digit is incremented).
Alternatively, download and extract the repository archive from the
[GitHub releases page](https://github.com/Inboxes-CIG/Scutarius/releases).

## 2. Interactive installer

The installer output is **English by default**; `--de` (e.g.
`sudo bash provision/install.sh --de`) switches help, wizard and output to
German (`--en` switches back to English).

On a console or via `ssh -t` the wizard starts automatically. It shows the
detected interfaces (state, MAC, IPv4, default route) and asks for:

1. Hostname and FQDN (default `fw01` / `fw01.lan`)
2. WAN interface (number or name)
3. LAN/management interface (must differ)
4. LAN IP and LAN network
5. If the LAN IP is not active yet: optionally write and apply a bootstrap
   netplan (WAN via DHCP or static, LAN static). Existing netplan files are
   backed up first. The default is No over SSH and Yes on the local console.
6. WebGUI port (default 8443)
7. Admin user and optional admin password (hidden input; empty = generate
   randomly)

**WireGuard and IPsec are not asked about.** WireGuard is created with the
default values (`10.10.0.0/24`, UDP `51820`) but stays **disabled**. IPsec
also stays **disabled**; no PSK is generated automatically. Both services are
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

## 5. First sign-in and first-run wizard

1. Open `https://<LAN-IP>:8443` in the browser and accept the self-signed
   certificate warning.

   ![Web GUI sign-in page](assets/login.png)

2. Sign in with `admin` and the generated or supplied password.
3. Change the password immediately under **Account / Password**.
4. The first-run wizard (`/installer`) opens automatically: hostname/FQDN,
   WAN (DHCP or static), optional dedicated management interface, LAN/bridge
   including members, and IPv4/IPv6. Changes must be confirmed within
   **120 seconds**, otherwise they are rolled back automatically.
5. All further settings are made in the web GUI.

## 6. After installation

- **OpenConnect:** create the first local user under
  **OpenConnect → Server** (group `default`).
- **WireGuard:** enable/configure an interface in the GUI and create peers –
  see [WireGuard](WireGuard-EN.md).
- **IPsec:** create a site-to-site connection in the GUI and choose per
  connection **VTI** or **policy-based** – see [IPsec](IPsec-EN.md).
