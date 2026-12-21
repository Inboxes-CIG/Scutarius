# Scutarius by Inboxes

**Deutsch** · [English](#english)

Scutarius ist eine Linux-Firewall-, Router- und VPN-Appliance mit HTTPS-WebGUI
für **Ubuntu 26.04 LTS**. Dieses Wiki enthält Installations-, Konfigurations-
und Betriebsanleitungen in Deutsch und Englisch.

### Deutsch

- [Installation](Installation-DE.md)
- [Funktionen](Funktionen-DE.md)
- [WireGuard](WireGuard-DE.md)
- [IPsec (Site-to-Site)](IPsec-DE.md)
- [OpenConnect](OpenConnect-DE.md)
- [Routing: Prefix-Listen, BGP-/OSPF-Filter](Routing-DE.md)
- [Backup und Wiederherstellung](Backup-und-Restore-DE.md)
- [Betrieb und Fehlerbehebung](Betrieb-DE.md)

### Wichtig auf einen Blick

- **Version 0.8.2** (künftig nur Patch-Stelle erhöhen); Installer
  standardmäßig englisch (`--de` = Deutsch), WebGUI umschaltbar **DE/EN**.
- **Keine Standardpasswörter, keine Standard-VPN-Benutzer.**
- **WireGuard und IPsec sind nach einer Neuinstallation deaktiviert** und
  werden erst in der WebGUI konfiguriert.
- Der Installer fragt **keine WireGuard- oder IPsec-Einstellungen** ab.
- Vor jeder Installation wird ein **Pre-Installations-Backup** unter
  `/var/backups/scutarius/` erstellt.
- IPsec wird ausschließlich für **Site-to-Site/LAN-to-LAN** verwendet – pro
  Verbindung **VTI (route-based)** oder **Policy-based**.

Die folgenden Screenshots stammen von der Entwicklungs-VM (dort sind
WireGuard/IPsec bereits konfiguriert) und zeigen die typischen Ansichten:

![Scutarius Dashboard](assets/dashboard.png)

![Scutarius WebGUI – WireGuard](assets/wireguard.png)

---

<a id="english"></a>

# Scutarius by Inboxes

Scutarius is a Linux firewall, router, and VPN appliance with an HTTPS web
GUI for **Ubuntu 26.04 LTS**. This wiki contains installation,
configuration, and operation guides in German and English.

### English

- [Installation](Installation-EN.md)
- [Features](Features-EN.md)
- [WireGuard](WireGuard-EN.md)
- [IPsec (site-to-site)](IPsec-EN.md)
- [OpenConnect](OpenConnect-EN.md)
- [Routing: prefix lists, BGP/OSPF filters](Routing-EN.md)
- [Backup and Restore](Backup-and-Restore-EN.md)
- [Operations and Troubleshooting](Operations-EN.md)

### Key points

- **Version 0.8.2** (patch increments only from now on); installer English
  by default (`--de` = German), web GUI switchable **DE/EN**.
- **No default passwords, no default VPN users.**
- **WireGuard and IPsec are disabled after a fresh installation** and are
  configured in the web GUI first.
- The installer does **not ask for WireGuard or IPsec settings**.
- A **pre-installation backup** is created under `/var/backups/scutarius/`
  before every installation.
- IPsec is used exclusively for **site-to-site/LAN-to-LAN** – per connection
  **VTI (route-based)** or **policy-based**.

### Project links

- [Repository](https://github.com/Inboxes-CIG/Scutarius)
- [German README](https://github.com/Inboxes-CIG/Scutarius/blob/main/README.md)
- [English README](https://github.com/Inboxes-CIG/Scutarius/blob/main/README.en.md)
- [Releases](https://github.com/Inboxes-CIG/Scutarius/releases) · current version **0.8.2**
