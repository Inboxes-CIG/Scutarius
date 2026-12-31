# Scutarius by Inboxes

**Deutsch** · [English](#english)

Scutarius ist eine Linux-Firewall-, Router- und VPN-Appliance mit HTTPS-WebGUI
für **Ubuntu 26.04 LTS**. Dieses Wiki enthält Installations-, Konfigurations-
und Betriebsanleitungen in Deutsch und Englisch.

### Deutsch

- [Installation](Installation-DE)
- [Funktionen](Funktionen-DE)
- [WireGuard](WireGuard-DE)
- [IPsec (Site-to-Site)](IPsec-DE)
- [OpenConnect](OpenConnect-DE)
- **OpenVPN** (User-VPN + Site-to-Site): siehe [Betrieb](Betrieb-DE)
- [Routing: BGP-/OSPF-Filter, Prefix-Listen & Route-Maps](Routing-DE)
- [Backup und Wiederherstellung](Backup-und-Restore-DE)
- [Betrieb und Fehlerbehebung](Betrieb-DE)

### Wichtig auf einen Blick

- **Version 0.8.54** (künftig nur Patch-Stelle erhöhen); Installer
  standardmäßig englisch (`--de` = Deutsch), WebGUI umschaltbar **DE/EN**.
- **Keine Standardpasswörter, keine Standard-VPN-Benutzer.**
- **WireGuard, IPsec, OpenVPN und OpenConnect sind nach einer Neuinstallation
  deaktiviert** und werden erst in der WebGUI konfiguriert; OpenConnect hat
  keinen Standardbenutzer und lauscht erst nach der Aktivierung auf TCP/UDP 443.
- Der Installer fragt **keine VPN-Einstellungen** ab (WireGuard, IPsec, OpenVPN,
  OpenConnect).
- Vor jeder Installation wird ein **Pre-Installations-Backup** unter
  `/var/backups/scutarius/` erstellt.
- IPsec wird ausschließlich für **Site-to-Site/LAN-to-LAN** verwendet – pro
  Verbindung **VTI (route-based)** oder **Policy-based**.

Die folgenden Screenshots zeigen Beispielansichten der Entwicklungs-VM:

![Scutarius Dashboard](assets/dashboard.png)

![Scutarius WebGUI – WireGuard](assets/wireguard.png)

---

<a id="english"></a>

# Scutarius by Inboxes

Scutarius is a Linux firewall, router, and VPN appliance with an HTTPS web
GUI for **Ubuntu 26.04 LTS**. This wiki contains installation,
configuration, and operation guides in German and English.

### English

- [Installation](Installation-EN)
- [Features](Features-EN)
- [WireGuard](WireGuard-EN)
- [IPsec (site-to-site)](IPsec-EN)
- [OpenConnect](OpenConnect-EN)
- **OpenVPN** (user VPN + site-to-site): see [Operations](Operations-EN)
- [Routing: BGP/OSPF filters, prefix lists & route maps](Routing-EN)
- [Backup and Restore](Backup-and-Restore-EN)
- [Operations and Troubleshooting](Operations-EN)

### Key points

- **Version 0.8.54** (patch increments only from now on); installer English
  by default (`--de` = German), web GUI switchable **DE/EN**.
- **No default passwords, no default VPN users.**
- **WireGuard, IPsec, OpenVPN and OpenConnect are disabled after a fresh
  installation** and are configured in the web GUI first; OpenConnect has no
  default user and only listens on TCP/UDP 443 after it is enabled.
- The installer does **not ask for VPN settings** (WireGuard, IPsec, OpenVPN,
  OpenConnect).
- A **pre-installation backup** is created under `/var/backups/scutarius/`
  before every installation.
- IPsec is used exclusively for **site-to-site/LAN-to-LAN** – per connection
  **VTI (route-based)** or **policy-based**.

### Project links

- [Repository](https://github.com/Inboxes-CIG/Scutarius)
- [German README](https://github.com/Inboxes-CIG/Scutarius/blob/main/README.md)
- [English README](https://github.com/Inboxes-CIG/Scutarius/blob/main/README.en.md)
- [Releases](https://github.com/Inboxes-CIG/Scutarius/releases) · current version **0.8.54**
