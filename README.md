# Scutarius by Inboxes

**Scutarius** ist eine Linux-Firewall-, Router- und VPN-Appliance mit eigener
HTTPS-WebGUI. Sie baut auf **Ubuntu 26.04 LTS** auf und richtet nftables,
Suricata, FRR, WireGuard, strongSwan, OpenConnect (ocserv), dnsmasq, Kea,
chrony, fail2ban und die Weboberfläche als gemeinsam verwaltete Appliance ein.

- **Produkt:** Scutarius by Inboxes
- **Version:** `0.0.1_dev` (Entwicklungsstand)
- **Zielsystem:** Ubuntu 26.04 LTS Server (amd64)
- **WebGUI:** nur im LAN bzw. Management-Netz erreichbar, nie direkt am WAN

> **Keine Standard-Passwörter:** Admin-Passwort, OpenConnect-Passwort und
> IPsec-PSK sind **nicht** fest im Installer hinterlegt. Beim ersten
> Provisioning werden starke Zufallswerte erzeugt und einmal am Ende
> ausgegeben, sofern keine eigenen Werte per Umgebungsvariable übergeben
> wurden. Bei späteren Provisioning-Läufen bleiben bestehende Benutzer und
> Geheimnisse erhalten.

---

## Funktionen

| Bereich | Umfang |
|---|---|
| **Firewall / NAT** | nftables mit Zonen (`wan`, `lan`, `dmz`, `mgmt` und eigene), Filter-Chains und Regeln (Interface, Quell-/Zielnetz, Protokoll, Port, Connection-State, Logging, Adresslisten), eigene Chains mit Jump-Zielen, Adresslisten (IPv4/IPv6), Source-NAT/Masquerade und Destination-NAT/Portfreigaben, IPv4 und IPv6, Default-DROP am WAN |
| **Interfaces / L2** | Physische Interfaces, VLANs, Bridges (STP/RSTP, Priorität, VLAN-Filtering, PVID/Ethertype), Bonds (LACP, Monitoring, Hash-Policy), VXLAN, VRRP (keepalived), Geschwindigkeit/Duplex/Autonegotiation, Pause, MTU, MAC-Override, ARP-Modi, Loop-Protect |
| **IP-Adressen / Dienste** | Statische IPv4-/IPv6-Adressen, DHCPv4-Client, DHCPv6, SLAAC, Gateways und DNS pro Interface, DHCP-Server und DNS-Weiterleitung (dnsmasq), statische DHCP-Leases und DNS-Einträge (A/AAAA/CNAME), Router-Advertisements (radvd) und DHCPv6-Server (Kea) |
| **Routing** | FRR mit BGP (IPv4/IPv6, Nachbarn, Netzwerke, Redistribution), OSPFv2, OSPFv3, statischen Routen, Prefix- und Community-Listen, Route-Maps, Policy-Based Routing (Regeln mit Interface/Quelle/Ziel/Port auf Provider- oder Gateway-Tabellen), Kernel-Routen in der `main`-Tabelle inkl. Default-Routen |
| **Multi-WAN / QoS** | Bis zu acht WAN-Provider mit Priorität/Gewicht, Failover und Lastverteilung, Health-Checks (Ping/TCP/Link), Provider-Tabellen und Connmark-Policy-Routing, NAT je Ausgang; QoS mit HTB-Egress-Shaping, Klassen/Prioritäten/Ceil, Flower-Filtern und Ingress-Rate-Limits |
| **WireGuard** | Mehrere WireGuard-Interfaces (`wg0` bis `wg999`, Netz, Port, Endpoint, DNS, optionale MTU 576-65535), Public/Private-Key-Verwaltung pro Interface, Schlüsselrotation per Button (Interface und Peer), JSON-Import/Export der gesamten Konfiguration, Read-only-Ansicht ohne Schlüssel/Konfigurationen, Peers mit AllowedIPs, Full- oder Split-Tunnel, eigenen DNS-Servern, Preshared Key, optionalem Peer-Key-Paar, Client-Konfiguration und QR-Code |
| **IPsec (strongSwan)** | Ausschließlich Site-to-Site-/LAN-to-LAN-Tunnel (kein Roadwarrior, keine vorgefertigten Verbindungen); pro Verbindung wählbar **VTI (route-based)** mit eigenem VTI-Interface, Mark und automatischen Routen oder **Policy-based** über Traffic-Selector; PSK oder Zertifikate aus der PKI, IKEv1/IKEv2, wiederverwendbare IKE-/ESP-Proposals und Verbindungsprofile, Live-Status inkl. VTI |
| **OpenConnect (ocserv)** | AnyConnect-kompatibler TLS/DTLS-VPN-Server, lokale Benutzer mit Gruppen (inkl. Umbenennen; keine vorgefertigten Standard-Benutzer), RADIUS-Client mit Filter-Id/Class- und Gruppenmapping, LDAP/Active Directory, LDAP-/AD- und RADIUS-Zuordnungen sowie TOTP-Einträge bearbeitbar, TOTP als zweiter Faktor pro Gruppe (QR/otpauth), Split-Tunnel-/DNS-/Filter-Policies pro VPN-Gruppe, aktive Sitzungen und Serverstatus |
| **IDS / IPS** | Suricata inline per NFQUEUE 0 (IPS, Drop-Regeln) oder AF_PACKET/Alert-only (IDS), umschaltbar in der GUI, Custom-Regeln mit Syntax- und Kollisionsprüfung, Regelupdate, Deaktivierung von Basis-SIDs inkl. Suche/Notizen |
| **DNS / Dynamic DNS** | Gemeinsamer Menüpunkt **DNS** mit DNS-Server (globale Upstreams, statische Einträge), DNS-Filter (Blocklisten mit Null-IP/NXDOMAIN, Quellen, Allowlist-Override) und Dynamic DNS (DuckDNS, DynDNS2/No-IP, IPv64.net, Custom-URL mit Auth) |
| **Diagnose / Automatisierung** | Allowlist-basiertes Diagnose-Terminal (Ping, MTR, DNS, Routen, Interfaces, nftables, WireGuard, Conntrack, journalctl), nmap-Scan, Packet Capture, Torch/Conntrack-Flows, verwaltete Skripte, Cron-Jobs und Netwatch-Monitore mit Up/Down-Triggern |
| **Überwachung** | Read-only SNMP-Agent (v2c, erlaubte Netze, automatische Firewall-Freigabe), Remote-Syslog (UDP/TCP), Webhook-Alarme mit optionalem Secret-Header auf Netwatch- und Skript-Ereignisse |
| **Zertifikate / PKI** | Zertifikatsspeicher, interne CA zum Ausstellen/Widerrufen von Zertifikaten (inkl. CSR und CRL), Zuordnung zu WebGUI/OpenConnect, ACME/Let's Encrypt per certbot (HTTP-01, Staging/Production, automatische Erneuerung) |
| **System / Verwaltung** | Erststart-Assistent fuer Hostname/FQDN, WAN-/Management-/LAN-Topologie (optional dediziertes MGMT, optionale Bridge mit Link-Erkennung) und IPv4/IPv6; WebGUI mit Rollen (`admin`, `operator`, `readonly`), Audit-Log, Konto-/Passwortwechsel, NTP-Client/-Server (chrony), Reboot/Shutdown, Konfigurationsbackups als validierte `.tar.gz`-Archive mit Manifest/SHA-256 inkl. Restore und automatischem Pre-Restore-Backup, optional zeitgesteuerte Backups per Systemd-Timer mit Aufbewahrungsregel, Hostname/Version im Kopfbereich |
| **Sicherheit / Betrieb** | SSH-Härtung (nur Schlüssel, kein Root-Login), fail2ban für SSH und WebGUI, Unattended-Upgrades, Logrotation, gehärtete Systemdienste, Root-Helfer mit fester Allowlist und sudoers-Einschränkung |

Offene Punkte und geplante Erweiterungen stehen in [AGENDA.md](AGENDA.md).
Die vollständige Funktionsreferenz findet sich in
[docs/CAPABILITIES.md](docs/CAPABILITIES.md), interne Zusammenhänge in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) und Betriebsdetails in
[docs/OPERATIONS.md](docs/OPERATIONS.md).

---

## Installation auf einem frischen Ubuntu 26.04 LTS

Voraussetzungen:

- Frisch installiertes **Ubuntu Server 26.04 LTS** (amd64) mit `sudo`-Benutzer
- Mindestens **zwei Netzwerkkarten**: WAN (Internet) und LAN/Management
- Internetzugang während der Installation (Paketquellen)
- Für den Linux-Benutzer muss ein **SSH-Public-Key** hinterlegt sein, denn der
  Installer deaktiviert am Ende den SSH-Passwort-Login
- Die Beispielwerte unten (`wan0`/`lan0`, `192.168.10.10/24`) an die eigene
  Umgebung anpassen

### 1. Netzwerkkarten und MAC-Adressen ermitteln

```bash
ip -br link
ip -br addr
```

Die beiden gewünschten Karten notieren, zum Beispiel:

- WAN-Karte: `AA:BB:CC:DD:EE:01` (bekommt Internet per DHCP)
- LAN-Karte: `AA:BB:CC:DD:EE:02` (bekommt die statische Management-/LAN-IP)

### 2. Netzwerk für die Erstinstallation vorbereiten

Scutarius übernimmt die bestehende Netplan-Konfiguration beim ersten Öffnen
der **Interfaces**-Seite in die verwaltete Datei
`/etc/netplan/60-scutarius.yaml`. Damit WebGUI und SSH während der Installation
erreichbar sind, muss das Netzwerk vorher funktionieren.

Bestehende Netplan-Dateien sichern und die Bootstrap-Datei anlegen (auf einer
Konsole oder mit einer zweiten SSH-Sitzung arbeiten, falls die Verbindung
durch `netplan apply` wechselt):

```bash
sudo cp -a /etc/netplan /root/netplan-backup
sudo find /etc/netplan -maxdepth 1 -name '*.yaml' -delete
sudo nano /etc/netplan/60-scutarius-bootstrap.yaml
```

Beispielinhalt (`wan0`/`lan0` sind die später von Scutarius erwarteten
Standardnamen; MAC-Adressen und LAN-Adresse anpassen):

```yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    wan0:
      match:
        macaddress: "aa:bb:cc:dd:ee:01"
      set-name: wan0
      dhcp4: true
      optional: true
    lan0:
      match:
        macaddress: "aa:bb:cc:dd:ee:02"
      set-name: lan0
      dhcp4: false
      addresses:
        - 192.168.10.10/24
      optional: true
```

```bash
sudo chmod 600 /etc/netplan/60-scutarius-bootstrap.yaml
sudo netplan generate
sudo netplan apply
ip -br addr
```

`wan0` sollte nun per DHCP eine Adresse und eine Internet-Route haben, `lan0`
die statische Adresse `192.168.10.10/24`. Der Admin-PC im LAN braucht eine
passende Adresse aus `192.168.10.0/24` (z. B. `192.168.10.20/24`).

### 3. Scutarius-Repository holen und Provisioning ausführen

```bash
sudo apt-get update
sudo apt-get install -y git ca-certificates
sudo git clone https://github.com/Inboxes-CIG/Scutarius.git /opt/scutarius-src
cd /opt/scutarius-src

sudo env \
  WAN_IF=wan0 \
  LAN_IF=lan0 \
  LAN_IP=192.168.10.10 \
  LAN_NET=192.168.10.0/24 \
  bash provision/install.sh
```

Das Provisioning dauert etwa 5–15 Minuten, installiert alle Pakete und
konfiguriert Dienste, Firewall, VPNs, WebGUI, SSH-Härtung, fail2ban und
Updates. Der Installer erkennt das Repository automatisch über seinen
Speicherort (`SCUTARIUS_SRC` kann bei Bedarf gesetzt werden).

**Geheimnisse:** Ohne weitere Angaben erzeugt der Installer für Admin-Passwort
und IPsec-PSK jeweils einen zufälligen Wert (48 Hex-Zeichen) und zeigt sie
**nur einmal am Ende** der Installation an. Zum sicher speichern. Es wird kein
Standard-OpenConnect-Benutzer angelegt. Alternativ können eigene Werte vor dem
Aufruf als Umgebungsvariablen gesetzt werden; sie müssen mindestens 8 Zeichen
lang sein:

| Variable | Bedeutung | Standard |
|---|---|---|
| `WAN_IF` | WAN-Interface | `wan0` |
| `LAN_IF` | LAN-/Management-Interface | `lan0` |
| `LAN_IP` | Statische LAN-/Management-IP (muss auf `LAN_IF` liegen) | `192.168.56.10` |
| `LAN_NET` | LAN-Netz in CIDR-Schreibweise | `192.168.56.0/24` |
| `ADMIN_USER` | Erster GUI-Adminbenutzer | `admin` |
| `ADMIN_PASS` | GUI-Adminpasswort | zufällig erzeugt |
| `IPSEC_PSK` | IPsec-Pre-Shared-Key (Fallback für S2S-PSK) | zufällig erzeugt |
| `GUI_PORT` | HTTPS-Port der WebGUI | `8443` |
| `WG_NET`, `WG_PORT` | WireGuard-Netz und UDP-Port | `10.10.0.0/24`, `51820` |

### 4. Erste Anmeldung

1. Im Browser `https://192.168.10.10:8443` öffnen (die Beispiel-IP durch die
   eigene `LAN_IP` ersetzen).
2. Die anfängliche Zertifikatswarnung bestätigen; das selbstsignierte
   TLS-Zertifikat kann später in der GUI durch ein eigenes/ACME-Zertifikat
   ersetzt werden.
3. Mit `ADMIN_USER` (Standard `admin`) und dem bei der Installation erzeugten
   oder vorgegebenen Passwort anmelden.
4. Das Passwort sofort unter **Konto / Passwort** ändern.
5. Nach der Anmeldung öffnet sich automatisch der **Ersteinrichtungs-Assistent**
   (`/installer`). Dort werden Hostname und FQDN, das WAN-Interface (DHCPv4 oder
   statisch), optional ein dediziertes Management-Interface, optional eine
   Bridge für mehrere LAN-Interfaces (Mitglieder per Auswahl oder aktiver
   Link-Erkennung, weitere Interfaces hinzufügbar) sowie LAN-Interface/Bridge
   und die IPv4-/IPv6-Adressen für Management und LAN festgelegt. Eine Vorschau
   validiert Netplan, dnsmasq und Firewall, bevor die Übernahme bestätigt wird.
   Die Änderung muss innerhalb von **120 Sekunden** bestätigt werden, sonst wird
   automatisch zurückgerollt.
6. Alle weiteren Einstellungen (Zonen, VLANs/Bridges/Bonds, DHCP/DNS,
   Firewall/NAT, Routing, VPNs, IPS, Monitoring, PKI) erfolgen danach in der
   WebGUI.

### 5. Erste VPN-Zugänge

- **OpenConnect:** `https://<WAN-IP-oder-DDNS>:443`. Es gibt keinen
  Standard-Benutzer; den ersten lokalen Benutzer in der GUI unter
  **OpenConnect → Server** anlegen (Gruppe `default`). Weitere Benutzer und
  Gruppen ebenfalls dort verwalten.
- **IPsec:** nur Site-to-Site/LAN-to-LAN (kein Roadwarrior, keine vorgefertigten
  Verbindungen). In der GUI unter **IPsec** eine Verbindung anlegen und pro
  Verbindung **VTI (route-based)** oder **Policy-based** wählen; PSK aus der
  Installationsausgabe/`IPSEC_PSK` (pro Verbindung überschreibbar) oder
  Zertifikate aus der PKI.
- **WireGuard:** Peers in der GUI unter **WireGuard** anlegen; Client-Konfiguration
  und QR-Code werden dort erzeugt.

---

## Betrieb

Wichtige Pfade und Dienste:

| Pfad / Dienst | Zweck |
|---|---|
| `/opt/scutarius/app`, `/opt/scutarius/venv` | WebGUI und Python-Umgebung |
| `/etc/scutarius/` | Zustand, Konfiguration, Schlüssel, Backups, PKI (root/scutarius, 0600/0750) |
| `/etc/netplan/60-scutarius.yaml` | von Scutarius verwaltete Netplan-Konfiguration |
| `/var/log/scutarius/` | Audit- und Auth-Log |
| `scutarius` | WebGUI (systemd, lauscht nur auf Management-/LAN-IP) |
| `nftables`, `suricata`, `strongswan`, `wg-quick@wg0`, `ocserv`, `dnsmasq`, `frr`, `scutarius-*` | Netzwerk- und Sicherheitsdienste |

```bash
sudo systemctl status scutarius
sudo journalctl -u scutarius -f
sudo tail -f /var/log/scutarius/audit.log
```

**Sicherheit:**

- Es gibt keine fest eingebauten Standardpasswörter; generierte Geheimnisse
  werden nur bei der erstmaligen Erzeugung ausgegeben und sollten sicher
  verwahrt und in der GUI geändert werden.
- SSH-Passwortanmeldung ist nach dem Provisioning deaktiviert
  (`PasswordAuthentication no`, `PermitRootLogin no`).
- Die WebGUI bindet ausschließlich an die Management-/LAN-Adresse, nicht an das
  WAN-Interface.
- Vor produktivem Einsatz: TLS-Zertifikat ersetzen, Admin-Passwort ändern,
  VPN-Zugänge prüfen und ein Konfigurationsbackup in der GUI erstellen.

---

## Projektstruktur

```
provision/          Installationsskript, Root-Helfer, Systemd-Units, Paket-Assets
webgui/             FastAPI-Anwendung, Templates und statische Dateien
docs/               Architektur, Betrieb und Funktionsreferenz
AGENDA.md           Offene Punkte und nächste Schritte
scripts/            Entwicklungs-/Testhilfen (nicht für die Produktion)
tests/              Unit- und Live-Tests der Entwicklungsumgebung
vm/                 Autoinstall-Vorlage der Entwicklungsumgebung
```

Lizenz und Nutzungsbedingungen siehe [LICENSE](LICENSE).
