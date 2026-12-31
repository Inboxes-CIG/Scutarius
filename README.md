# Scutarius by Inboxes

**Deutsch** | [English](README.en.md) · [Wiki (DE)](https://github.com/Inboxes-CIG/Scutarius/wiki/Installation-DE) · [Wiki (EN)](https://github.com/Inboxes-CIG/Scutarius/wiki/Installation-EN)

**Scutarius** ist eine Linux-Firewall-, Router- und VPN-Appliance mit eigener
HTTPS-WebGUI. Sie baut auf **Ubuntu 26.04 LTS** auf und richtet nftables,
Suricata, FRR, WireGuard, strongSwan, OpenConnect (ocserv), dnsmasq, Kea,
chrony, fail2ban und die Weboberfläche als gemeinsam verwaltete Appliance ein.

- **Produkt:** Scutarius by Inboxes
- **Version:** `0.8.59` (Patch-Versionierung: nur die letzte Stelle wird erhöht)
- **Zielsystem:** Ubuntu 26.04 LTS Server (amd64)
- **WebGUI:** nur im LAN bzw. Management-Netz erreichbar, nie direkt am WAN

> **Keine Standard-Passwörter oder Standard-Benutzer:** Das Admin-Passwort ist
> **nicht** fest im Installer hinterlegt; beim ersten Provisioning wird ein
> starker Zufallswert erzeugt und einmal am Ende ausgegeben, sofern kein
> `ADMIN_PASS` vorgegeben wurde. Für OpenConnect wird kein Benutzer automatisch
> angelegt. WireGuard, IPsec, OpenVPN und OpenConnect sind standardmäßig
> deaktiviert und werden erst in der WebGUI konfiguriert; ein IPsec-PSK wird
> nicht automatisch erzeugt.
> Bei späteren Provisioning-Läufen bleiben bestehende Benutzer, Konfigurationen
> und Geheimnisse erhalten.

![Scutarius Dashboard](wiki/assets/dashboard.png)

---

## Funktionen

| Bereich | Umfang |
|---|---|
| **Firewall / NAT** | nftables mit Zonen (`wan`, `lan`, `dmz`, `mgmt` und eigene), Filter-Chains und Regeln (Interface, Quell-/Zielnetz, Protokoll inkl. SCTP/GRE/ESP/AH/IGMP/PIM/VRRP/HIP und freier IP-Protokollnummer, Port/Range, Connection-State, TCP-Flags gesetzt/nicht gesetzt, Rate-Limit mit optionalem Burst, Logging, Adresslisten), eigene Chains mit Jump-Zielen, Adresslisten (IPv4/IPv6), **IP-Blocklisten** aus HTTP/HTTPS-Quellen (automatische Drop-Regeln in `input`/`forward`/`output`, täglicher Update-Timer, Vorlagen für FireHOL/Spamhaus/Feodo; übliche Listen deaktiviert vorkonfiguriert), **Geo-IP-Länderfilter** (ipdeny.com, nftables-Sets, täglicher Timer; **Blocklist** zum Sperren oder **Allowlist** für ausschließlich ausgewählte Länder mit Ausnahme privater/LAN-/VPN-Netze; gilt nur für **eingehende neue Verbindungen** (Quell-Land), ausgehende Verbindungen bleiben unberührt; **IP-Whitelist** für immer erlaubte einzelne Quell-IPs/CIDRs in beiden Modi; fehlende Feeds werden beim Speichern automatisch geladen, Ländersuche nach deutschen/englischen Namen und ISO-Code), **Block-Log** (`/logs?tab=blocks`, nftables-Drops mit Grund/Quelle/Ziel/Ports aus dem Kernel-Journal, Suche, Ratenbegrenzung), **Firewall-Familienumschaltung auf der Seite** (ein flacher Firewall-Einstieg in der Sidebar; IPv4/IPv6 als Segmented Control, Filter/NAT/Adresslisten als Tabs; Filterregeln/Adresslisten der jeweiligen Familie, NAT nur IPv4 mit Hinweis bei IPv6); Source-NAT/Masquerade und Destination-NAT/Portfreigaben (optional auf eine bestimmte WAN-IP gebunden), IPv4 und IPv6, **eigene Basis-Default-Regeln** (`bad_ipv6`, invalid/established, ICMP/ICMPv6/Traceroute/DHCPv6, WAN-Drop ohne DSTNAT; Forward-invalid/established und WAN-Drop mit Quell-Zone WAN; kein HIP-Default, kein pauschales `untracked`-Accept) als einzelne, bearbeitbare Regeln in der Filter-Tabelle (inkl. Wiederherstellen-Button); Quell-/Ziel-/NAT-Felder bieten die konfigurierten WAN-Adressen als Auswahl `name: IP` an |
| **Interfaces / L2** | Physische Interfaces, VLANs, Bridges (STP/RSTP, Priorität, VLAN-Filtering, PVID/Ethertype), Bonds (LACP, Monitoring, Hash-Policy), VXLAN, VRRP (keepalived), **mehrere IPv4-/IPv6-Adressen pro Interface** (z. B. mehrere WAN-IPs), Geschwindigkeit/Duplex/Autonegotiation, Pause, MTU, MAC-Override, ARP-Modi, Loop-Protect, optionaler Anzeigename/Alias pro Interface (z. B. `wan0`/`lan0`) |
| **IP-Adressen / DHCP / Dienste** | Statische IPv4-/IPv6-Adressen, DHCPv4-Client, DHCPv6, SLAAC, Gateways und DNS pro Interface, eigener Menüpunkt **DHCP** mit Tabs für DHCPv4-Server pro Interface, IPv6-Server (SLAAC/DHCPv6, radvd/Kea, optional **NDP-Proxy** für Shared-`/64` vom WAN), statische DHCP-Leases und aktuelle Leases (dnsmasq/Kea), DNS-Weiterleitung und DNS-Server pro Interface unter **DNS**, statische DNS-Einträge (A/AAAA/CNAME) |
| **Routing** | FRR mit BGP (IPv4/IPv6, Nachbarn, Netzwerke, Redistribution, Prefix-Listen direkt eingehend/ausgehend pro Nachbar, BGP-Filter ueber Route-Maps inkl. Inline-Prefix/ge/le und next-hop-self), OSPFv2/OSPFv3 (inkl. Area-Filter per Prefix-Liste in/out), statischen Routen, Prefix- und Community-Listen, Route-Maps, Policy-Based Routing (Regeln mit Interface/Quelle/Ziel/Port auf Provider- oder Gateway-Tabellen), Kernel-Routen in der `main`-Tabelle inkl. Default-Routen sowie **Live-Anzeige der aktuellen Kernel-Routen** (inkl. dynamischer Routen wie DHCP/RA/BGP/OSPF, schreibgeschützt) |
| **Multi-WAN / QoS** | Bis zu acht WAN-Provider mit Priorität/Gewicht, Failover und Lastverteilung, Health-Checks (Ping/TCP/Link), Provider-Tabellen und Connmark-Policy-Routing, NAT je Ausgang; QoS mit HTB-Egress-Shaping, Klassen/Prioritäten/Ceil, Flower-Filtern und Ingress-Rate-Limits |
| **WireGuard** | Mehrere WireGuard-Interfaces (`wg0` bis `wg999`, Netz, Port, Endpoint, DNS, optionale MTU 576-65535), Public/Private-Key-Verwaltung pro Interface, Schlüsselrotation per Button (Interface und Peer), JSON-Import/Export der gesamten Konfiguration, Read-only-Ansicht ohne Schlüssel/Konfigurationen, Peers mit AllowedIPs, Full- oder Split-Tunnel, eigenen DNS-Servern, Preshared Key, optionalem Peer-Key-Paar, Client-Konfiguration und QR-Code |
| **IPsec (strongSwan)** | Ausschließlich Site-to-Site-/LAN-to-LAN-Tunnel (kein Roadwarrior, keine vorgefertigten Verbindungen); pro Verbindung wählbar **VTI (route-based)** mit eigenem VTI-Interface, Mark und automatischen Routen oder **Policy-based** über Traffic-Selector; PSK oder Zertifikate aus der PKI, IKEv1/IKEv2, wiederverwendbare IKE-/ESP-Proposals und Verbindungsprofile, Live-Status inkl. VTI |
| **OpenConnect (ocserv)** | **Standardmäßig deaktiviert**. AnyConnect-kompatibler TLS/DTLS-VPN-Server, **optionale Bind-IP** (`listen-host`, z. B. Port 443 nur auf einer WAN-IP, während eine andere WAN-IP Port 443 per DNAT nutzt), Gruppen-Filterregeln auch für Traffic an die Firewall selbst (z. B. DNS auf `vpns*`), lokale Benutzer mit Gruppen (inkl. Umbenennen; keine vorgefertigten Standard-Benutzer), RADIUS-Client mit Filter-Id/Class- und Gruppenmapping, LDAP/Active Directory, LDAP-/AD- und RADIUS-Zuordnungen sowie TOTP-Einträge bearbeitbar, TOTP als zweiter Faktor pro Gruppe (QR/otpauth), Split-Tunnel-/DNS-/Filter-Policies pro VPN-Gruppe für IPv4 und optional IPv6 (ULA-Pools, automatische /64 pro Gruppe, /128 pro Client, IPv6-Routen/DNS/Filter inkl. ICMPv6 und NAT66 ins WAN), aktive Sitzungen und Serverstatus |
| **OpenVPN** | **Standardmäßig deaktiviert**. Eigener User-VPN-Dienst (IPv4 + IPv6, ohne Client-Zertifikate, Benutzername/Passwort + optionales TOTP, eigene Benutzerverwaltung, `.ovpn`-Download) und Site-to-Site (Server mit Peer-Zertifikaten/`.ovpn`, ausgehende Clients mit Zertifikaten); Firewall/Dashboard/Diagnose/Backup/Installer integriert. DNS-Filter aktualisiert sehr grosse Quellen als Hintergrund-Job mit Status/Fortschritt und automatischem 429/5xx-Retry. |
| **IDS / IPS** | Suricata inline per NFQUEUE 0 (IPS, Drop-Regeln) oder AF_PACKET/Alert-only (IDS), umschaltbar in der GUI, Custom-Regeln mit Syntax- und Kollisionsprüfung, Regelupdate, Deaktivierung von Basis-SIDs inkl. Suche/Notizen, **Regelkategorien mit Drop-Overrides** (`suricata-update --drop-conf`), eigener **Alerts**-Tab mit Filter nach Aktion/Quelle/Ziel, SID/Regelnummer und Interface-Anzeige (bei NFQUEUE aus Quell-/Ziel-Subnetz abgeleitet), **EVE-Log**-Tab mit aufbereiteten Events aller Typen (Alerts, DNS, HTTP, TLS, Flow, Netflow, Anomalien, Dateien, SSH, SMTP, FTP, DHCP, Stats), Filtern und aufklappbarem Roh-JSON |
| **DNS / Dynamic DNS** | Gemeinsamer Menüpunkt **DNS** mit DNS-Server (globale Upstreams, DNS-Server pro Interface, statische Einträge), DNS-Filter (Blocklisten mit Null-IP/NXDOMAIN, Quellen, Allowlist-Override) und Dynamic DNS (DuckDNS, DynDNS2/No-IP, IPv64.net, Custom-URL mit Auth) |
| **Diagnose / Automatisierung** | Allowlist-basiertes Diagnose-Terminal (Ping, MTR, DNS, Routen, Interfaces, nftables, WireGuard, Conntrack, journalctl), nmap-Scan, Packet Capture, Torch/Conntrack-Flows, verwaltete Skripte, Cron-Jobs und Netwatch-Monitore mit Up/Down-Triggern |
| **Überwachung** | Read-only SNMP-Agent (v2c, erlaubte Netze, automatische Firewall-Freigabe), Remote-Syslog (UDP/TCP; ausgehender rsyslog-Traffic von Firewall-Logging und Suricata ausgenommen) inkl. Zieltyp **Scutarius Custos (Sender)** mit Custos-Tags, Facilities und Disk-Queues, Webhook-Alarme mit optionalem Secret-Header auf Netwatch- und Skript-Ereignisse |
| **Zertifikate / PKI** | Zertifikatsspeicher, interne CA zum Ausstellen/Widerrufen von Zertifikaten (inkl. CSR und CRL), Zuordnung zu WebGUI/OpenConnect, ACME/Let's Encrypt per certbot (HTTP-01, Staging/Production, automatische Erneuerung; aktive Port-80-DNAT-Regeln werden während Ausstellung/Erneuerung automatisch kurz pausiert und danach wiederhergestellt) |
| **System / Verwaltung** | **Fünf Themes** (Refined Flat Ops, Nightwatch, Daylight, Ironclad, Terra) mit **Hell-/Dunkelmodus** unter **System → Darstellung** plus Schnellwahl im Kopfbereich; **GUI-Update** (System → Update: Prüfung gegen GitHub `main`, Hintergrundinstallation mit Status/Log und Pre-Installationsbackup); **Externer GUI-Zugriff** für einzelne Quell-IPs/CIDRs über WAN (nftables-Freigabe nur auf WAN-Interfaces, Listener bindet nur bei aktiviertem Zugriff auf alle Interfaces); Deaktiviert/maskiert `systemd-resolved` und schreibt `/etc/resolv.conf` statisch aus den konfigurierten DNS-Upstreams; **Konsolen-Installer** fragt Hostname/FQDN, WAN-/Management-/LAN-Topologie (optional dediziertes MGMT, optionale Bridge), IPv4/IPv6, **DHCPv4-Server** und **DNS** ab und schreibt den übernommenen Network-State; ein GUI-Ersteinrichtungsassistent ist nicht mehr nötig; **WebGUI zweisprachig Deutsch/Englisch** (DE/EN-Umschalter, Standard Deutsch), Rollen (`admin`, `operator`, `readonly`), Audit-Log, Konto-/Passwortwechsel, NTP-Client/-Server (chrony), Reboot/Shutdown, Konfigurationsbackups als validierte `.tar.gz`-Archive mit Manifest/SHA-256 inkl. Restore und automatischem Pre-Restore-Backup, optional zeitgesteuerte Backups per Systemd-Timer mit Aufbewahrungsregel, Hostname/Version im Kopfbereich |
| **Cluster** | 2-Node Active/Passive-Cluster mit VRRP (VRRPv2/v3, IPv4/IPv6, Unicast, Health-Checks, Track-Interfaces, manueller Master-Wechsel), Master-autoritativer Konfigurations-Sync über SSH/Manifest inkl. Secrets, geteilter Zonen/statischer DHCP-/DNS-Daten, DHCP-Lease-Sync (dnsmasq/Kea), Fail2ban-Ban-Sync (bidirektional, persistent, Unban gewinnt), conntrackd über dediziertes Sync-Netz, GUI über LAN-VIP + Node-IPs, Standby-GUI read-only, Split-Brain-Warnung; VPN-Sitzungen werden nicht migriert (Reconnect) |
| **Sicherheit / Betrieb** | SSH-Härtung (Standard nur Schlüssel, in der GUI auf Passwort + Schlüssel umschaltbar; kein Root-Login), fail2ban für SSH und WebGUI, Unattended-Upgrades, Logrotation, gehärtete Systemdienste, Root-Helfer mit fester Allowlist und sudoers-Einschränkung |

Offene Punkte und geplante Erweiterungen stehen in [AGENDA.md](AGENDA.md).
Die vollständige Funktionsreferenz findet sich in
[docs/CAPABILITIES.md](docs/CAPABILITIES.md), interne Zusammenhänge in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), Betriebsdetails in
[docs/OPERATIONS.md](docs/OPERATIONS.md) und die Versionshistorie in
[CHANGELOG.md](CHANGELOG.md).

---

## Installation auf einem frischen Ubuntu 26.04 LTS

Voraussetzungen:

- Frisch installiertes **Ubuntu Server 26.04 LTS** (amd64) mit `sudo`-Benutzer
- Mindestens **zwei Netzwerkkarten**: WAN (Internet) und LAN/Management
- Internetzugang während der Installation (Paketquellen)
- Für den Linux-Benutzer muss ein **SSH-Public-Key** hinterlegt sein; der
  Installer deaktiviert am Ende standardmäßig den SSH-Passwort-Login (in der
  WebGUI unter **System → SSH** auf Passwort + Schlüssel umschaltbar)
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

### 2. Scutarius installieren (Ein-Befehl-Installer)

Voraussetzung: Ubuntu 26.04 LTS (amd64) mit `curl` und `bash` (auf einem frischen
Ubuntu Server ggf. `sudo apt-get update && sudo apt-get install -y curl ca-certificates`).
Das Skript lädt das aktuelle Quellarchiv von GitHub, entpackt es in ein
temporäres Verzeichnis und startet `provision/install.sh`:

```bash
curl -fsSL https://raw.githubusercontent.com/Inboxes-CIG/Scutarius/main/get.sh -o /tmp/get.sh
sudo bash /tmp/get.sh
```

Auf einer bestehenden Installation erkennt `get.sh` die vorhandene
Konfiguration und ergänzt automatisch `--update` (Konfiguration, Benutzer und
Zertifikate bleiben erhalten). Optionen des Installers können direkt angehängt
werden, z. B. `sudo bash /tmp/get.sh --de`, `--interactive`,
`--non-interactive`, `--dry-run` oder `--help`.

Alternative mit Git-Checkout:

```bash
sudo apt-get update
sudo apt-get install -y git ca-certificates
sudo git clone https://github.com/Inboxes-CIG/Scutarius.git /opt/scutarius-src
cd /opt/scutarius-src
sudo bash provision/install.sh
```

Auf einem Terminal (Konsole oder `ssh -t`) startet automatisch der **interaktive
Konsolen-Installer**. Er zeigt die erkannten Netzwerk-Interfaces und fragt mit
sinnvollen Vorgaben ab:

1. Hostname und FQDN
2. WAN-Interface und Adressierung (DHCPv4 oder statische IPv4/IPv6 inkl.
   Gateways)
3. LAN/Management: optional dediziertes Management-Interface mit IPv4/IPv6,
   optionale LAN-Bridge (Name, automatische oder manuelle Mitglieder),
   LAN-Interface und LAN-IPv4/IPv6
4. DHCPv4-Server im LAN (aktiv/aus, Start-/End-IP, Lease)
5. DNS-Server im LAN (aktiv/aus, Upstream-Server)
6. WebGUI-Port
7. Admin-Benutzer und optionales Admin-Passwort (verdeckt eingegeben und nur
   bei eigener Eingabe bestätigt; leer = automatisch stark zufällig erzeugen)

Falls die LAN-IP noch nicht aktiv ist, kann der Installer optional einen
Bootstrap-Netzplan schreiben und anwenden (WAN, Management, Bridge und
LAN-Adressen; bestehende Netplan-Dateien werden vorher gesichert; auf einer
SSH-Verbindung ist die Vorgabe Nein, auf lokaler Konsole Ja). Nach der
Installation übernimmt Scutarius die Angaben als `interfaces.json` und wendet
Netplan, Firewall sowie dnsmasq (DHCP/DNS) an.

**WireGuard, IPsec, OpenVPN und OpenConnect werden im Installer nicht
abgefragt** und sind nach einer Neuinstallation standardmäßig **deaktiviert**,
bis sie in der WebGUI konfiguriert werden. WireGuard nutzt vorbereitete
Standardwerte (`10.10.0.0/24`, UDP `51820`), wird aber erst beim
Aktivieren/Konfigurieren in der GUI gestartet. IPsec bleibt deaktiviert (kein
strongSwan-Dienst, keine Firewall-Freigabe für 500/4500/ESP/AH), bis in der GUI
ein globaler PSK oder eine Site-to-Site-Verbindung konfiguriert wird; ein
IPsec-PSK wird nicht mehr automatisch erzeugt. OpenVPN bleibt deaktiviert
(User-VPN und Site-to-Site), bis es in der GUI konfiguriert wird. OpenConnect
bleibt deaktiviert (kein ocserv-Dienst, keine Firewall-Freigabe für den
konfigurierten Port), bis es unter **OpenConnect → Server** aktiviert wird; es
gibt keinen Standardbenutzer. Bestehende Konfigurationen bleiben beim
Re-Provisioning erhalten.

Danach zeigt der Installer eine Zusammenfassung und fragt vor dem Start. Vor
jeder Installation wird automatisch ein **Pre-Installations-Backup** der
bestehenden Konfiguration erstellt:

```text
/var/backups/scutarius/preinstall-<YYYYMMDD-HHMMSS>.tar.gz
/var/backups/scutarius/preinstall-latest.tar.gz  (Symlink auf das neueste Backup)
```

Das Archiv ist `0600 root:root` und enthält u. a. `/etc/scutarius` inkl.
PKI/Schlüssel/TLS, `/etc/netplan`, WireGuard, strongSwan/swanctl, ocserv,
Suricata, FRR, chrony, fail2ban, SSH-Konfiguration, systemd-Unit-Dateien,
`/var/lib/extrausers` und die Scutarius-Helfer. Es wird auch bei
nicht-interaktiven Aufrufen erstellt. Es enthält Geheimnisse und muss
geschützt aufbewahrt werden.

Nützliche Optionen:

```bash
sudo bash provision/install.sh --backup-only       # nur Backup erstellen, nichts installieren
sudo bash provision/install.sh --dry-run           # Eingaben prüfen + Zusammenfassung, keine Änderungen
sudo bash provision/install.sh --interactive       # Assistent erzwingen
sudo bash provision/install.sh --non-interactive   # keine Abfragen (Umgebung/Defaults)
sudo bash provision/install.sh --update            # bestehende Installation aktualisieren
sudo bash provision/install.sh --de                # deutsche Ausgabe (Standard: Englisch)
sudo bash provision/install.sh --help              # Hilfe
```

Der Installer ist **standardmäßig englisch**; `--de` schaltet Hilfe, Assistent,
Zusammenfassung und Abschlussprüfung auf Deutsch (`--en` wieder auf Englisch).

`--update` erkennt eine vorhandene Installation an `/etc/scutarius/config.json`
und `users.json`, liest Hostname, Interfaces und Adressen aus der gespeicherten
Konfiguration (keine Abfragen, widersprüchliche Umgebungsvariablen werden
ignoriert), erstellt ein Pre-Installations-Backup und aktualisiert Pakete,
WebGUI-Code, Helfer und systemd-Dienste. Konfiguration, Benutzer, Zertifikate
und States bleiben erhalten; die bestehende Python-venv wird beibehalten.
Ohne bestehende Installation bricht `--update` mit einem Hinweis ab.

Das Provisioning dauert etwa 5–15 Minuten, installiert alle Pakete und
konfiguriert Dienste, Firewall, VPNs, WebGUI, SSH-Härtung, fail2ban und Updates.
Es wird kein Standard-OpenConnect-Benutzer angelegt; OpenConnect ist
standardmäßig deaktiviert und wird erst in der WebGUI aktiviert und
konfiguriert. WireGuard, IPsec und OpenVPN sind ebenfalls standardmäßig
deaktiviert und werden erst in der WebGUI konfiguriert; IPsec wird ausschließlich
für Site-to-Site/LAN-to-LAN eingerichtet.

### 3. Nicht-interaktiver Aufruf (Automatisierung)

Bei nicht-interaktivem Aufruf (Pipe/Cron oder `--non-interactive`) werden keine
Fragen gestellt; Werte kommen aus Umgebungsvariablen bzw. Standardwerten. Die
LAN-IP muss dann bereits auf dem LAN-Interface aktiv sein. Das Pre-Installations-
Backup wird trotzdem automatisch erstellt.

```bash
sudo env \
  WAN_IF=wan0 \
  LAN_IF=lan0 \
  LAN_IP=192.168.10.10 \
  LAN_NET=192.168.10.0/24 \
  bash provision/install.sh --non-interactive
```

Wichtige Variablen: `WAN_IF`, `LAN_IF`, `LAN_IP`, `LAN_NET`,
`LAN_IPV4`, `LAN_IPV6`, `WAN_DHCP4`, `WAN_ADDRESS4`, `WAN_ADDRESS6`,
`WAN_GATEWAY`, `WAN_GATEWAY6`, `DEDICATED_MGMT`, `MGMT_IF`, `MGMT_IPV4`,
`MGMT_IPV6`, `CREATE_BRIDGE`, `BRIDGE_NAME`, `BRIDGE_AUTO`, `BRIDGE_MEMBERS`,
`DHCP_ENABLED`, `DHCP_START`, `DHCP_END`, `DHCP_LEASE`, `DNS_ENABLED`,
`DNS_UPSTREAM`, `GUI_PORT`, `SCUTARIUS_HOSTNAME`, `SCUTARIUS_FQDN`, `WG_NET`,
`WG_PORT`, `ADMIN_USER`, `ADMIN_PASS`, `IPSEC_PSK` (optional; ohne Angabe
bleibt IPsec deaktiviert);
`SCUTARIUS_INTERACTIVE=auto|1|0` steuert den Assistenten. Ohne `ADMIN_PASS`
wird ein zufälliges Admin-Passwort erzeugt und **nur einmal am Ende** der
Installation angezeigt. `WG_NET`/`WG_PORT` ändern die vorbereiteten
WireGuard-Standardwerte; aktiviert wird WireGuard erst in der WebGUI.

### 4. Erste Anmeldung

1. Im Browser `https://192.168.10.10:8443` öffnen (die Beispiel-IP durch die
   eigene `LAN_IP` ersetzen).
2. Die anfängliche Zertifikatswarnung bestätigen; das selbstsignierte
   TLS-Zertifikat kann später in der GUI durch ein eigenes/ACME-Zertifikat
   ersetzt werden.
3. Mit `ADMIN_USER` (Standard `admin`) und dem bei der Installation erzeugten
   oder vorgegebenen Passwort anmelden.
4. Das Passwort sofort unter **Konto / Passwort** ändern. Die WebGUI ist standardmäßig deutsch; oben rechts schaltet **DE/EN** die gesamte Oberfläche um (die Auswahl wird im Browser gespeichert).
5. Netzwerk, Management, LAN, DHCPv4 und DNS wurden bereits vom
   Konsolen-Installer konfiguriert und übernommen; der frühere
   GUI-Ersteinrichtungsassistent ist entfernt. `/installer` leitet auf
   **Interfaces** um. Änderungen an Adressen (inkl. weiterer WAN-IPs), DHCP,
   DNS und Zonen erfolgen direkt in **Interfaces**, **DHCP** und **DNS**.
6. Alle weiteren Einstellungen (VLANs/Bridges/Bonds, Firewall/NAT inkl.
   Geo-IP, Routing, VPNs, IPS, Monitoring, PKI) erfolgen in der WebGUI.

### 5. Erste VPN-Zugänge

- **OpenConnect:** standardmäßig deaktiviert. Unter **OpenConnect → Server**
  **OpenConnect-Server aktiv** setzen und speichern; danach lauscht ocserv
  standardmäßig auf `https://<WAN-IP-oder-DDNS>:443`. Es gibt keinen
  Standard-Benutzer; den ersten lokalen Benutzer in der GUI unter
  **OpenConnect → Lokale Benutzer** anlegen (Gruppe `default`). Optional kann
  unter **OpenConnect → Server** eine **Bind-IP** gewählt werden; ocserv
  lauscht dann nur auf dieser WAN-Adresse, sodass derselbe Port (z. B. 443)
  auf einer anderen WAN-IP per DNAT frei bleibt. Weitere Benutzer und Gruppen
  unter **OpenConnect → Lokale Benutzer** bzw. **Gruppen** verwalten,
  **Aktive Sitzungen** stehen in einem eigenen Tab. Die optionale
  **Gruppen-Auswahl im Client** (`select-group` in `ocserv.conf`) lässt den
  Client beim Verbinden eine VPN-Gruppe abfragen; ohne Aktivierung wird der
  Benutzer automatisch seiner Gruppe zugeordnet. IPv6 ist optional: unter
  **OpenConnect → Server** ein globales ULA-Netz (z. B. `fd30::/48`, leer = aus)
  eintragen; jede Gruppe erhält automatisch ein `/64` daraus (eigenes `/64`
  möglich) und nutzt IPv6-Routen, DNS und Filterregeln inkl. `icmpv6`.
- **IPsec:** nur Site-to-Site/LAN-to-LAN (kein Roadwarrior, keine vorgefertigten
  Verbindungen), standardmäßig deaktiviert. In der GUI unter **IPsec** eine
  Verbindung anlegen und pro Verbindung **VTI (route-based)** oder
  **Policy-based** wählen; PSK pro Verbindung oder global (in der GUI zu setzen,
  für Automatisierung optional `IPSEC_PSK`) oder Zertifikate aus der PKI.
- **WireGuard:** standardmäßig deaktiviert. In der GUI unter **WireGuard** ein
  Interface aktivieren (oder neu anlegen) und Peers erzeugen; Client-Konfiguration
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
| `nftables`, `suricata`, `dnsmasq`, `frr`, `scutarius-*` | Netzwerk- und Sicherheitsdienste |
| `strongswan`, `ocserv`, `wg-quick@wg0` (und weitere `wg-quick@wgN`) | IPsec/OpenConnect/WireGuard — **standardmäßig deaktiviert**, erst nach Konfiguration in der WebGUI aktiv |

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
  (`PasswordAuthentication no`, `PermitRootLogin no`). Der Modus **Nur
  Schlüssel** oder **Passwort + Schlüssel** ist in der WebGUI unter
  **System → SSH** konfigurierbar; Root-Login bleibt deaktiviert.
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
