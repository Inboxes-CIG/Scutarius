# Installation (Deutsch)

[English](Installation-EN) · [Übersicht Funktionen](Funktionen-DE) · [Zum Wiki-Start](Home)

## Voraussetzungen

- Frisch installiertes **Ubuntu Server 26.04 LTS** (amd64) mit `sudo`-Benutzer
- Mindestens **zwei Netzwerkkarten**: WAN (Internet) und LAN/Management
- Internetzugang während der Installation
- Ein **SSH-Public-Key** für den Linux-Benutzer, weil der Installer am Ende
  standardmäßig die SSH-Passwort-Anmeldung deaktiviert (in der WebGUI unter
  **System → SSH** umschaltbar)
- Kenntnisse über MAC-Adressen und IP-Adressen der gewünschten Interfaces

> **Keine Standardpasswörter und keine Standard-VPN-Benutzer.** Das
> Admin-Passwort wird zufällig erzeugt und nur einmal am Ende der Installation
> angezeigt, sofern kein `ADMIN_PASS` vorgegeben wurde. Für OpenConnect wird
> kein Benutzer angelegt. **WireGuard, IPsec, OpenVPN und OpenConnect sind nach
> einer Neuinstallation deaktiviert** und werden erst in der WebGUI
> konfiguriert.

## 1. Schnellinstallation mit get.sh

Zuerst die Interfaces und MAC-Adressen ermitteln:

```bash
ip -br link
ip -br addr
```

Dann den Ein-Befehl-Installer (nur `curl` und `bash`, kein Git) ausführen:

```bash
curl -fsSL https://raw.githubusercontent.com/Inboxes-CIG/Scutarius/main/get.sh -o /tmp/get.sh
sudo bash /tmp/get.sh
```

`get.sh` lädt das aktuelle Quellarchiv von GitHub, entpackt es temporär und
startet `provision/install.sh` mit allen übergebenen Optionen. Auf einer
bestehenden Installation wird automatisch `--update` ergänzt (Konfiguration,
Benutzer und Zertifikate bleiben erhalten); z. B. `sudo bash /tmp/get.sh --de`
oder `--help`.

### Alternative: Git-Checkout

```bash
sudo apt-get update
sudo apt-get install -y git ca-certificates
sudo git clone --branch main https://github.com/Inboxes-CIG/Scutarius.git /opt/scutarius-src
cd /opt/scutarius-src
sudo bash provision/install.sh
```

## 2. Interaktiver Installer

Der Installer ist standardmäßig **englisch**; mit `--de` (z. B.
`sudo bash provision/install.sh --de`) werden Hilfe, Assistent und Ausgaben
auf Deutsch umgestellt (`--en` wieder auf Englisch).

Auf Konsole oder per `ssh -t` startet automatisch der Assistent. Er zeigt die
erkannten Interfaces (Status, MAC, IPv4, Default-Route) und fragt ab:

1. Hostname und FQDN (Standard `fw01` / `fw01.lan`)
2. WAN-Interface und Adressierung: DHCPv4 oder statisch mit IPv4/IPv6 und
   optionalen Gateways
3. LAN/Management: optional dediziertes Management-Interface (IPv4/IPv6),
   optionale LAN-Bridge (Name, automatische oder manuelle Mitglieder),
   LAN-Interface sowie LAN-IPv4/IPv6
4. DHCPv4-Server im LAN (aktiv/aus, Start-/End-IP, Lease)
5. DNS-Server im LAN (aktiv/aus, Upstream-Server)
6. WebGUI-Port (Standard 8443)
7. Admin-Benutzer und optionales Admin-Passwort (verdeckt; leer = zufällig
   erzeugen)

Falls die LAN-IP noch nicht aktiv ist, kann der Installer optional einen
Bootstrap-Netzplan schreiben und anwenden (WAN, Management, Bridge, LAN).
Bestehende Netplan-Dateien werden vorher gesichert; auf SSH ist die Vorgabe
Nein, auf lokaler Konsole Ja.

Nach der Installation übernimmt Scutarius die Angaben als `interfaces.json`
und wendet Netplan, Firewall sowie dnsmasq (DHCP/DNS) an. Der frühere
GUI-Ersteinrichtungsassistent entfällt; `/installer` leitet auf **Interfaces**
um.

**WireGuard, IPsec, OpenVPN und OpenConnect werden nicht abgefragt.** WireGuard
wird mit den Standardwerten (`10.10.0.0/24`, UDP `51820`) angelegt, bleibt aber
**deaktiviert**. IPsec bleibt ebenfalls **deaktiviert**; es wird kein PSK
automatisch erzeugt. OpenVPN bleibt deaktiviert (User-VPN und Site-to-Site).
**OpenConnect** bleibt deaktiviert (kein ocserv-Dienst, keine Firewall-Freigabe
für den konfigurierten Port) und hat keinen Standardbenutzer (Konten in der
WebGUI anlegen). Alle vier Dienste werden erst in der WebGUI konfiguriert.

Nach den Abfragen zeigt der Installer eine Zusammenfassung und eine
Bestätigung. Er warnt außerdem, falls kein SSH-Public-Key gefunden wurde.

![Interaktiver Konsolen-Installer](assets/installer.png)

## 3. Automatischer Konfigurations-Backup vor der Installation

Vor jeder Installation wird automatisch ein Backup erstellt:

```text
/var/backups/scutarius/preinstall-<YYYYMMDD-HHMMSS>.tar.gz
/var/backups/scutarius/preinstall-latest.tar.gz
```

Das Archiv ist `0600 root:root` und enthält u. a. `/etc/scutarius` (State,
PKI, TLS, Schlüssel), Netplan, WireGuard, strongSwan/swanctl, ocserv,
Suricata, FRR, chrony, fail2ban, SSH-Konfiguration, systemd-Unit-Dateien,
`/var/lib/extrausers` und die Scutarius-Helfer. Es enthält Geheimnisse und
muss geschützt aufbewahrt werden.

Nur ein Backup erstellen, ohne zu installieren:

```bash
sudo bash provision/install.sh --backup-only
```

## 4. Nicht-interaktiver Aufruf

Für Automatisierung gibt es keine Abfragen; Werte kommen aus der Umgebung:

```bash
sudo env \
  WAN_IF=wan0 \
  LAN_IF=lan0 \
  LAN_IP=192.168.10.10 \
  LAN_NET=192.168.10.0/24 \
  bash provision/install.sh --non-interactive
```

Wichtige Variablen: `WAN_IF`, `LAN_IF`, `LAN_IP`, `LAN_NET`, `GUI_PORT`,
`SCUTARIUS_HOSTNAME`, `SCUTARIUS_FQDN`, `WG_NET`, `WG_PORT`, `ADMIN_USER`,
`ADMIN_PASS`, `IPSEC_PSK` (optional; ohne Angabe bleibt IPsec deaktiviert),
`SCUTARIUS_INTERACTIVE=auto|1|0`.

Weitere Optionen:

```bash
sudo bash provision/install.sh --dry-run       # nur prüfen + Zusammenfassung
sudo bash provision/install.sh --interactive   # Assistent erzwingen
sudo bash provision/install.sh --update        # bestehende Installation aktualisieren
sudo bash provision/install.sh --de            # deutsche Ausgabe (Standard: Englisch)
sudo bash provision/install.sh --help          # Hilfe
```

`--update` erkennt eine bestehende Installation an `/etc/scutarius/config.json`
und `users.json`, übernimmt die gespeicherten Netzwerk-/Hostwerte ohne
Abfragen, erstellt ein Pre-Installations-Backup und aktualisiert Pakete,
WebGUI-Code, Helfer und Dienste. Konfiguration, Benutzer, Zertifikate und
States bleiben erhalten; die bestehende venv wird wiederverwendet. Ohne
Installation bricht `--update` mit einem Hinweis ab.

Das Provisioning dauert etwa 5–15 Minuten. Bei späteren Läufen bleiben
bestehende Benutzer, Konfigurationen und Geheimnisse erhalten.

## 5. Erste Anmeldung

1. `https://<LAN-IP>:8443` im Browser öffnen und die selbstsignierte
   Zertifikatswarnung akzeptieren.

   ![Anmeldeseite der WebGUI](assets/login.png)

2. Mit `admin` und dem generierten bzw. gesetzten Passwort anmelden.
3. Das Passwort sofort unter **Konto / Passwort** ändern.
4. Netzwerk, Management, LAN, DHCPv4 und DNS wurden bereits vom
   Konsolen-Installer eingerichtet. Ein GUI-Ersteinrichtungsassistent ist nicht
   mehr vorhanden; Änderungen an Adressen (inkl. weiterer WAN-IPs), DHCP, DNS
   und Zonen erfolgen direkt unter **Interfaces**, **DHCP** und **DNS**.
5. Alle weiteren Einstellungen erfolgen in der WebGUI.

## 6. Nach der Installation

- **OpenConnect:** unter **OpenConnect → Server** **OpenConnect-Server aktiv**
  setzen und speichern; erst danach lauscht ocserv standardmäßig auf TCP/UDP
  443 und die Firewall öffnet den Port. Anschließend den ersten lokalen
  Benutzer unter **OpenConnect → Lokale Benutzer** anlegen (Gruppe `default`).
- **WireGuard:** Interface in der GUI aktivieren/konfigurieren und Peers
  anlegen – siehe [WireGuard](WireGuard-DE).
- **IPsec:** Site-to-Site-Verbindung in der GUI anlegen und pro Verbindung
  **VTI** oder **Policy-based** wählen – siehe [IPsec](IPsec-DE).
- **OpenVPN:** User-VPN oder Site-to-Site in der GUI aktivieren und
  konfigurieren (Standard deaktiviert).
