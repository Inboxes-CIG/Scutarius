# Installation (Deutsch)

[English](Installation-EN.md) · [Übersicht Funktionen](Funktionen-DE.md) · [Zum Wiki-Start](Home.md)

## Voraussetzungen

- Frisch installiertes **Ubuntu Server 26.04 LTS** (amd64) mit `sudo`-Benutzer
- Mindestens **zwei Netzwerkkarten**: WAN (Internet) und LAN/Management
- Internetzugang während der Installation
- Ein **SSH-Public-Key** für den Linux-Benutzer, weil der Installer am Ende
  die SSH-Passwort-Anmeldung deaktiviert
- Kenntnisse über MAC-Adressen und IP-Adressen der gewünschten Interfaces

> **Keine Standardpasswörter und keine Standard-VPN-Benutzer.** Das
> Admin-Passwort wird zufällig erzeugt und nur einmal am Ende der Installation
> angezeigt, sofern kein `ADMIN_PASS` vorgegeben wurde. Für OpenConnect wird
> kein Benutzer angelegt. **WireGuard und IPsec sind nach einer
> Neuinstallation deaktiviert** und werden erst in der WebGUI konfiguriert.

## 1. Repository holen und Installer starten

Zuerst die Interfaces und MAC-Adressen ermitteln:

```bash
ip -br link
ip -br addr
```

Dann das Repository holen und den interaktiven Konsolen-Installer starten:

```bash
sudo apt-get update
sudo apt-get install -y git ca-certificates
sudo git clone --branch main https://github.com/Inboxes-CIG/Scutarius.git /opt/scutarius-src
cd /opt/scutarius-src
sudo bash provision/install.sh
```

Aktuelle Version: **0.8.2** (künftig wird nur die letzte Stelle erhöht).
Alternativ kann das Repository als Archiv über die
[GitHub-Release-Seite](https://github.com/Inboxes-CIG/Scutarius/releases)
heruntergeladen und entpackt werden.

## 2. Interaktiver Installer

Der Installer ist standardmäßig **englisch**; mit `--de` (z. B.
`sudo bash provision/install.sh --de`) werden Hilfe, Assistent und Ausgaben
auf Deutsch umgestellt (`--en` wieder auf Englisch).

Auf Konsole oder per `ssh -t` startet automatisch der Assistent. Er zeigt die
erkannten Interfaces (Status, MAC, IPv4, Default-Route) und fragt ab:

1. Hostname und FQDN (Standard `fw01` / `fw01.lan`)
2. WAN-Interface (Nummer oder Name)
3. LAN-/Management-Interface (muss verschieden sein)
4. LAN-IP und LAN-Netz
5. Falls die LAN-IP noch nicht aktiv ist: optional einen Bootstrap-Netzplan
   schreiben und anwenden (WAN per DHCP oder statisch, LAN statisch).
   Bestehende Netplan-Dateien werden vorher gesichert. Auf SSH ist die
   Vorgabe Nein, auf lokaler Konsole Ja.
6. WebGUI-Port (Standard 8443)
7. Admin-Benutzer und optionales Admin-Passwort (verdeckt; leer = zufällig
   erzeugen)

**WireGuard und IPsec werden nicht abgefragt.** WireGuard wird mit den
Standardwerten (`10.10.0.0/24`, UDP `51820`) angelegt, bleibt aber
**deaktiviert**. IPsec bleibt ebenfalls **deaktiviert**; es wird kein PSK
automatisch erzeugt. Beide Dienste werden erst in der WebGUI konfiguriert.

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

## 5. Erste Anmeldung und Ersteinrichtungs-Assistent

1. `https://<LAN-IP>:8443` im Browser öffnen und die selbstsignierte
   Zertifikatswarnung akzeptieren.

   ![Anmeldeseite der WebGUI](assets/login.png)

2. Mit `admin` und dem generierten bzw. gesetzten Passwort anmelden.
3. Das Passwort sofort unter **Konto / Passwort** ändern.
4. Der Ersteinrichtungs-Assistent (`/installer`) öffnet sich automatisch:
   Hostname/FQDN, WAN (DHCP oder statisch), optionales dediziertes
   Management-Interface, LAN/Bridge inkl. Mitglieder sowie IPv4/IPv6.
   Änderungen müssen innerhalb von **120 Sekunden bestätigt** werden, sonst
   erfolgt ein automatischer Rollback.
5. Alle weiteren Einstellungen erfolgen in der WebGUI.

## 6. Nach der Installation

- **OpenConnect:** ersten lokalen Benutzer unter **OpenConnect → Server**
  anlegen (Gruppe `default`).
- **WireGuard:** Interface in der GUI aktivieren/konfigurieren und Peers
  anlegen – siehe [WireGuard](WireGuard-DE.md).
- **IPsec:** Site-to-Site-Verbindung in der GUI anlegen und pro Verbindung
  **VTI** oder **Policy-based** wählen – siehe [IPsec](IPsec-DE.md).
