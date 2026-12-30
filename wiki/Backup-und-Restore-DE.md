# Backup und Wiederherstellung (Deutsch)

[English](Backup-and-Restore-EN.md) · [Installation](Installation-DE.md) · [Zum Wiki-Start](Home.md)

![Backup-Seite](assets/backup.png)

## Drei Backup-Arten

### 1. Pre-Installations-Backup (automatisch)

Vor jeder Installation erstellt der Installer ein Backup der bestehenden
Konfiguration:

```text
/var/backups/scutarius/preinstall-<YYYYMMDD-HHMMSS>.tar.gz
/var/backups/scutarius/preinstall-latest.tar.gz
```

- Rechte `0600 root:root`, Symlink auf das neueste Archiv.
- Inhalt u. a.: `/etc/scutarius` (State, PKI, TLS, Schlüssel), Netplan,
  WireGuard, strongSwan/swanctl, ocserv, Suricata, FRR, chrony, fail2ban,
  SSH-Konfiguration, systemd-Unit-Dateien, `/var/lib/extrausers`, Helfer.
- Enthält Geheimnisse – geschützt aufbewahren.
- Nur Backup erstellen:

```bash
sudo bash provision/install.sh --backup-only
```

### 2. Konfigurations-Backups (manuell, GUI)

Unter **System → Backup & Restore**:

- Backup erstellen (Systemkonfiguration und/oder Geheimnisse einbeziehen).
- Archiv wird unter `/etc/scutarius/backups/` als
  `scutarius-config-<zeitstempel>-<hex>.tar.gz` gespeichert (Manifest,
  SHA-256, Größenlimits).
- Backups herunterladen, prüfen, löschen oder mit **Aufräumen** auf die
  neuesten N begrenzen.

### 3. Zeitgesteuerte Backups (optional)

- Karte **Zeitgesteuerte Backups & Aufbewahrung** im selben Tab.
- Systemd-Timer `scutarius-config-backup.timer`: Intervall 1–168 h
  (Standard 24 h), Aufbewahrung neueste 1–1000 Backups (Standard 10),
  Systemkonfiguration/Geheimnisse wählbar.
- **Jetzt ausführen** startet einen Lauf manuell (nur wenn aktiviert).
  Status und letzter Fehler stehen in der GUI und in
  `/etc/scutarius/backup-schedule.json`.

## Wiederherstellen

1. Archiv unter **Backup prüfen & wiederherstellen** hochladen und optional
   nur prüfen (es wird nichts geschrieben) oder mit Bestätigung
   wiederherstellen.
2. Vor dem Restore wird automatisch ein Pre-Restore-Backup erstellt.
   Schlägt eine Komponente fehl, wird der Ausgangszustand wiederhergestellt.
3. Netplan wird nicht direkt angewendet (Interfaces-Seite/Bestätigungsfluss);
   TLS-/Management-Änderungen werden erst nach Neustart der WebGUI wirksam.
4. Nach einem Restore mit `backup-schedule.json` den Zeitplan im Tab
   **Backup** erneut speichern, damit der Timer angewendet wird (Hinweis im
   Restore-Ergebnis).

## Hinweise

- Archive mit Geheimnissen enthalten Passwort-Hashes und private Schlüssel –
  niemals ungeschützt weitergeben.
- Es gibt keine Archiv-Verschlüsselung und keinen Offsite-Versand; Logs und
  Laufzeitdaten sind nicht Teil der Backups.
- WireGuard, IPsec und OpenVPN bleiben nach Neuinstallation deaktiviert, bis
  sie in der GUI konfiguriert werden; ein Restore aktiver Konfigurationen
  stellt den gespeicherten Zustand wieder her.
