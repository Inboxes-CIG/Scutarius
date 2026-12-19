# OpenConnect (Deutsch)

[English](OpenConnect-EN.md) · [Installation](Installation-DE.md) · [Zum Wiki-Start](Home.md)

![OpenConnect-Seite](assets/openconnect.png)

## Standardzustand und erster Benutzer

Es gibt **keinen Standard-Benutzer**. Der Installer legt keinen lokalen
OpenConnect-Benutzer und kein Standardpasswort an. Den ersten Benutzer legst du
in der GUI an:

1. **OpenConnect → Server → Benutzer**: Name, Gruppe `default` und Passwort
   setzen (mindestens 8 Zeichen).
2. Verbindung: `https://<WAN-IP-oder-DDNS>:443` mit OpenConnect/AnyConnect.
3. Weitere Benutzer, Gruppen und Auth-Quellen in den Tabs **Gruppen**,
   **LDAP / AD** und **RADIUS & TOTP** verwalten.

Bestehende Benutzer bleiben beim Re-Provisioning erhalten. Der Screenshot
zeigt einen Bestand aus der Entwicklungs-VM; auf neuer Installation ist die
Benutzerliste zunächst leer.

## Gruppen

- Jede Gruppe hat einen eigenen IPv4-Pool (Standardgruppe `default`, nicht
  löschbar).
- Pro Gruppe: Full-/Split-Tunnel, Routen, `no-route`-Ausnahmen, DNS,
  Filterregeln (Standardaktion + Regeln), LDAP-/RADIUS-Zuordnung und
  optionale TOTP-Pflicht.
- Lokale Benutzer werden in `/etc/ocserv/ocpasswd`
  (`benutzer:vpn-<gruppe>:hash`) gespeichert; die Gruppe steuert Pool, Split
  Tunnel, DNS und Filter.

## Bearbeiten

- Lokale Benutzer: Gruppe und optionales neues Passwort ändern; optional
  **Neuer Benutzername** (aktualisiert `ocpasswd`, `extrausers` und
  vorhandenen TOTP-Eintrag).
- LDAP-/AD- und RADIUS-Zuordnungen: Benutzername und VPN-Gruppe bearbeiten
  (case-insensitive Duplikatprüfung).
- TOTP-Einträge: Benutzername, Beschreibung und optional neues Secret
  bearbeiten (leer = bisheriges Secret behalten).

## Authentifizierung

- **Lokal:** `ocpasswd` + PAM-Helfer (`scutarius-vpn-auth`).
- **LDAP/AD:** Bind-Test in der GUI; Gruppen können explizit oder per
  Standardgruppe zugeordnet werden.
- **RADIUS:** Client mit Filter-Id/Class- und expliziten Benutzerzuordnungen.
- **TOTP:** zweiter Faktor pro Gruppe (SHA1/6 Ziffern/30 s); Secret als
  QR-Code/otpauth aus der GUI übernehmen. TOTP-Secrets werden in dieser
  Dokumentation absichtlich nicht als Screenshot gezeigt.

## Prüfen

```bash
sudo systemctl status ocserv
sudo occtl -s /run/ocserv-occtl.socket show users
sudo cat /etc/ocserv/ocpasswd
sudo journalctl -u ocserv -f
```
