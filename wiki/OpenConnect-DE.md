# OpenConnect (Deutsch)

[English](OpenConnect-EN) · [Installation](Installation-DE) · [Zum Wiki-Start](Home)

![OpenConnect-Seite](assets/openconnect.png)

![OpenConnect-Gruppe mit IPv6-Pool](assets/openconnect-group.png)

Die Screenshots stammen von der Entwicklungs-VM mit aktivem IPv6-Netz (keine Schl?ssel/Secrets sichtbar).

## Standardzustand und erster Benutzer

OpenConnect ist nach einer Neuinstallation **deaktiviert**: Solange nichts
konfiguriert ist, läuft kein ocserv-Dienst und die Firewall öffnet keinen
OpenConnect-Port. Es gibt **keinen Standard-Benutzer**. Der Installer legt
keinen lokalen OpenConnect-Benutzer und kein Standardpasswort an. So richtest du
den Dienst ein:

1. **OpenConnect → Server → Globale Einstellungen**: **OpenConnect-Server
   aktiv** anhaken und speichern. Erst danach startet ocserv und lauscht
   standardmäßig auf TCP/UDP 443; die Firewall öffnet den Port im WAN.
2. **OpenConnect → Lokale Benutzer**: Name, Gruppe `default` und Passwort
   setzen (mindestens 8 Zeichen).
3. Verbindung: `https://<WAN-IP-oder-DDNS>:443` mit OpenConnect/AnyConnect.

   Optional unter **OpenConnect → Server → Globale Einstellungen** eine
   **Bind-IP** wählen: ocserv lauscht dann nur auf dieser WAN-Adresse
   (`listen-host`), und die Firewall öffnet den Port nur für diese
   Ziel-IP. So bleibt derselbe Port (z. B. 443) auf einer anderen WAN-IP
   frei, etwa für eine DNAT-Weiterleitung.
4. Weitere Benutzer, Gruppen, aktive Sitzungen und Auth-Quellen in den Tabs
   **Lokale Benutzer**, **Aktive Sitzungen**, **Gruppen**, **LDAP / AD**,
   **RADIUS** und **TOTP** verwalten.

Bestehende Benutzer bleiben beim Re-Provisioning erhalten. Der Screenshot
zeigt einen Bestand aus der Entwicklungs-VM; auf neuer Installation ist die
Benutzerliste zunächst leer.

## Gruppen

- Jede Gruppe hat einen eigenen IPv4-Pool und optional einen eigenen
  IPv6-Pool (Standardgruppe `default`, nicht löschbar).
- Pro Gruppe: Full-/Split-Tunnel, IPv4-/IPv6-Routen, `no-route`-Ausnahmen,
  DNS (IPv4/IPv6), Filterregeln (Standardaktion + Regeln inkl. `icmpv6`),
  LDAP-/RADIUS-Zuordnung und optionale TOTP-Pflicht.
- Lokale Benutzer werden in `/etc/ocserv/ocpasswd`
  (`benutzer:vpn-<gruppe>:hash`) gespeichert; die Gruppe steuert Pool, Split
  Tunnel, DNS und Filter.

## Optional: Gruppen-Auswahl im Client

Standardmäßig wird jeder Benutzer automatisch seiner hinterlegten Gruppe
zugeordnet; der Client fragt nicht nach einer Gruppe. Unter
**OpenConnect → Server → Globale Einstellungen** kann optional
**Gruppen-Auswahl im Client anzeigen** aktiviert werden:

- Dann schreibt die GUI je VPN-Gruppe `select-group = vpn-<id>[<Label>]` in
  `/etc/ocserv/ocserv.conf`; der Client zeigt beim Verbinden eine Auswahl aller
  Gruppen. Ohne Aktivierung steht kein `select-group` in der Konfiguration.
- Der PAM-Helfer trägt bei aktivierter Auswahl zusätzlich alle wählbaren
  Gruppen als Mitgliedschaften in `/var/lib/extrausers/group` ein, damit
  `getgrouplist()` die gewählte Gruppe akzeptiert. Wird die Auswahl wieder
  deaktiviert, entfernt der Helfer diese Zusatzmitgliedschaften.
- **TOTP-Hinweis:** Sobald irgendeine wählbare Gruppe TOTP verlangt, erzwingt
  der Helfer bei aktivierter Auswahl TOTP für alle Logins, damit die
  TOTP-Pflicht nicht durch Gruppenwechsel umgangen werden kann.

## Gruppen-Filterregeln bearbeiten und verschieben

Im Tab **Gruppen** bei **Bearbeiten** einer Gruppe (oder unterhalb des
Gruppenformulars) stehen die Filterregeln der Gruppe:

- **Bearbeiten**: Jede Regel hat **Bearbeiten**; Aktion (`accept`/`drop`/
  `reject`), Protokoll, Ziel, Port/Range, Beschreibung und **Regel aktiv**
  lassen sich ändern.
- **Verschieben**: Zeile am Griff `⋮⋮` ziehen oder `▲`/`▼` verwenden. Die
  Reihenfolge wird sofort gespeichert und gilt für die Auswertung der
  Gruppen-Filterregeln (vor den allgemeinen VPN-Regeln).
- **Hinzufügen/Löschen**: Wie bisher über den Button **Gruppe hinzufügen** im
  Side Drawer und **Löschen**; das Gruppenformular (Anlegen und Bearbeiten)
  öffnet als rechter Side Drawer, bestehende Routen bleiben erhalten. Änderungen
  werden mit `ocserv -t` geprüft und sofort angewendet.

## IPv6

IPv6 ist optional und standardmäßig aus:

1. **OpenConnect → Server → Globale Einstellungen**: unter *Globales
   IPv6-VPN-Netz* ein ULA-Netz eintragen, z. B. `fd30::/48` (Präfix `/48`–`/64`,
   leer = IPv6 aus). DNS-Server können IPv4 und/oder IPv6 sein.
2. Jede Gruppe erhält automatisch das nächste freie `/64` aus diesem Netz
   (`fd30::/64`, `fd30:0:0:1::/64`, …). Im Gruppenformular kann ein eigenes
   ULA-`/64` (oder `/48`–`/112`) innerhalb des globalen Netzes gesetzt werden.
3. Pro Gruppe IPv6-Split-Routen, `no-route`-Ausnahmen und IPv6-DNS eintragen
   (Split-Tunnel ohne Routen nimmt automatisch interne IPv4- und IPv6-Netze).
4. Filterregeln: Ziel kann IPv4- oder IPv6-CIDR/IP sein; Protokoll `icmpv6`
   gilt nur für IPv6, `icmp` nur für IPv4. Regeln ohne Ziel gelten für beide
   Familien; Default-Deny verwirft IPv4 und IPv6.
5. Clients erhalten je eine IPv6-Adresse (`/128`); IPv6-Traffic ins WAN wird
   per NAT66 (`table ip6 nat`) maskiert.

```bash
sudo grep -E 'ipv6-network|ipv6-subnet-prefix' /etc/ocserv/ocserv.conf
sudo cat /etc/ocserv/config-per-group/vpn-default
sudo nft list ruleset | grep -E 'table ip6 nat|ip6 saddr'
sudo occtl -s /run/ocserv-occtl.socket show users
```

## Bearbeiten

- Lokale Benutzer: Gruppe und optionales neues Passwort ändern; optional
  **Neuer Benutzername** (aktualisiert `ocpasswd`, `extrausers` und
  vorhandenen TOTP-Eintrag).
- LDAP-/AD- und RADIUS-Zuordnungen: Benutzername und VPN-Gruppe bearbeiten
  (case-insensitive Duplikatprüfung).
- TOTP-Einträge: Benutzername, Beschreibung und optional neues Secret
  bearbeiten (leer = bisheriges Secret behalten).

## Authentifizierung

- **Lokal:** `ocpasswd` + PAM-Helfer (`scutarius-vpn-auth`), inklusive
  optionaler Client-Gruppenauswahl (`select-group`, `group_select`).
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
