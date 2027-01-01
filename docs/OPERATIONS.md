# Betrieb

## Zugriff

- WebGUI: `https://<LAN-IP>:8443` (nur LAN/Management, nie WAN)
- SSH: mit dem bei der Ubuntu-Installation angelegten Linux-Benutzer und
  SSH-Schlüssel (`PasswordAuthentication no` nach dem Provisioning)
- Alle Admin-Aktionen brauchen `sudo` (Linux-Passwort des jeweiligen Benutzers)
- **Keine Standard-Passwörter oder Standard-VPN-Benutzer**: Das Admin-Passwort
  wird beim ersten Provisioning zufällig erzeugt und einmal am Ende angezeigt,
  sofern es nicht per `ADMIN_PASS` vorgegeben wurde. Für OpenConnect wird kein
  Benutzer automatisch angelegt. **WireGuard, IPsec und OpenConnect sind
  standardmäßig deaktiviert** und werden erst in der WebGUI konfiguriert; ein
  IPsec-PSK wird nicht mehr automatisch erzeugt (optional `IPSEC_PSK` für
  Automatisierung).
- **Farbschema**: Button **Hellmodus/Dunkelmodus** oben rechts (auch auf der
  Login-Seite). Ohne manuelle Auswahl folgt die GUI der Systemeinstellung
  (`prefers-color-scheme`); die Auswahl wird im Browser (`localStorage`)
  gespeichert.

### Passwörter ändern

```bash
passwd                                       # Linux-Passwort des angemeldeten Benutzers
sudo nano /etc/scutarius/users.json          # GUI-Passwort (Hash!)
```

GUI-Hash neu erzeugen:

```bash
sudo /opt/scutarius/venv/bin/python - <<'PY'
import sys; sys.path.insert(0, "/opt/scutarius/app")
import security
print(security.hash_password(input("Neues GUI-Passwort: ")))
PY
```

Dann in `users.json` unter `admin.hash` eintragen und `sudo systemctl restart scutarius`.

OpenConnect-Benutzer: GUI → **OpenConnect** → **Lokale Benutzer** (anlegen,
Passwort zurücksetzen, löschen) oder direkt:

```bash
sudo ocpasswd -c /etc/ocserv/ocpasswd BENUTZER
sudo chown root:ocserv /etc/ocserv/ocpasswd && sudo chmod 0640 /etc/ocserv/ocpasswd
```

---

## GUI-Fundament (Phase 1)

### Benutzer & Rollen

GUI → **System → Benutzer & Rollen** (nur Admin):

| Rolle | Rechte |
|---|---|
| `admin` | alles inkl. Systemverwaltung, Benutzer, NTP, Zertifikate, Power |
| `operator` | Konfiguration/Firewall/VPN/OpenConnect/IDS; kein `/system` |
| `readonly` | nur GET/Ansicht; alle POSTs (außer Logout) werden blockiert |

- Benutzer anlegen, Rolle setzen, Passwort zurücksetzen, löschen; eigenes
  Passwort unter **Konto / Passwort** (`/account`) für alle Rollen ändern
  (aktuelles Passwort erforderlich). Abgelehnte Zugriffe (Read-only-POST,
  Nicht-Admin auf `/system`) werden im Audit-Log protokolliert.
- Der letzte Admin kann weder gelöscht noch herabgestuft werden; das eigene
  Konto kann nicht gelöscht/herabgestuft werden.
- Linux/SSH-Konten bleiben separat (`fwadmin` mit Key).
- Audit-Log: `/var/log/scutarius/audit.log` (Login, POST-Aktionen, Benutzer-/
  Systemänderungen, Zertifikate, NTP, Power); Anzeige im Tab
  **Steuerung & Audit**. Rotation über `/etc/logrotate.d/scutarius`.

```bash
sudo tail -f /var/log/scutarius/audit.log
sudo tail -f /var/log/scutarius/auth.log
```

### Dashboard

- Live-Traffic je Interface: RX/TX-Rate, Pakete/s, Summen, Sparkline
  (60 Messpunkte), Status; Gesamtwerte über `/api/dashboard` alle 2 s.
- Ressourcen: CPU-Auslastung (Delta `/proc/stat`), Load, RAM/Swap, Disk `/`,
  Uptime.
- Prozessliste: Top 40 nach CPU-Delta/RAM (read-only, keine Signale).
- Dienste-Karte mit Status und Neustart-Buttons wie bisher.

### NTP (chrony)

GUI → **System → NTP**:

- **Client**: Upstream-Server (eine Zeile pro Host), Pool-Modus
  (`pool ... iburst maxsources 4`) oder Server-Modus (`server ... iburst`),
  optional **NTS**.
- **Server**: aktivieren, erlaubte Client-Netze (CIDR, IPv4/IPv6; `0.0.0.0/0`
  und `::/0` gesperrt), optionale lokale Stratum (1–15).
- Der Helper schreibt `/etc/chrony/sources.d/scutarius.sources` und
  `/etc/chrony/conf.d/scutarius.conf`, verschiebt die Ubuntu-Standardquelle nach
  `/etc/chrony/scutarius-disabled/`, prüft mit `chronyd -p -f
  /etc/chrony/chrony.conf`, startet chrony neu und lädt die Firewall neu
  (`udp dport 123` für Allow-Netze). Bei Fehler vollständiger Rollback.
- Status/Tracking/Quellen werden angezeigt (`chronyc tracking`,
  `chronyc sources`).

```bash
sudo chronyd -p -f /etc/chrony/chrony.conf
chronyc tracking
chronyc sources -v
sudo journalctl -u chrony -n 50 --no-pager
```

### Zertifikatsspeicher (Grundlage)

GUI → **System → Zertifikate**:

- Liste aller Zertifikate im Speicher; oben befinden sich nur die Buttons
  **+ Selbstsigniert hinzufügen** und **+ Eigenes Zertifikat hinzufügen**
  (öffnen jeweils ein Dialogformular).
- Selbstsigniertes Zertifikat erzeugen (Name, CN, SANs, 1–3650 Tage).
- Eigenes Zertifikat hinzufügen: CSR (PEM), unverschlüsselter Private-Key
  (PEM), Zertifikat (PEM) und Intermediate-Zertifikat(er) (PEM, ein oder
  mehrere). Geprüft werden Zertifikat↔Key, CSR↔Key, CSR-Signatur und die
  Kette gegen das Intermediate (`openssl verify -partial_chain`); Größenlimit
  je 64 KiB.
- Liste mit Quelle (Selbstsigniert/Eigenes Zertifikat), CSR-/Intermediate-
  Kennzeichnung, Subject/Issuer, SAN, Ablauf, SHA256-Fingerprint; Löschen.
- Ablage root-geschützt: `/etc/scutarius/certificates/<id>/{cert.pem,key.pem,req.csr,chain.pem,meta.json}`
  (Verzeichnis 0700, Dateien 0600; CSR/Chain nur bei eigenen Zertifikaten).
  Zuweisung zu Diensten folgt in einer späteren Phase.

### Reboot / Shutdown

GUI → **System → Steuerung & Audit**: Reboot/Shutdown mit Bestätigung; der
Root-Helfer plant die Aktion mit 2 Sekunden Verzögerung über `systemd-run`
und protokolliert sie. Vorher VM-Snapshot/Backup prüfen.

### Migration & Backup

- `/etc/scutarius/schema.json` hält die State-Version; Migrationen laufen
  idempotent beim App-Start/Provisioning und sichern betroffene Dateien unter
  `/etc/scutarius/migration-backups/schema-before-<n>-<zeit>/`.

---

## WireGuard

**Standard nach Neuinstallation: deaktiviert.** Der Installer legt die
WireGuard-Standardwerte (`10.10.0.0/24`, UDP `51820`) nur als deaktivierte
Basiskonfiguration an, startet `wg-quick@wg0` nicht und öffnet keinen
WireGuard-Port in der Firewall. Aktiviert und konfiguriert wird WireGuard in
der WebGUI (Interface aktivieren oder neues Interface/Peer anlegen); erst dann
werden Schlüssel erzeugt, `wg-quick@<name>` gestartet und die Firewall-Regeln
angewendet. Bestehende WireGuard-Konfigurationen bleiben beim Re-Provisioning
unverändert aktiv.

### Interfaces (mehrere)

GUI → **WireGuard → WireGuard-Interfaces**: `+ WireGuard-Interface anlegen`
(`wg0`…`wg999`) mit eigenem IPv4-Netz, UDP-Port, Endpoint, optionaler MTU und Enabled. `wg0`
bleibt als Standard erhalten und kann nicht gelöscht werden; weitere Interfaces
nur ohne zugeordnete Peers. Netze dürfen LAN/IPsec/andere WG-Netze nicht
überlappen, Ports müssen eindeutig sein. Jedes Interface läuft als
`wg-quick@<name>` mit Key unter `/etc/wireguard/<name>.key` (root 0600).
Firewall/NAT werden beim Anwenden automatisch für alle WG-Interfaces/Ports/Netze
aktualisiert; Backups enthalten `wireguard/wgN.{conf,key,pub}`.
Die **MTU** ist pro Interface optional einstellbar (576-65535; leer =
automatischer Standard). Sie wird als `MTU = <Wert>` in die wg-quick-Datei
`/etc/wireguard/<name>.conf` geschrieben (nicht in die Fast-Config für
`wg syncconf`), beim Anwenden sofort per `ip link set dev <name> mtu <Wert>`
gesetzt und beim Leeren der Einstellung per wg-quick-Neustart auf den
automatischen Standard zurückgesetzt.

### Peer anlegen (GUI)

`WireGuard → Neuen Peer anlegen`: Name, Interface, Full/Split-Tunnel und optional
PSK wählen. Danach erscheint die Client-Konfiguration inkl. QR-Code.

- **Full Tunnel**: `AllowedIPs = 0.0.0.0/0, ::/0`, DNS `1.1.1.1`
- **Split Tunnel**: manuelle Netze (CIDR, kommagetrennt/Zeilen; leer = LAN +
  Interface-Netz) und DNS-Server (IPv4/IPv6-Liste; leer = `1.1.1.1`). Das
  VPN-Netz wird automatisch in AllowedIPs ergänzt; Default-Routen sind hier
  nicht erlaubt.
- Client-Adressen werden automatisch aus dem Netz des gewählten Interfaces
  vergeben (Server-Adresse reserviert).

### Schlüsselrotation, Import/Export und Read-only

- **Schlüssel rotieren**: In der Interface-Liste bzw. Peer-Liste erzeugt
  **Schlüssel rotieren** ein neues WireGuard-Schlüsselpaar (Private/Public
  passend abgeleitet), speichert es im State, schreibt Keys/Config neu und
  wendet es per `wg-apply`/`firewall-apply` an. Beim Interface werden
  `/etc/wireguard/<name>.key` und `/etc/scutarius/wg-<name>.pub` aktualisiert;
  beim Peer bleibt der Preshared Key erhalten. Bestehende Client-Konfigurationen
  müssen danach neu importiert werden. Audit `wireguard.interface.rotate_key`
  bzw. `wireguard.peer.rotate_key`; Fehler rollen State und Dateien zurück.
- **Import/Export**: **Konfiguration exportieren (JSON)** lädt die vollständige
  normalisierte Konfiguration (`format: scutarius-wireguard-export`,
  `export_version: 1`, Interfaces + Peers inkl. privater Schlüssel/PSK) als
  Datei `wireguard-export-<zeit>.json` herunter. **Import** nimmt eine solche
  Exportdatei oder einen rohen WireGuard-State (max. 2 MB) entgegen, prüft
  JSON/Format/Schlüssel/Netze/Ports/Adressen vollständig und ersetzt erst nach
  erfolgreicher Validierung den State (Apply mit Rollback). Audit
  `wireguard.export`/`wireguard.import`.
- **Read-only-Rolle**: Auf `/wireguard` und der Peer-Seite werden Schlüssel-
  Felder, Client-Konfiguration, QR-Code, Export, Import und alle
  Änderungsaktionen ausgeblendet; die Übersicht zeigt nur Interface-/Peer-
  Metadaten und den Hinweis **Read-only-Ansicht**. `GET
  /wireguard/peer/<id>/config` und `/wireguard/export` werden für Read-only mit
  Fehler abgelehnt (Download mit HTTP 403), POST-Aktionen blockiert bereits die
  Rollen-Middleware.

### Endpoint

Der Endpoint wird pro Interface gesetzt (Standard-Endpoint unter
„Standard-Endpoint“ gilt für neue Interfaces). Für Zugriff aus dem Internet
die Ports aller aktiven WG-Interfaces im WAN freigeben – die Firewall erlaubt
sie automatisch (`iifname "wan0" udp dport <Port> accept`).

### Manuell eingreifen

```bash
sudo wg show
sudo wg show interfaces
sudo cat /etc/wireguard/wg0.conf
sudo cat /etc/wireguard/wg1.conf
sudo systemctl restart wg-quick@wg0
sudo systemctl restart wg-quick@wg1
```

---

## IPsec (strongSwan) - nur Site-to-Site/LAN-to-LAN

**Standard nach Neuinstallation: deaktiviert.** Solange in der WebGUI keine
IPsec-Konfiguration existiert (weder globaler PSK noch Site-to-Site-Verbindung),
bleibt strongSwan gestoppt/disabled, es gibt keine `10-psk.conf`, keine
VTI-Interfaces und die Firewall öffnet weder UDP 500/4500 noch ESP/AH. Sobald
in der GUI ein globaler PSK gespeichert oder eine Site-to-Site-Verbindung
angelegt wird, aktiviert `ipsec-s2s-apply`/`ipsec-psk-apply` den Dienst und die
Firewall-Regeln; bestehende Konfigurationen bleiben beim Re-Provisioning aktiv.

Es gibt **keine Roadwarrior-Konfiguration und keine vorgefertigten Verbindungen**
mehr. Die frühere Vorlage `/etc/swanctl/conf.d/20-connections.conf` wird beim
Provisioning entfernt und nicht mehr installiert. IPsec wird ausschließlich für
Site-to-Site-/LAN-to-LAN-Tunnel über die GUI (Tab **Site-to-Site**) verwendet;
der globale PSK bleibt als Fallback für PSK-Verbindungen ohne eigenen PSK
erhalten und ist in der GUI änderbar. Zertifikats-Authentifizierung nutzt die
PKI (`/system?tab=pki`).

### Modus pro LAN-to-LAN-Verbindung

Jede Verbindung hat das Feld **Modus**:

- **VTI (route-based)**: Standard. Pro aktiver Verbindung werden ein eigenes
  VTI-Interface (`vti-...`, max. 15 Zeichen, Standard `vti-<Name>`), eine
  eindeutige Mark/Key im Bereich `50000–59999` und Routen für die Remote-Netze
  (`remote_ts`, IPv4) angelegt. strongSwan erhält in der Child-Konfiguration
  `mark_in`/`mark_out`; `ipsec-s2s-apply` legt das Interface mit
  `ip link add <vti_if> type vti local <lokale-WAN-IPv4> remote <Remote-IPv4> key <mark>`
  an, aktiviert es, setzt `net.ipv4.conf.<vti_if>.disable_policy=1` und trägt
  `ip route replace <remote_net> dev <vti_if>` ein. Die lokale IPv4 wird aus
  `ip -4 route get <Remote-IPv4>` (bzw. WAN-Interface) ermittelt; der Remote-Host
  muss per IPv4 oder DNS mit IPv4-Auflösung erreichbar sein. Deaktivieren oder
  Löschen entfernt Interface und Routen.
- **Policy-based**: Kein VTI-Interface und keine `mark_in`/`mark_out`-Zeilen;
  strongSwan nutzt die Traffic-Selector-Policies (`local_ts`/`remote_ts`). Die
  Firewall gibt eingehenden Traffic auf dem WAN-Interface nur frei, wenn er
  tatsaechlich per IPsec entschluesselt wurde (`ipsec in`) **und** die
  Traffic-Selector-Paare der jeweiligen Verbindung passen: Quelle in
  `remote_ts`, Ziel in `local_ts` (IPv4:
  `iifname "wan0" ipsec in ip saddr <remote_ts> ip daddr <local_ts> accept`;
  IPv6 analog mit `ip6`). Damit sind gespoofte Klartext-Pakete mit einer
  Quell-IP aus `remote_ts` nicht mehr moeglich; jede Verbindung wird einzeln
  geprueft. Ist `local_ts` leer oder enthaelt `0.0.0.0/0`/`::/0`, bleibt die
  IPsec-Pruefung bestehen und die Zielbeschraenkung entfaellt fuer diese
  Familie. `0.0.0.0/0`/`::/0` als `remote_ts` werden nicht freigegeben.
  Die Remote-Netze (IPv4) werden weiterhin von der Masquerade ausgenommen
  (auch im Multi-WAN-Masquerade-Skript, sofern aktiv). Ausgehender LAN-Traffic
  zu den Remote-Netzen wird ueber die normale Route (WAN/Default) geroutet und
  von den XFRM-Policies erfasst; IPv6-Policy-Selektoren werden ebenfalls in der
  Forward-Chain abgebildet (NAT ist IPv4-only).

VTI-Traffic wird in der Firewall zwischen LAN und `vti-*` freigegeben
(`iifname "vti-*" oifname "<lan>" accept` und umgekehrt); ein Legacy-
`ipsec_pool` (Roadwarrior) existiert nicht mehr und wird weder freigegeben
noch von der Masquerade ausgenommen.

### State, Konfiguration und Apply

- State `/etc/scutarius/ipsec.json` (Version 2): globaler `psk` und
  `connections` mit u. a. `mode` (`vti`/`policy`), `vti_if`, `mark`, Remote-Host,
  Local-/Remote-ID, IKE-Version, Auth (`psk`/`pubkey`), PSK/Zertifikats-IDs,
  Proposals, `local_ts`/`remote_ts`, DPD, MOBIKE. Fehlende `vti_if`/`mark` bei
  VTI-Verbindungen werden deterministisch und eindeutig ergänzt.
- **Proposals & Profile** (Tab **Proposals & Profile**, `/ipsec?tab=profiles`):
  benannte IKE-/ESP-Proposal-Strings und Profile (IKE-Version, Proposal-Referenzen,
  DPD, Start-Aktion, MOBIKE). Sie werden pro Verbindung ausgewählt und auf
  bestehende Verbindungen übertragen; verwendete Proposals/Profile sind gegen
  Löschen geschützt. Presets (IKEv2 Modern/Standard, IKEv1 Legacy) sind wie
  bisher vorbelegt. Audit `ipsec.proposal.*`, `ipsec.profile.*`.
- **Apply**: `/usr/local/sbin/scutarius-root ipsec-s2s-apply` schreibt
  `/etc/swanctl/conf.d/30-scutarius-s2s.conf` und
  `50-scutarius-s2s-secrets.conf`, kopiert benötigte Zertifikate/Schlüssel nach
  `/etc/swanctl/x509|private`, gleicht VTI-Interfaces/Routen ab, lädt mit
  `swanctl --load-all`, wendet die Firewall an und aktualisiert bei aktivem
  Multi-WAN dessen NAT-Ausnahmen. Fehler rollen Dateien, Zertifikatskopien und
  VTI-Änderungen zurück; die GUI stellt den vorherigen State wieder her und
  wendet ihn erneut an. `/etc/strongswan.d/scutarius.conf` setzt
  `charon.install_routes = no` und deaktiviert das connmark-Plugin (VTI).
- GUI-Routen: `/ipsec/s2s/{add,update,delete,toggle}` (Audit `ipsec.s2s.*`);
  `/ipsec/psk` und `/ipsec/reload` bleiben für globalen PSK/Reload erhalten.

```bash
sudo jq '.connections[] | {name, mode, vti_if, mark, remote_host, local_ts, remote_ts, enabled}' /etc/scutarius/ipsec.json
sudo cat /etc/strongswan.d/scutarius.conf
sudo cat /etc/swanctl/conf.d/30-scutarius-s2s.conf
sudo swanctl --list-conns
sudo swanctl --list-sas
sudo ip -d link show type vti
sudo ip route show | grep vti
sudo /usr/local/sbin/scutarius-root ipsec-status
sudo /usr/local/sbin/scutarius-root ipsec-s2s-apply | jq .
sudo nft list ruleset | grep -E 'vti-|192\.168\.|500|4500'
sudo journalctl -u strongswan -f
```

Beispiel VTI-Interface und Route manuell prüfen (Name/Mark aus dem State):

```bash
sudo ip -d link show dev vti-site-a
cat /proc/sys/net/ipv4/conf/vti-site-a/disable_policy
ip route get 192.168.77.10
```

Grenzen: VTI wird für IPv4-Unterlay/Remote-Netze umgesetzt; Remote-Host muss
per IPv4 (oder DNS mit A-Record) auflösbar sein. `remote_ts`-Netze werden im
VTI-Modus automatisch als Routen in der Haupttabelle eingetragen und sollten
deshalb dedizierte Site-to-Site-Netze sein. Policy-basierte Verbindungen
benötigen passende Routen/Traffic-Selector auf beiden Seiten; ausgehender
LAN-Traffic wird nicht per VTI, sondern über die normale Route erfasst.

---

## OpenConnect (ocserv)

AnyConnect-kompatibler SSL-VPN-Server, aktiv im WAN auf **TCP + UDP `443`**
(TLS/DTLS), Standard-Pool `10.30.0.0/24`. Optional ist zusätzlich ein
globales IPv6-ULA-Netz (z. B. `fd30::/48`, leer = aus) aktivierbar; jede Gruppe
bekommt daraus automatisch ein eigenes `/64`, Clients je eine Adresse (`/128`),
und IPv6-Traffic ins WAN wird per NAT66 maskiert.

### Standardzugang

- URL: `https://<WAN-IP-oder-DDNS>:443`
- **Kein Standard-Benutzer**: Beim Provisioning wird kein OpenConnect-Benutzer
  angelegt und kein Standardpasswort erzeugt. Lokale Benutzer werden in der GUI
  unter **OpenConnect → Lokale Benutzer** angelegt (erste Gruppe `default`);
  bestehende Benutzer älterer Installationen bleiben erhalten.
- Serverzertifikat: self-signed unter `/etc/ocserv/ssl/server.crt`
  (SAN `fw01` + LAN-IP); der Client zeigt eine Zertifikatswarnung → akzeptieren.
- Client: OpenConnect (Windows/macOS/Linux/Android) oder AnyConnect-kompatibel.
  CLI: `openconnect https://<WAN-IP>:443`

### GUI

Seite **OpenConnect**:

Die Seite hat getrennte Tabs: **Server**, **Gruppen**, **Lokale Benutzer**,
**Aktive Sitzungen**, **LDAP / AD**, **RADIUS** und **TOTP**.

**Server**:

- **Serverstatus**: Dienststatus, Version, Port, globales Netz (IPv4 und
  optional IPv6), Gruppenanzahl, Auth-Status (PAM, LDAP/AD, RADIUS,
  TOTP-Einträge), Zertifikat (Fingerprint/Ablauf).
- **Globale Einstellungen**: aktiv/deaktiviert, Port, globales VPN-Netz
  (RFC1918, `/30` oder größer; Fallback + Auto-Pool-Basis), optionales globales
  IPv6-VPN-Netz (ULA `fc00::/7`, Präfix `/48`–`/64`; leer = IPv6 aus; dient als
  Auto-Pool-Basis für Gruppen-`/64`), globale DNS-Server (kommagetrennt, IPv4
  und/oder IPv6, max. 4), Full-Tunnel-Fallback, Max. Clients, Max. Clients
  pro Benutzer und die optionale **Gruppen-Auswahl im Client**
  (`group_select`, standardmäßig aus; siehe unten).
- **Lokale Benutzer** (eigener Tab): anlegen, Passwort zurücksetzen (gleicher
  Benutzername), Gruppe ändern (Passwort leer lassen) und löschen. Benutzer
  werden in `/etc/ocserv/ocpasswd` im Format `benutzer:vpn-<gruppe>:hash`
  gespeichert; die Gruppe wird beim Anlegen/Ändern mitgegeben. Löschen trennt
  aktive Sitzungen des Benutzers. Im Bearbeiten-Formular kann optional ein
  **neuer Benutzername** gesetzt werden (leer = unverändert); die Umbenennung
  aktualisiert `ocpasswd`, `extrausers` und einen vorhandenen TOTP-Eintrag und
  trennt alte Sitzungen. Benutzer-Aktionen und Redirects bleiben im Tab
  **Lokale Benutzer**.
- **Aktive Sitzungen** (eigener Tab): aus `occtl` (Benutzer, Gruppe, Quelle,
  VPN-IP, Gerät, verbunden seit, Traffic, Status/TLS/DTLS).
- **Client-Gruppenauswahl (optional)**: Mit aktiviertem Haken
  **Gruppen-Auswahl im Client anzeigen** schreibt `openconnect.render_config`
  für jede VPN-Gruppe `select-group = vpn-<id>[<Label>]` in
  `/etc/ocserv/ocserv.conf`; ohne Haken wird kein `select-group` erzeugt und
  jeder Benutzer bleibt automatisch seiner hinterlegten Gruppe zugeordnet.
  Bei aktivierter Auswahl trägt der PAM-Helfer den Benutzer zusätzlich als
  Mitglied in alle wählbaren `extrausers`-Gruppen ein, damit `getgrouplist()`
  die vom Client gewählte Gruppe akzeptiert; ohne Auswahl werden diese
  Zusatzmitgliedschaften entfernt. Solange irgendeine wählbare Gruppe TOTP
  verlangt, erzwingt der Helfer bei aktivierter Auswahl TOTP für alle Logins
  (verhindert die Umgehung der TOTP-Pflicht durch Gruppenwechsel). Status und
  Hinweis stehen im Tab **Server**.
- Änderungen an Einstellungen, Gruppen oder LDAP/AD werden sofort angewendet:
  Konfiguration wird mit `ocserv -t` geprüft, Dienst neu gestartet (aktive
  VPN-Sitzungen werden getrennt) und Firewall neu geladen. Bei einem Fehler
  wird der vorherige Stand wiederhergestellt.

### VPN-Gruppen

Im Tab **Gruppen**:

- Jede Gruppe hat einen **eigenen IPv4-Pool** (RFC1918, z. B. `10.30.10.0/28`).
  Neue Gruppen bekommen automatisch den nächsten freien `/28` aus dem globalen
  OpenConnect-Netz; ein eigener Pool kann manuell angegeben werden. Pools
  dürfen sich nicht mit LAN/DMZ/VLAN/VXLAN, WireGuard (`10.10.0.0/24`) oder
  anderen Gruppen überschneiden.
- Optional hat jede Gruppe einen **eigenen IPv6-Pool** (ULA `fc00::/7`, Präfix
  `/48`–`/112`, üblich `/64`). Ist in den globalen Einstellungen ein IPv6-Netz
  aktiv und das Gruppenfeld leer, wird automatisch das nächste freie `/64`
  daraus vergeben (deterministisch in Gruppenreihenfolge). Ein eigener Pool muss
  innerhalb des globalen IPv6-Netzes liegen; Überschneidungen mit anderen
  Gruppen oder internen IPv6-Netzen werden abgelehnt. Bei deaktiviertem globalen
  IPv6 bleibt ein gespeicherter Gruppenpool inaktiv.
- **`default`** ist die feste Standardgruppe (nicht löschbar); bestehende
  bestehende lokale Benutzer (z. B. aus älteren Installationen) werden bei der
  ersten Übernahme auf `vpn-default` migriert.
- **Full Tunnel**: `route = default` für die Gruppe (IPv4- und, sofern IPv6
  aktiv ist, IPv6-Standardroute); optional `no-route`-Ausnahmen (IPv4/IPv6).
- **Split Tunnel**: eigene Routen (IPv4 und/oder IPv6, kommagetrennt) oder leer
  = automatisch alle IPv4- und (bei aktivem IPv6-Pool) IPv6-Netze der
  Nicht-WAN-Interfaces (LAN, DMZ, VLANs, VXLAN; z. B. `192.168.56.0/24`,
  `192.168.88.0/24`, `fd00:88::/64`). Internet bleibt lokal. IPv6-Routen und
  -Ausnahmen werden von ocserv als `X-CSTP-Split-Include-IP6` bzw.
  `X-CSTP-Split-Exclude-IP6` an den Client übertragen.
- **Eigene DNS-Server** pro Gruppe (optional, IPv4 und/oder IPv6; leer = globale
  DNS-Server). IPv6-DNS wird als `X-CSTP-DNS-IP6`/`X-CSTP-DNS` ausgeliefert.
- **Filter** pro Gruppe (siehe unten), **LDAP-/AD-Gruppen** (ein Name oder DN
  pro Zeile), **RADIUS Filter-Id/Class-Werte** (eine Zeile pro Wert; Phase 5)
  und **TOTP erforderlich** (zweiter Faktor für alle Benutzer der Gruppe;
  Phase 5), die auf diese VPN-Gruppe abgebildet werden.
- Gruppenänderungen schreiben `/etc/ocserv/config-per-group/vpn-<id>` und
  aktualisieren `/etc/ocserv/auth.json` sowie NSS `extrausers`. Löschen ist nur
  ohne zugeordnete lokale Benutzer, explizite LDAP-Benutzer oder LDAP-Standardgruppe
  möglich; `default` bleibt immer erhalten.

### Gruppen-Filter (Cisco-ASA-ähnlich)

Jede Gruppe hat eine **Standardaktion** und eine geordnete Liste von Regeln:

- Regeln werden für Traffic ausgewertet, der von VPN-Clients dieser Gruppe
  ausgeht: `iifname "vpns*" ip saddr <IPv4-Pool>` und – bei IPv6-Pool –
  `ip6 saddr <IPv6-Pool>`. Sie stehen in der Forward-Chain **vor** den
  allgemeinen OpenConnect-Regeln (`vpns*` → WAN/LAN).
- Felder pro Regel: Aktion `accept`/`drop`/`reject`, Protokoll
  `any`/`tcp`/`udp`/`icmp`/`icmpv6`, Ziel (IPv4- oder IPv6-CIDR/IP, optional),
  Port/Range (nur TCP/UDP), Beschreibung, aktiv. Regeln ohne Ziel gelten für
  IPv4 und – sofern die Gruppe einen IPv6-Pool hat – auch für IPv6; `icmp` gilt
  nur für IPv4, `icmpv6` nur für IPv6 (`ip6 nexthdr ipv6-icmp`).
- `accept` erlaubt den Traffic sofort (auch Ziele außerhalb der allgemeinen
  VPN-Freigaben, z. B. gezielt DMZ/IoT); `drop`/`reject` verwirft ihn.
- Standardaktion **erlauben**: nicht passende Regeln fallen auf die
  allgemeinen VPN-Regeln zurück.
- Standardaktion **verweigern**: nur explizit per `accept` erlaubte Regeln sind
  erlaubt; der Rest beider Gruppen-Pools (IPv4 und IPv6) wird verworfen
  (implizites DROP je Adressfamilie).
- Die Regeln gelten für ausgehenden Transit-Verkehr der VPN-Clients (IPv4 und
  IPv6) **und** für Traffic an die Firewall selbst (Input-Chain, z. B. DNS
  UDP/TCP 53 auf eine Firewall-IP). Built-in SSH auf `vpns*` bleibt für alle
  Gruppen erlaubt; eingehende LAN→VPN-Verbindungen werden nicht gefiltert.
  Bei aktivem OpenConnect bindet dnsmasq zusätzlich an `interface=vpns*`.

Beispiel (Gruppe `admins`, Pool `10.30.10.0/28`, Standard `verweigern`):

| Aktion | Proto | Ziel | Port | Zweck |
|---|---|---|---|---|
| accept | tcp | `192.168.88.0/24` | `443` | DMZ-Webzugriff |
| accept | tcp | `192.168.56.0/24` | `22` | SSH ins LAN |
| drop | any | `192.168.20.0/24` | – | IoT blockieren |

### LDAP / Active Directory

`ocserv` 1.3.0 besitzt in diesem Build kein natives LDAP-Modul und erlaubt kein
Mischen von `plain` + `pam`. Daher läuft die gesamte Authentifizierung über den
PAM-Helfer `/usr/local/sbin/scutarius-vpn-auth` (`pam_exec` in `/etc/pam.d/ocserv`):

- **Lokale Benutzer** werden weiterhin gegen `/etc/ocserv/ocpasswd` geprüft
  (Hash via `libcrypt`), LDAP/AD-Benutzer per LDAP-Bind (`python3-ldap3`).
- **Gruppenbindung**: Der Helfer legt für jeden erfolgreichen Login einen
  NSS-`extrausers`-Eintrag (`/var/lib/extrausers/passwd`, primäre Gruppe
  `vpn-<gruppe>`) an; ocserv liest die Gruppe per `getpwnam()`/NSS und lädt
  `/etc/ocserv/config-per-group/vpn-<gruppe>`. Gruppen selbst stehen in
  `/var/lib/extrausers/group`; `/etc/passwd` und `/etc/group` bleiben unberührt.
  Ist die optionale Client-Gruppenauswahl aktiv, werden in
  `/var/lib/extrausers/group` zusätzlich alle wählbaren Gruppen als
  Zusatzmitgliedschaften für den Benutzer eingetragen (siehe oben). Bei
  deaktivierter Auswahl werden diese Einträge wieder entfernt.
  Systembenutzernamen (z. B. `root`, `fwadmin`) sind als VPN-Login gesperrt.
- **Einstellungen** (Tab **LDAP / AD**):
  - Server (Hostname/IP), Port (389/636), Verschlüsselung `starttls`, `ldaps`
    oder `none` (nur Labor), TLS-Prüfung, CA-Zertifikat-Pfad
    (z. B. `/etc/ssl/certs/ca-certificates.crt`; **nicht** `/tmp`, da der
    Root-Helfer in der scutarius-Unit mit `PrivateTmp` läuft)
  - Bind-DN/Passwort des Service-Kontos (leer = anonyme Suche), Basis-DN
  - Benutzerfilter mit `{username}` (Preset LDAP:
    `(&(objectClass=inetOrgPerson)(uid={username}))`, Preset AD:
    `(&(objectClass=user)(sAMAccountName={username}))`)
  - Gruppenfilter mit `{dn}` und/oder `{username}` (Default:
    `(|(member={dn})(uniqueMember={dn})(memberUid={username}))`), optionale
    Gruppen-Basis-DN
  - optionale Standardgruppe für LDAP/AD-Benutzer ohne Treffer (leer = Login
    ablehnen)
  - explizite **Benutzerzuordnungen** `LDAP-/AD-Loginname → VPN-Gruppe`
- **Gruppenauflösung** (Reihenfolge): explizite Benutzerzuordnung →
  LDAP-Gruppen-Mapping der VPN-Gruppen in der Reihenfolge der Gruppenliste
  (Vergleich mit `cn`, RDN und vollem DN, case-insensitiv) → Standardgruppe →
  Login abgelehnt. Lokale Benutzer werden nur lokal geprüft (kein Fallback auf
  LDAP bei falschem Passwort).
- **Zuordnungen bearbeiten**: Jede explizite LDAP-/AD-Benutzerzuordnung in der Tabelle hat **Bearbeiten** (`/openconnect/ldap/users/update`): Benutzername und VPN-Gruppe sind änderbar; Doppelungen werden case-insensitiv abgelehnt.
- **Test**: Button „Gespeicherte Verbindung testen“ (Service-Bind + Lesen der
  Basis-DN) bzw. `sudo /usr/local/sbin/scutarius-vpn-auth --test`.
- Passwörter werden nie geloggt; `bind_password` liegt in
  `/etc/scutarius/openconnect-ldap.json` (scutarius 0600) und `/etc/ocserv/auth.json`
  (root 0600). Benutzer können bei Bedarf als UPN `user@domain` angelegt werden,
  wenn der Benutzerfilter das passende Attribut abfragt; erlaubte Zeichen:
  Buchstaben, Ziffern, `. _ @ -` (max. 64).

### RADIUS (Phase 5)

Im Tab **RADIUS** der OpenConnect-Seite:

- **Einstellungen**: `RADIUS-Client aktiv`, Server (Hostname, IPv4 oder IPv6),
  Port (Default `1812`), Shared Secret (Passwortfeld; wird nie im HTML
  angezeigt, leeres Feld behält das gespeicherte Secret, `Secret löschen`
  entfernt es), Timeout pro Versuch (1–15 s), Versuche (1–5),
  NAS-Identifier (Default `fw01`), optionale Standardgruppe und explizite
  **RADIUS-Benutzerzuordnungen** `Loginname → VPN-Gruppe`.
- **Zuordnungen bearbeiten**: Jede explizite RADIUS-Benutzerzuordnung in der Tabelle hat **Bearbeiten** (`/openconnect/radius/users/update`): Benutzername und VPN-Gruppe sind änderbar; Doppelungen werden case-insensitiv abgelehnt.
- **Gruppenwerte**: Im Tab **Gruppen** pro VPN-Gruppe RADIUS-`Filter-Id`/
  `Class`-Werte hinterlegen (eine Zeile pro Wert, z. B. `vpn-admins`). Der
  RADIUS-Server liefert diese Attribute in `Access-Accept`; die erste Gruppe
  in der Gruppenreihenfolge mit passendem Wert gewinnt.
- **Authentifizierungsreihenfolge** im PAM-Helfer: lokale Benutzer aus
  `ocpasswd` (kein RADIUS-/LDAP-Fallback bei lokalem Benutzernamen) → RADIUS
  (wenn aktiv) → LDAP/AD-Fallback (wenn aktiv). Systembenutzernamen bleiben
  gesperrt.
- **Gruppenauflösung RADIUS**: explizite Zuordnung (`RADIUS-Benutzerzuordnungen`)
  → `Filter-Id`/`Class`-Mapping der Gruppen → Standardgruppe → sonst Login
  abgelehnt.
- **Protokoll**: RFC 2865 `Access-Request` mit `User-Name`, `User-Password`
  (RFC-2865-PAP-Verschlüsselung mit Shared Secret), `Service-Type=Login`,
  `NAS-Identifier`; Antwort `Access-Accept`/`Access-Reject` wird nur bei
  gültigem Response-Authenticator akzeptiert. `Access-Challenge`, Accounting,
  CoA und EAP werden nicht unterstützt. `Access-Reject` oder Timeout führen
  bei aktivem LDAP zum LDAP-Fallback.
- **Test**: Button **Gespeicherten RADIUS-Server testen** sendet einen
  `Access-Request` für `scutarius-radius-test`; eine Antwort (`Access-Accept`
  oder `Access-Reject`) mit gültigem Authenticator bestätigt Erreichbarkeit
  und Shared Secret. Alternativ:

```bash
sudo /usr/local/sbin/scutarius-vpn-auth --test-radius
sudo jq '{enabled:.radius.enabled,server:.radius.server,port:.radius.port,nas:.radius.nas_id,default_group:.radius.default_group,user_groups:.radius.user_groups}' /etc/ocserv/auth.json
sudo journalctl -t scutarius-vpn-auth -n 30 --no-pager
```

`Access-Accept`/`-Reject`-Fehler, Timeouts und fehlende Gruppenzuordnungen
werden im Syslog (`scutarius-vpn-auth`) ohne Passwörter/Secrets protokolliert.
Das Secret liegt in `/etc/scutarius/openconnect-radius.json` (scutarius 0600) und
`/etc/ocserv/auth.json` (root 0600).

### TOTP als zweiter Faktor (Phase 5)

- **Aktivierung pro Gruppe**: Im Tab **Gruppen** bei der VPN-Gruppe
  `TOTP als zweiter Faktor für diese Gruppe erzwingen` setzen. Die Gruppe
  zeigt danach in der Übersicht das Badge `TOTP`.
- **Secrets pro Benutzer**: Im Tab **TOTP** unter
  **TOTP für Benutzer anlegen** den Login-Namen (lokal, LDAP/AD oder RADIUS)
  und optional ein eigenes Base32-Secret eingeben; leer erzeugt ein
  kryptographisch zufälliges 160-Bit-Secret. In der Tabelle stehen Secret,
  `otpauth://`-URI und QR-Code (aufklappbar `QR / URI`) bereit; `Neu erzeugen`
  ersetzt das Secret (altes wird sofort ungültig), `Entfernen` löscht den
  Eintrag.
- **Bearbeiten**: Jeder TOTP-Eintrag in der Tabelle hat **Bearbeiten** (`/openconnect/totp/update`): Benutzername und Beschreibung sind änderbar; ein neues Base32-Secret kann optional eingegeben werden (leer = bisheriges Secret behalten).
- **Client-Anmeldung**: Ist die Gruppe TOTP-pflichtig, gibt der Benutzer als
  Passwort **`Passwort + 6-stelliger TOTP-Code`** ohne Leerzeichen ein
  (z. B. `MeinPasswort123456`). Der PAM-Helfer prüft die letzten 6 Ziffern
  gegen das hinterlegte Secret (RFC 6238, SHA1, 30 s, ±1 Schritt) und
  verwendet das Basis-Passwort für die lokale, LDAP- oder RADIUS-Prüfung.
  Bei RADIUS erhält der Server nur das Basis-Passwort.
- **Fehlerfälle**: TOTP-pflichtige Gruppe ohne Secret für den Benutzer,
  fehlender/falscher Code oder falsches Basis-Passwort → Login abgelehnt
  (Syslog `TOTP erforderlich` bzw. `Login fehlgeschlagen`). Nicht-TOTP-Gruppen
  ignorieren TOTP-Secrets; ein optional mitgesendeter gültiger Code wird dort
  toleriert.
- **Sicherheit/Grenzen**: Secrets liegen in `/etc/scutarius/openconnect-totp.json`
  (scutarius 0600) und `/etc/ocserv/auth.json` (root 0600); die GUI zeigt sie nur
  angemeldeten Admin-/Operator-Benutzern. Die Prüfung ist zustandslos
  (±1 Zeitfenster, kein Replay-Cache); TOTP ist SHA1/6 Ziffern/30 s ohne
  Backup-Codes. Für RADIUS-Benutzer mit TOTP-Pflicht muss das Secret vor dem
  ersten Login angelegt sein.

```bash
sudo jq '.entries | map({username, created_at, desc})' /etc/scutarius/openconnect-totp.json
sudo jq '.groups | to_entries | map(select(.value.totp_required == true) | .key)' /etc/ocserv/auth.json
```

### Firewall

Automatisch durch `rules.py` generiert, solange OpenConnect aktiviert ist:

- Input: `iifname "wan0" tcp/udp dport 443 accept` (TLS/DTLS, `inet fw`
  gilt für IPv4 und IPv6), `iifname "vpns*" tcp dport 22 accept` (SSH über VPN)
- Forward: Gruppen-Filterregeln (`vpns*` + IPv4-/IPv6-Gruppen-Pool) vor den
  allgemeinen Regeln; danach `vpns*` → `wan0`, `vpns*` → LAN-Interfaces,
  LAN-Interfaces → `vpns*` (jeweils IPv4 und IPv6)
- NAT (Zone-Modus): globale IPv4-Masquerade für Internet-Outbound; Legacy-Modus
  nimmt `10.30.0.0/24` in die saddr-Menge auf. Bei aktivem OpenConnect-IPv6 wird
  zusätzlich `table ip6 nat` mit `oifname <WAN> ip6 saddr <globales IPv6-Netz>
  masquerade` erzeugt (NAT66 nur für VPN-Clients ins WAN; LAN-IPv6 bleibt
  geroutet).
- ocserv erzeugt pro Client ein TUN-Gerät `vpns0`, `vpns1`, …; daher
  Wildcard `vpns*` (nicht `vpns`).

### Manuell / Diagnose

```bash
sudo systemctl status ocserv
sudo ocserv -t -c /etc/ocserv/ocserv.conf
sudo occtl -s /run/ocserv-occtl.socket show status
sudo occtl -s /run/ocserv-occtl.socket show users
sudo occtl -s /run/ocserv-occtl.socket --json show users
sudo journalctl -u ocserv -f
sudo journalctl -t scutarius-vpn-auth -f          # Login-/Gruppen-Log
sudo nft list ruleset | grep -E 'openconnect|vpn-group|vpns|443|ip6 saddr|table ip6 nat'
sudo grep -E 'ipv6-network|ipv6-subnet-prefix' /etc/ocserv/ocserv.conf /etc/ocserv/config-per-group/vpn-default
sudo scutarius-vpn-auth --test                    # LDAP/AD-Verbindungstest
sudo scutarius-vpn-auth --test-radius             # RADIUS-Verbindungstest
getent passwd <benutzer>; getent group vpn-default
sudo ls -l /etc/ocserv/config-per-group/
sudo cat /etc/ocserv/config-per-group/vpn-default
```

Konfiguration:

- `/etc/scutarius/openconnect.json` (globale Einstellungen inkl. optionalem `ipv6_network`, GUI-Zustand)
- `/etc/scutarius/openconnect-groups.json` (VPN-Gruppen mit IPv4-Pool, optionalem `ipv6_network`, Routen, Filter, LDAP-/RADIUS-Mapping, TOTP-Pflicht)
- `/etc/scutarius/openconnect-ldap.json` (LDAP/AD-Einstellungen + Benutzerzuordnungen)
- `/etc/scutarius/openconnect-radius.json` (RADIUS-Client: Server, Port, Secret, Timeout, Versuche, NAS-ID, Gruppen)
- `/etc/scutarius/openconnect-totp.json` (TOTP-Secrets pro Benutzer, scutarius 0600)
- `/etc/ocserv/ocserv.conf` (generiert, wird bei GUI-Änderung überschrieben)
- `/etc/ocserv/config-per-group/vpn-<id>` (generierte Gruppen-Konfiguration:
  IPv4-Pool/-Netmask, optional `ipv6-network` + `ipv6-subnet-prefix = 128`,
  Routen, no-route, DNS; `root:root` 0640)
- `/etc/ocserv/auth.json` (generierte Auth-/Gruppen-/LDAP-/RADIUS-/TOTP-Konfiguration
  für den PAM-Helfer, `root:root` 0600)
- `/etc/ocserv/ocpasswd` (lokale Benutzer `benutzer:vpn-<gruppe>:hash`,
  `root:ocserv` 0640)
- `/etc/pam.d/ocserv` (generierter PAM-Stack: `pam_exec` → `scutarius-vpn-auth`)
- `/usr/local/sbin/scutarius-vpn-auth` (PAM-Helfer, root, 0755; nutzt
  `/usr/bin/python3`, `python3-ldap3`, stdlib TOTP/RADIUS)
- `/etc/systemd/system/ocserv.service.d/10-scutarius-startlimit.conf`
  (`StartLimitIntervalSec=0` für schnelle GUI-Änderungen)
- `/var/lib/extrausers/passwd` und `.../group` (NSS-Gruppenbindung, root 0644)
- `/etc/ocserv/ssl/server.crt` / `server.key` (`root:ocserv` 0640, Verzeichnis 0750)
- `/usr/local/sbin/scutarius-root ocserv-apply` wendet den JSON-Zustand an
  (inkl. `ocserv -t`, PAM-/Extrausers-Dateien, Firewall) und rollt bei Fehlern
  alle geänderten Dateien und den Dienst zurück.

Zertifikat erneuern: Dateien unter `/etc/ocserv/ssl/` ersetzen (SANs für
WAN/DNS/IP setzen) und `sudo systemctl restart ocserv`. Die Firewall muss
nicht angepasst werden.

---

## Firewall (Filter / NAT / Adresslisten)

Die Seite hat drei Tabs: **Filter**, **NAT** und **Adresslisten**.

### Adresslisten

- Benannte Listen mit Familie **IPv4** oder **IPv6**, Einträgen (IP oder CIDR,
  Komma/Zeilen, max. 256) und Beschreibung; Name `[a-z][a-z0-9_]{0,31}`.
- Einträge werden beim Speichern zusammengefasst (überlappende/benachbarte
  Netze via `ipaddress.collapse_addresses`), z. B.
  `192.168.56.0/25, 192.168.56.128/25` → `192.168.56.0/24`.
- Der Root-Helfer rendert daraus nft-Sets `al_<name>` mit `flags interval` in
  `table inet fw` (IPv4+IPv6) und für IPv4 zusätzlich in `table ip nat`.
- Anlegen, Bearbeiten, Löschen; Löschen wird abgelehnt, solange eine Filter-
  oder NAT-Regel die Liste verwendet.
- Speicher: `/etc/scutarius/address-lists.json` (`{"lists": [...]}`).

### Filter

- Basis-Chains:
  - `input` – Policy DROP; hier landen SSH/GUI, DHCP, VPN und die
    Benutzerregeln. Benutzerregeln laufen **vor** den eingebauten Diensten.
  - `forward` – Policy DROP; Benutzerregeln laufen nach dem Forward-invalid-Drop
    der Quell-Zone WAN und **vor** dem Established/Accept der Quell-Zone WAN
    sowie vor den Zonen-/OpenConnect-/VPN-Standardregeln (Admin kann diese damit
    übersteuern).
  - `output` – Policy ACCEPT; Benutzerregeln können hier filtern.
- **Regeln**: Tabelle + „+ Filterregel hinzufügen“ sowie **Bearbeiten**.
  Felder: Chain (`input`/`forward`/`output`/Custom), Aktion (`accept`, `drop`,
  `reject`, `jump`), Ziel-Chain (bei jump), Protokoll (`any`, `tcp`, `udp`,
  `icmp`, `icmpv6`), Quelle/Ziel als CIDR **oder** Adressliste (nicht beides),
  Port/Range (nur TCP/UDP), Ein-/Ausgangsinterface, Connection-State
  (`new`, `established`, `related`, `invalid`, `untracked`; Mehrfachauswahl),
  Logging (`log prefix "scutarius: <Beschreibung> "`), Beschreibung, aktiv.
- **Reihenfolge**: Zeilen am Griff `⋮⋮` per Drag-and-Drop ziehen oder
  ▲/▼-Buttons verwenden. Die Reihenfolge wird in `filter-rules.json`
  gespeichert und sofort per `firewall-apply` angewendet; sie bestimmt die
  Reihenfolge innerhalb der jeweiligen Chain (erste passende Regel gewinnt).
  Bei ungültiger/veralteter Liste antwortet der Endpoint mit Fehler und die
  Seite lädt den aktuellen Stand neu.
- **Eigene Chains**:
  - „+ Eigene Chain anlegen“ (Name `[a-z][a-z0-9_-]{1,15}`).
  - Regeln können direkt in der Custom-Chain liegen.
  - Eine Custom-Chain wird nur ausgeführt, wenn eine `jump`-Regel aus
    `input`/`forward`/`output` (oder einer anderen Custom-Chain) dorthin zeigt.
  - Jump-Zyklen werden abgelehnt; Löschen ist nur ohne referenzierende Regeln
    möglich.
- **Standardregeln**: Die eingebauten Default-Regeln nutzen für **Forward
  invalid**, **established** und **Block WAN traffic** die Quell-Zone `wan`
  (ein IPv4-/IPv6-WAN-Drop-Paar für alle WAN-Interfaces); eine HIP-Standardregel
  gibt es nicht mehr. Filter- und NAT-Tabellen nutzen `.ds-table-wrap--grow`
  und wachsen mit dem Inhalt ohne eigenen vertikalen Scrollbereich.
- Filterregeln gelten für IPv4 **und** IPv6; die Adressfamilie ergibt sich aus
  Quelle/Ziel bzw. der Adressliste, ICMP/ICMPv6 sind getrennt. Quelle/Ziel-
  Familien müssen zusammenpassen.

Beispiele (GUI):

| Chain | Aktion | Proto | Quelle | Ziel | Port | Match | Zweck |
|---|---|---|---|---|---|---|---|
| forward | accept | tcp | Liste `admin_net` | `10.0.0.0/8` | `8443` | in `lan0`, out `wan0`, ct `new` | Admin-Zugriff erlauben |
| input | accept | tcp | Liste `v6_net` | – | `22` | – | IPv6-SSH |
| input | drop | any | `fd00:bad::/32` | – | – | log | IPv6-Quelle blocken |
| input | jump | – | – | – | – | – | Sprung in `meine_chain` |
| meine_chain | drop | tcp | – | – | `23` | – | Telnet blocken |

### NAT

- **srcnat** (Postrouting, IPv4): System-Masquerade ist schreibgeschützt und
  greift für Outbound-Verkehr. Eigene Regeln davor (anlegen, bearbeiten,
  löschen, per Griff/Pfeile sortieren):
  - `masquerade` oder `snat to <IPv4>`
  - optional Quelle/Ziel als CIDR **oder** IPv4-Adressliste, Ausgangsinterface.
- **dstnat** (Prerouting, IPv4): Portfreigaben (anlegen, bearbeiten, löschen,
  per Griff/Pfeile sortieren) mit Protokoll (TCP/UDP), Eingangsinterface
  (Default WAN), optional Quell-CIDR/IPv4-Adressliste, WAN-Port, interne
  IP/Port, Beschreibung. Pro Regel wird automatisch eine Forward-Accept-Regel
  erzeugt; bei Quellfilter enthält auch diese den Quellfilter. Die
  Reihenfolge bestimmt Prerouting-DNAT und die erzeugten Forward-Accept-Regeln.
- **NAT ist IPv4-only** (kein NAT66). IPv6 wird geroutet, nicht genattet;
  IPv6-Adresslisten werden in NAT-Regeln abgelehnt.

### Regeln ansehen / Prüfung

```bash
sudo nft list ruleset
sudo nft -c -f /etc/nftables.conf     # Syntaxpruefung
sudo /usr/local/sbin/scutarius-root firewall-apply | jq .
```

Das Ruleset wird von der GUI generiert (`webgui/app/rules.py`). Jede
Änderung an Adresslisten/Filter-/NAT-Regeln validiert und wendet der
Root-Helfer sofort an (`nft -c` + `nft -f`); bei Fehler wird die vorherige
State-Datei wiederhergestellt. Manuelle Änderungen an `/etc/nftables.conf`
werden bei der nächsten GUI-Änderung überschrieben.

---

## Routing (FRR) und QoS (tc)

### Routing – GUI

Die Seite **Routing** hat vier Tabs: **BGP**, **OSPF / OSPFv3**, **Statische
Routen**, **Listen & Route-Maps**; unten zeigt sie den FRR-Status
(`show ip bgp summary`, IPv6-Summary, OSPF-/OSPFv3-Neighbors, Kernel-Routen).

- **Statische Routen**: Prefix (IPv4/IPv6 CIDR), Next-Hop (gleiche Familie),
  Distanz 1–255, Beschreibung, aktiv. Werden als `ip route`/`ipv6 route` in
  FRR/staticd gerendert und im Kernel installiert.
- **Prefix-Listen**: Name, Familie `ipv4`/`ipv6`, Einträge zeilenweise
  `seq action prefix [ge N] [le N]` (z. B. `10 permit 10.0.0.0/8 le 24`).
  Angewendet werden Prefix-Listen an drei Stellen: direkt pro BGP-Neighbor
  (`prefix_list_in`/`prefix_list_out`), in Route-Maps (`match_prefix_list`,
  optional mit Set-Attributen) sowie in OSPF-/OSPFv3-Area-Filtern (`in`/`out`).
- **Community-Listen**: `standard` (z. B. `65001:100`, `no-export`) oder
  `expanded` (Regex, z. B. `^65002:.*$`).
- **Route-Maps**: leer anlegen, dann Sequenzen hinzufügen/bearbeiten (permit/deny,
  optional Prefix-Liste, Inline-Prefix mit optional `ge`/`le`, Community-Liste,
  local-preference, Metric/MED, Community-Liste mit optional `additive`, Next-Hop).
  Sequenzen wirken als geordnete Filterkette (AND je Sequenz, OR ueber mehrere
  Permit-Sequenzen, implizites Deny am Ende) und lassen sich per Hoch/Runter
  verschieben; die Familie wird aus Prefix-Matches abgeleitet und geprueft. Eine leere Route-Map
  wird nicht gerendert und kann nicht referenziert werden; verwendete
  Prefix-/Community-Listen und Route-Maps lassen sich nicht löschen.
- **BGP**: Einstellungen (ASN, Router-ID, aktiv), Neighbors (Adresse, Remote-AS,
  Update-Source, optionales Passwort, eBGP-Multihop, **next-hop-self**,
  **Prefix-Liste in/out**, **BGP-Filter (Route-Map) in/out**, aktiv), Networks und Redistribution je Adressfamilie
  (`connected`, `static`, `ospf`/`ospf6`). Die Prefix-Listen werden in der
  jeweiligen Adressfamilie als `neighbor <peer> prefix-list <name> in|out`
  gerendert; die Familie der Prefix-Liste muss zur Neighbor-Adresse passen
  (IPv4/IPv6). Eingehend filtert empfangene Routen, ausgehend filtert die an
  den Peer annoncierten Routen. Route-Maps können zusätzlich oder alternativ
  Attribute setzen. Beim Bearbeiten bleibt ein leeres Passwortfeld unverändert;
  `Passwort entfernen` löscht es. Das Passwort wird nie im Formular angezeigt.
- **OSPFv2/OSPFv3**: Router-ID, Networks/Area + Passive-Interfaces +
  Redistribution + **Area-Filter (Prefix-Liste)** je Area und Richtung; OSPFv3
  zusätzlich pro Interface Area/Cost/passiv. Area-Filter werden als
  `area <area> filter-list prefix <name> in|out` gerendert (OSPFv2 nur
  IPv4-Prefix-Listen, OSPFv3 nur IPv6-Prefix-Listen); pro Area und Richtung ist
  genau ein Filter erlaubt.

#### Prefix-Listen anwenden (BGP und OSPF)

**BGP (eingehend/ausgehend):**

1. Prefix-Liste unter **Routing → Listen & Route-Maps** anlegen, z. B.
   `pl_bgp_out_v4` (Familie `ipv4`):
   ```text
   10 permit 212.82.32.0/21 le 21
   20 deny 0.0.0.0/0 le 32
   ```
   (oder `permit`-Zeilen für erlaubte Netze und am Ende `deny 0.0.0.0/0 le 32`;
   nicht passende Prefixe werden verworfen).
2. **Routing → BGP → BGP-Neighbors → Bearbeiten** (oder `+ Hinzufügen`):
   **Prefix-Liste ausgehend** = `pl_bgp_out_v4` setzen. Damit werden nur die
   erlaubten Netze an diesen Peer annonciert. **Prefix-Liste eingehend** filtert
   entsprechend die vom Peer empfangenen Routen (z. B. private Netze ablehnen).
3. Optional zusätzlich eine **Route-Map** mit Match auf eine Prefix-Liste
   wählen, wenn Attribute (local-preference, MED/Metric, Community, Next-Hop)
   gesetzt oder Redistributionen gefiltert werden sollen.

**OSPFv2/OSPFv3 (Area-Filter):**

Area-Filter wirken auf einem **ABR** (Router mit mehreren OSPF-Areas) auf die
Type-3-Summary-LSAs. Um z. B. private IPv4-Netze aus Area 0 nicht in andere
Areas weiterzugeben:

1. IPv4-Prefix-Liste `pl_area0_out` anlegen:
   ```text
   10 deny 10.0.0.0/8 le 32
   20 deny 172.16.0.0/12 le 32
   30 deny 192.168.0.0/16 le 32
   40 permit 0.0.0.0/0 le 32
   ```
2. **Routing → OSPF/OSPFv3 → OSPFv2 Area-Filter → + Hinzufügen**: Area
   `0.0.0.0`, Richtung `out – aus dieser Area in andere Areas`, Prefix-Liste
   `pl_area0_out`, aktiv. FRR rendert
   `area 0.0.0.0 filter-list prefix pl_area0_out out`.
   - `out` filtert Netze, die **aus dieser Area** in andere Areas annonciert
     werden (Beispiel oben).
   - `in` filtert Netze, die **von anderen Areas in diese Area** annonciert
     werden.
3. OSPFv3 verwendet dieselbe Logik mit einer **IPv6**-Prefix-Liste (z. B.
   `fc00::/7 le 128` ablehnen, `2000::/3 le 128` erlauben) im Bereich
   **OSPFv3 Area-Filter**.
4. Für extern in OSPF redistribuierte Routen (`connected`/`static`/`bgp`) gilt
   der Area-Filter nicht: dort eine Route-Map mit Match-Prefix-Liste anlegen
   und bei **OSPFv2-/OSPFv3-Redistribution** auswählen; die Route-Map bestimmt,
   welche externen Routen überhaupt in OSPF aufgenommen werden.

Hinweis: Area-Filter ersetzen keine Firewall-Regeln und filtern keine LSAs
innerhalb derselben Area; sie steuern die Announcement zwischen Areas auf dem
ABR. Nicht passende Prefixe werden verworfen.

Jede Änderung wird validiert, in `/etc/scutarius/routing.json` gespeichert und
sofort über `scutarius-root routing-apply` angewendet. Der Ablauf:

1. `routing.py` rendert `/etc/frr/scutarius-candidate.conf`.
2. `vtysh -C -f <Kandidat>` prüft die Syntax (ohne die laufende Konfiguration
   zu ändern).
3. `/etc/frr/frr.conf` und `/etc/frr/daemons` werden geschrieben. FRR wird
   nur bei Bedarf gestartet (`frr_needed`: mindestens eine aktivierte statische
   Route oder aktiviertes BGP/OSPF/OSPFv3); die schaltbaren Daemons werden
   passend gesetzt (`bgpd` nur bei BGP, `ospfd` nur bei OSPFv2, `ospf6d` nur
   bei OSPFv3). `zebra`, `mgmtd` und `staticd` startet FRRs Init-Skript immer
   mit, sobald `frr.service` laeuft. Ist nichts davon aktiv, werden die
   verwalteten Schalter auf `no` gesetzt, stale `staticd=`-Zeilen entfernt und
   `frr.service` gestoppt und deaktiviert. Bei Bedarf wird `frr` aktiviert,
   neu gestartet und auf `active` gewartet; anschliessend wird geprueft, dass
   die benoetigten Daemons (inkl. `staticd`) laufen.
4. Bei Fehler werden Konfiguration/Daemons aus
   `/etc/scutarius/backups/routing-*` sowie der vorherige Dienstzustand
   wiederhergestellt und der GUI-State zurueckgerollt (Fehlermeldung im roten
   Flash).

```bash
sudo systemctl status frr
sudo vtysh -c 'show running-config'
sudo vtysh -c 'show running-config' | grep -E 'prefix-list|filter-list'
sudo vtysh -c 'show ip bgp summary'
sudo vtysh -c 'show ipv6 route'
sudo vtysh -C -f /etc/frr/frr.conf      # Syntaxprüfung
sudo jq . /etc/scutarius/routing.json
sudo /usr/local/sbin/scutarius-root routing-apply | jq .
sudo /usr/local/sbin/scutarius-root routing-status | jq .
```

Hinweise: `/etc/frr/frr.conf` und `/etc/frr/daemons` werden vollständig aus
dem GUI-State erzeugt – manuelle Änderungen werden beim nächsten Apply
überschrieben. FRR läuft nur bei Bedarf: Reine Prefix-/Community-Listen oder
Route-Maps starten den Dienst nicht; sobald eine statische Route oder
BGP/OSPF/OSPFv3 aktiviert wird, startet `frr.service` automatisch mit den
benötigten Daemons und wird beim Deaktivieren der letzten Konfiguration wieder
gestoppt/deaktiviert. Die Statuskarte zeigt im Leerlauf bewusst
**inaktiv (keine Routing-Konfiguration)** statt eines Fehlers. Das Start-Limit
von `frr.service` ist über ein Drop-in deaktiviert. BGP-Passwörter stehen im
Klartext in `/etc/frr/frr.conf` (`frr:frr` 0640) und
`/etc/scutarius/routing.json` (0600). Vor größeren Routing-Änderungen
(z. B. Default-Route/Management-Pfad) eine zweite SSH-Sitzung und einen
VM-Snapshot bereithalten.

**Firewall-Freigaben für Routing-Protokolle:** Die INPUT-Chain hat Policy
DROP. Ausgehende BGP-Verbindungen werden über OUTPUT/Conntrack erlaubt,
eingehende BGP-Verbindungen und OSPF-Hellos müssen explizit freigegeben
werden:

- **BGP**: Filterregel (Chain `input`, Aktion `accept`, Protokoll `tcp`,
  Port `179`, Quelle = Peer-Netz/Adressliste, ggf. Eingangsinterface) anlegen.
- **OSPF/OSPFv3**: Filterregel (Chain `input`, Aktion `accept`, Protokoll
  **OSPF/OSPFv3 (IP-Protokoll 89)**, Quelle = LAN-/Peer-Netz bzw. IPv6-Link-
  Local-Netz, ggf. Eingangsinterface) anlegen. Das Rendering nutzt
  `meta l4proto 89` und funktioniert für IPv4 und IPv6; Ports sind bei diesem
  Protokoll nicht erlaubt. Mehrere Regeln pro Interface/Adressliste sind
  möglich; die Reihenfolge lässt sich wie bei allen Filterregeln sortieren.

### Kernel-Routen (main-Tabelle, inkl. Default)

GUI → **Routing → Kernel-Routen** (`/routing?tab=kernel`):

- **Statische Routen (FRR)** (Tab daneben) werden in `/etc/frr/frr.conf`
  gerendert und von FRR `staticd`/`zebra` systemweit in den Kernel installiert –
  solange FRR läuft.
- **Kernel-Routen** werden unabhängig von FRR direkt per
  `ip route replace <Ziel> [via <Gateway>] [dev <Interface>] [onlink] metric <Metrik>`
  in der `main`-Tabelle gesetzt und beim Boot durch
  `scutarius-kernel-routes.service` wiederhergestellt.
- Felder: Ziel (CIDR oder `default` → `0.0.0.0/0`/`::/0`), Familie, Gateway,
  Interface, Metrik 1–65535, ONLINK (Gateway außerhalb des Interface-Netzes),
  Beschreibung, aktiv. **Default-Routen** mit derselben Metrik ersetzen die
  bestehende Standardroute; mit höherer Metrik bleiben sie Fallback.
- „Jetzt anwenden“ setzt alle aktivierten Routen erneut; Toggle/Entfernen
  entfernt die Route aus dem Kernel. State `/etc/scutarius/kernel-routes.json`,
  Runtime `/run/scutarius-kernel-routes-state.json`.

```bash
sudo jq . /etc/scutarius/kernel-routes.json
ip -4 route show table main
ip -6 route show table main
sudo /usr/local/sbin/scutarius-root kernel-routes-status | jq .
sudo systemctl status scutarius-kernel-routes.service
```

### QoS - GUI

Die Seite **QoS** konfiguriert pro Interface:

- **Egress-Rate** (kbit/s): HTB-Shaping. Ohne Klassen wird eine
  Standardklasse mit der Egress-Rate erzeugt.
- **Ingress-Limit** (kbit/s): Ingress-Qdisc mit `u32`/`police ... drop`;
  Übermaß wird verworfen.
- **Klassen** (nur bei Egress > 0): Name, Priorität 0–7, garantierte Rate,
  Ceil (leer = Rate), optional Quellnetz und/oder Zielnetz (CIDR, gleiche
  IP-Familie). Es muss genau eine Klasse ohne Quell-/Zielnetz als
  Standardklasse geben; Summe der Raten ≤ Egress, Ceil zwischen Rate und
  Egress. Klassen mit Match erzeugen Flower-Filter (`src_ip`/`dst_ip`),
  jede Klasse erhält ein `fq_codel`-Leaf.

Der Root-Helfer schreibt `/usr/local/sbin/scutarius-qos-apply`, prüft es mit
`bash -n` und wendet es über `scutarius-qos.service` an. Das Skript setzt zuerst
alle Qdiscs (`root` und `ingress`) auf allen konfigurierten/verwalteten
Interfaces inkl. `wg0` zurück und baut Shaping/Police neu auf; dadurch werden
auch entfernte Klassen/Interfaces sauber zurückgesetzt. Der Dienst ist
enabled und läuft beim Boot (`network-online.target`).

```bash
sudo systemctl status scutarius-qos
sudo /usr/local/sbin/scutarius-root qos-runtime | jq .
tc qdisc show
tc class show dev vxlan100
tc filter show dev vxlan100
sudo jq . /etc/scutarius/qos.json
sudo /usr/local/sbin/scutarius-root qos-apply | jq .
```

Beispiel: Egress 10.000 kbit/s, Klassen `default` (6.000/10.000, Prio 0) und
`lan` (2.000/8.000, Prio 1, Quellnetz `192.168.56.0/24`), Ingress 2.000 kbit/s
→ `tc qdisc show dev vxlan100` zeigt `htb 1:` plus `fq_codel`-Leaves 10:/20:
und `ingress ffff:`; `tc filter show` zeigt den Flower-Filter mit
`classid 1:20` und die Police-Rate `2Mbit ... action drop`.

---

## Suricata IDS/IPS und Regelverwaltung (Phase 6)

Die Seite **IDS / IPS** verwaltet Betriebsmodus, Custom-Regeln und Alerts.

### Betriebsmodi

- **IPS — Inline (NFQUEUE 0)**:
  - Suricata läuft mit `-q 0`; nftables enthält die Chains `ips` (Hook
    `forward`), `ips_input` (Hook `input`) und `ips_output` (Hook `output`),
    jeweils Priorität -10 mit `queue flags bypass to 0`. `ips_input` und
    `ips_output` nehmen Loopback (`lo`) aus.
  - Der gesamte weitergeleitete Traffic sowie lokaler Input-/Output-Traffic
    zur und von der Firewall (z. B. GUI, SSH, DNS, VPN-Endpunkte; außer
    Loopback) wird inline geprüft; Regeln mit `drop`/`reject` blockieren Pakete
    (Alerts mit `action=blocked`); die Firewall-Policy bleibt zusätzlich aktiv.
    Fällt Suricata aus, greift der nftables-Bypass (`flags bypass`). Durch die
    Einbindung des lokalen Traffics kann eine fehlerhafte Drop-Regel auch
    Management-Zugriffe blockieren; bei Änderungen zweite SSH-Sitzung/Konsole
    bereithalten.
- **IDS — AF_PACKET (alert-only)**:
  - Suricata läuft mit `--af-packet=<interface>` (Auswahl im Formular, z. B.
    `wan0`) oder mit `--af-packet` ohne Device für die Auswahl **Alle
    Interfaces (ausser Loopback)** (`ids_interface="all"`); die
    nftables-Chains `ips`/`ips_input`/`ips_output` samt NFQUEUE-Regeln werden
    entfernt.
  - Bei `all` nutzt Suricata die `af-packet`-Liste in `suricata.yaml`, die
    automatisch aus den aktuellen System-Interfaces ohne `lo`,
    Bridge-Ports/Bond-Slaves erzeugt wird (eigene `cluster-id` je Interface).
    Interface-/VPN-Änderungen aktualisieren die Liste und starten Suricata neu.
  - Suricata sniffed das gewählte Interface bzw. alle gelisteten Interfaces
    und erzeugt nur Alerts (`action=allowed`); `drop`/`reject`-Regeln
    blockieren nicht.
- **Umschalten**: Modus + IDS-Interface werden gespeichert, validiert
  (Interface muss existieren), dann startet der Root-Helfer `suricata-apply`:
  Kandidatenprüfung, Backup unter `/etc/scutarius/backups/suricata-*`,
  Custom-Datei/YAML/Override schreiben, `systemctl daemon-reload`, Neustart
  und Warten auf `Engine started.` (ca. 10–15 s Regel-Ladezeit; das Formular
  bestätigt vorab). Reihenfolge: IPS → Listener starten, dann Queue-Chain
  anwenden; IDS → Queue-Chain entfernen, dann AF_PACKET-Restart. Bei Fehler
  vollständiger Rollback (Dateien, Override, Firewall, Dienst).
- **Status**: Dienst, Modus, IDS-Interface, Basisregelanzahl, Custom-Regeln
  (aktiv/gesamt), Regelstand, Version; Alerts mit Aktion (`allowed`/`blocked`),
  Quelle/Ziel, Proto und Interface.

### Dynamisches HOME_NET

`HOME_NET` in `/etc/suricata/suricata.yaml` wird automatisch aus dem
aktuellen Zustand gepflegt und bei jedem Interface-Apply sowie an den
VPN-Apply-Pfaden aktualisiert:

- **Quellen**: alle L3-Interfaces ausserhalb der Zone `wan` (IPv4 + IPv6,
  Bridge-Ports und Bond-Slaves ausgenommen), aktivierte WireGuard-Interfaces,
  aktivierte OpenConnect-Pools inkl. Gruppen-Netzen, aktivierte OpenVPN-
  User-VPN-/S2S-Pools und lokale S2S-Netze, `local_ts` aktivierter
  IPsec-Verbindungen.
- **Nicht enthalten**: WAN-Adressen, Remote-Partner-Netze (`remote_ts`,
  OpenVPN-Remote-Netze), Wildcards (`0.0.0.0/0`, `::/0`) sowie Loopback-,
  Link-Local- und Multicast-Bereiche. Doppelte/enthaltene Netze werden
  zusammengefasst, die Ausgabe ist deterministisch sortiert.
- **Ablauf**: Nach dem Schreiben des neuen Interface-/VPN-Zustands prueft der
  Root-Helfer die Kandidaten-YAML mit `suricata -T`, schreibt
  `/etc/suricata/suricata.yaml` nur bei Aenderung und startet Suricata neu
  (Warten auf `Engine started.`). Schlaegt die Pruefung oder der Neustart
  fehl, bleibt die alte YAML erhalten; der ausloesende Apply wird
  zurueckgerollt (inkl. `HOME_NET`). Ein Netzwerk-Rollback (auch der
  automatische Timer) stellt das alte `HOME_NET` wieder her.
- **Installation/Update**: `provision/install.sh` setzt keinen statischen Wert
  mehr, sondern leitet `HOME_NET` aus `interfaces.json` und den VPN-States ab.
  Manuelle Aenderungen an `HOME_NET` werden bei Apply/Update ueberschrieben.
- **Pruefung**: `provision/verify.sh` vergleicht `HOME_NET` mit der erwarteten
  Liste aus `interfaces.json`, `config.json` und den VPN-States; die
  Erwartung kann auf der Konsole mit
  `sudo /usr/local/sbin/scutarius-root suricata-apply` bzw.
  Python `suricata.collect_home_networks(...)` nachvollzogen werden.

### Custom-Regeln

Im Abschnitt **Custom-Regeln** der Seite:

- **Anlegen/Bearbeiten**: Aktion (`alert`, `drop`, `reject`, `pass`),
  Protokoll (u. a. `ip`, `tcp`, `udp`, `http`, `dns`, `tls`), Quelle/Ziel
  (`any`, IPv4/IPv6-CIDR, `$HOME_NET`, `$EXTERNAL_NET`), Quell-/Zielport
  (`any`, Port oder `a-b`), Richtung (`->`/`<>`), Meldung (`msg`, max. 160;
  keine `"`, `\`, `;`), Signatur-Optionen (z. B. `content:"TEST"; nocase;`,
  ohne eigenes `msg`/`sid`/`rev`), SID im lokalen Bereich
  `1000000–1999999`, Revision `1–65535`, aktiv. Die Vorschau zeigt die
  gerenderte Regel:
  `alert ip any any -> any any (msg:"TEST"; content:"FOO"; sid:1000001; rev:1;)`.
- **Aktivieren/Deaktivieren**: Button in der Tabelle; deaktivierte Regeln
  bleiben im State, werden aber nicht in die Custom-Datei gerendert.
- **Prüfung/Apply**: Normalisierung im GUI-Prozess; Root-Helfer prüft
  SID-Kollisionen mit `/var/lib/suricata/rules/suricata.rules` und validiert
  die Kandidaten-YAML inklusive Kandidatendatei mit `suricata -T -c
  <Kandidaten-YAML> -S /etc/suricata/rules/scutarius-candidate.rules`.
  Dabei werden auch die aktualisierten `HOME_NET`-Werte geprueft. Danach wird
  `/etc/suricata/rules/scutarius-custom.rules` geschrieben (Header + aktive
  Regeln), der Eintrag `- /etc/suricata/rules/scutarius-custom.rules` unter
  `rule-files` in `/etc/suricata/suricata.yaml` sichergestellt, der Dienst neu
  gestartet und auf `Engine started.` gewartet. Bei Fehler werden State,
  Dateien und Dienst zurückgerollt (rote Flash-Meldung).
- **Maximal 500 Regeln**, IDs und SIDs eindeutig; ein `sid`/`rev`/`msg` in den
  freien Optionen wird abgelehnt.
- **Basisregeln aktualisieren**: Button **Regeln aktualisieren** führt
  `suricata-update` aus und lädt die Regeln neu (`suricatasc -c reload-rules`,
  Fallback `systemctl reload suricata`). Die Custom-Datei bleibt dabei
  erhalten; `/etc/suricata/disable.conf` wird von `suricata-update`
  automatisch berücksichtigt (deaktivierte SIDs bleiben deaktiviert).
- **Wichtig**: `drop`/`reject`-Regeln können legitimem Traffic schaden – erst
  mit `alert` testen, `eve.json` beobachten, dann auf `drop` stellen. Im
  IDS-Modus blockieren `drop`/`reject` grundsätzlich nicht.
- **Regelkategorien / Drop-Overrides**: Tab **Regelkategorien** auf `/ids`
  listet alle aktiven Basis-Kategorien (aus dem `msg`-Präfix, z. B.
  `ET MALWARE`, `ET CNC`, `ET EXPLOIT`, `ET POLICY`, `SURICATA STREAM`) mit
  Regelanzahl und Empfehlungshinweis. Ausgewählte Kategorien werden in
  `/etc/suricata/drop.conf` als `re:msg:"<Kategorie>(?:\s|")` gerendert und
  an `suricata-update --drop-conf` übergeben; dadurch werden passende
  `alert`-Regeln des Basissatzes zu `drop` (nur IPS-Modus wirksam). Die
  Änderung erzeugt den Basissatz offline neu (~3–4 s) und startet Suricata
  neu (~15–20 s). Regeln mit `noalert` werden nicht umgestellt. Vorsicht bei
  `ET POLICY`/`ET INFO`/`ET SCAN`/`ET HUNTING`/`ET ADWARE_PUP` und
  `SURICATA`-/`GPL`-Kategorien (viele Fehlalarme möglich).

### SID-Deaktivierung (Basissatz)

Im Abschnitt **SID-Deaktivierung (Basissatz)** der Seite **IDS / IPS** lassen
sich einzelne Regeln des ET-Open-Basissatzes gezielt abschalten:

- **Tabelle deaktivierter SIDs**: SID, Regel (Aktion + Meldung aus dem
  Basissatz), Notiz, Angelegt, Status und Button **Aktivieren**.
- **SID deaktivieren**: SID (Basissatz) + optionale Notiz (max. 160 Zeichen).
  Die SID muss im Basissatz existieren und darf keine Custom-Regel-SID sein
  (Custom-Regeln werden über deren Aktiv-Schalter gesteuert). Doppelte oder
  unbekannte SIDs werden mit Fehlermeldung abgelehnt.
- **Basissatz durchsuchen**: Suche nach SID (exakt/Prefix) oder Text in
  Meldung/Regel (max. 50 Treffer); Treffer zeigen Aktion, Status
  (`aktiv` / `deaktiviert (scutarius)` / `aus (Quelle)`) und Meldung mit
  **Deaktivieren** bzw. **Aktivieren**. Die Suche läuft über den Root-Helfer
  (`suricata-base-search`), da `/var/lib/suricata/rules/suricata.rules` nur
  für root lesbar ist.
- **Anwenden**: Der State (`suricata.json`, `disabled_sids`) wird nach
  `/etc/suricata/disable.conf` gerendert (`suricata-update`-Format, eine SID
  pro Zeile mit Notiz-Kommentar). Bei geänderter Disable-Menge erzeugt der
  Root-Helfer den Basissatz **offline aus dem `suricata-update`-Cache** neu:
  `suricata-update --offline --disable-conf <Kandidat> --no-test --no-reload
  -o <tmp>` (ca. 3–4 s), prüft, dass keine deaktivierte SID mehr aktiv ist,
  ersetzt `/var/lib/suricata/rules/suricata.rules` atomar (mit Rollback-Kopie)
  und startet Suricata neu (Warten auf `Engine started.`, ~12 s). Insgesamt
  ~15–20 s pro Änderung. Deaktivierte Regeln stehen auskommentiert (`# alert
  …`) in `suricata.rules`.
- **Voraussetzung Cache**: Provisioning und der Update-Button legen den
  ET-Open-Cache unter `/var/lib/suricata/update/cache/` an. Fehlt er, schlägt
  das Offline-Anwenden mit klarer Meldung fehl; dann zuerst **Regeln
  aktualisieren** (Online) ausführen. Der Update-Button erhält die
  deaktivierten SIDs automatisch.
- **Rollback**: Bei Fehlern werden `disable.conf`, Custom-/YAML-/Override-
  Dateien und ggf. der vorherige Basissatz wiederhergestellt, Firewall/Modus
  alt angewendet und Suricata im alten Zustand neu gestartet.

```bash
sudo jq '{mode, ids_interface, rules:(.rules|length), disabled_sids}' /etc/scutarius/suricata.json
sudo cat /etc/suricata/disable.conf
sudo grep -cE '^(alert|drop|reject|pass) ' /var/lib/suricata/rules/suricata.rules   # aktive Basisregeln
sudo grep -F 'sid:2260000;' /var/lib/suricata/rules/suricata.rules | cut -c1-120   # deaktiviert: beginnt mit '# '
```

```bash
sudo systemctl status suricata
sudo systemctl cat suricata            # generierter Override (ExecStart je Modus)
sudo jq . /etc/scutarius/suricata.json
sudo jq '{mode, ids_interface, rules: (.rules|map({sid,action,msg,enabled})), disabled_sids}' /etc/scutarius/suricata.json
sudo cat /etc/suricata/rules/scutarius-custom.rules
sudo cat /etc/suricata/disable.conf
grep -A4 '^rule-files:' /etc/suricata/suricata.yaml
sudo tail -f /var/log/suricata/eve.json | jq 'select(.event_type=="alert")'
sudo tail -f /var/log/suricata/suricata.log
sudo grep -F 'Engine started.' /var/log/suricata/suricata.log | tail -1
sudo nft list chain inet fw ips 2>/dev/null || echo 'IDS-Modus: keine NFQUEUE-Chain'
sudo suricata-update                 # Basisregeln aktualisieren
sudo suricatasc -c reload-rules
```

Dateien:

- `/etc/scutarius/suricata.json` (Version 2: Modus, IDS-Interface, Custom-Regeln, `disabled_sids`; scutarius 0600)
- `/etc/scutarius/backups/suricata-*` (Datei-Backups der Apply-Vorgänge)
- `/etc/suricata/rules/scutarius-custom.rules` (generiert, root 0644)
- `/etc/suricata/disable.conf` (generiert aus `disabled_sids`, root 0644; von `suricata-update` gelesen)
- `/etc/suricata/suricata.yaml` (um `rule-files`-Eintrag ergänzt)
- `/etc/systemd/system/suricata.service.d/override.conf` (generiert: `-q 0`
  bzw. `--af-packet=<iface>`)
- `/var/lib/suricata/rules/suricata.rules` (ET-Open-Basissatz, von
  `suricata-update` verwaltet)
- `/var/log/suricata/eve.json` (Alerts), `/var/log/suricata/suricata.log`

---

## Diagnose, Skripte/Cron und Netwatch (Phase 7)

### Diagnose (`/diagnose`)

Die Seite **Diagnose** bündelt vier Tabs; die Ansicht ist für alle Rollen
lesbar, ausführende Aktionen sind für Operator/Admin erlaubt (Read-only wird
global bei POSTs blockiert). Das Terminal ist **keine Shell**, sondern eine
Allowlist fester Befehle, die der Root-Helfer als argv-Liste ohne Shell und mit
festen Timeouts ausführt; die Ausgabe wird auf 64 KB begrenzt und gekürzt.

- **Terminal**: Befehl wählen (Ping, MTR-Report, DNS-Abfrage, Routen,
  Interfaces, Nachbarn, Sockets, nftables-Regelsatz, WireGuard, Conntrack,
  journalctl) und Parameter ausfüllen. Ping: Ziel (IP/Hostname), 1–20 Pakete;
  MTR: Ziel (5 Pakete, Report); DNS: Name + Typ (A/AAAA/CNAME/MX/TXT/NS/ANY);
  Routen: IPv4/IPv6; Sockets: Listener/alle; Conntrack: Liste/Anzahl;
  journalctl: Dienst aus fester Liste (u. a. `scutarius`, `suricata`, `frr`,
  `strongswan`, `ocserv`, `dnsmasq`, `nftables`, `cron`,
  `scutarius-netwatch.service`) und 10–200 Zeilen. Ungültige Ziele (z. B.
  `1.1.1.1;id`), nicht gelistete Dienste oder unbekannte Befehle werden mit
  Fehlermeldung abgelehnt. Jeder Aufruf wird im Audit-Log protokolliert.
- **IP-Scan (`nmap`)**: Ziel als IP oder CIDR; erlaubt sind IPv4 bis `/24`
  bzw. IPv6 bis `/120` (max. 256 Adressen). Profile: Host-Discovery (`-sn`),
  Top-100-TCP-Ports (`-sT`) oder eigene TCP-Ports (`22,80,443,8000-8010`,
  max. 128 Ports, Einzelports/Bereiche). Kein SYN-Raw-Scan; Dauer max. 75 s.
- **Packet Capture (`tcpdump`)**: Interface aus der Allowlist (inkl. `lo`),
  Protokoll `any/tcp/udp/icmp/icmp6/arp`, optional Host nur als IPv4/IPv6-
  Literal, optional Port nur bei TCP/UDP, 1–100 Pakete, 3–15 s Zeitlimit.
  Ausgabe ist Text (kein Pcap-Download); Filter werden aus Feldern sicher
  gebaut, nicht als freie Filterzeichenkette übernommen.
- **Torch / Live-Traffic**: aktualisiert alle 2 s über `/api/torch`:
  Interface-Raten/PPS/Summen aus `/sys/class/net/*/statistics` und die Top-40-
  Conntrack-Flows nach Bytes (`conntrack -L -o extended`, Protokoll, Status,
  Quelle/Ziel, Pakete, Bytes). Conntrack ist nur lesend; bei fehlendem Paket
  erscheint ein Hinweis.
- **Netwatch**: Monitore mit Name, Host (IP/Hostname), Probe ICMP oder
  TCP-Connect (+ Port), Intervall 5–3600 s, Timeout 100–5000 ms, optionalem
  Up-/Down-Skript (aus den verwalteten Skripten) und Aktiv-Schalter. **Nur
  Admins** dürfen Monitore anlegen/ändern/löschen/aktivieren und „Jetzt
  prüfen“ auslösen (Skript-Trigger); alle Rollen sehen Tabelle und Status.
  Der Timer `scutarius-netwatch.timer` startet alle 10 s `scutarius-netwatch.service`
  (`scutarius-root netwatch-run`); pro Monitor gilt das eingestellte Intervall.
  Der erste Status (`unbekannt → up/down`) löst kein Skript aus; erst ein
  Wechsel `up → down` bzw. `down → up` führt das jeweilige Skript aus.
  Wechsel, Latenz und Trigger-Ergebnis stehen in der Tabelle und unter
  `/run/scutarius-netwatch-state.json`; Log unter `/var/log/scutarius/netwatch.log`.

### Skripte & Cron (`/scripts`, Admin-only)

Die Seite **Skripte & Cron** ist ausschließlich für Admins sichtbar/erreichbar
(Middleware blockiert `/scripts` für Operator/Read-only mit Audit-Eintrag).

- **Skripte**: Name, Beschreibung, Timeout 1–300 s, Bash-Inhalt (max. 16 KB).
  Speichern validiert im Root-Helfer mit `bash -n`, rendert
  `/usr/local/sbin/scutarius-script-<id>` (0700 root) und wendet atomar an
  (Backup `/etc/scutarius/backups/scripts-*`; bei Fehler bleiben State und
  Dateien unverändert). **Ausführen** startet `/bin/bash <Skript>` als root
  mit `flock` (kein Parallelstart), festem Timeout, Ausgabe-Clipping und
  protokolliert Exit/Timeout/Dauer/Quelle in `/var/log/scutarius/scripts.log`
  sowie `/run/scutarius-script-runtime.json`; die GUI zeigt die Ausgabe an.
- **Cron-Jobs**: Name, Skript, Zeitplan (5 Felder `Minute Stunde Tag Monat
  Wochentag` mit `*`, Listen, Bereichen, `*/n` oder Makros `@hourly`,
  `@daily`, `@weekly`, `@monthly` – Makros werden in Felder übersetzt),
  Aktiv-Schalter. Gerendert nach `/etc/cron.d/scutarius-scripts` (0644 root) als
  `<schedule> root /usr/local/sbin/scutarius-root script-run <id> cron`; `cron`
  wird bei Bedarf aktiviert. Deaktivierte Jobs erscheinen nicht in der Datei.
- **Referenzschutz**: Ein Skript kann nicht gelöscht werden, solange ein
  Cron-Job oder Netwatch-Monitor darauf verweist; Cron-/Netwatch-Referenzen
  werden auch im Helfer geprüft.
- **Hinweis PrivateTmp**: Der scutarius-Dienst läuft mit `PrivateTmp=yes`. Ein
  aus der GUI (oder per `script-run`) gestartetes Skript sieht daher ein
  eigenes `/tmp`; für Dateien, die auch Cron/Timer oder der Host sehen sollen,
  `/run/...` oder `/var/log/scutarius/...` verwenden.

### Prüfbefehle

```bash
sudo jq . /etc/scutarius/scripts.json
sudo jq . /etc/scutarius/netwatch.json
ls -l /usr/local/sbin/scutarius-script-* 2>/dev/null
sudo cat /etc/cron.d/scutarius-scripts
sudo systemctl status cron scutarius-netwatch.timer scutarius-netwatch.service
sudo systemctl list-timers scutarius-netwatch.timer
sudo cat /run/scutarius-netwatch-state.json
sudo cat /run/scutarius-script-runtime.json
sudo tail -n 50 /var/log/scutarius/scripts.log /var/log/scutarius/netwatch.log
sudo tail -n 30 /var/log/scutarius/audit.log

# Helfer direkt (Beispiele)
printf '{"kind":"ping","target":"127.0.0.1","count":"2"}' | sudo /usr/local/sbin/scutarius-root terminal-run
printf '{"target":"192.168.56.10/32","profile":"ports","ports":"22,8443"}' | sudo /usr/local/sbin/scutarius-root scan-run
sudo /usr/local/sbin/scutarius-root torch-data | jq '{interfaces: (.interfaces|keys), flows: (.flows|length)}'
sudo /usr/local/sbin/scutarius-root netwatch-check
sudo /usr/local/sbin/scutarius-root script-run <skript-id> manual
```

Dateien:

- `/etc/scutarius/scripts.json` (Version 1: Skripte + Cron-Jobs; scutarius 0600)
- `/etc/scutarius/netwatch.json` (Version 1: Monitore; scutarius 0600)
- `/usr/local/sbin/scutarius-script-<id>` (generiert, 0700 root)
- `/etc/cron.d/scutarius-scripts` (generiert, 0644 root)
- `/etc/systemd/system/scutarius-netwatch.service`, `.timer` (Timer: 10 s,
  `OnBootSec=20s`)
- `/etc/scutarius/backups/scripts-*` (Backups der Skript-/Cron-Applies)
- `/run/scutarius-script-runtime.json`, `/run/scutarius-netwatch-state.json`
  (Runtime, 0600 root)
- `/var/log/scutarius/scripts.log`, `/var/log/scutarius/netwatch.log`
  (root:scutarius 0640)
- `/var/log/scutarius/audit.log` (Aktionen `diagnose.*`, `scripts.*`)

---

## DNS-Filter (Phase 8)

Der Sidebar-Punkt **DNS** (`/dns`) bündelt die Tabs **DNS-Server**
(`?tab=server`), **DNS-Filter** (`?tab=filter`) und **Dynamic DNS**
(`?tab=ddns`). Die Alt-URLs `/dnsfilter` und `/ddns` leiten auf die passenden
Tabs um. Im Tab **DNS-Server** liegen globale Upstreams, **DNS-Server pro
Interface** (`POST /dns/interface`) und statische DNS-Einträge. DHCP ist seit
Phase 38 ein eigener Sidebar-Punkt **DHCP** (`/dhcp`) mit Tabs für
DHCPv4-Server, IPv6-Server (SLAAC/DHCPv6), statische und aktuelle Leases;
`/interfaces?tab=dns` leitet auf `/dhcp` um.

Der Tab **DNS-Filter** (`/dns?tab=filter`, Alt-URL `/dnsfilter`) steuert
einen dnsmasq-Drop-in zur Domain-Sperrung (Werbung/Tracker/Malware) mit
eigenen Listen und externen Blocklist-Quellen.

### Bedienung

- **Status**: aktiv/deaktiviert, Modus, wirksame Sperrdomains, Custom-/Quellen-
  Zähler, Allowlist-Einträge, Quellenfehler, dnsmasq-Status und Drop-in-Pfad.
- **Einstellungen**: `DNS-Filter aktiv` und Blockmodus:
  - **Null-IP**: dnsmasq antwortet auf A mit `0.0.0.0` und auf AAAA mit `::`
    (`address=/domain/0.0.0.0` + `address=/domain/::`).
  - **NXDOMAIN**: dnsmasq antwortet lokal mit NXDOMAIN (`local=/domain/`).
- **Custom-Blockliste / Allowlist**: Domains zeilen- oder kommagetrennt
  eingeben; `*.domain`, `||domain^` und Großschreibung werden normalisiert,
  IDN in Punycode umgewandelt, Duplikate entfernt. Jede Liste fasst max. 5000
  Einträge, pro Eingabe max. 2000 Domains. Domains sperren jeweils auch ihre
  Subdomains. **Allowlist gewinnt**: ein blockierter Eintrag, der gleich oder
  unterhalb einer Allow-Domain liegt, wird nicht gesperrt; Allow-Unterdomains
  einer gesperrten Parent-Domain werden als spezifischeres
  `server=/domain/#` (Standard-Upstreams) gerendert.
- **Blocklist-Quellen**:
  - Anlegen mit Name, URL (`http://`/`https://`, max. 500 Zeichen, keine
    Zugangsdaten), Beschreibung und Aktiv-Schalter.
  - **Quellen aktualisieren** lädt alle aktiven Quellen über den Root-Helfer
    (`dns-filter-fetch`, Timeout 15 s, max. 3 Redirects, max. 2 MB). Formate:
    Hosts-Dateien (`0.0.0.0 domain`, IPv4/IPv6-Präfix), einfache Domainlisten
    (eine oder mehrere pro Zeile) und Adblock-Zeilen (`||domain^`, auch mit
    `$...`-Suffix). Kommentare `#`/`!` werden ignoriert, ungültige Einträge
    übersprungen (max. 25.000 Domains je Quelle, 50.000 gesamt).
  - Fehler (HTTP 404, Timeout, zu groß, keine gültigen Domains) werden pro
    Quelle gespeichert und angezeigt; bisherige Domains bleiben erhalten.
    Quellen lassen sich einzeln deaktivieren/aktivieren oder löschen.
- **Anwenden**: Jede Änderung speichert den State, rendert
  `/etc/dnsmasq.d/scutarius-filter.conf`, prüft mit `dnsmasq --test` und startet
  dnsmasq neu (nur wenn sich die Datei geändert hat). Backup unter
  `/etc/scutarius/backups/dnsfilter-*`; bei Fehler Rollback von Datei und Dienst.
  Ist dnsmasq nicht aktiv (kein DHCP/DNS-Interface), wird die Datei nur
  geschrieben; ein Hinweis erscheint auf der Seite. Der Drop-in
  `/etc/systemd/system/dnsmasq.service.d/10-scutarius-startlimit.conf` hebt das
  systemd-Startlimit für dnsmasq auf, damit schnelle Änderungen nicht in
  `start-limit-hit` laufen.
- **Rollen/Audit**: Ansicht für alle Rollen; Änderungen/Aktualisieren für
  Operator/Admin, Read-only-POSTs werden global blockiert. Jede Mutation wird
  als `dnsfilter.*` im Audit-Log protokolliert.

### Prüfbefehle

```bash
sudo jq . /etc/scutarius/dns-filter.json
sudo cat /etc/dnsmasq.d/scutarius-filter.conf
sudo dnsmasq --test -C /etc/dnsmasq.d/scutarius-filter.conf
sudo /usr/local/sbin/scutarius-root dns-filter-status | jq .
sudo systemctl status dnsmasq
sudo journalctl -u dnsmasq -n 50 --no-pager

# DNS-Live-Test (dnsmasq lauscht u. a. auf 127.0.0.1:53)
dig +short @127.0.0.1 ads.example.com A
dig +short @127.0.0.1 ads.example.com AAAA
dig @127.0.0.1 ads.example.com A | grep status:       # im nxdomain-Modus: NXDOMAIN
sudo tail -n 30 /var/log/scutarius/audit.log | grep dnsfilter
```

Dateien:

- `/etc/scutarius/dns-filter.json` (Version 1: enabled, mode, custom_block,
  custom_allow, sources inkl. Domains/Zeit/Fehler; scutarius 0600)
- `/etc/dnsmasq.d/scutarius-filter.conf` (generiert, root 0644; dnsmasq liest
  `/etc/dnsmasq.d` per `CONFIG_DIR` aus `/etc/default/dnsmasq`)
- `/etc/systemd/system/dnsmasq.service.d/10-scutarius-startlimit.conf`
  (`StartLimitIntervalSec=0`, root 0644)
- `/etc/scutarius/backups/dnsfilter-*` (Backups der angewendeten Drop-ins)

Grenzen: Domain-Matching inkl. Subdomains (keine Regex-/URL-Pfad-Filter,
Kategorien oder Zeitpläne), Quellen werden nur manuell aktualisiert; Clients,
die dnsmasq umgehen oder DoH/DoT direkt nutzen, werden nicht gefiltert.

---

## Überwachung & Alarme (Phase 9)

Der Admin-Tab **System → Überwachung** (`/system?tab=monitoring`) bündelt
SNMP, Remote-Syslog und Webhook-Alarme; die Seite ist wie der gesamte
`/system`-Bereich nur für Admins erreichbar.

### SNMP-Agent (read-only, v2c)

- **Aktivieren**: Checkbox, Community (1–64 Zeichen: Buchstaben, Ziffern,
  `. _ -`), erlaubte Manager-Netze als CIDR (eine Zeile pro Netz, max. 16,
  IPv4/IPv6, kein `0.0.0.0/0` oder `::/0`), optional Kontakt und Standort.
  Aktiv erfordert mindestens ein Netz.
- **Wirkung**: `/etc/snmp/snmpd.conf` wird generiert (0640
  `root:Debian-snmp`) mit `agentAddress udp:161,udp6:161`, `sysLocation`,
  `sysContact`, `sysName fw01`, `sysServices 72` sowie `rocommunity` je
  IPv4- und `rocommunity6` je IPv6-Netz. `snmpd` wird aktiviert/neu gestartet
  (bzw. beim Deaktivieren gestoppt und disabled). Die Firewall erhält je
  erlaubtem Netz `ip/ip6 saddr <cidr> udp dport 161 accept comment "snmp"` im
  Input (Ruleset wird neu erzeugt); ohne `enabled` werden diese Regeln
  entfernt.
- **Prüfen** (Beispiel; Community und Quellnetz müssen passen):
  ```bash
  sudo jq .snmp /etc/scutarius/monitoring.json
  sudo systemctl status snmpd
  sudo nft list ruleset | grep -F 'udp dport 161 accept comment "snmp"'
  snmpget -v2c -c <community> -On 192.168.56.10 1.3.6.1.2.1.1.1.0
  snmpget -v2c -c <community> -On 192.168.56.10 1.3.6.1.2.1.1.5.0   # fw01
  snmpwalk -v2c -c <community> 192.168.56.10 1.3.6.1.2.1.2.2.1.2   # ifDescr
  ```
- **Grenzen**: nur SNMP v2c read-only (keine v3-Authentifizierung/Privacy,
  kein Trap-Empfang); Quelle wird über `rocommunity`/`rocommunity6` und die
  nftables-Regeln auf die erlaubten Netze begrenzt.

### Remote-Syslog (rsyslog)

- **Aktivieren**: Server (IP oder Hostname), Port (1–65535, Standard 514),
  Protokoll UDP oder TCP sowie **Zieltyp**:
  - **Standard-Syslog**: die Drop-in-Datei
    `/etc/rsyslog.d/60-scutarius-remote.conf` (0644 root) enthält je Ziel
    `*.* action(type="omfwd" target="<host>" port="<port>" protocol="udp|tcp")`
    bzw. quellenbezogene `if`-Aktionen und `imfile`-Eingaben.
  - **Scutarius Custos (Sender)**: erzeugt die zum Scutarius-Custos-Empfänger
    passenden Quellen mit Tags/Facilities und eigenen Disk-Queues:
    Suricata `eve.json` (`suricata-eve`, local0), `audit.log` (`auditd`,
    local1), `auth.log` (`custos-auth`, local2), gefiltertes `kern.log`
    (`custos-kern`, local3; `SCT_`, `scutarius:`, `SRC=`). Protokoll ist
    fest TCP (Standardport 514), die Quellen sind einzeln wählbar; jede
    Action nutzt `RSYSLOG_ForwardFormat`, `queue.type="Disk"`
    (512m/256m, `queue.saveonshutdown="on"`, unbegrenzter Retry).
    `audit.log` wird nur mit installiertem `auditd` befüllt; fehlt die Datei,
    wartet rsyslog auf ihr Erscheinen. `freshStartTail="on"` verhindert beim
    Aktivieren das erneute Senden alter Logbestände.
  Die Datei wird mit `rsyslogd -N1` validiert; rsyslog wird neu gestartet
  (Rollback bei Fehler). Deaktivieren entfernt die Datei und lädt rsyslog neu.
- **Prüfen**:
  ```bash
  sudo cat /etc/rsyslog.d/60-scutarius-remote.conf
  sudo rsyslogd -N1
  logger -t scutarius-test "Remote-Syslog-Test"
  sudo journalctl -u rsyslog -n 50 --no-pager
  ```
- **Log-Schleife**: Ausgehender rsyslog-Traffic (UID `syslog`) wird in der
  Output-Chain vor Filter-/Logging-Regeln und im IPS-Modus vor NFQUEUE
  ausgenommen; im IDS-Modus schließt ein AF_PACKET-BPF-Filter die Zielports
  der aktiven Remote-Syslog-Ziele aus. Dadurch erzeugt die Weiterleitung
  selbst keine neuen Firewall-/Suricata-Logs.
- **Grenzen**: kein TLS; Standard-Ziele senden `*.*` bzw. die gewählten
  Quellen, Custos-Ziele die vier Custos-Quellen. Remote-Server muss UDP/TCP
  auf dem gewählten Port annehmen (Custos-Empfänger: TCP/514, plain im
  vertrauenswürdigen LAN).

### Webhook-Alarme

- **Aktivieren**: Ziel-URL (`http://`/`https://`, max. 500 Zeichen, keine
  Zugangsdaten), optionales Secret (max. 200 Zeichen; wird als Header
  `X-Scutarius-Secret` gesendet; leeres Passwortfeld lässt das Secret unverändert,
  Checkbox **Gespeichertes Secret löschen** entfernt es) und Events:
  - `netwatch`: Statuswechsel `up ↔ down` eines Netwatch-Monitors (nicht der
    Initialstatus, nicht bei unverändertem Status);
  - `scripts`: fehlgeschlagene oder in den Timeout gelaufene Skripte (manuell,
    Cron oder Netwatch-Trigger).
- **Payload**: JSON-POST mit `event` (`test`, `netwatch`, `scripts`), `time`,
  `host` (`fw01`) und Details (bei Skripten `script_id`, `name`, `source`,
  `exit_code`, `timed_out`, `duration_ms`; bei Netwatch `monitor_id`, `name`,
  `host`, `probe`, `port`, `previous`, `status`, `direction`, `latency_ms`,
  `error`, `script_id`, `script_success`). Timeout 5 s, keine Redirects, ein
  Versuch (keine Retry-Queue).
- **Test**: Button **Test-Webhook senden** schickt `{"event":"test",
  "message":"scutarius Webhook-Test", ...}`; Erfolg/HTTP-Status erscheint als
  Flash, Fehler werden angezeigt. Protokoll:
  `/var/log/scutarius/monitoring.log` (root:scutarius 0640).
- **Grenzen**: kein E-Mail-Versand, keine Retry-Queue, nur die zwei genannten
  Event-Typen; Secret nicht sichtbar, sobald gesetzt (nur „gesetzt“).

### Apply/Backup

Jede Änderung speichert `/etc/scutarius/monitoring.json` (scutarius 0600), der
Root-Helfer `monitoring-apply` sichert bestehende Dateien nach
`/etc/scutarius/backups/monitoring-*`, wendet Konfiguration, Dienste und
Firewall an und rollt bei Fehler Dateien, Dienste und Firewall mit dem
vorherigen State zurück. Unveränderte Dateien/Signaturen lösen keinen
Neustart aus.

Dateien:

- `/etc/scutarius/monitoring.json` (Version 1: `snmp`, `syslog`, `webhook`; scutarius 0600)
- `/etc/snmp/snmpd.conf` (generiert, 0640 root:Debian-snmp)
- `/etc/rsyslog.d/60-scutarius-remote.conf` (generiert, 0644 root, nur wenn aktiv)
- `/etc/scutarius/backups/monitoring-*` (Backups der Apply-Vorgänge)
- `/var/log/scutarius/monitoring.log` (Webhook-/Test-Protokoll, root:scutarius 0640)
- `/usr/sbin/snmpd`, `/usr/bin/snmpget`/`snmpwalk` (Pakete `snmpd`, `snmp`)

Grenzen: Monitoring-Log ohne eigene logrotate-Regel; SNMP/Syslog/Webhook
werden erst nach aktivem Speichern angewendet; `verify.sh` prüft die
Synchronität der generierten Dateien und die passenden Dienste/nft-Regeln.

---

## Backup & Restore (Phase 10)

Der Admin-Tab **System → Backup & Restore** (`/system?tab=backup`) verwaltet
vollständige Konfigurations-Backups als validierte `.tar.gz`-Archive mit
Manifest und SHA-256-Prüfsummen. Gespeichert wird unter
`/etc/scutarius/backups/` (Verzeichnis 0700 root, Dateien 0600 root).

### Erstellen / Herunterladen / Aufräumen

- **Backup erstellen**: Optionen **Systemkonfiguration einbeziehen**
  (nftables, dnsmasq, Suricata-Custom/`disable.conf`/`suricata.yaml`, SNMP,
  rsyslog, Cron, FRR, systemd-Overrides/Units, Chrony, fail2ban, Netplan,
  WireGuard/IPsec/OpenConnect inkl. Zertifikaten) und **Geheimnisse
  einbeziehen** (GUI-Session-Key, Benutzer-Passwort-Hashes, TOTP-/RADIUS-
  Secrets, IPsec-PSK, VPN-/Server-Schlüssel, SNMP-Community/Syslog-/Webhook-
  Secret in `monitoring.json`, TLS-Key, Zertifikatsschlüssel). Ohne
  Geheimnisse sind die Archive ungefährlich weiterzugeben, ergeben beim
  Restore aber Mischzustände (aktuelle Secrets bleiben aktiv).
- **Liste**: Erstellungszeit, Schema/Host, Dateianzahl, Größe, `gültig`/
  `fehlerhaft` und Kennzeichnung der enthaltenen Geheimnisse. Der Download
  validiert das Archiv vollständig erneut; Löschen und **Aufräumen**
  (neueste N behalten, Standard 10 bzw. vorbelegt aus der Aufbewahrungsregel)
  sind auf strikte Backup-IDs begrenzt.

### Zeitplan & Retention (Phase 29)

- **GUI**: Im Tab **System → Backup & Restore** steuert die Karte
  **Zeitgesteuerte Backups & Aufbewahrung** (`/system/backup/schedule`) den
  optionalen Systemd-Timer: aktiviert/deaktiviert, Intervall in Stunden
  (`1–168`, Default 24), Aufbewahrung (neueste `N` Backups behalten,
  `1–1000`, Default 10), Systemkonfiguration/Geheimnisse einbeziehen sowie
  Status (Timer aktiv, letzter Lauf, letztes Backup, zuletzt entfernte Anzahl,
  letzter Fehler). **Jetzt ausführen** (`/system/backup/schedule/run`) startet
  einen Lauf manuell, solange der Zeitplan aktiviert ist.
- **Ablauf**: Der Root-Helfer `config-backup-run` erstellt ein Backup mit den
  gewählten Optionen und räumt danach nach `retention_keep` auf (die neuesten N
  bleiben). Der Lauf wird übersprungen, solange der Zeitplan deaktiviert ist.
  Ergebnis/Status landen in `/etc/scutarius/backup-schedule.json` (scutarius
  0600); Audit `system.backup.schedule`/`system.backup.schedule_run`.
- **Systemd**: `config-backup-apply` validiert die Einstellungen, schreibt
  `/etc/systemd/system/scutarius-config-backup.service` (oneshot,
  `ExecStart=/usr/local/sbin/scutarius-root config-backup-run`) und
  `scutarius-config-backup.timer` (`OnActiveSec`/`OnUnitActiveSec=<N>h`,
  dadurch kein Sofortlauf beim Aktivieren) und aktiviert/deaktiviert den Timer.
  Ungültige Werte werden mit Rollback von State und Units abgelehnt.
- **Backups**: `backup-schedule.json` ist Teil der State-Dateien in
  Konfigurationsbackups. Nach einem Restore wird der Systemd-Timer nicht
  automatisch neu angewendet; dazu den Zeitplan im Tab Backup erneut speichern
  (entsprechende Warnung im Restore-Ergebnis).

### Prüfen

- **Archiv nur prüfen**: Upload (max. 12 MB), vollständige Validierung ohne
  zu schreiben: Manifest vorhanden/Format/Schema, nur Allowlist-Pfade
  (State, System, TLS, Zertifikate, generierte Skripte), keine Traversal-/
  Link-/Gerätedateien, max. 25 MB entpackt / 10 MB je Datei / 500 Dateien,
  Größe + SHA-256 je Datei gegen das Manifest, JSON-Syntax der State-Dateien.
  Ergebnis: SHA-256 des Archivs, Erstellungszeit/Host/Schema, Dateianzahl je
  Kategorie, wiederherstellbare/übersprungene Dateien, Warnungen.

### Wiederherstellen

- **Ablauf**: Datei hochladen, optional **Geheimnisse übernehmen** (sonst
  bleiben sensible Dateien des laufenden Systems aktiv) und **Bestätigung**
  ankreuzen. Der Root-Helfer erstellt zuerst ein vollständiges
  Pre-Restore-Backup (`config-backup-restore`-Ergebnis enthält dessen Namen),
  sichert dann alle Ziel-Dateien (Inhalt, Modi, Eigentümer), schreibt die
  Archivdateien (State 0600 `scutarius:scutarius`, Systemdateien mit hinterlegten
  Rechten/Eigentümern), führt die Schema-Migration aus, lädt bei
  systemd-Dateien die Units neu (`daemon-reload`) und wendet die Konfiguration
  in einer Kette an: Skripte → DNS-Filter → Überwachung → NTP → Routing →
  QoS → WireGuard → IPsec → OpenConnect → Suricata → Firewall. Schlägt eine
  Komponente fehl (z. B. ungültiger State), werden Dateien aus dem Snapshot
  zurückgespielt und die Kette mit dem alten State erneut angewendet.
- **Nicht direkt angewendet**: `netplan/60-scutarius.yaml` (Netzübernahme erst
  über die Interfaces-Seite mit Bestätigungsfenster), generierte
  Skriptdateien (werden aus `scripts.json` neu erzeugt) und
  `state/schema.json` (Schema wird migriert statt überschrieben). TLS- und
  Management-IP-Änderungen werden erst nach einem scutarius-Neustart wirksam.
- **Sicherheitshinweise**: Archive mit Geheimnissen enthalten Passwort-Hashes
  und private Schlüssel – nur verschlüsselt/geschützt aufbewahren. Es gibt
  keinen Offsite-Versand; Logs und Laufzeitdaten sind nicht Teil der Backups
  (nur Konfiguration). Zeitpläne sind optional und standardmäßig deaktiviert.

### Prüfbefehle

```bash
sudo ls -l /etc/scutarius/backups/scutarius-config-*.tar.gz 2>/dev/null
sudo /usr/local/sbin/scutarius-root config-backup-list | jq .
sudo /usr/local/sbin/scutarius-root config-backup-read <backup-id> | jq '{id, size, summary}'
tar -tzf /etc/scutarius/backups/<backup-id> | head -20
printf '{"content_b64":"<base64>"}' | sudo /usr/local/sbin/scutarius-root config-backup-inspect | jq .
sudo tail -n 30 /var/log/scutarius/audit.log | grep backup
```

Dateien:

- `/etc/scutarius/backups/scutarius-config-*.tar.gz` (Archive, 0600 root)
- `/etc/scutarius/backups/` (Verzeichnis 0700 root; enthält außerdem die
  internen Apply-Backups `net-*`, `suricata-*`, `routing-*`, `scripts-*`,
  `dnsfilter-*`, `monitoring-*` dieser und früherer Phasen)

Grenzen: keine Archiv-Verschlüsselung, kein Offsite-Versand, Netplan nur über
den Interfaces-Bestätigungsfluss, GUI-TLS/Management erst nach Neustart
wirksam. Zeitgesteuerte Backups sind optional (Systemd-Timer, Default aus).

---

---

## Multi-WAN, IPv6-Server, PKI & Site-to-Site (Phasen 11–13)

### Multi-WAN (`/multiwan`)

- **Provider anlegen**: Name, Interface (Zone WAN, DHCPv4 oder statisch),
  Priorität (1 = primär), Gewicht (Balance), optionales Gateway, Probe
  (Ping/TCP/Linkstatus mit Host, Port, Intervall 10–3600 s, Timeout
  100–5000 ms). Max. 8 Provider; jedes Interface nur einmal.
- **Modi**: **Failover** – kleinste Priorität mit gesundem Provider;
  **Balance** – alle gesunden Provider gewichtet per `meta random`
  (Connmark pro neuer Verbindung, Antworten folgen der Markierung).
- **Technik**: `/usr/local/sbin/scutarius-multiwan-apply` verwaltet Routing-
  Tabellen 100+ (`ip route`/`ip rule` für Quell-IP und fwmark) und die
  nft-Tabelle `inet fw_multiwan` (Connmark-Auswahl + Masquerade je aktivem
  Ausgang; policy-basierte S2S-Remote-Netze ausgenommen). Die Firewall (Zone WAN) erlaubt
  Ausgang und NAT über **alle** WAN-Interfaces. Der Timer
  `scutarius-multiwan.timer` (10 s) prüft fällige Provider; Statuswechsel
  werden automatisch angewendet. Laufzeit:
  `/run/scutarius-multiwan-state.json`, Log `/var/log/scutarius/multiwan.log`.
- **Prüfen**:
  ```bash
  sudo jq . /etc/scutarius/multiwan.json
  sudo /usr/local/sbin/scutarius-root multiwan-status | jq .
  sudo cat /run/scutarius-multiwan-state.json
  ip rule show | grep -E 'fwmark|lookup 1[0-9][0-9]'
  sudo nft list table inet fw_multiwan
  sudo systemctl status scutarius-multiwan.timer scutarius-multiwan.service
  ```

### IPv6-Server (DHCP → IPv6-Server)

- Je Interface mit statischer IPv6-Adresse (kein WAN, kein Bridge-Port):
  Aktiv, Modus (SLAAC / Stateless / Stateful DHCPv6 / SLAAC+DHCPv6),
  DNS-Server, Leasezeit, RA-Intervall, Router-Lebenszeit, optional Pool
  (leer = Auto `.100`–`.200` bei Präfix ≤ /120). Speichern läuft über den
  Netzwerk-Bestätigungsfluss (120 s).
- **SLAAC**: `radvd` sendet RAs mit autonomem Präfix (+ RDNSS).
  **Stateless**: RA mit Other-Config-Flag, DHCPv6 nur für Optionen.
  **Stateful**: zusätzlich Kea-DHCPv6 mit Pool-Leases; **SLAAC+DHCPv6**:
  beides. Konfigurationen: `/etc/radvd.conf`, `/etc/kea/kea-dhcp6.conf`
  (Memfile-Leases `/var/lib/kea/kea-leases6.csv`); Dienste `radvd` und
  `kea-dhcp6-server` werden nur bei aktiven Servern benötigt. Firewall:
  UDP 547 auf dem Interface.
- **Prüfen**:
  ```bash
  sudo cat /etc/radvd.conf; sudo radvd -c -C /etc/radvd.conf
  sudo cat /etc/kea/kea-dhcp6.conf
  sudo runuser -u _kea -- kea-dhcp6 -t /etc/kea/kea-dhcp6.conf
  sudo systemctl status radvd kea-dhcp6-server
  sudo nft list ruleset | grep 'dport 547'
  ```

### PKI (System → PKI (CA)) & Site-to-Site (IPsec-Seite)

- **CA erstellen** (CN, Tage, Bits): legt `/etc/scutarius/pki/ca/{ca.crt,ca.key,
  index.txt,serial,ca.cnf}` an (Verzeichnis 0700, Schlüssel 0600 root).
  CA-Zertifikat herunterladen und auf Clients verteilen.
- **Zertifikate**: Direkt ausstellen (neuer Schlüssel), CSR erzeugen
  (pending → herunterladen → später signieren) oder externe CSR einreichen
  und signieren. Typen und SANs (DNS/IP) wählen; danach Zertifikat (und
  Schlüssel, falls vorhanden) herunterladen, widerrufen (CRL wird unter
  `/etc/scutarius/pki/ca/ca.crl` neu erzeugt) oder zuweisen:
  - **GUI-TLS**: kopiert nach `/etc/scutarius/tls/{cert,key}.pem`, scutarius
    startet in ~2 s neu (ggf. kurz neu verbinden).
  - **ocserv**: kopiert nach `/etc/ocserv/ssl/server.{crt,key}`, ocserv
    wird neu gestartet.
- **Site-to-Site (LAN-to-LAN)**: Verbindung mit Name, Modus (VTI/Policy),
  optional VTI-Interface/Mark, Remote-Host/-ID, lokaler ID, IKEv1/v2, PSK (pro
  Verbindung oder global) oder Pubkey mit PKI-Zertifikaten, Proposals,
  Traffic-Selector-Netzen, DPD und MOBIKE anlegen. Anwenden generiert
  `/etc/swanctl/conf.d/30-scutarius-s2s.conf` + Secrets, gleicht VTI-Interfaces/
  Routen ab (nur Modus VTI), kopiert Zertifikate/Schlüssel nach
  `/etc/swanctl/x509|private`, lädt mit `swanctl --load-all` und wendet die
  Firewall (VTI-/Policy-Regeln, NAT-Ausnahmen) an. Deaktivieren/Löschen entfernt
  Einträge, VTI-Interfaces/Routen und verwaiste Kopien.
- **Prüfen**:
  ```bash
  sudo jq . /etc/scutarius/pki.json
  sudo /usr/local/sbin/scutarius-root pki-status | jq .
  openssl verify -CAfile /etc/scutarius/pki/ca/ca.crt /etc/scutarius/pki/issued/<id>/cert.pem
  sudo cat /etc/swanctl/conf.d/30-scutarius-s2s.conf
  sudo swanctl --list-conns
  sudo swanctl --list-sas
  sudo tail -n 30 /var/log/scutarius/audit.log | grep -E 'pki|s2s'
  ```

Grenzen: Multi-WAN ist IPv4-orientiert (NAT66/IPv6-Policy-Routing nicht
umgesetzt); IPv6-Server ohne NAT66; PKI ohne OCSP/HTTP-CRL-Verteilung und
ohne CA-Löschung in der GUI; S2S-Routen zur Gegenseite müssen auf beiden
Seiten (ggf. FRR/Filterregeln) konfiguriert sein.

### Let’s Encrypt (ACME, Phase 14)

Im **System → PKI**-Tab (Abschnitt „Let’s Encrypt“):

- Domain(s) (max. 10, keine IPs/Wildcards), E-Mail, Server
  **Production** oder **Staging** (zum Testen), Schlüsseltyp
  (RSA 2048/4096, ECDSA 256/384), Ziele **WebGUI-TLS** und/oder
  **OpenConnect**, AGB bestätigen.
- **Ausstellung**: Certbot-Standalone per HTTP-01. Die Domain muss
  öffentlich auf die WAN-IP zeigen und TCP 80 muss erreichbar sein; die
  temporäre Port-80-Firewallregel wird danach wieder entfernt.
  Zertifikat unter `/etc/letsencrypt/live/<Domain>/`.
- **Bereitstellen**: Kopiert das Zertifikat bei Änderung nach
  `/etc/scutarius/tls/` (WebGUI-Neustart) und/oder `/etc/ocserv/ssl/`
  (ocserv-Neustart); unveränderte Zertifikate sind ein No-op.
- **Erneuerung**: täglich per `scutarius-acme-renew.timer`
  (`certbot renew` + Deploy bei neuem Zertifikat); zusätzlich Buttons
  „Jetzt erneuern“ und „Trockenlauf“ (Staging-Test). Fehler stehen in der
  Statuskarte und in `last_error` von `/etc/scutarius/acme.json`.

```bash
sudo jq . /etc/scutarius/acme.json
sudo openssl x509 -in /etc/letsencrypt/live/<domain>/fullchain.pem -noout -dates -issuer
sudo systemctl status scutarius-acme-renew.timer
sudo /usr/local/sbin/scutarius-root acme-status | jq .
sudo tail -n 30 /var/log/scutarius/audit.log | grep acme
```

Grenzen: nur HTTP-01 (keine Wildcards/DNS-01), keine Account-Verwaltung in
der GUI, Staging-Zertifikate werden von Browsern nicht vertraut.

### System-/Zertifikats-UI (Phase 16)

- Die System-Tabs (Benutzer, NTP, Überwachung, Backup, PKI (CA), Zertifikate,
  Steuerung & Audit) sind wieder sauber getrennt; der Let’s-Encrypt-Abschnitt
  erscheint ausschließlich unter **PKI (CA)**.
- **Zertifikate** ist eine Liste mit den Buttons **+ Selbstsigniert
  hinzufügen** und **+ Eigenes Zertifikat hinzufügen** (Dialogformulare).
  Eigenes Zertifikat: CSR, Private-Key, Zertifikat und Intermediate; Prüfung
  per OpenSSL, Ablage unter `/etc/scutarius/certificates/<id>/` inklusive
  `req.csr` und `chain.pem`.

### Dynamic DNS (Phase 18)

GUI > **DNS > Dynamic DNS** (`/dns?tab=ddns`, Alt-URL `/ddns`):

- **Provider**: **DuckDNS** (Subdomain + Token), **IPv64.net** (Domain + Update-Token, optionaler Endpunkt; Standard `https://ipv64.net/nic/update`), **DynDNS2 / No-IP** (Hostname, Benutzername/Passwort, Endpunkt optional; Standard `https://dynupdate.no-ip.com/nic/update`) und **Custom-URL** (Template mit `{ip}` als Pflicht- und `{hostname}` als optionalem Platzhalter; optional Basic Auth). IPv64.net sendet `key`/`domain`/`ip` bzw. `ip6` und wertet die JSON-Antwort (`success`/`good`/`nochg`) aus.
- IP-Quelle pro Eintrag: **Interface** (erste globale IPv4 des Interfaces)
  oder **IP-URL** (Standard `https://api.ipify.org`). Leeres Interface
  verwendet die IP-URL.
- Buttons: **Alle jetzt aktualisieren**, pro Eintrag **Jetzt aktualisieren**,
  **Bearbeiten**, **Aktivieren/Deaktivieren**, **Löschen**. Secrets werden
  nie angezeigt; leer lassen behält das bestehende Secret.
- Timer: `scutarius-ddns.timer` (Boot +60 s, danach alle 300 s) startet
  `scutarius-ddns.service` → `scutarius-root ddns-run`. Der Timer sendet nur bei
  geänderter IP ein Update; manuelle Updates erzwingen einen Request.
  Runtime/Status: `/run/scutarius-ddns-state.json`, GUI-Status mit letztem
  Erfolg/Fehler. State `/etc/scutarius/ddns.json` (scutarius 0600; in Backups nur
  mit Geheimnissen).

```bash
sudo jq . /etc/scutarius/ddns.json
sudo /usr/local/sbin/scutarius-root ddns-status | jq .
sudo cat /run/scutarius-ddns-state.json
sudo systemctl status scutarius-ddns.timer
sudo journalctl -u scutarius-ddns.service -n 30 --no-pager
```

Grenzen: HTTP(S)-GET-Updater (DuckDNS, DynDNS2-kompatible Dienste, Custom),
keine Provider-APIs mit JSON/PUT (z. B. Cloudflare), kein IPv6-Interface-Modus
(IPv6 nur über IP-URL möglich), max. 20 Einträge.

### Policy-Based Routing (Routing → Policy-Routing, Phase 15)

Unter **Routing → Policy-Routing** (`/routing?tab=policy`) werden Regeln
definiert, die Verkehr nach Quelle/Ziel/Interface/Port auf eine
Routing-Tabelle lenken:

- **Match**: Quell-/Ziel-IPv4-CIDR, Eingangsinterface, TCP/UDP-Zielport,
  Priorität (1–100, eindeutig, kleiner = zuerst).
- **Ziel**: Ein **Multi-WAN-Provider** (dessen Tabelle aus Phase 11 –
  Health/Failover/Balance bleiben zuständig) oder ein **eigenes Gateway**
  (dedizierte Tabelle mit Default-Route via Gateway-Interface).
- **Technik**: Direkte `ip rule`-Selektoren (Prioritäten 5000+) bzw.
  fwmark-Markierung per nftables `fw_pbr` für Port-Regeln. Generiert wird
  `/usr/local/sbin/scutarius-pbr-apply`; Boot-Persistenz über
  `scutarius-pbr.service` (führt zuerst das Multi-WAN-Skript aus).
  Ownership/Logs: `/var/log/scutarius/pbr.log` wird nicht aktiv beschrieben
  (Runtime nur Status), `ip rule show` zeigt die aktiven Regeln.

```bash
sudo jq . /etc/scutarius/pbr.json
sudo /usr/local/sbin/scutarius-root pbr-status | jq .
ip rule show
ip route show table <tabellen-id>
sudo nft list table inet fw_pbr
sudo systemctl status scutarius-pbr.service
```

Grenzen: IPv4, max. 50 Regeln, Port-Matches nur TCP/UDP-Zielport (keine
Quellports), Provider-Ziele brauchen vorhandene Provider-Tabellen.

---

## Interfaces & Zonen (GUI)

### Übernahme

Beim ersten Öffnen von **Interfaces** zeigt scutarius den Wizard:

- liest die bestehende Netplan-Konfiguration (`/etc/netplan/*.yaml`)
- schreibt sie in die verwaltete Datei `/etc/netplan/60-scutarius.yaml`
- sichert die alten Dateien unter `/etc/scutarius/backups/`
- wendet sie mit Rollback-Timer an

Erst danach sind WAN/LAN und alle weiteren Interfaces editierbar. Vorher
arbeitet die Firewall im Legacy-Modus (wan0/lan0).

### Zonen

| Zone | Standard | Bedeutung |
|---|---|---|
| `wan` | Outbound/Management aus | Internet-Uplink, NAT-Ziel |
| `lan` | Outbound/Management an | vertrauenswürdiges LAN |
| `dmz` | Outbound an, Management aus | halbvertrauenswürdig |
| `mgmt` | Outbound aus, Management an | Verwaltungsnetz |
| Custom | Outbound an, Management aus | z. B. IoT |

- **Outbound** = `<interface> → wan0` erlauben + NAT
- **Management** = SSH/GUI (22/8443) auf dieser Zone erlauben
- Im Tab **Zonen** sind Label/Farbe/Outbound/Management aller Zonen editierbar;
  Custom-Zonen können angelegt und (ohne Mitglieder) gelöscht werden.
- Es muss **genau ein WAN-Interface** und **mindestens ein Management-Interface
  mit statischer IPv4-Adresse** geben. Verstöße zeigt die Vorschau; Apply ist
  dann gesperrt.

### Neue Schnittstellen (Button „+ Interface hinzufügen“)

Der Button öffnet eine Typauswahl:

- **Physisch**: unbenutzte NIC, Name (z. B. `dmz0`), Zone, IPv4/IPv6,
  DHCPv4/DHCPv6/SLAAC, MTU, ARP, MAC-Override, Ethernet-Optionen.
  Netplan nutzt MAC-Match + `set-name`.
- **Anzeigename (optional)**: pro Interface (alle Typen) kann im Editor ein
  Alias wie `wan0`/`lan0` vergeben werden (max. 32 Zeichen, z. B. für
  `enp1s0`). Der Alias wird in Listen, Dashboard, DHCP/DNS, IDS und in den
  Firewall-Interface-Auswahlen angezeigt; der tatsächliche Interface-Name
  bleibt für Netplan/nftables/FRR erhalten. Firewall-Auswahlen zeigen
  zusätzlich Zone und Typ, z. B. `lan0 (LAN)` oder `br0 (DMZ, Bridge)`.
- **VLAN**: Parent (physische NIC, Bridge, Bond oder VXLAN), VLAN-ID 1–4094,
  Zone, IPv4/IPv6, DHCP-Optionen. Name automatisch `<parent>.<id>` (`lan0.20`).
- **Bridge**: Name, Mitglieder (vorhandene Interfaces: physisch/VLAN/Bond/
  VXLAN), Zone, IPv4/IPv6, STP-Modus/Prioritaet, VLAN-Filtering initial.
  Port-VLANs werden nach dem Anlegen im Editor konfiguriert.
- **Bond**: Name, physische Slaves (zuerst als Interface anlegen), Zone,
  IPv4/IPv6, Bond-Modus, Monitoring, Hash-Policy, LACP-Parameter.
- **VXLAN**: Name, Parent, VNI 1–16777215, Local-/Remote-IP (IPv4/IPv6),
  UDP-Port (Default 4789), DF, MTU, optional Bridge/PVID, Zone, IPv4/IPv6.
  Netplan `tunnels: mode: vxlan`.

### L2-Einstellungen (Phase 2)

Im Interface-Editor stehen zusaetzlich zur L3-Konfiguration zur Verfuegung:

- **Alle Interfaces**: MTU, ARP-Modus (`enabled`, `disabled`, `proxy-arp`,
  `reply-only`, `local-proxy-arp`), MAC-Override (bei physischen NICs bleibt
  die permanente Match-MAC erhalten).
- **Ethernet**: Autonegotiation oder feste Geschwindigkeit/Duplex,
  Flow-Control/Pause (`auto` oder manuell RX/TX), Loop-Protect.
- **VLAN**: Parent/ID (Name `<parent>.<id>`), MTU (≤ Parent), MAC/ARP.
- **Bridge**: STP `none/stp/rstp` + Prioritaet (0–61440, 4096er-Schritte),
  Ports (physische NICs, VLANs, Bonds, VXLANs), Bridge-PVID/Ethertype
  (`8100` = 802.1Q, `88a8` = 802.1ad) und Bridge-VLAN-Filtering mit
  PVID/tagged/untagged pro Port. Ports ohne Bridge-VLAN-Filtering werden
  ignoriert; beim Abschalten werden die VLAN-Tabellen auf Default (VID 1)
  zurueckgesetzt.
- **Bond**: physische Slaves (werden als eigene Interface-Eintraege ohne L3
  gefuehrt), Modus, MII-/ARP-Monitoring, ARP-Ziele/-Validierung,
  Transmit-Hash-Policy, Min-Links, LACP-Rate, LACP active/passive,
  LACP-User-Key (0–1023), Ad-Select, MTU/MAC/ARP.
- **VXLAN**: IPv4 oder IPv6 VTEP Local/Remote, VNI, UDP-Port, DF, MTU
  (Default 1450, max. Parent-MTU − 50), optional Bridge + PVID. Als
  Bridge-Port darf das VXLAN keine eigene IP/DHCP-Konfiguration haben.
- **Loop-Protect**: benoetigt Bridge-Mitgliedschaft und STP/RSTP auf der
  Bridge; umgesetzt als `guard on` + `mstpctl setbpduguard`.
- **Bridge-Ports/Bond-Slaves** duerfen keine IP-/DHCP-/DNS-Konfiguration
  haben und tauchen in Firewall-/dnsmasq-Regeln nicht als L3-Interfaces auf.

### VRRP (keepalived)

GUI → **Interfaces → VRRP**:

- Instanzen anlegen/bearbeiten/loeschen: Name, Interface (nicht Bridge-Port/
  Bond-Slave), VRID, Prioritaet, Advert-Intervall, Preempt, Version 2/3,
  IPv4/IPv6, Auth `none`/`simple(PASS)`/`ah` (nur v2, Passwort 1–8 Zeichen),
  virtuelle IPs (CIDR, Komma/Zeilen).
- VRRPv3 unterstuetzt gemaess RFC 5798 keine Authentifizierung; die GUI
  deaktiviert die Auth-Felder fuer v3. VRRPv2 ist IPv4-only.
- Firewall erlaubt Protokoll 112 automatisch pro verwendetem Interface/
  Familie. Vor Apply prueft der Root-Helfer `keepalived -t`; der Dienst wird
  nur bei vorhandenen Instanzen gestartet, sonst deaktiviert.
- Laufzeitpruefung: `systemctl status keepalived`, `ip -4 addr show lan0`
  (VIP), `sudo nft list chain inet fw input | grep vrrp`.

### RSTP und L2-Persistenz

- `stp_mode=stp` nutzt den In-Kernel-STP (`bridge-stp`-Helfer wird ueber
  `/etc/bridge-stp.conf` fuer diese Bridge nicht an mstpd delegiert).
- `stp_mode=rstp` uebergibt die Bridge an `mstpd` (`mstpctl
  setforcevers ... rstp`, Prioritaet/4096, BPDU-Guard pro Port). Paket
  `mstpd` 0.2.0 wird aus dem Provisioning-Bundle installiert.
- `/usr/local/sbin/scutarius-l2-apply` + `scutarius-l2.service` wenden ethtool,
  ARP-Sysctls, Bridge-VLANs, RSTP, Bond-LACP und VXLAN-DF nach jedem
  Netplan-Apply und beim Boot an. Entfernte VLAN/Bridge/Bond/VXLAN-Devices
  werden vom Root-Helfer explizit geloescht.
- Kontrolle:
  ```bash
  systemctl status scutarius-l2.service
  sudo journalctl -u scutarius-l2.service -n 30 --no-pager
  sudo cat /etc/bridge-stp.conf
  sudo cat /usr/local/sbin/scutarius-l2-apply
  bridge -j vlan show
  ethtool lan0
  sudo bridge -d link show dev dmz0
  ```
- Fehlgeschlagene L2-Aenderungen (z. B. nicht unterstuetzte feste
  Geschwindigkeit) rollen Netplan, State, Firewall, dnsmasq, Keepalived,
  bridge-stp und den L2-Helfer automatisch zurueck.

Dritte NIC hinzufügen: `.\scripts\add-nic.ps1` (stoppt die VM kurz).

Im Dialog **„+ Interface hinzufügen“** wird nach der Typauswahl nur das
Formular des gewählten Typs angezeigt (Ethernet, VLAN, Bridge, Bond oder
VXLAN); die übrigen Formulare bleiben ausgeblendet.

### IPv6

- Pro Interface ist **eine IPv4- und eine IPv6-Adresse** (CIDR) möglich.
- DHCPv6 und SLAAC (`accept-ra`) sind als Client-Optionen verfügbar;
  die Firewall öffnet DHCPv6-Client (UDP 546) und ICMPv6 automatisch.
- IPv6-Filterregeln werden unterstützt; **NAT ist IPv4-only**.
- Ein **DHCPv6-/SLAAC-Server** ist pro Interface unter **DHCP → IPv6-Server
  (SLAAC/DHCPv6)** verfügbar (radvd/Kea); siehe Abschnitt oben.
- IPv6-Forwarding ist aktiv (`net.ipv6.conf.all.forwarding=1`); ein globaler
  IPv6-Uplink muss vom Provider/Netz vorhanden sein.

### DHCP, DNS und aktuelle Leases

- **Eigener DHCP-Menüpunkt** (`/dhcp`) mit Tabs:
  - **DHCPv4-Server**: pro Interface aktivieren/deaktivieren, Start/Ende/Lease
    (`POST /dhcp/interface`); nur Interfaces mit statischer IPv4-Adresse
    außerhalb der WAN-Zone, keine Bridge-Ports/Bond-Slaves.
  - **IPv6-Server (SLAAC/DHCPv6)**: je Interface mit statischer IPv6-Adresse,
    `POST /dhcp/ipv6-server` (bisheriger Pfad `/interfaces/ipv6-server` bleibt
    als Alias erhalten).
  - **Statische Leases**: MAC→IP-Zuordnungen (`/dhcp/static/{add,update,delete}`;
    alte `/interfaces/dhcp-static/*`-Pfade bleiben als Aliase erhalten).
  - **Aktuelle Leases**: liest IPv4-Leases aus `/var/lib/misc/dnsmasq.leases`
    und IPv6-Leases aus `/var/lib/kea/kea-leases6.csv` über den Root-Helfer
    `scutarius-root dhcp-leases`. Angezeigt werden Interface (Zuordnung über
    das Interface-Subnetz), Adresse, MAC bzw. HWAddr, Hostname, Ablauf und
    Restlaufzeit; abgelaufene und historische Kea-Einträge (State ≠ 0) werden
    ausgeblendet. Der Button **Aktualisieren** lädt die Seite neu.
- **DNS-Server pro Interface** liegt unter **DNS → DNS-Server** (`/dns?tab=server`,
  `POST /dns/interface`) und ist nur für Interfaces mit statischer Adresse
  außerhalb der WAN-Zone verfügbar; Bridge-Ports/Bond-Slaves sind ausgenommen.
  Der Interface-Editor konfiguriert kein DHCP/DNS mehr und behält vorhandene
  Werte beim Speichern. Änderungen an DHCP/DNS-Einstellungen werden wie bisher
  erst über **Interfaces → Vorschau und Anwenden** aktiv (IPv6-Server nutzt
  direkt den Apply-/Bestätigungsfluss).
- DHCP-Server nur mit statischer Adresse und nie im WAN.
- Range muss im Subnetz liegen, die Router-IP ausschließen und darf sich nicht
  mit anderen Ranges überschneiden.
- dnsmasq-Konfiguration: `/etc/dnsmasq.d/scutarius.conf`, `bind-dynamic`,
  globale Upstreams (`no-resolv`; Verwaltung unter **DNS > DNS-Server**).
- DNS auf einem Interface liefert dessen IPv4 als DNS-Server an DHCP-Clients;
  ohne DNS erhalten Clients die globalen Upstreams.
- dnsmasq bietet DNS auch auf IPv6-Adressen der aktivierten Interfaces an;
  DHCPv6/SLAAC wird über den Tab **IPv6-Server** (radvd/Kea) konfiguriert.
- Bei minimal einer DHCP-/DNS-Schnittstelle oder statischen DNS-Einträgen
  startet der Helper dnsmasq, sonst wird er deaktiviert.

### Statische DHCP-Leases (Tab "DHCP > Statische Leases") und DNS-Einträge (Tab "DNS > DNS-Server")

- **Statische DHCP-Leases**: Tabelle + Formular „Neue statische Lease“;
  Felder Interface (nur Interfaces mit aktivem DHCP-Server und statischer
  IPv4-Adresse), MAC-Adresse, IPv4-Adresse und optional Hostname.
  Validierung: MAC-Format, IP im Interface-Subnetz, nicht Router-/Netz-/
  Broadcast-Adresse, MAC und IP pro Interface eindeutig. Bearbeiten/Löschen
  über die Tabellenaktionen; Änderungen werden erst mit **Anwenden** aktiv.
  dnsmasq-Ausgabe: `dhcp-host=<mac>,<ip>[,<hostname>]`. Die Lease-Datei
  `/var/lib/misc/dnsmasq.leases` wird im Tab **DHCP > Aktuelle Leases**
  angezeigt.
- **Statische DNS-Einträge**: Tabelle + Formular „Neuer statischer
  DNS-Eintrag“; Felder Name (Hostname/FQDN), Typ `A`, `AAAA` oder `CNAME`,
  Wert (Verwaltung im Tab **DNS-Server** unter `/dns?tab=server`). Validierung: gültiger DNS-Name, IPv4/IPv6 passend zum Typ, CNAME
  nicht auf sich selbst und nicht mit A/AAAA desselben Namens kombiniert;
  pro Name max. ein A- und ein AAAA-Eintrag. dnsmasq-Ausgabe:
  `host-record=<name>,<ipv4>,<ipv6>` bzw. `cname=<name>,<ziel>`.
  Einträge werden über dnsmasq auf Interfaces mit aktiviertem DNS beantwortet
  (Firewall öffnet DNS nur auf diesen Interfaces).
- Beide Listen liegen in `/etc/scutarius/interfaces.json` (`dhcp_static`,
  `dns_static`, State-Version 4); die Vorschau zeigt die erzeugte
  dnsmasq-Konfiguration. Test:
  ```bash
  sudo cat /etc/dnsmasq.d/scutarius.conf
  dnsmasq --test -C /etc/dnsmasq.d/scutarius.conf
  # Beispielabfrage gegen br0 (dnsmasq lauscht auf 192.168.88.1):
  dig @192.168.88.1 printer.lab A      # falls dnsutils installiert
  dig @192.168.88.1 alias.lab A
  ```

### Anwenden und bestätigen

1. Änderungen speichern → Vorschau von Netplan, dnsmasq und nftables
2. **Aenderungen anwenden** → 120 s Bestätigungsfenster
3. Bestätigen per GUI-Button **oder** Konsole:
   ```bash
   sudo scutarius-ctl net status
   sudo scutarius-ctl net confirm <TOKEN>
   sudo scutarius-ctl net rollback
   ```
4. Ohne Bestätigung: automatischer Rollback (Netz, Firewall, dnsmasq, State)

Bei Änderung der Management-IP startet scutarius auf der neuen Adresse neu.
Wenn die GUI nicht erreichbar ist, auf der VirtualBox-Konsole bestätigen oder
zurückrollen.

### Aktuelles Beispiel

- `br0` (Bridge, Mitglied `dmz0` = dritte VM-NIC am Internal Network `dmz`):
  `192.168.88.1/24`, `fd00:88::1/64`, Zone DMZ, DHCP `.100-.200`, DNS an
- `lan0.20` (VLAN auf `lan0`): `192.168.20.1/24`, Zone IoT
- `vxlan100` (VXLAN auf `lan0`): `10.100.0.1/24`, `fd00:100::1/64`,
  Local `192.168.56.10`, Remote `192.168.56.11`, VNI 100, MTU 1450 (max.
  Parent 1500 − 50), DF an
- Management: `lan0`, `192.168.56.10`

Weitere VMs im VirtualBox-Internal-Network `dmz` erhalten per DHCP eine
Adresse und können über die DMZ ins Internet (kein Zugriff ins LAN).

### Tests

```bash
sudo bash /opt/fw-install/provision/tests/dhcp-netns.sh br0
```

---

## Backup & Restore

Wichtigste Dateien:

```bash
sudo tar -czf /root/fw01-backup-$(date +%F).tar.gz \
  /etc/scutarius /etc/netplan /etc/dnsmasq.d /etc/nftables.conf \
  /etc/wireguard /etc/swanctl /etc/ocserv /etc/pam.d/ocserv \
  /etc/nsswitch.conf /var/lib/extrausers /etc/chrony /etc/fail2ban \
  /etc/ssh/sshd_config.d /etc/keepalived /etc/bridge-stp.conf \
  /usr/local/sbin/scutarius-l2-apply /etc/systemd/system/scutarius-l2.service
```

Wiederherstellen: VM neu provisionieren, dann Dateien zurückkopieren und
`interfaces-apply`, `firewall-apply`, `wg-apply`, `ipsec-psk-apply`,
`ipsec-reload`, `ocserv-apply` ausführen. Für Netzwerkänderungen liegen automatische Backups
unter `/etc/scutarius/backups/net-*`; der Rollback lässt sich per
`sudo scutarius-ctl net rollback` auslösen, solange eine Bestätigung offen ist.

Alternativ: VM-Snapshot in VirtualBox (GUI → Snapshots) vor Änderungen.

---

## Scutarius 0.0.1_dev - Branding und Listen-Add-Panels

- Sidebar/Login zeigen oben Logo und Hostname, darunter **Scutarius by Inboxes**
  und `0.0.1_dev`. Dienst, Benutzer, Verzeichnisse, Helfer und Generatoren heißen
  `scutarius` (z. B. `systemctl status scutarius`, `/etc/scutarius`, `/opt/scutarius`,
  `/usr/local/sbin/scutarius-root`).
- Listen-Seiten zeigen Anlegeformulare erst nach Klick auf **+ Hinzufügen**; das
  Panel ist standardmäßig geschlossen, auch wenn die Liste leer ist. Für die
  Typauswahl bei Interfaces und Zertifikaten öffnet sich zuerst die Auswahl,
  danach das passende Formular.
- Eine bestehende Installation wird beim nächsten `scripts/provision.ps1` migriert;
  Zustände, CA/TLS/Zertifikate, VPN-Daten, Benutzer und Audit-Log bleiben erhalten.
  Der Root-Helfer `interfaces-l2-regenerate` stellt den L2-Helfer ohne Netzwerk-Apply
  neu her.

## Phase 24 - WireGuard-Keys/Peers und OpenConnect-Benutzer bearbeiten

- **WireGuard-Interface**: Beim Anlegen/Bearbeiten koennen `Public Key` und `Private Key`
  (Base64, 44 Zeichen) gesetzt werden. Beide leer = automatisches Paar beim Anlegen bzw.
  bestehende Dateien behalten beim Bearbeiten. Private Key ohne Public Key leitet den
  Public Key ab; ein nicht passender Public Key wird mit Fehlermeldung abgelehnt. Die
  Schlüssel liegen im State und werden nach `/etc/wireguard/<name>.key` sowie
  `/etc/scutarius/wg-<name>.pub` geschrieben und sofort per `wg syncconf` angewendet.
- **Peers**: In der Peer-Liste oder auf der Peer-Seite `Bearbeiten` waehlen. Aenderbar
  sind Name, Interface, Adresse, Full/Split-Tunnel, Split-Netze, DNS sowie Public-,
  Private- und Preshared-Key (PSK leeren entfernt ihn). Validierung und Apply wie beim
  Anlegen; Audit `wireguard.peer.update`.
- **OpenConnect**: Bei lokalen Benutzern `Bearbeiten` waehlen, Gruppe aendern und optional
  ein neues Passwort (mindestens 8 Zeichen, zweimal) setzen. Leeres Passwort behaelt das
  bisherige; der Benutzername ist read-only. Audit `openconnect.user.update`.

## Ersteinrichtungs-Assistent (Phase 25, historisch - GUI in Phase 43 entfernt)

In Phase 25 fuehrte die WebGUI beim ersten Start auf `/installer`. Seit
Phase 43 fragt der Konsolen-Installer alle Felder inklusive DHCP/DNS ab und
schreibt den uebernommenen State; `/installer` leitet nur noch auf
`/interfaces` um. Die folgende Beschreibung dokumentiert das damalige Verhalten.

Beim ersten Start (solange `/etc/scutarius/interfaces.json` noch nicht
`adopted: true` enthält) fuehrte die WebGUI nach der Anmeldung automatisch auf
`/installer`. Der Assistent arbeitet in vier Schritten:

1. **Hostname/FQDN und WAN**: Hostname (kurz), FQDN (muss mit dem Hostnamen
   beginnen), WAN-Interface sowie DHCPv4 oder statische WAN-Adressen inkl.
   optionaler Gateways.
2. **Management**: optional ein dediziertes Management-Interface per Name oder
   aktiver Link-Erkennung (`__auto__`) mit IPv4-/IPv6-Adresse. Ohne dediziertes
   Interface liegt das Management auf LAN; mit dediziertem Interface wird die
   Zone `mgmt` fuer SSH/GUI verwendet und die LAN-Zone verliert die
   Management-Freigabe.
3. **LAN/Bridge**: LAN als physisches Interface, vorhandene Bridge oder per
   Link-Erkennung; optional neue Bridge (Name, Mitglieder per Auswahl oder
   aktiver Link-Erkennung, weitere Mitglieder dynamisch hinzufuegbar) sowie
   LAN-IPv4/IPv6. Ungenutzte NICs bleiben zunaechst unkonfiguriert in DMZ.
4. **Pruefen & uebernehmen**: Vorschau validiert Netplan, dnsmasq und Firewall;
   die Uebernahme schreibt `/etc/netplan/60-scutarius.yaml`, `interfaces.json`,
   `config.json` (u. a. `site_name`, `hostname`, `fqdn`, `wan_if`, `lan_if`,
   `lan_ip`, `lan_net`, `wg_endpoint`), setzt den Systemhostnamen und startet den
   bestehenden 120-s-Bestaetigungs-/Rollback-Flow.

Der Root-Helfer bietet dafuer die validierten Aktionen `installer-plan`
(lesende Vorschau) und `installer-apply`; die Payload wird in
`webgui/app/installer.py` geprueft. Vor der ersten Uebernahme ist der
Ersteinrichtungs-Assistent erreichbar; danach leitet `/installer` auf
`/interfaces` um. Ein bereits uebernommenes Netzwerk wird nicht ueberschrieben.

### Tests

```bash
/opt/scutarius/venv/bin/python tests/phase25_unit.py
SCUTARIUS_ADMIN_PASSWORD='<Passwort>' python3 tests/phase25_live.py
```

## Phase 26 - WireGuard-Interface-MTU

- **GUI**: In den Formularen für WireGuard-Interface anlegen und bearbeiten gibt es
  das optionale Feld **MTU** (576-65535, leer = automatisch); die Interface-Liste
  zeigt die konfigurierte MTU bzw. `MTU automatisch`.
- **State**: `wireguard.json` speichert `mtu` optional pro Interface als Integer.
  Normalisierung prüft 576-65535 (leer/`None` entfernt den Wert); Legacy-Interfaces
  ohne MTU bleiben unverändert. Audit `wireguard.interface.{add,update}` enthält
  den MTU-Wert.
- **Apply**: `render_interface_conf()` schreibt `MTU = <Wert>` in die wg-quick-Datei
  `/etc/wireguard/<name>.conf`; die Fast-Config bleibt ohne MTU. `apply_wireguard()`
  setzt die MTU live per `ip link set dev <name> mtu <Wert>` und startet beim
  Entfernen einer zuvor gesetzten MTU `wg-quick@<name>` neu, damit der automatische
  Standard wiederhergestellt wird. Rollback umfasst die Konfigurationsdateien.
- **Tests**: `tests/phase26_unit.py` und `tests/phase26_live.py`.

## Phase 27 - OpenConnect-Feinschliff

- **LDAP-/AD-Zuordnungen bearbeiten**: Route `/openconnect/ldap/users/update`,
  Formular `#edit-ldap-user` (Benutzername + VPN-Gruppe), Bearbeiten-Link in der
  Tabelle, case-insensitive Duplikatprüfung, Audit `openconnect.ldap.user.update`.
- **RADIUS-Zuordnungen bearbeiten**: Route `/openconnect/radius/users/update`,
  Formular `#edit-radius-user` (Benutzername + VPN-Gruppe), Bearbeiten-Link,
  Duplikatprüfung, Audit `openconnect.radius.user.update`.
- **TOTP-Einträge bearbeiten**: Route `/openconnect/totp/update`, Formular
  `#edit-totp` (Benutzername, Beschreibung, optional neues Secret), Audit
  `openconnect.totp.update`; leeres Secret behält das bisherige, neues Secret
  aktualisiert `created_at`.
- **Lokale Benutzer umbenennen**: Optionales Feld **Neuer Benutzername** im
  Bearbeiten-Formular; Root-Helfer `ocserv-user-rename` aktualisiert `ocpasswd`,
  `extrausers` und einen vorhandenen TOTP-Eintrag, wendet `ocserv-apply` an und
  trennt alte Sitzungen. Bei Fehlern wird die Umbenennung zurückgenommen;
  Kollisionen mit existierenden oder Systembenutzern werden abgelehnt.
- **Tests**: `tests/phase27_unit.py` und `tests/phase27_live.py`.

## Phase 28 - WireGuard-Feinschliff

- **Schlüsselrotation**: Aktionen `/wireguard/interface/rotate-key` und
  `/wireguard/peer/rotate-key` erzeugen ein neues Paar, aktualisieren State/
  Dateien und wenden die Konfiguration an; Audit `wireguard.interface.rotate_key`
  und `wireguard.peer.rotate_key`.
- **Import/Export**: `/wireguard/export` liefert das JSON-Exportformat
  (`scutarius-wireguard-export`, Version 1) mit Interfaces/Peers inkl. Keys;
  `/wireguard/import` prüft hochgeladene Dateien (max. 2 MB) und übernimmt sie
  mit Rollback. Audit `wireguard.export`/`wireguard.import`.
- **Read-only**: `/wireguard`, `/wireguard/peer/<id>` blenden Schlüssel,
  Client-Konfiguration/QR, Export/Import und Änderungen aus; Config-Download und
  Export werden für Read-only abgelehnt.
- **Tests**: `tests/phase28_unit.py` und `tests/phase28_live.py`.

## Phase 29 - Backup-Zeitplan und Retention-Policy

- **GUI/State**: Karte **Zeitgesteuerte Backups & Aufbewahrung** im Backup-Tab;
  `/system/backup/schedule` und `/system/backup/schedule/run`; State
  `/etc/scutarius/backup-schedule.json` (Aktiviert, Intervall 1–168 h,
  Retention 1–1000, System/Geheimnisse, letzter Lauf/Backup/Fehler).
- **Helfer/Systemd**: `config-backup-status`, `config-backup-apply`,
  `config-backup-run`; generierte Units `scutarius-config-backup.service` und
  `scutarius-config-backup.timer` (`OnActiveSec`/`OnUnitActiveSec`).
  `config-backup-run` erstellt ein Backup und räumt auf `retention_keep` auf.
- **Backup-Inhalt**: `backup-schedule.json` ist in der State-Allowlist enthalten;
  Restore warnt, dass der Timer erneut angewendet werden muss.
- **Tests**: `tests/phase29_unit.py` und `tests/phase29_live.py`.

## Phase 30 - IPsec nur Site-to-Site, VTI oder Policy pro Verbindung

- **Kein Roadwarrior/keine Vorlagen mehr**: `20-connections.conf` wurde entfernt
  (Provisioning löscht Altbestände); `rw-ikev1`/`rw-ikev2`/`rw-pool` werden nicht
  mehr erzeugt. `provision/strongswan/scutarius.conf` wird als
  `/etc/strongswan.d/scutarius.conf` installiert (`install_routes = no`,
  connmark-Plugin deaktiviert).
- **Modus pro LAN-to-LAN-Verbindung**: `s2s.normalize_connection()` speichert
  `mode` (`vti` Standard oder `policy`), `vti_if` (auto `vti-<Name>`, max. 15
  Zeichen) und `mark` (auto eindeutig 50000–59999; nur VTI). `render_connections()`
  schreibt `mark_in`/`mark_out` nur für VTI-Verbindungen.
- **VTI-Apply**: `ipsec_s2s_apply()` ruft `_ipsec_reconcile_vti()` auf (Remote-IPv4
  auflösen, lokale IPv4 per Route/WAN, `ip link add ... type vti ... key`,
  `disable_policy=1`, `ip route replace <remote_ts> dev <vti_if>`), lädt
  strongSwan, wendet die Firewall an und aktualisiert Multi-WAN-Ausnahmen.
  Deaktivierte/gelöschte Verbindungen entfernen ihre VTI-Interfaces/Routen.
- **Policy-Modus**: keine VTI-Objekte/mark-Zeilen; `rules.py` nimmt
  `ipsec_policy_nets` für NAT-Ausnahmen (inkl. Multi-WAN-Skript) sowie seit
  Phase 82 `ipsec_policy_conns` für `ipsec in`-basierte Forward-Freigaben mit
  `remote_ts`/`local_ts` auf; UI-Formular und Liste zeigen Modus/VTI/Mark.
- **Tests**: `tests/phase30_unit.py` und `tests/phase30_live.py`.

## Phase 31 - OpenConnect ohne Standard-Benutzer

- **Provisioning**: `install.sh` legt keinen OpenConnect-Benutzer und kein
  Standardpasswort mehr an (`OC_USER`/`OC_PASS` entfernt); `/etc/ocserv/ocpasswd`
  wird nur bei fehlender Datei leer mit `0640 root:ocserv` erstellt, bestehende
  Benutzer bleiben erhalten. `verify.sh` prüft leere ocpasswd bzw. vorhandene
  Benutzer ohne festen `vpnuser`.
- **GUI/Helfer**: Die OpenConnect-Seite bewirbt keinen Standardbenutzer;
  `_ensure_ocserv_passwd()` erzeugt weiterhin nur eine leere Datei. Lokale
  Benutzer werden ausschließlich explizit über die GUI/Helfer angelegt.
- **Tests**: `tests/phase31_unit.py` und `tests/phase31_live.py`.

## Phase 32 - Interaktiver Konsolen-Installer und Pre-Installations-Backup

- **Interaktivität**: `provision/install.sh` startet bei Terminal-Eingabe
  (`-t 0` und `-t 1`, `SCUTARIUS_INTERACTIVE=auto`) automatisch den Assistenten
  aus `provision/console_wizard.sh`; `--interactive`/`--non-interactive`
  erzwingen den Modus. `--help`, `--dry-run`, `--backup-only` und `--update`
  stehen zur Verfügung. Nicht-interaktiv bleiben Umgebungsvariablen und
  Defaults aktiv. `--update` erkennt eine bestehende Installation an
  `/etc/scutarius/config.json` und `users.json`, liest die gespeicherten Werte
  ohne Abfragen, erstellt ein Pre-Installations-Backup und aktualisiert
  Pakete/Code/Helfer/Units/Dienste; Konfiguration, Benutzer, Zertifikate,
  States und die bestehende venv bleiben erhalten. Ein belegter APT-/DPKG-Lock
  wird bis 180 s abgewartet.
- **Abfragen**: erkannte Interfaces (Nummer/Name, Status, MAC, IPv4,
  Default-Route), Hostname/FQDN, WAN/LAN, LAN-IP/-Netz, optional Bootstrap-
  Netplan (WAN DHCP oder statisch mit Gateway/DNS; sichert bestehende
  Netplan-Dateien, prüft `netplan generate/apply`, rollt Dateien bei Fehler
  zurück; SSH-Vorgabe Nein), GUI-Port (1024–65535, nicht 443), Admin-Benutzer
  und optionales Admin-Passwort (verdeckt, Bestätigung, leer = zufällig).
  **WireGuard und IPsec werden nicht abgefragt**; beide sind standardmäßig
  deaktiviert und werden erst in der WebGUI konfiguriert. Zusammenfassung mit
  Bestätigung vor Start, SSH-Key-Warnung vor dem Deaktivieren der
  Passwort-Anmeldung.
- **Pre-Installations-Backup**: `create_preinstall_backup()` erstellt vor jeder
  Installation (auch nicht-interaktiv) ein `0600 root:root`-Archiv unter
  `/var/backups/scutarius/preinstall-<zeitstempel>.tar.gz` inkl. Symlink
  `preinstall-latest.tar.gz`; Inhalt: `/etc/scutarius` (State, PKI, TLS,
  Backups), Netplan, WireGuard, swanctl/strongSwan, ocserv/PAM, nftables,
  dnsmasq, Suricata, FRR, chrony, keepalived/radvd/kea, fail2ban, SSH, hosts/
  hostname/nsswitch, extrausers, systemd-Unit-Dateien und Helfer. `--backup-only`
  erstellt nur dieses Backup.
- **Konfigurationsübernahme**: `SCUTARIUS_HOSTNAME`/`SCUTARIUS_FQDN` (Default
  `fw01`/`fw01.lan`) fließen in die initiale `config.json` und das
  Initial-TLS-Zertifikat ein; `GUI_PORT` wird in `config.json` übernommen.
  Bestehende State-Dateien werden weiterhin nicht überschrieben.
- **Tests**: `tests/phase32_unit.py` und `tests/phase32_live.py`.

## Phase 33 - WireGuard und IPsec standardmäßig deaktiviert

- **WireGuard (Neuinstallation)**: `install.sh` legt `wireguard.json` mit
  deaktiviertem `wg0` an (`enabled: false`) und erzeugt/startet erst bei
  Aktivierung Schlüssel und `wg-quick@wg0`; bestehende Zustände bleiben
  unverändert. `config()` liefert `enabled` je WireGuard-Interface, `rules.py`
  öffnet Ports/Forward-/Management-Regeln nur für aktivierte Interfaces.
- **IPsec (Neuinstallation)**: kein automatisch erzeugter IPsec-PSK und kein
  automatischer strongSwan-Start mehr; `ipsec.json` startet mit leerem PSK und
  ohne Verbindungen. `config()` setzt `ipsec_configured` (PSK gesetzt oder
  Verbindungen vorhanden); `rules.py` öffnet UDP 500/4500/ESP/AH sowie
  VTI/Policy-Regeln nur bei konfiguriertem IPsec. `apply_psk`, `ipsec_reload`,
  `ipsec_s2s_apply` und `ipsec_status` berücksichtigen den deaktivierten Zustand
  (strongSwan gestoppt, keine VTI-Objekte); das Speichern eines PSK oder einer
  ersten Verbindung in der GUI aktiviert Dienst und Firewall automatisch.
  Bestehende IPsec-Konfigurationen bleiben beim Re-Provisioning aktiv.
- **Installer**: keine Abfragen für WireGuard/IPsec mehr; Zusammenfassung und
  Abschlussausgabe zeigen den Standardzustand „deaktiviert“ (bzw. Aktivierung,
  wenn bestehende Konfiguration/environment vorhanden ist). `install.sh`- und
  `verify.sh`-Prüfungen berücksichtigen aktive/inaktive VPNs.
- **Tests**: `tests/phase33_unit.py` und `tests/phase32_unit.py`.

## Phase 34 - OpenConnect mit IPv6

- **Global/State**: `openconnect.json` erhält optional `ipv6_network` (ULA
  `fc00::/7`, Präfix `/48`–`/64`, leer = aus); DNS akzeptiert IPv4 und IPv6.
  Bestehende Zustände ohne Feld bleiben IPv4-only.
- **Gruppen**: `openconnect-groups.json` erhält pro Gruppe optional
  `ipv6_network` (ULA `/48`–`/112`); bei aktivem globalem IPv6 werden fehlende
  Gruppenpools deterministisch als nächstes freies `/64` vergeben
  (`suggest_group_ipv6_network`), Pools müssen im globalen Netz liegen und
  dürfen sich nicht überschneiden. `routes`, `no_routes` und `dns` akzeptieren
  IPv4 und IPv6. Gruppen-Filter akzeptieren IPv6-Ziele und `icmpv6`; IPv6-Regeln
  benötigen einen IPv6-Pool bzw. aktives globales IPv6.
- **ocserv/Root-Helper**: `render_config` schreibt `ipv6-network = <global>` und
  `ipv6-subnet-prefix = 128`; `render_group_config` schreibt
  `ipv6-network = <gruppenpool>` + `ipv6-subnet-prefix = 128` sowie IPv6-Routen,
  -Ausnahmen und DNS (nur bei aktivem globalem IPv6). Clients erhalten je eine
  Adresse (`/128`). Split-Tunnel-Auto-Routen umfassen auch interne IPv6-Netze
  der Nicht-WAN-Interfaces; IPv6-Pools werden gegen reservierte interne
  IPv6-Netze geprüft.
- **Firewall**: `rules.py` rendert Gruppenfilter mit `ip6 saddr`/`ip6 daddr`,
  `icmpv6` als `ip6 nexthdr ipv6-icmp` und Default-Deny für beide Pools. Bei
  aktivem OpenConnect-IPv6 entsteht `table ip6 nat` mit NAT66-Masquerade des
  globalen IPv6-Pools pro WAN-Interface (`openconnect ipv6 nat`).
- **GUI**: Globales IPv6-Feld und DNS-Hinweis im Server-Tab, IPv6-Poolfeld im
  Gruppenformular (mit Auto-Pool-Vorschlag), IPv6-Beispiele bei Routen/DNS,
  Zielvalidierung und `icmpv6` im Filterformular; Gruppenübersicht zeigt beide
  Pools. Installer-Defaults setzen `ipv6_network: ""`.
- **Tests**: `tests/phase34_unit.py` und `tests/phase34_live.py` (u. a. echter
  OpenConnect-Client erhält IPv6-Adresse, Split-Route, No-Route und IPv6-DNS).

## Phase 35 - Prefix-Listen fuer BGP und OSPF anwenden

- **BGP**: Neighbor-State/Formular um `prefix_list_in` und `prefix_list_out`
  erweitert; Validierung gegen existierende Prefix-Listen inkl. Familien-
  passung (IPv4-Neighbor = IPv4-Liste, IPv6-Neighbor = IPv6-Liste). Renderer
  schreibt `neighbor <peer> prefix-list <name> in|out` in der jeweiligen
  Address-Family; Route-Maps bleiben kombinierbar. Neighbor-Tabelle zeigt
  Prefix-List- und Route-Map-Filter als Badges.
- **OSPFv2/OSPFv3**: neue Area-Filter-Listen `ospf.area_filters` bzw.
  `ospf6.area_filters` mit Area, Richtung `in`/`out`, Prefix-Liste,
  Beschreibung und aktiv; Validierung auf existierende Liste, Familien-
  passung (IPv4 fuer OSPFv2, IPv6 fuer OSPFv3) und Eindeutigkeit pro Area und
  Richtung. Renderer schreibt `area <area> filter-list prefix <name> in|out`.
  GUI-Karten **OSPFv2 Area-Filter** und **OSPFv3 Area-Filter** mit Erklaerung
  der Richtungen und Anlegen/Loeschen; Hinweise bei Redistribution/Route-Maps.
- **Referenzschutz**: Prefix-Listen, die von BGP-Neighbors oder Area-Filtern
  verwendet werden, lassen sich nicht mehr loeschen (Normalisierung lehnt ab).
- **Doku/Wiki**: Anwendungsbeispiele fuer BGP-Filter und OSPF-Area-0-Sperre
  privater Netze in OPERATIONS, README und Wiki (DE/EN).
- **Tests**: `tests/phase35_unit.py` und `tests/phase35_live.py` (WebGUI,
  Referenz-/Familienpruefung, FRR-Apply und laufende FRR-Konfiguration,
  Cleanup mit exakter Wiederherstellung von `routing.json` und `frr.conf`).

## Phase 36 - Installer-Fix fuer reale Interface-Namen

- **Ursache**: Auf Neuinstallationen schrieb `install.sh` `suricata.json` mit
  festem `ids_interface: "wan0"`. Bei realen NIC-Namen (z. B. `enp1s0`,
  `enp2s0`) lehnte der Root-Helfer den Suricata-Zustand beim ersten
  `firewall-apply` ab (`IDS-Interface 'wan0' ist nicht konfiguriert`), obwohl
  Suricata im IPS-Modus lief und das IDS-Interface inaktiv war.
- **Seed/Reparatur**: `install.sh` seedet `suricata.json` mit dem konfigurierten
  WAN-Interface (`config.json`/`WAN_IF`). Bestehende IPS-Zustände mit altem
  oder nicht mehr vorhandenem `ids_interface` werden beim Provisioning auf ein
  bekanntes Interface (bevorzugt das konfigurierte WAN) normalisiert und
  zurückgeschrieben; im IDS-Modus bleibt die strenge Prüfung erhalten.
- **Root-Helfer**: `_known_network_interfaces()` beginnt mit `wan_if`/`lan_if`
  aus `config.json` und ergänzt Interface-State bzw. Systeminventar sowie
  `wg0`; der konfigurierte WAN-Name ist damit auch vor der ersten
  Netzwerk-Übernahme bekannt.
- **SSH-Härtung**: `systemctl reload ssh` wird nur bei aktivem `ssh.service`
  ausgeführt; bei aktivem `ssh.socket` (Standard auf Ubuntu 26.04) läuft kein
  Reload eines inaktiven Dienstes – die neue `sshd_config` gilt automatisch ab
  der nächsten SSH-Verbindung. `verify.sh` prüft `ssh.service` oder
  `ssh.socket` als aktiv.
- **Tests**: `tests/phase36_unit.py`, `tests/phase37_unit.py`;
  `tests/phase6_unit.py` unverändert grün.

## Phase 38 - Eigener DHCP-Menüpunkt, aktuelle Leases und DNS pro Interface

- **DHCP-Seite** (`/dhcp`): Sidebar-Punkt **DHCP** mit Tabs **DHCPv4-Server**,
  **IPv6-Server (SLAAC/DHCPv6)**, **Statische Leases** und **Aktuelle Leases**
  (`dhcp.html` mit Partials `dhcp_v4_panel.html`, `dhcp_ipv6_panel.html`,
  `dhcp_static_panel.html`, `dhcp_leases_panel.html`; `app.js` schaltet die
  Tabs). Der Interface-Editor konfiguriert kein DHCP/DNS mehr und bewahrt
  bestehende `dhcp_server`-/`dns`-Werte beim Speichern.
- **Leases**: `leases.py` parst dnsmasq (`/var/lib/misc/dnsmasq.leases`) und
  Kea-Memfile (`/var/lib/kea/kea-leases6.csv`) ohne Schreibzugriff; der
  Root-Helfer `dhcp-leases` liefert aktive IPv4-/IPv6-Leases inkl. Interface-
  Zuordnung, Ablauf/Restlaufzeit und Dienststatus. Abgelaufene und historische
  Kea-Einträge (State ≠ 0) werden gefiltert.
- **DNS pro Interface**: Karte **DNS-Server pro Interface** im DNS-Server-Tab
  (`POST /dns/interface`); Altlinks `/interfaces?tab=dns` bzw. Lease-/DNS-Edit-
  Links leiten auf `/dhcp` bzw. `/dns?tab=server` um.
- **Tests**: `tests/phase38_unit.py`, aktualisierte `tests/phase22_unit.py`,
  `tests/phase23_unit.py`, `tests/phase33_unit.py`, `tests/app_smoke.py`;
  Live-Prüfung auf VM (Routen, Formulare, Lease-Parser, State-Restore).

## Phase 101 - rsyslog/Custos unter Suricata-IPS

- **Betrieb**: Im IPS-Modus werden rsyslog-Verbindungen symmetrisch von der
  NFQUEUE ausgenommen (Conntrack-Mark `0x40000000` in `ips_output`/`ips_input`).
  Vorher verwarf Suricata die eingehende SYN-ACK als Midstream-Flow, wodurch
  neue rsyslog-/Custos-Verbindungen mit `Connection timed out` haengen
  blieben. `verify.sh` prueft die Regeln.
- **Version**: 0.8.62. **Tests**: `tests/phase101_unit.py`, VM-Test.

## Phase 100 - DHCP-Option Default-Route (an/aus) pro Interface

- **Interface**: Bei aktivem DHCPv4-/DHCPv6-Client erscheint im Interface-
  Formular **Default-Route (DHCP)** mit **An/Aus**. **Aus** setzt
  `dhcp4-overrides`/`dhcp6-overrides` mit `use-routes: false`; Adresse und DNS
  kommen weiterhin per DHCP, DHCP-Routen werden nicht uebernommen.
- **Version**: 0.8.62. **Tests**: `tests/phase100_unit.py`, Browser-/VM-Pruefung.

## Phase 99 - Hot-Add-NICs bleiben unmanaged

- **Betrieb**: Hot-added oder nicht in Scutarius konfigurierte NICs bleiben
  durch `/etc/systemd/network/99-scutarius-unmanaged.network` (`Unmanaged=yes`)
  unmanaged und erhalten kein DHCP/keine Default-Route. Nach dem Hinzufuegen
  einer NIC im Betrieb genuegt **Interfaces -> Aktualisieren** (Seiten-Reload),
  um sie unter **Interface hinzufuegen** zu sehen; ein Neustart ist nicht
  noetig. `sudo networkctl reload` wendet die Catch-all-Datei auch auf bereits
  vorhandene unkonfigurierte NICs an und entfernt deren DHCP-Adresse/Route.
- **Version**: 0.8.62. **Tests**: `tests/phase99_unit.py`, Hot-Add-Test auf VM,
  Browser-/Verify-Pruefung.

## Phase 98 - Installer beruecksichtigt Cluster-Rolle

- **Update auf Cluster-Nodes**: `install.sh --update` prueft die Cluster-Rolle
  und startet `dnsmasq` auf dem Standby nicht; anschliessend gleicht
  `scutarius-root cluster-vrrp-notify` die Master-only-Dienste und conntrackd
  mit der VRRP-Rolle ab.
- **Version**: 0.8.62. **Tests**: `tests/phase98_unit.py`, Zwei-Node-VM-Test,
  rollierendes Update `0.8.58 -> 0.8.62`.

## Phase 97 - Installer-Backup-Fix fuer rollierendes Update

- **Rollierendes Update**: Das Pre-Installations-Backup ueberspringt die
  volatilen Runtime-Dateien `cluster-runtime.json` und `pending.json` und
  wiederholt den tar-Lauf bei Bedarf bis zu fuenfmal; damit funktioniert
  `install.sh --update` auch bei laufenden Cluster-Sync-Timern.
- **Version**: 0.8.62. **Tests**: `tests/phase97_unit.py`, Zwei-Node-VM-Test,
  rollierendes Update `0.8.56 -> 0.8.62`.

## Phase 96 - Cluster-Nachbesserungen und Zwei-Node-Anleitung

- **Betrieb**: Die im Zwei-Node-Test gefundenen Fehler sind behoben (siehe
  `docs/CLUSTER-SETUP.md` Abschnitt 5): Standby haelt DNS/DHCP/RA/Kea/ndppd
  aus, Host-Pinning nutzt die Sync-Peer-IP, conntrackd uebernimmt Eintraege
  beim Failover in den Kernel, `notify_stop`/`notify_fault` erzwingen Backup,
  manueller Wechsel ist prioritaetsbewusst, deaktivierte Buttons bleiben
  deaktiviert, `verify.sh` prueft Cluster-Rollen.
- **Anleitung**: `docs/CLUSTER-SETUP.md` (Adressplan, VM-Klon, Sync-Netz,
  VRRP, Cluster-Konfiguration, Tests, Troubleshooting, Grenzen).
- **Version**: 0.8.62. **Tests**: `tests/phase96_unit.py`,
  Zwei-Node-VM-Test, rollierendes Update `0.8.56 -> 0.8.62`.

## Phase 95 - 2-Node-Cluster (VRRP, Config-/Lease-/Fail2ban-Sync, conntrackd)

- **Konfiguration**: **System → Cluster** (`/system?tab=cluster`). Node-ID,
  Rolle, Peer-Host/Port, Sync-Interface/-IPs, Peer-Public-Key,
  Peer-SSH-Host-Key (Button **Host-Key scannen**), Sync-Intervall, Historie,
  Lease-/Fail2ban-/conntrackd-Schalter. Cluster-Key wird beim Speichern in
  `/etc/scutarius/cluster/` erzeugt; der Peer-Public-Key wird als
  eingeschraenkter `authorized_keys`-Eintrag (`from=`, `command=`,
  `restrict`) hinterlegt. Sudoers-Eintrag
  `/etc/sudoers.d/81-scutarius-cluster` erlaubt `fwadmin` nur
  `scutarius-root cluster-receive`.
- **VRRP**: **Interfaces → VRRP** um Unicast, Unicast-Peers, Track-Interfaces
  und Health-Check (Ping/TCP) erweitert; `router_id` = Hostname; Notify-Hook
  startet/stoppt DNS/DHCP/RA/Kea/ndppd nur auf dem Master. Manueller Wechsel
  ueber **System → Cluster** oder `scutarius-root cluster-switch` (setzt
  Force-Backup-Flags; vorher finaler Lease-Abgleich und Peer-Freigabe).
- **Shared Config Sync**: Master pusht nach jedem Apply (Hintergrund),
  per Timer (Standard 60 s), beim Boot und manuell. Archiv mit Manifest/
  SHA-256/Historie; Empfaenger (Standby) merged Overlays, wendet nur
  geaenderte Module an, sichert Historie (`/etc/scutarius/cluster/history`,
  Rollback in der UI) und rollt bei Fehlern zurueck. Standby-POSTs fuer
  gemeinsame Konfiguration werden mit Hinweis abgelehnt (ausser Account,
  node-lokale Interfaces/VRRP, Cluster, Power, Update).
- **DHCP-Leases**: dnsmasq `/var/lib/misc/dnsmasq.leases` und Kea
  `/var/lib/kea/kea-leases6.csv` master→standby ueber Cluster-SSH
  (Datei-Watcher + 15-s-Timer); Standby zeigt Leases mit Herkunftshinweis;
  manueller Wechsel macht vorher einen finalen Abgleich. Peer-Ausfall: letzter
  Stand bleibt, Warnung/Retry.
- **Fail2ban**: alle aktiven Jails, bidirektionaler Abgleich (Log-Watcher +
  15-s-Timer), Unban gewinnt, Bans werden per `fail2ban-client` gesetzt und
  in der Fail2ban-DB persistiert.
- **conntrackd/Firewall**: `conntrackd` (FTFW/UDP) ueber das Sync-Interface
  zwischen lokaler und Peer-Sync-IP; Firewall erlaubt Peer-SSH und
  conntrackd-UDP nur auf dem Sync-Interface. WAN-SNAT nutzt die WAN-VRRP-VIP.
  GUI bindet Management-IP + VRRP-VIPs des Management-Interfaces.
- **Rollierendes Update**: Button **Rollierendes Update starten** (nur auf
  dem Master) prueft die neueste Version, aktualisiert den Standby ueber den
  Cluster-Kanal, wechselt nach erfolgreichem Update den Master (inkl. finalem
  Lease-Abgleich) und startet das Update des alten Masters.
- **Grenzen**: kein Fencing (Split-Brain-Warnung); VPN-Sitzungen werden nicht
  synchronisiert (WireGuard baut Handshake neu auf, OpenConnect/OpenVPN/IPsec
  reconnecten). `verify.sh` prueft Cluster-Konfiguration, Keys, Authorized-Key,
  conntrackd und Sync-Units.
- **Zwei-Node-Test/Anleitung**: Schritt-fuer-Schritt-Aufbau, Adressplan,
  Testfaelle und Troubleshooting stehen in
  [CLUSTER-SETUP.md](CLUSTER-SETUP.md). Der Test auf zwei VMs (`fw01`/`fw02`)
  deckte u. a. folgende Punkte ab: Standby-Dienste (`dnsmasq` aus), Host-Pinning
  bei getrenntem Sync-Netz, conntrackd-Commit beim Master-Wechsel,
  `notify_stop`/`notify_fault` mit eigenem Helper, prioritaetsbewusster
  manueller Wechsel, Health-Check-Failover, Standby-Read-only und
  `verify.sh` auf beiden Rollen.
- **Version**: 0.8.62. **Tests**: `tests/phase95_unit.py`, VM- und
  Browser-Pruefung.

## Phase 94 - Scutarius Custos Sender als rsyslog-Option

- **Remote-Syslog-Zieltyp**: `monitoring.json`-Ziele tragen `kind`
  (`syslog`/`custos`); Custos-Ziele erzwingen TCP und validieren ihre Quellen
  (`all`, `suricata`, `audit`, `auth`, `firewall`). Bestehende Ziele bleiben
  als `syslog` kompatibel.
- **Renderer**: Custos-konforme `imfile`-Eingaben (Tags `suricata-eve`,
  `auditd`, `custos-auth`, `custos-kern`; Facilities local0-3) und je
  Ziel/Quelle eine TCP-`omfwd`-Action mit `RSYSLOG_ForwardFormat`, eigenem
  Disk-Queue (`queue.type="Disk"`, 512m/256m, `queue.saveonshutdown="on"`,
  `action.resumeRetryCount="-1"`) und `kern.log`-Filter (`SCT_`, `scutarius:`,
  `SRC=`). Generische und Custos-Ziele koennen parallel laufen.
- **WebGUI**: Zieltyp-Auswahl im Anlegen-/Bearbeiten-Dialog, Custos-Quellen,
  Protokoll fest TCP, Badges und JS-Synchronisation; i18n DE/EN, READMEs,
  Wiki und Doku aktualisiert.
- **Version**: 0.8.62. **Tests**: `tests/phase94_unit.py`, VM- und
  Browser-Pruefung.

## Phase 93 - WebGUI-Texte bereinigt und rsyslog-Traffic ausgenommen

- **WebGUI**: Footer/Login behaupten keine LAN/VPN-Erreichbarkeit der GUI
  mehr; Dashboard-Wert `nur LAN/Management`; i18n-Eintraege bereinigt.
- **Firewall**: `meta skuid "syslog" return` in `output` (vor Filter/Logging)
  und `ips_output` (vor NFQUEUE) nimmt lokalen rsyslog-Traffic aus.
- **Suricata IDS**: `monitoring.syslog_bpf_filter()` erzeugt den
  AF_PACKET-BPF-Filter aus den Zielports aktiver Remote-Syslog-Ziele;
  `monitoring-apply`, `suricata-apply`, `_sync_suricata_home_net`, Installer
  und `verify.sh` synchronisieren ihn. Keine Log-Schleife durch Remote-Syslog.
- **Version**: 0.8.62. **Tests**: `tests/phase93_unit.py`, VM- und
  Browser-Pruefung.

## Phase 92 - Firewall-Defaults mit WAN-Zone, HIP entfernt, Listen ohne Zusatz-Scroll

- **Standardregeln**: `default_filter_rules()` liefert 19 Regeln. Forward
  invalid, established und der WAN-Drop nutzen `source_zone: "wan"`; der
  WAN-Drop ist ein IPv4-/IPv6-Paar fuer alle WAN-Interfaces. Die
  Standard-HIP-Regeln wurden entfernt (HIP bleibt fuer eigene Regeln waehlbar).
- **Migration Schema 29**: Entfernt Standard-HIP-Regeln, setzt unveraenderte
  Forward-invalid-/established-Defaults auf Quell-Zone WAN und fasst alte
  WAN-Drop-Regeln je Interface zu einem Zone-Paar zusammen; Benutzerregeln
  bleiben erhalten. Block-Log-Label unterstuetzt neue und alte WAN-Drop-IDs.
- **WebGUI**: Filter-, srcnat- und dstnat-Tabellen nutzen
  `.ds-table-wrap--grow` und wachsen mit dem Inhalt ohne zusaetzlichen
  vertikalen Scrollblock; horizontales Scrollen auf kleinen Displays bleibt.
- **Version**: 0.8.62. **Tests**: `tests/phase92_unit.py`, VM- und
  Browser-Pruefung.

## Phase 91 - OpenConnect standardmaessig deaktiviert

- **Standard**: `openconnect.default_settings()` und der Installer-Seed
  setzen `enabled: false`; ohne Aktivierung unter **OpenConnect -> Server**
  laeuft kein ocserv, die Firewall oeffnet keinen OpenConnect-Port und
  dnsmasq bindet nicht an `vpns*`. Bestehende `openconnect.json`-Zustaende
  bleiben bei `--update` erhalten.
- **Pruefung/Texte**: Installer/Wizard/Verify melden den deaktivierten
  Standard und pruefen, dass ocserv nicht laeuft; WebGUI/i18n, README und Wiki
  (Installation, Home, Funktionen/Features, OpenConnect, Betrieb/Operations)
  sind angepasst.
- **Version**: 0.8.62. **Tests**: `tests/phase91_unit.py`, VM- und
  Browser-Pruefung.

## Phase 90 - Wiki-, Installer- und WebGUI-Texte aktualisiert

- **Wiki/README**: Funktionsuebersichten, Installation, Home, IPsec, Backup,
  Routing, Betrieb/Operations aktualisiert (BGP-Filter/next-hop-self, Themes,
  Firewall-Protokolle/TCP-Flags/Rate-Limits, kein pauschales untracked-Accept,
  kein Legacy-ipsec_pool, OpenConnect-Defaults, OpenVPN-Standard aus).
- **Installer/Verify/WebGUI**: Entwicklungs-Phasennummern aus den
  Installer-/Verify-Ausgaben entfernt, NAT-/OpenVPN-/OpenConnect-Texte und
  Schema-Pruefung (>= 28) aktualisiert; WebGUI-Hinweise zu NAT, BGP-Filter und
  WireGuard-Standardwerten sowie i18n DE/EN bereinigt.
- **Version**: 0.8.62. **Tests**: `tests/phase90_unit.py`, VM- und
  Browser-Pruefung.

## Phase 89 - BGP-Filter (Route-Maps) und next-hop-self

- **Route-Maps als BGP-Filter**: Sequenz-Match unterstuetzt zusaetzlich
  Inline-Prefix (CIDR) mit optional `ge`/`le`, z. B. `0.0.0.0/0 le 24` fuer
  `dst-len <= 24` (IPv6 `::/0 le 64`). Kombination mit Prefix-Listen oder
  Community-Listen ist moeglich; Match-Kriterien einer Sequenz wirken als AND,
  mehrere Permit-Sequenzen als OR, am Ende verwirft FRR nicht passende Routen
  implizit. Fuer Inline-Prefixe erzeugt der Renderer interne Prefix-Listen
  (`scutrm_<hash>_<seq>`).
- **Familien und Sequenzen**: Route-Maps erhalten eine abgeleitete Familie
  (`ipv4`/`ipv6`/beliebig); gemischte Familien sind ungueltig, Referenzen in
  BGP-Neighbors, BGP-Networks/-Redistribution und OSPF/OSPFv3-Redistribution
  pruefen die Passung. Sequenzen lassen sich bearbeiten und per Hoch/Runter
  verschieben; die Neighbor-Auswahl heisst **BGP-Filter (Route-Map) in/out**.
- **next-hop-self**: Checkbox am BGP-Neighbor rendert
  `neighbor <adresse> next-hop-self` in der Address-Family (typisch fuer iBGP).
- **Version**: 0.8.62. **Tests**: `tests/phase89_unit.py`, VM-`vtysh -C`- und
  Browser-Pruefung.

## Phase 88 - Default-Regeln fuer ungetrackten Traffic entfernt

- **Geaendert**: Die Standardregeln `Allow untracked input traffic` und
  `Allow untracked forwarded traffic` (`ct state untracked accept`) sind nicht
  mehr Teil der eingebauten Basisregeln. Sie waren aus dem urspruenglichen
  Baseline uebernommen worden, obwohl die Appliance kein `notrack` nutzt und
  die Forward-Regel ungetrackten Traffic vor dem WAN-Drop durchgelassen haette.
- **Verhalten**: Ungetrackte Pakete werden ohne explizite Regel nicht mehr
  pauschal akzeptiert; die normale Pruefung bis Policy-Drop bzw. WAN-Drop
  greift. Im Regel-Dialog bleibt `untracked` als Connection-State waehlbar,
  um ungetrackten Traffic bewusst per eigener Regel zu erlauben.
- **Migration**: Schema 28 entfernt die alten unveraenderten Default-Regeln
  (`defconf-input-untracked`, `defconf-forward-untracked`, auch `-v6`) aus
  bestehenden `filter-rules.json`; Benutzerregeln und angepasste Defaults
  bleiben erhalten.
- **Version**: 0.8.62. **Tests**: `tests/phase88_unit.py`, VM-`nft -c`- und
  Browser-Pruefung.

## Phase 87 - Legacy-IPsec-Pool entfernt

- **Hintergrund**: Der fruehere Default `ipsec_pool: 10.20.0.0/24` war ein
  Ueberbleibsel der IPsec-Roadwarrior-Zeit und wurde ohne aktives Netz als
  NAT-Ausnahme weitergereicht.
- **Verhalten**: Die System-Masquerade nimmt nur noch IPv4-Remote-Netze
  (`remote_ts`) aktivierter policy-basierter IPsec-Verbindungen aus; ohne
  Policy-Verbindungen lautet die Regel `oifname "<wan>" masquerade`. Die
  Firewall-Seite unter NAT zeigt die aktuellen Ausnahmen oder `any`.
- **Weitere Pfade**: Multi-WAN-Masquerade, Suricata `HOME_NET`,
  WireGuard-/Interface-Reservierungen sowie Installer und Console-Wizard
  verwenden kein Legacy-`ipsec_pool` mehr; vorhandene Schluessel in alten
  `/etc/scutarius/config.json` werden ignoriert.
- **Version**: 0.8.62. **Tests**: `tests/phase87_unit.py`, VM-`nft -c`- und
  Browser-Pruefung.

## Phase 86 - Firewall-Regeln: erweiterte Protokolle, TCP-Flags und Rate-Limits

- **Protokollauswahl**: Im Filterregel-Dialog stehen zusaetzlich SCTP, GRE,
  ESP, AH, IGMP (IPv4), PIM, VRRP und **Sonstiges** mit freier
  IP-Protokollnummer (0-255) bereit.
- **TCP-Flags**: Im Tab **Protokoll & Ports** koennen TCP-Flags als
  **gesetzt** und/oder **nicht gesetzt** gewaehlt werden (nur Protokoll TCP);
  nftables erzeugt z. B. `tcp flags & (syn | ack) == syn`.
- **Rate-Limit**: Im Tab **Erweitert** begrenzt eine optionale Paketrate
  (pro Sekunde/Minute/Stunde/Tag) mit optionalem Burst die Treffer der Regel
  (`limit rate ... burst ... packets`). Ueberschreitende Pakete werden von den
  Folgeregeln geprueft.
- **Version**: 0.8.62. **Tests**: `tests/phase86_unit.py`, VM-`nft -c`- und
  Browser-Pruefung.

## Phase 85 - Theme-System mit fuenf Designs und Hell/Dunkel-Varianten

- **Theme-Auswahl**: Unter **System -> Darstellung** stehen fuenf Themes
  (Refined Flat Ops, Nightwatch, Daylight, Ironclad, Terra) mit je zwei
  Modus-Buttons (Dunkel/Hell) bereit; die Schnellwahl im Kopfbereich wechselt
  das Theme, der Sonne/Mond-Schalter den Modus.
- **Speicherung**: Browser-lokal in `localStorage` (`scutarius-design` und
  `scutarius-theme`), Anwendung vor dem ersten Paint; keine serverseitige
  Aenderung noetig.
- **Hinweis**: Jedes Theme besitzt Hell- und Dunkel-Tokens; die
  Flat-Design-Regeln (keine Gradienten/Glows/Blur/Keyframes) gelten weiter.
- **Version**: 0.8.62. **Tests**: `tests/phase85_unit.py`, Browser-Pruefung
  aller zehn Varianten.

## Phase 84 - UI-Feinschliff: Kennzahlenleisten entfernt, Tabs oben

- Die Kennzahlenleisten (`.ds-stat-strip`) wurden aus allen Fachseiten
  entfernt; Dashboard und Login bleiben unveraendert.
- Alle Tab-Schalter stehen wieder direkt unter dem Seitenkopf bzw. den
  Feedback-Meldungen und vor den Seiteninhalten.
- **Version**: 0.8.62. **Tests**: `tests/phase84_unit.py`, Browser-Pruefung.

## Phase 83 - Refined Flat Ops UI und lokale Fira-Schriften

- **Lokale Schriften**: Fira Sans und Fira Code werden als WOFF2-Dateien unter
  `/opt/scutarius/app/static/fonts/` mitgeliefert (SIL OFL); die WebGUI laedt
  keine externen Schriften. `verify.sh` prueft, dass mindestens acht
  WOFF2-Dateien vorhanden sind und `style.css` darauf verweist.
- **Designsystem**: Flache Slate-/Elektroblau-Oberflaeche mit verfeinerter
  Typografie, klarer Flächenhierarchie, Kennzahlenleisten, Terminal-Panels,
  Tab-Counts und Formularspalten; Dark-/Light-Modus, Fokusringe, reduzierte
  Bewegung und mobile Vollbild-Dialoge bleiben erhalten. Weiterhin genau ein
  Stylesheet; keine Gradienten, Glows, Backdrop-Blur oder Keyframes.
- **Seiten**: Login als schlichte Karte ohne Zusatztexte; Dashboard mit
  Statuskarten, Interface-Traffic, VPN-Uebersicht und Systemressourcen; alle
  Fachseiten mit konsistenten Kennzahlen, Tab-Icons und Terminal-Ausgaben;
  doppelte Kopf-Badges und redundante Untertitel entfernt.
- **Version**: 0.8.62. **Tests**: `tests/phase83_unit.py`, Browser-Pruefung
  (Dark/Light, 375/1440 px, Deutsch/Englisch, Dialog, mobiles Menue).

## Phase 82 - IPsec-Policy-Spoofing-Schutz und FRR nur bei Bedarf

- **IPsec Policy-based (Spoofing-Fix)**: Die WAN-Forward-Regeln fuer
  Policy-Verbindungen verlangen jetzt `ipsec in` (nur echte per XFRM
  entschluesselte Pakete) und sind pro Verbindung auf Quelle `remote_ts` und
  Ziel `local_ts` begrenzt. IPv4 und IPv6 werden unterstuetzt (getrennte
  Regeln mit `ip`/`ip6`, mehrere Netze als nftables-Set); `remote_ts`-Werte
  mit `/0` werden nicht freigegeben, leere/`/0`-`local_ts` heben nur die
  Zielbeschraenkung auf, nicht die IPsec-Pruefung. `rules.py` erhaelt dafuer
  `ipsec_policy_conns` (Listen aus `remote_ts`/`local_ts`), `roothelper.py`
  baut sie in `_ipsec_policy_conns_from_state()` aus dem IPsec-State und
  uebergibt sie an `render_firewall()`; die NAT-Ausnahmen bleiben fuer
  IPv4-Remote-Netze erhalten.
- **FRR nur bei Bedarf**: `routing.frr_needed()`, `frr_daemon_flags()` und
  `frr_required_daemons()` bestimmen den Bedarf (aktive statische Route oder
  aktiviertes BGP/OSPF/OSPFv3; Prefix-/Community-Listen und Route-Maps allein
  starten nicht). `render_frr_daemons()` setzt `bgpd`/`ospfd`/`ospf6d` in
  `/etc/frr/daemons` dynamisch und entfernt stale `staticd=`-Zeilen;
  `staticd`/`zebra`/`mgmtd` startet FRR immer mit, sobald der Dienst laeuft.
  `routing_apply()` startet/aktiviert FRR bei Bedarf und stoppt/deaktiviert
  den Dienst sonst inklusive Rollback des vorherigen Dienstzustands;
  `routing_status()` meldet `needed`/`daemons` und fragt `vtysh` bei
  inaktivem Dienst nicht ab. Installer, `verify.sh` und die
  Routing-Statuskarte sind angepasst.
- **Version**: 0.8.62. **Tests**: `tests/phase82_unit.py`, bestehende
  Phase-Tests; VM-Live-Test (nft-Regeln mit `ipsec in` und `local_ts`,
  FRR-Leerlauf/Start/Stopp, `verify.sh`).

## Phase 81 - Suricata lokaler Traffic und IDS auf allen Interfaces

- **IPS lokaler Traffic** (`rules.py`): `render_firewall(..., suricata_ips=True)`
  erzeugt neben `chain ips` (forward) die Chains `ips_input` und
  `ips_output` (Priorität -10, `queue flags bypass to 0`); Loopback wird per
  `iifname != "lo"`/`oifname != "lo"` ausgenommen. Die Filter-Policy bleibt
  nachgelagert; der Bypass schützt bei fehlendem NFQUEUE-Listener.
- **IDS alle Interfaces** (`suricata.py`, `main.py`, `ids.html`): Neuer
  Sentinel `ids_interface="all"`; Systemd-Override und Unit starten mit
  `--af-packet` ohne Device. `update_af_packet()` pflegt die `af-packet`-Liste
  in `suricata.yaml` anhand von `live_capture_interfaces()` (nicht-loopback,
  keine Bridge-/Bond-Slaves, eindeutige `cluster-id`), `parse_af_packet_interfaces()`
  liest sie zurueck. Einzel-Interface-Auswahl bleibt kompatibel.
- **Sync/Installer/Verify** (`roothelper.py`, `install.sh`, `verify.sh`):
  Interface-/VPN-/Suricata-Apply aktualisieren `HOME_NET` und die
  AF_PACKET-Liste gemeinsam; `verify.sh` prueft beides sowie die lokalen
  IPS-Chains und bei IDS `all` das Startargument ohne Device.
- **Version**: 0.8.62. **Tests**: `tests/phase81_unit.py`, bestehende
  Phase-Tests; VM-Live-Test (lokale IPS-Chains inkl. Erreichbarkeit/Fail-open,
  IDS auf allen Interfaces, `verify.sh`).

## Phase 80 - Dynamisches Suricata HOME_NET

- **Ableitung** (`suricata.py`): `collect_home_networks()` sammelt alle
  nicht-WAN-L3-Interface-Netze aus `interfaces.json` (IPv4 und IPv6, ohne
  Bridge-/Bond-Slaves), aktivierte WireGuard-, OpenConnect-/Gruppen- und
  OpenVPN-Pools, lokale OpenVPN-S2S-Netze, `local_ts` aktivierter
  IPsec-Verbindungen. `remote_ts`,
  OpenVPN-Remote-Netze, Wildcards und Loopback-/Link-Local-/Multicast-Netze
  werden ausgeschlossen; `normalize_home_networks()` dedupliziert, entfernt
  enthaltene Subnetze und sortiert deterministisch. `update_home_net()` pflegt
  die aktive `HOME_NET`-Zeile idempotent inkl. Kommentarzeilen und fehlender
  Zeile; `parse_home_net()` liest sie fuer Pruefungen zurueck.
- **Apply/Rollback** (`roothelper.py`): `suricata_apply()` validiert die
  Kandidaten-YAML mit den Kandidatenregeln und schreibt `HOME_NET` mit.
  `_sync_suricata_home_net()` aktualisiert `HOME_NET` nach jedem
  Interface-Apply (nicht beim Installer-Initial-Apply), validiert die
  Kandidaten-YAML mit `suricata -T`, startet Suricata neu und setzt bei
  Fehlern oder Netzwerk-Rollback das alte `HOME_NET` zurueck. Auch
  WireGuard-, OpenConnect-, OpenVPN- und IPsec-Apply synchronisieren.
- **Installer/Verify**: `install.sh` ersetzt den statischen Wert durch
  `collect_home_networks()`/`update_home_net()`; `verify.sh` prueft die
  Synchronitaet der aktiven `HOME_NET`-Zeile zu den States.
- **Version**: 0.8.62. **Tests**: `tests/phase80_unit.py`, bestehende
  Phase-Tests; VM-Live-Test (Interface-Netz-Anderung, Rollback, `verify.sh`).

## Phase 79 - IPsec-Partner ohne feste IP (dynamisch / %any)

- **GUI**: Im Site-to-Site-Formular aktiviert die Checkbox **Keine feste
  Remote-IP - Partner baut Verbindung auf (dynamisch / %any)** den
  Responder-Modus. Remote-Host, VTI-Felder, Start-Aktion und MOBIKE werden
  deaktiviert/gesetzt; Remote-ID sowie lokale und Remote-Netze werden als
  Pflichtfelder markiert.
- **Validierung** (`s2s.normalize_connection`): `dynamic_remote=True` setzt
  `remote_host=""`, erzwingt IKEv2, `mode="policy"`,
  `start_action="none"`, `mobike=True`, leert `vti_if`/`mark`, verlangt eine
  explizite Remote-ID und nicht-leere Traffic-Selector-Listen ohne
  `0.0.0.0/0`/`::/0`. `remote_host="%any"` wird als dynamisch erkannt.
- **Konfiguration**: `render_connections()` schreibt `remote_addrs = %any`
  (Policy-Modus ohne Marks); `render_secrets()` bindet den PSK weiterhin an
  `id1`/`id2` (Remote-ID). `ipsecprofiles.resolve_connection()` ueberschreibt
  bei dynamischen Verbindungen IKEv1/Always-On/MOBIKE aus Profilen.
- **Betrieb**: Die WAN-Firewall öffnet UDP 500/4500/ESP/AH bei konfiguriertem
  IPsec; Policy-Netze aus `remote_ts` werden freigegeben und von NAT
  ausgenommen. Die Appliance muss fuer den Partner unter ihrer WAN-Adresse
  erreichbar sein; `%any` akzeptiert IKE von beliebigen Quell-IPs, daher
  eindeutige Remote-ID + starken PSK oder Zertifikate verwenden.
- **Version**: 0.8.62. **Tests**: `tests/phase79_unit.py`; VM-Live-Test.

## Phase 78 - Vereinfachter Installationsweg (get.sh)

- **Aufruf**: `curl -fsSL https://raw.githubusercontent.com/Inboxes-CIG/Scutarius/main/get.sh -o /tmp/get.sh`
  und `sudo bash /tmp/get.sh`. Benoetigt nur `curl`, `tar` und `bash` (kein
  Git); das Skript laedt das Quellarchiv von
  `https://github.com/Inboxes-CIG/Scutarius/archive/refs/heads/main.tar.gz`,
  entpackt es in `mktemp -d` (Aufraeumen per EXIT-Trap) und startet
  `provision/install.sh "$@"`.
- **Bestehende Installation**: Sind `/etc/scutarius/config.json` und
  `users.json` vorhanden und wurde kein Modus-Flag (`--update`,
  `--interactive`, `--non-interactive`, `--auto`, `-i`, `-y`, `--dry-run`,
  `-n`, `--backup-only`, `--help`) uebergeben, wird automatisch `--update`
  ergaenzt. Alle Installer-Optionen (`--de`, `--en`, ...) werden durchgereicht.
- **Sicherheit/Robustheit**: Root-/sudo-Weiterstart bei Skriptdatei, Pruefung
  auf amd64/x86_64, klare Meldungen bei fehlendem curl/tar, Downloadfehler,
  ungueltigem Archiv oder fehlendem Quellbaum. Umgebungsvariablen
  `SCUTARIUS_REPO`, `SCUTARIUS_BRANCH`, `SCUTARIUS_GET_ARCHIVE_URL` erlauben
  Forks/Tests; `bash -n get.sh` prueft die Syntax.
- **Doku**: README, Wiki-Installation, Betrieb/Architektur/CAPABILITIES.
- **Version**: 0.8.62. **Tests**: `tests/phase78_unit.py`; VM-Live-Test.

## Phase 77 - Firewall-Filterregeln mit Quell- und Ziel-Zone

- **GUI**: Im Filterregel-Dialog (**Quelle & Ziel**) stehen **Quell-Zone** und
  **Ziel-Zone** zur Auswahl (zusaetzlich zu CIDR, Adresslisten und
  Interface). Die Auswahl wird ueber `/firewall/filter/add` bzw. `update`
  gespeichert (`source_zone`, `dest_zone`).
- **Abbildung**: `rules.zone_interface_map()` liest Zonen und L3-Interfaces
  aus `interfaces.json` (Bridge-Member und Bond-Slaves ausgenommen).
  Quell-Zone wird zu `iifname { "if1", "if2" }` (bzw. `iifname "if"` bei einer
  Schnittstelle), Ziel-Zone zu `oifname ...`. Regeln ohne Zonen bleiben
  unveraendert; die Auswertung erfolgt dynamisch beim Rendern.
- **Validierung**: Unbekannte/leere Zonen und die Kombination Zone + Interface
  auf derselben Seite werden mit `RuleError` abgelehnt; eine leere Zone wird
  nie als alles-treffende Bedingung gerendert. JS deaktiviert das jeweilige
  Interface-Feld, solange eine Zone gewaehlt ist.
- **Anzeige**: Match-Spalte zeigt `in Zone ...`/`out Zone ...`; Suche findet
  Zonennamen. Erklaerung im Formular.
- **Version**: 0.8.62. **Tests**: `tests/phase77_unit.py`; VM-Live-Test.

## Phase 76 - Konfigurierbare SSH-Anmeldung

- **GUI**: **System -> SSH** (`/system?tab=ssh`) bietet **Nur SSH-Schluessel**
  (Standard) oder **Passwort-Anmeldung zusaetzlich zu SSH-Schluesseln**.
  Root-Anmeldung bleibt in beiden Modi deaktiviert. Statuskarte zeigt
  konfigurierten und effektiven Modus (`sshd -T`), Drop-in-Synchronitaet,
  Dienststatus und `sshd -t`-Pruefung.
- **Zustand**: `/etc/scutarius/ssh.json` (`{"version":1,"password_auth":false}`
  als Default), in Konfigurationsbackups enthalten. POST `/system/ssh` prueft
  CSRF, speichert, ruft `ssh-apply` mit Rollback auf und schreibt
  `system.ssh.apply` ins Audit-Log.
- **Root-Helfer** (`sshconfig.py`, `ssh_apply()`/`ssh_status()`): rendert
  `/etc/ssh/sshd_config.d/00-fw01.conf` (`PasswordAuthentication yes|no`,
  `KbdInteractiveAuthentication no`, `PubkeyAuthentication yes`,
  `PermitRootLogin no`, `MaxAuthTries 4`), validiert mit `sshd -t`, laedt
  `ssh.service`/`sshd.service` neu (`reload`, dann `try-restart`) oder laesst
  `ssh.socket` die Datei bei der naechsten Verbindung lesen. Fehler stellen
  den vorherigen Stand wieder her.
- **Installer/Verify**: `write_if_missing("ssh.json", ...)` erhaelt eine
  bestehende GUI-Auswahl; der Installer wendet sie per `scutarius-root
  ssh-apply` an. `verify.sh` vergleicht `PasswordAuthentication` aus
  `sshd -T` mit `ssh.json` und prueft `PermitRootLogin no` sowie das Drop-in.
- **Version**: 0.8.62. **Tests**: `tests/phase76_unit.py`; VM-Live-Test.

## Phase 75 - IPsec-Aktivtab und einheitliches VPN-Log

- **IPsec-Aktivtab**: `/ipsec?tab=active` zeigt ueber den Root-Helfer
  (`ipsec-active`, Parser `s2s.parse_swanctl_sas`) aktive IKE-SAs und Child-SAs
  aus `swanctl --list-sas` in zwei Tabellen (IKE: Verbindung, Status, Version,
  Lokal/Remote, Aufbauzeit, Rekey, Proposal, Modus/VTI; Child: Status,
  Modus/Proposal, Traffic-Selektoren, Installationszeit, Rekey/Ablauf, Traffic
  in/out). Die Kopfzeile zeigt die Anzahl aktiver IKE-/Child-SAs.
- **VPN-Log** (`webgui/app/vpnlog.py`, `/var/log/scutarius/vpn.log`,
  `/etc/scutarius/vpn-sessions.json`): Der Timer `scutarius-vpnlog.timer`
  (15 s) sammelt WireGuard, OpenConnect, OpenVPN User-VPN, OpenVPN Site-to-Site
  (Server-Peers und ausgehende Clients ueber deren root-geschuetzte
  Management-Sockets) sowie IPsec. Jeder Uebergang erzeugt ein `connect`- bzw.
  `disconnect`-Ereignis mit Grund (`unreachable`, `terminated`,
  `service_stopped`) und Dauer; die Textzeile hat das Format
  `ISO-Zeit event=... service=... key="value" ...`.
- **GUI**: **Logs -> VPN-Log** (`/logs?tab=vpn`) mit Suche und Zeilenauswahl;
  Dashboard **Letzte VPN-Verbindungen** und die Dienst-Protokolle verlinken
  das VPN-Log. Die Datei wird vom Installer angelegt (0640 scutarius:adm) und
  von Logrotate erfasst.
- **rsyslog**: In System -> Ueberwachung steht die Quelle `vpn`
  (**VPN-Verbindungsprotokoll**) zur Verfuegung. `monitoring.render_syslog_conf`
  liest `/var/log/scutarius/vpn.log` per `imfile` (Tag `scutarius-vpn`,
  Facility `local5`) und leitet sie an Ziele mit Quelle `vpn` oder `all`.
  Der Installer setzt `/var/log/scutarius` auf `0751` und die Logdateien auf
  Gruppe `adm`, damit der als `syslog` (Mitglied von `adm`) laufende rsyslog
  die Dateien lesen kann; `verify.sh` prueft `sudo -u syslog cat` auf das
  VPN-Log.
- **Version**: 0.8.62. **Tests**: `tests/phase75_unit.py`; bestehende
  Phase-Tests; VM-Pruefung von Installer, `verify.sh`, rsyslog-Konfiguration,
  API/Dashboard und VPN-Log.

## Phase 74 - Optionale CPU-Temperatur im Dashboard

- **Sensorik** (`webgui/app/sysinfo.py`): `read_cpu_temperature()` liest
  `/sys/class/hwmon/hwmon*/name` + `tempN_input`/`tempN_label` und
  `/sys/class/thermal/thermal_zone*/type` + `temp`. Bevorzugt werden
  `coretemp`/`k10temp`/`zenpower`/`cpu_thermal` mit Package-/Tctl-Label;
  Thermal-Zonen (`x86_pkg_temp`, CPU/SOC) dienen als Fallback, `acpitz` nur
  niedrig priorisiert. Werte werden von Milligrad in Celsius umgerechnet und
  nur im plausiblen Bereich -40..150 °C akzeptiert.
- **Telemetrie**: `roothelper.dashboard_data()` liefert `cpu_temp` als
  `{celsius, label}` oder `null`; `main._dashboard_snapshot()` validiert und
  reicht das Feld an `/api/dashboard` und die Dashboard-Seite weiter.
- **UI**: `dashboard.html` zeigt in der CPU-Karte die Zeile
  **CPU-Temperatur: xx.x °C** samt Sensorname nur bei vorhandenem Messwert
  (`data-cpu-temp-row`); `app.js` aktualisiert sie alle 2 s und blendet sie
  aus, wenn kein Sensorwert kommt. Ohne Sensor (VirtualBox-Test-VM) bleibt die
  Zeile verborgen. i18n DE/EN ergänzt.
- **Version**: 0.8.62. **Tests**: `tests/phase74_unit.py` mit synthetischen
  Sysfs-Bäumen; bestehende Phase-Tests; VM-/Browser-Prüfung mit
  `cpu_temp: null`.
- **Hinweis**: Auf der VirtualBox-Test-VM gibt es keinen CPU-Temperatursensor;
  die Erkennung wurde per Unit-Tests mit simuliertem Sysfs geprüft.

## Phase 73 - IPsec-PSK pro Verbindung und OpenVPN-Standard aus

- **IPsec Site-to-Site: eigener PSK pro Verbindung**:
  - `s2s.render_secrets()` schreibt fuer jede PSK-Verbindung ein Secret mit
    `id1` (lokale ID) und `id2` (Remote-ID). strongSwan bewertet Secrets nach
    Uebereinstimmung mit beiden Peer-IDs; ein Secret nur mit der lokalen ID
    verlor gegen den globalen Wildcard-PSK (`10-psk.conf` ohne ID). Mit beiden
    IDs wird der verbindungsspezifische PSK zuverlaessig verwendet.
  - Fallback bleibt: leeres Verbindungs-PSK nutzt den globalen PSK und wird
    ebenfalls mit beiden IDs gerendert. Mindestlaenge fuer Verbindungs-PSKs:
    8 Zeichen (wie global).
  - Bearbeiten-Formular: leeres PSK-Feld behaelt den vorhandenen PSK
    (`s2s.merge_psk`), ein neuer Wert ersetzt ihn; Checkbox **PSK fuer diese
    Verbindung entfernen (globalen PSK verwenden)** loescht ihn gezielt.
    Hinweis in der GUI: leer = unveraendert bzw. globaler PSK.
  - Pruefung: `render_secrets` liefert `id1`/`id2` + eigenen PSK; Unit-Tests
    in `tests/phase73_unit.py`; live `swanctl --load-all` und
    State-Persistenz beim Bearbeiten geprueft.
- **OpenVPN standardmaessig deaktiviert**:
  - `openvpn.default_settings()`/`normalize_settings()`: `user_vpn.enabled`
    und `s2s.enabled` sind `False`. Ein frisches System startet weder
    `scutarius-openvpn-user.service` noch `-s2s-server.service`; Firewall-
    Regeln werden nicht erzeugt.
  - Update-Migration in `install.sh`: existiert `openvpn.json` mit
    `user_vpn.enabled=true`, ist Site-to-Site aus und sind keine Benutzer,
    Peers oder Clients vorhanden (unberuehrtes 0.8.33-Default), wird
    `user_vpn.enabled=false` gesetzt (Besitzer/Rechte bleiben erhalten).
    Konfigurierte Installationen mit Konten/Verbindungen bleiben unveraendert.
  - Oberflaeche zeigt bei deaktiviertem Standard **User-VPN aus**.
- **Installer/Updater-Abschlussstatus**:
  - Abschlussausgabe enthaelt eine **OpenVPN**-Zeile wie WireGuard/IPsec/
    OpenConnect: `deaktiviert (Standard; Aktivierung/Konfiguration in der
    WebGUI)` bzw. `aktiv (User-VPN <port>/<proto>: aktiv|aus; Site-to-Site:
    aktiv|aus)` oder Hinweis bei aktiviertem, nicht laufendem Dienst.
  - Abschlusspruefungen und `verify.sh` pruefen bei deaktiviertem Zustand,
    dass `scutarius-openvpn-user.service`/`-s2s-server.service` nicht aktiv
    sind; `/etc/motd` nennt OpenVPN ebenfalls bei den Standard-aus-Diensten.
- **Version**: 0.8.62. **Tests**: `tests/phase73_unit.py`, bestehende
  Phase-Tests, VM-Live-Test.

## Phase 72 - OpenVPN, Hintergrund-DNS-Update und IPsec-UI-Fixes

- **OpenVPN User-VPN**:
  - Dienst `scutarius-openvpn-user.service` (`/etc/openvpn/scutarius/user-vpn.conf`,
    Interface `ovpns0`, Standard `10.40.0.0/24` und `fd40::/64`).
  - Anmeldung ohne Client-Zertifikate (`verify-client-cert none`,
    `username-as-common-name`); `scutarius-openvpn-auth` wird per
    `auth-user-pass-verify ... via-file` aufgerufen (Passwortzeile aus der
    0600-Temp-Datei, TOTP-Code an das Passwort angehaengt, Lockout pro Quell-IP,
    Events in `/etc/scutarius/openvpn-auth-state.json`).
  - Benutzer in `/etc/scutarius/openvpn-users.json` (PBKDF2-Hash, TOTP-Secret,
    statische IPv4/IPv6-Adressen, Aktiv-Status); CCD-Dateien unter
    `/etc/openvpn/scutarius/ccd-user/`.
  - `.ovpn`-Download unter `/openvpn/user-vpn/config` (CA + tls-crypt, keine
    Zugangsdaten, keine Client-Zertifikate).
  - Management-Socket `/run/scutarius-openvpn-user.sock` nur fuer root
    (`management-client-user root`, `management-client-group root`); die
    WebGUI nutzt den Root-Helfer (`openvpn-status`, `openvpn-disconnect`).
- **OpenVPN Site-to-Site**:
  - Server `scutarius-openvpn-s2s-server.service` (Port 1195, `ovpns1`,
    `/etc/openvpn/scutarius/s2s-server.conf`, `ccd-exclusive`,
    `client-config-dir /etc/openvpn/scutarius/ccd`).
  - Peers in `/etc/scutarius/openvpn-s2s.json`: automatische Zertifikate unter
    `/etc/openvpn/scutarius/peers/<id>.crt|key` (CN = Peer-ID), CCD mit
    `iroute`/`iroute-ipv6` bzw. `disable`; Peer-`.ovpn` unter
    `/openvpn/s2s/peer/config?id=<id>` mit CA, Zertifikat, Key und tls-crypt.
  - Ausgehende Clients: CA/Zertifikat/Key/tls-crypt im State,
    `/etc/openvpn/scutarius/clients/<id>.conf`,
    `scutarius-openvpn-client@<id>.service`, Interface
    `ovpnc<id[:10]>` (max. 15 Zeichen), Dual-Stack-Routen.
  - PKI unter `/etc/openvpn/scutarius/` (`ca.crt/key`, `server*.crt/key`,
    `dh.pem`, `tls-crypt.key`), Verzeichnisse 0700, Keys 0600.
- **Firewall/Dashboard/Backup/Installer**:
  - `rules.render_firewall(..., openvpn=...)` erzeugt die Regeln statisch:
    WAN-Freigabe der Ports, Forwarding `ovpns0`/`ovpns1`/`ovpnc*`, SSH auf
    `ovpns0`, NAT fuer Full-Tunnel (IPv4 in Quelle, IPv6 `openvpn ipv6 nat`).
    Kein dynamisches `nft insert` mehr; `openvpn-apply` ruft `apply_firewall`.
  - Dashboard-Karte **VPN-Dienste** mit OpenVPN-Status/Sitzungen,
    Journal-Units `scutarius-openvpn-user`/`scutarius-openvpn-s2s-server`,
    Backup/Restore fuer `openvpn*.json` sowie PKI-/Konfigurationsdateien,
    Installer-Paket `openvpn`, Units und Auth-Helfer inkl. Abschluss- und
    `verify.sh`-Pruefungen.
- **DNS-Filter: Hintergrund-Update**:
  - `POST /dnsfilter/update` ruft `dns-filter-update-start` und kehrt sofort
    zurueck; der Root-Helfer startet `scutarius-root dns-filter-update-run
    <job-id>` abgekoppelt (`start_new_session`, Log
    `/run/scutarius-dnsfilter-update.log`).
  - Job-Status `/run/scutarius-dnsfilter-update.json` (Lock
    `/run/scutarius-dnsfilter-update.lock`): Zustand, Phase, Quelle, Bytes,
    Domains, Retry-Zeitpunkt, Ergebnisse. `GET /dnsfilter/update/status` liefert
    den Status; die Seite pollt waehrend `starting/running` alle 2 s und laedt
    nach Abschluss neu. Ein alter `running`-Status ohne gehaltenen Lock wird als
    abgebrochen markiert.
  - Automatische Wiederholung bei HTTP 429/502/503/504 (max. 3 Versuche,
    `Retry-After` oder 60 s/120 s) mit sichtbarer Wartezeit. Nach dem Abruf
    werden die Ergebnisse in den aktuellen State gemerged, angewendet und bei
    Fehler zurueckgerollt; nicht referenzierte Quelldateien werden aufgeraeumt.
  - Live geprueft mit 429-Retry (5 s) und 260.000-Domain-Quelle (>250.000 =>
    dateibasiert); der POST antwortete in ca. 1,3 s, der Job lief ohne
    WebGUI-Sitzung weiter und meldete danach `2 ok, 0 Fehler`.
- **IPsec-UI-Fixes**: `ui.js` SVG-Set enthaelt jetzt `grip`, `edit`,
  `arrow-up`, `arrow-down`, `trash` (die JS-Liste zeigte zuvor den
  Info-Fallback). `data-proposal-kind` an den IKE-/ESP-Hinzufuegen-Links setzt
  im Dialog den Proposal-Typ und setzt Formular/Liste zurueck.
- **Version**: 0.8.62. **Tests**: `tests/phase72_unit.py`, bestehende
  Phase-Tests, VM-Live-Tests (User-VPN mit TOTP/statischen IPs, IPv4+IPv6;
  S2S-Peer und ausgehender Client; DNS-Hintergrund-Job mit 429-Retry und
  260.000 Domains; Browser-Pruefung IPsec/OpenVPN/DNS-Job-Status).

## Phase 71 - IPsec-Baukasten, TOTP-Auto-Pflicht und sehr grosse DNS-Listen

- **IPsec UI**: `ipsec.html` zeigt getrennte Karten/Listen **IKE-Proposals**
  und **ESP-Proposals** (`kind=ike|esp` beim Hinzufuegen).
  `ipsec_proposal_form.html` nutzt einen Baukasten
  (`builder_encryptions`, `builder_aead`, `builder_integrities`,
  `builder_prfs`, `builder_dh_groups` aus `ipsecprofiles.py`) mit geordneter
  Kombinationsliste; `app.js` parst/baut Kombinationen, verhindert Duplikate,
  unterstuetzt Pfeile/Drag/Entfernen/Bearbeiten und befuellt Vorlagen.
  `value` bleibt kommagetrennt. Start-Aktionen werden als **Auto**
  (`trap`), **Always-On** (`start`), **Receiver** (`none`) angezeigt;
  **MOBIKE/Mobility** in Profil-/S2S-Formular und Tabellen.
- **TOTP**: `scutarius-vpn-auth` setzt `user_totp_required` bei vorhandenem
  Secret und prueft `totp_required = Gruppe OR group_select-Regel OR
  user_totp_required`. UI zeigt 2FA-Badge in der Benutzerliste und erklaert
  die automatische Pflicht.
- **DNS-Filter**: `dnsfilter.py` erweitert Quellen um `domains_file` und
  `domain_count` (Inline bis `INLINE_DOMAIN_LIMIT = 250000`), streamt
  Dateien in `iter_filter_lines()`/`render_filter_conf()`. Root-Helfer
  `dns_filter_fetch` laedt zeilenweise, schreibt grosse Quellen nach
  `/etc/scutarius/dnsfilter-sources/<id>-<token>.txt` (0600) und liefert nur
  Metadaten; `dns_filter_apply` rendert/validiert grosse Quellen dateibasiert
  mit laengeren Timeouts (600 s Test/Restart, 180 s Wait), Backup per
  Copy, gestreamtem Vergleich und Aufraeumen unbenutzter Dateien. Main-Route
  Timeout 1800 s, Merge von `domains_file`/`domain_count`, Template zeigt
  `s.domain_count`.
- **Version**: 0.8.62. **Tests**: `tests/phase71_unit.py`; VM-Test mit
  svendns-Liste (10.827.719 Domains, 280 MB): Fetch 205 s, Render 4-7 s,
  `dnsmasq --test` OK (Peak ca. 0.68 GB nxdomain / 1.6 GB nullip).

## Phase 70 - Passwort-Hashes fuer lokale OpenConnect-Benutzer

- **UI**: Dialoge Benutzer hinzufuegen/bearbeiten enthalten `Passwortquelle`
  (Passwort setzen / Hash hinterlegen), `Hash-Typ` (`pbkdf2`,
  `nt-encrypted`, `encrypted`), Hash-Feld und optionales Feld
  `Benutzername fuer Hash-Bindung` (nur `encrypted`). `app.js` schaltet
  Felder per `data-user-credential-form`/`data-cred-panel` um und deaktiviert
  ausgeblendete Eingaben. Benutzertabelle zeigt `Hash (typ)`; die
  Bearbeiten-Ansicht zeigt den aktuellen Modus ohne Hashwert.
- **Modul `openconnect_hashes.py`**: `normalize_hash_record()` validiert
  Formate (PBKDF2: `$sha512$iter$salt$dk16`, Iterationen 1..1.000.000, Salt
  8..64 Byte, 16-Byte-Pruefwert; `nt-encrypted`: Base64 16 Byte oder 32 Hex;
  `encrypted`: 16 Zeichen HASH64 mit Bindungsbenutzername),
  `normalize_hash_state()`/`load_hash_state()`/`save_hash_state()`,
  `set_user_hash()`, `remove_user_hash()`, `rename_user_hash()`,
  `verify_password()` inkl. `md4_digest()` (OpenSSL-MD4 mit reiner
  Python-Implementierung als Fallback).
- **Speicherung**: `/etc/scutarius/openconnect-user-hashes.json` (0600
  root:root; `STATE_FILES` + `SENSITIVE_STATE_FILES` in `configbackup.py`).
  Hashwerte werden nur per stdin an `ocserv-user-set-hash` uebergeben, nie
  als Argument, in Antworten, Audit oder Logs.
- **Root-Helfer**: `ocserv_user_set_hash()` erzeugt ein zufaelliges
  Platzhalterpasswort in `ocpasswd` und speichert den Hash-Eintrag
  transaktional; `ocserv_user_set()` entfernt bei neuem Passwort den
  Hash-Eintrag; `ocserv_user_rename()` verschiebt ihn (Bindungsbenutzername
  bleibt erhalten); `ocserv_user_delete()` entfernt ihn;
  `_ocserv_users_public()` liefert nur `hash_type`/`hash_binding_username`.
- **PAM-Helfer**: laedt `openconnect_hashes.py` aus `/opt/scutarius/app`
  (Fallback Repo-Pfad fuer Tests), liest die Hash-Datei und prueft einen
  vorhandenen Eintrag vor `verify_crypt`; Fehler laufen ueber
  `fail("bad_credentials")` (Lockout/Protokoll unveraendert).
- **Web-Routen**: `POST /openconnect/users` und `/openconnect/users/update`
  validieren `credential_mode`/`hash_type`/`hash_value`/`binding_username`,
  rufen `ocserv-user-set-hash` auf und schreiben Audit ohne Hashwert.
- **Version**: 0.8.62. **Tests**: `tests/phase70_unit.py`, VM-/Browser-Pruefung.

## Phase 69 - Ubuntu-Systemupdates unter System -> Update

- **Status** (`osupdate.py`, Root-Helfer-Action `os-update-status`): liest
  `os-update-check.json` und `os-update-status.json` unter
  `/var/lib/scutarius`, `/etc/os-release`, `/etc/apt/apt.conf.d/20auto-upgrades`
  und `/run/reboot-required`. Laufende Transient-Units werden wie beim
  Scutarius-Update auf `failed` korrigiert, wenn sie nicht mehr aktiv sind.
- **Pruefung** (`os-update-check`): `apt-get -o DPkg::Lock::Timeout=120
  -o Acquire::Languages=none update -qq` (LC_ALL=C,
  DEBIAN_FRONTEND=noninteractive), danach `apt list --upgradable`; Parser in
  `osupdate.parse_upgradable()` (Name, Repos, Security-Flag, alte/neue Version,
  Architektur; max. 500 gespeicherte Pakete). Speichert `checked_at`, `count`,
  `security_count`, `packages`, `truncated`, `error`.
- **Installation** (`os-update-install`/`os-update-run`): verweigert bei
  laufendem Scutarius- oder Ubuntu-Update; startet
  `systemd-run --unit=scutarius-osupdate-<token> --collect ... scutarius-root
  os-update-run <token>`. Der Job fuehrt `apt-get update` und
  `apt-get -y -o Dpkg::Options::=--force-confdef
  -o Dpkg::Options::=--force-confold dist-upgrade` mit
  `NEEDRESTART_MODE=l`, `APT_LISTCHANGES_FRONTEND=none` und Lock-Timeout 180 s
  aus; Log unter `/var/log/scutarius/os-update.log`; Status enthaelt
  `state`, `target_count`, `remaining_count`, `exit_code`, `error`,
  `reboot_required`. Nach Abschluss wird die Paketliste neu erfasst.
- **Konflikt-Schutz**: `update_install()` prueft zusaetzlich
  `osumod.STATUS_FILE` und lehnt mit `Ubuntu-Update laeuft bereits` ab.
- **Web-Routen**: `POST /system/os-update/check` (timeout 300) und
  `POST /system/os-update/install` (timeout 90), CSRF, Audit
  `system.os_update.check`/`system.os_update.install`, Redirect
  `/system?tab=update`. `system_page()` laedt `os-update-status` beim
  Update-Tab.
- **UI**: Vier Karten im Update-Tab (Scutarius Software-Update/Status und
  Ubuntu-Systemupdates/Status) mit Paketliste (`details`, `.table-scroll
  .os-update-packages`), Log, Neustart-Hinweis mit Link zur Steuerung und
  Auto-Refresh (`[data-update-running], [data-os-update-running]` in
  `app.js`).
- **Version**: 0.8.62. **Tests**: `tests/phase69_unit.py`, VM-/Browser-Pruefung.

## Phase 68 - TOTP-QR-Code im Dialog

- **TOTP-Tabelle**: Die Aktionsspalte enthält statt `<details>` (QR/URI) einen
  Button **QR-Code** mit `data-dialog-open="totp-qr-{{ loop.index }}"` und
  `aria-haspopup="dialog"`.
- **Dialoge**: `openconnect.html` rendert je TOTP-Eintrag nach der Tabelle ein
  `ui.dialog('totp-qr-' ~ loop.index, 'TOTP-QR-Code'|tr, size='sm')` mit
  QR-Bild (`.qr`), Benutzername/Beschreibung, otpauth-URI
  (`.totp-qr-uri`, `word-break: break-all`) und **Schließen**-Button
  (`data-dialog-close`). Die Dialoge liegen außerhalb der Tabelle; Öffnen und
  Schließen nutzt die bestehende Dialoglogik in `ui.js` (inkl. X, Escape,
  Klick außerhalb, Fokus-Rückgabe).
- **CSS**: `.totp-qr-view`, `.totp-qr-user`, `.totp-qr-uri`; QR 240×240 px mit
  `max-width: 100%`; `.totp-enroll` entfernt.
- **i18n**: `Schließen → Close` in `TEXT_EN`, `TOTP-QR-Code → TOTP QR code`
  in `RUNTIME_EN`.
- **Version**: 0.8.62. **Tests**: `tests/phase68_unit.py`, Browser-/VM-Pruefung.

## Phase 67 - OpenConnect-Schutz/Protokoll, Trennen-Button und mobiles Menue

- **Brute-Force-Schutz (OpenConnect)**: Einstellungen unter **OpenConnect →
  Server**: `lockout_enabled`, `lockout_attempts` (1–20, Standard 5) und
  `lockout_minutes` (1–1440, Standard 15). Sie werden in
  `/etc/ocserv/auth.json` als `lockout: {enabled, attempts, seconds}`
  gespeichert. `scutarius-vpn-auth` zählt Fehlversuche je Quell-IP
  (`PAM_RHOST`/`PAM_RADDR`) im Zeitfenster der Sperrdauer, sperrt die IP nach
  der konfigurierten Anzahl und lehnt weitere Versuche bis zum Ablauf ab.
  Zustand und Ereignisse liegen in `/etc/scutarius/vpn-auth-state.json`
  (modus 0640, root:scutarius, flock-geschützt); Passwörter werden nicht
  gespeichert. Erfolgreiche Anmeldung setzt den Fehlerzähler der IP zurück.
  Sperren lassen sich im Verbindungsprotokoll über
  `/openconnect/lockout/clear` (Root-Helfer-Action `vpn-auth-unban`) aufheben.
- **OpenConnect-Protokoll**: Fehlgeschlagene Anmeldeversuche (`auth_fail`),
  blockierte Versuche (`auth_blocked`) und manuelle Aufhebungen (`unblock`)
  werden mit Zeitpunkt, versuchtem Benutzernamen, Quell-IP, Grund und
  Sperrzeit angezeigt; `vpnlog.py` blendet anonyme `(none)`-Sitzungen aus und
  entfernt sie beim Normalisieren. Die Seite kombiniert Sitzungsereignisse und
  Auth-Ereignisse chronologisch.
- **Aktive Sitzungen trennen**: `POST /openconnect/sessions/disconnect`
  (CSRF, Audit) ruft die Root-Helfer-Action `ocserv-disconnect` auf
  (`occtl disconnect id <ID>` bzw. `user <NAME>`); der Button **Trennen** steht
  in der Sitzungstabelle.
- **Mobiles Menue**: Unter 900 px zeigt `base.html` eine Kopfleiste
  (`mobile-topbar`) mit Menü-Button; `ui.js initMobileNav()` schaltet
  `body.nav-open`, zeigt die Sidebar als Drawer (`transform`, `visibility`)
  und den Scrim. Schließen per X, Scrim, Escape, Link oder Resize >900 px.
- **Version**: 0.8.62. **Tests**: `tests/phase67_unit.py`, bestehende
  Phase-Tests, Browser-/VM-Pruefungen.

## Phase 66 - Dashboard, VPN-Protokolle, Interfaces, Firewall-Tabs, DNS-Filter, QoS und Remote-Syslog

- **Dashboard**: Eine konsolidierte Karte **VPN-Dienste** zeigt WireGuard-Peers
  und OpenConnect-Clients getrennt; die doppelte VPN-Karte entfernt. Neue Karte
  **Letzte VPN-Verbindungen** speist sich aus `/etc/scutarius/vpn-sessions.json`.
  `interfaces.link_state()` und der Root-Helfer normalisieren TUN/TAP-,
  WireGuard- und VXLAN-Links mit `IFF_UP`/Carrier auf `up` (u. a. `vpns0`,
  `wg0`, `vxlan100`).
- **Interfaces**: Bearbeiten-Texte bereinigt und um klare Verweise auf
  **DHCP → DHCPv4-Server / IPv6-Server** sowie **DNS → DNS-Server** ergänzt;
  Zonen als Tabelle mit Inline-Formularen; `data-tab-action` in `ui.js`
  aktualisiert tababhängige Kopf-Aktionen beim Link-Tab-Wechsel ohne Reload
  (inkl. Routing, System, IPsec, Skripte, WireGuard).
- **Firewall**: Dialoge `filter-add`/`edit-rule` mit vier thematischen Tabs
  (Basis, Quelle & Ziel, Protokoll & Ports, Erweitert); Felder/IDs/CSRF
  unverändert.
- **Routing**: Tab **Statische Kernel-Routen** zuerst und Standard-Tab für
  `/routing` (Default `tab=kernel`).
- **DNS-Filter**: `MAX_BLOCKLIST_BYTES`, `MAX_SOURCE_DOMAINS` und
  `MAX_TOTAL_DOMAINS` entfernt; Abruf ohne Größenlimit (Timeout 60 s);
  Parser erkennt dnsmasq-Listen (`local=/domain/`, `address=/domain/0.0.0.0`).
  HaGeZi Multi PRO (`dnsmasq/pro.txt`, 240.122 Domains, 6,75 MB) wurde auf der
  VM ohne Kürzung geladen, gerendert und mit `dnsmasq --test` validiert.
- **QoS**: `qos_apply()` prüft vorhandene Interfaces vorab und filtert bei
  Systemd-Fehlern die Journal-Ausgabe auf die eigentliche `scutarius-qos:`-
  Meldung; Klassen unterstützen `match_proto`, `match_sport`, `match_dport`
  als Flower-Filter (`ip_proto`, `src_port`, `dst_port`).
- **VPN-Protokolle**: Neues Modul `vpnlog.py` und Root-Helfer-Action
  `vpn-log-collect`; `scutarius-vpnlog.timer` samplet alle 15 s. WireGuard
  (Handshake-Fenster 180 s) und OpenConnect (`occtl show users`) schreiben
  An-/Abmeldungen, Quell-IP, VPN-IP, Gruppe/Peer und Dauer. WireGuard hat Tabs
  Interfaces/Peers/Verbindungsprotokoll, OpenConnect den Tab
  Verbindungsprotokoll.
- **IPsec**: S2S-Formular mit Proposal-Dropdowns (Presets + eigene Proposals),
  manuelle Änderung setzt Profil zurück; Proposal-Dialog mit Standard-Vorlage.
  **Diagnose/Torch**: `_eve_interfaces()` ergänzt Live-Adressen und
  Routen-Netze (z. B. `vpns0`), `parse_conntrack()` liest `in=`/`out=`.
- **System/Überwachung**: `syslog.targets` mit mehreren Zielen (max. 10) und
  Quellenauswahl pro Ziel (`all`, `audit`, `auth`, `firewall`, `ids`,
  `scripts`); UI-Tabelle, Dialog `syslog-add`, Drawer `syslog-edit`,
  Toggle/Löschen; rsyslog-Drop-in mit `imfile` (Tail via
  `freshStartTail="on"`), `rsyslogd -N1` und Rollback; Altformat wird beim
  Normalisieren migriert.
- **Skripte & Cron**: Tabs Skripte, Cron-Jobs, Ausführungsprotokoll inkl.
  tababhängiger Kopf-Aktionen und Job-Redirects.
- **Version**: 0.8.62. **Tests**: `tests/phase66_unit.py`, aktualisierte
  Phase-4/8/9/22/38/41/51/57/60/63/64/65-Tests; lokale/VM-Unit-Suites,
  Browser- und Live-Checks inkl. HaGeZi-Liste, rsyslog-Apply und
  `verify.sh`.

## Phase 65 - Konsolidiertes Designsystem und vollständig migrierte WebGUI

- **Ein Stylesheet** (`webgui/app/static/style.css`): `design-system.css` wurde
  in `style.css` zusammengeführt und entfernt. Semantische `--ds-*`-Tokens für
  Light/Dark, flache Graphit-/Blaugrau-Flächen, 1px-Trennlinien, kompakte
  Typografie, Statusfarben und wenige Akzente; keine Verläufe, Glows,
  dekorativen Animationen oder Legacy-Token-Duplikate. `_ui.html` liefert
  Inline-SVG-Icons, Status-/Feedback- und Dialog-/Drawer-Makros.
- **Shell/Navigation**: `base.html` mit gemeinsamem Seitenkopf (Titel,
  Beschreibung, Aktionen, optionaler Status), einem flachen Firewall-Eintrag
  und In-Page-Segmented-Control IPv4/IPv6 auf der Firewall-Seite; Filter/NAT/
  Adresslisten als Link-Tabs. Deep Links bleiben gültig.
- **Migration aller Seiten**:
  - **Referenzseiten**: **Firewall** (Dialoge für Ketten/Filter/NAT/
    Adresslisten mit Query-Fallback), **OpenConnect** (lokale Benutzer in
    Dialogen, Gruppen im Side Drawer, Gruppenregeln in eigener Inline-Ansicht,
    LDAP-/RADIUS-/TOTP-Zuordnungen in Dialogen), **Dashboard** (operative
    Reihenfolge WAN, Management, IDS/IPS, VPN-Dienste, kritische Alerts,
    Netzwerkbestätigung; Systemressourcen mit „unbekannt“), **Interfaces**
    (Link-Tabs, Interface-/VRRP-Editoren und Add-Assistent in Drawern,
    VRRP-/Zonen-Formulare in Drawern/Dialogen, Pending-/Rollback-Banner),
    **IDS/IPS** (Link-Tabs, Regel-Dialoge, eingeklappte Hilfetexte) und
    **Logs** (Filterleisten/Tabellen, Follow-Pause mit „Neue Einträge anzeigen“).
  - **Schritt 6**: **Blocklisten** (`bl-add`), **Geo-IP** (Ländersuche,
    Warnungen, eingeklappte Hinweise), **Multi-WAN** (`provider-add`/
    `edit-provider`-Drawer), **QoS** (Detailansicht, `qos-add`, `class-add`,
    `edit-class`) und **Konto**.
  - **Schritt 7**: **WireGuard** (Interface-/Peer-Drawer `iface-add`, `peer-add`,
    `edit-iface`, `edit-peer`, Client-Peer-Seite), **IPsec** (Link-Tabs
    S2S/Profile; `s2s-add`, `edit-s2s`, `proposal-add`, `profile-add`),
    **DHCP** (Link-Tabs DHCPv4/IPv6/Statische/Aktuelle Leases; Interface-Drawer
    `edit-dhcp-*`/`edit-dhcp6-*`, Dialoge `dhcp-static-add`, `edit-lease`),
    **DNS** (Link-Tabs Server/DNS-Filter/DDNS; `dns-static-add`, `edit-dns`,
    `dnsfilter-block-add`, `dnsfilter-allow-add`, `dnsfilter-source-add`,
    `ddns-add`, `edit-ddns`), **Skripte & Cron** (`script-add`, `edit-script`,
    `job-add`, `edit-job`), **Diagnose** (Link-Tabs Terminal/Aktive/Torch/
    Netwatch; `netwatch-add`, `edit-monitor`, bestehende `data-diag-*`/
    `data-torch-*`-Hooks), **System** (neun Link-Tabs; `users-add`,
    `pki-ca-add`, `pki-issue-add`, `add-cert-panel` mit Typauswahl), **Routing**
    (sechs Link-Tabs; alle BGP-/OSPF-/Statisch-/Kernel-/Listen-/Policy-Formulare
    und Bearbeiter als native Dialoge/Drawer, u. a. `neighbor-add`,
    `static-add`, `kernel-add`, `prefix-list-add`, `edit-route-map`,
    `edit-pbr`), **Interfaces-Add-Assistent** (`add-iface-panel` als Drawer mit
    Typauswahl), **VRRP** (`vrrp-add`) und **Zonen** (`zone-add`). Es verbleibt
    kein `<details class="add-rule">`-Panel.
- **Interaktionsregeln** (`ui.js`): native Dialoge mit Esc/Fokus-Rückgabe/
  Schließen, Dirty-Dialog-Warnung statt stillem Verwerfen, vollflächige
  Dialoge/Drawer auf Smartphones, Feld- und Zusammenfassungsfehler bei
  Browser-Validierung, Entwurfswiederherstellung nach Serverfehlern,
  Doppel-Submit-Schutz, Bestätigungsdialoge mit Objektnamen und Toasts statt
  `confirm`/`alert`. Dialoge/Drawer öffnen per `?dialog=…` auch ohne JavaScript;
  Fehler-Redirects führen in den passenden Tab bzw. öffnen das Formular erneut.
  Bestätigungen liegen nicht verschachtelt in Dialogen/Drawern. Tabellen sind
  für horizontales Scrollen auf kleinen Displays gekapselt.
- **Version**: 0.8.62. **Tests**: `tests/phase65_unit.py`,
  `tests/phase65_consolidation_unit.py` sowie angepasste Phase-16/23/24/27/28/
  58/64/65-Tests; lokal 59 bestanden (5 optionale Abhängigkeiten übersprungen),
  VM 64 bestanden. Browser-Prüfung (Headless Chrome, 66 Routen/Tabs, Desktop
  1440 px, Mobil 390 px, Light/Dark, Deutsch/Englisch) ohne horizontales
  Überlaufen oder Konsolenfehler inkl. Dialog-/Drawer-Fallback, Dirty-Guard,
  Validierungszusammenfassung, Bestätigungsdialog und Typauswahl;
  VM-Live/verify.sh (0 Fehler/0 Warnungen) und `install.sh --update`.

## Phase 64 - Firewall-Regeln strikt nach IPv4/IPv6, OpenConnect-Tabs und optionale Gruppenauswahl

- **Strikte Adressfamilien** (`rules.py`, `migrations.py`): Jede Filterregel
  trägt genau eine Familie (`family: ipv4|ipv6`); Regeln mit gemischten
  Familien gibt es nicht mehr. `normalize_filter_rule()` lehnt Widersprüche ab
  (z. B. IPv6-Familie mit IPv4-Quelle, `icmp` mit `family: ipv6`, Hop-Limit
  mit IPv4, Adressliste der anderen Familie). `default_filter_rules()` liefert
  25 familiengetrennte Standardregeln (gemeinsame Regeln als IPv4-Original und
  `-v6`-Kopie, WAN-Drop je WAN als IPv4+IPv6-Paar). `_filter_conditions()`
  setzt für jede Regel explizit `meta nfproto ipv4|ipv6`; die nftables-Tabelle
  bleibt `table inet fw`, die NAT-Tabellen bleiben getrennt (`ip nat`/`ip6 nat`).
- **Migration Schema 27** (`_migrate_v27`): bestehende `filter-rules.json` wird
  in Einzelfamilien-Regeln aufgeteilt; familienneutrale Altregeln werden in
  IPv4 (Original-ID) und IPv6 (`-v6`) dupliziert, bereits familienspezifische
  Regeln erhalten nur das Feld `family`. Die Migration ist idempotent und
  erstellt wie üblich ein Backup.
- **Firewall-GUI** (`templates/firewall.html`, `main.py`): Die getrennten
  IPv4-/IPv6-Ansichten zeigen nur noch Regeln der jeweiligen Familie (keine
  Familien-Spalte mehr); Protokollauswahl, Hop-Limit, Adresslisten und
  Platzhalter sind familienspezifisch. Update/Delete-Aufrufe lehnen Regeln und
  Adresslisten der anderen Familie ab.
- **OpenConnect-Tabs und Gruppenregeln** (`templates/openconnect.html`,
  `main.py`, `static/app.js`): **Lokale Benutzer** und **Aktive Sitzungen**
  sind eigene Tabs/Panels statt Teil des Server-Tabs; Benutzer-Links und
  Redirects bleiben im Tab `users`. Die Filterregeln einer OpenConnect-Gruppe
  sind im Gruppen-Tab **bearbeitbar** (`/openconnect/groups/filter/update`,
  Edit-Karte mit `edit_rule`) und **verschiebbar** (Drag-Griff `⋮⋮` sowie
  `▲`/`▼`, `/openconnect/groups/filter/reorder` mit CSRF-Prüfung und
  `ocserv-apply`). Die Reihenfolge wird in `openconnect-groups.json` gespeichert
  und bestimmt die Auswertung der Gruppenregeln.
- **Optionale Client-Gruppenauswahl** (`openconnect.py`,
  `templates/openconnect.html`, `scutarius-vpn-auth`, `roothelper.py`):
  Checkbox `group_select` (Standard aus) erzeugt pro Gruppe
  `select-group = vpn-<id>[<Label>]` in `ocserv.conf`; `auth.json` trägt das
  Flag. Der PAM-Helfer pflegt bei aktivierter Auswahl Zusatzmitgliedschaften in
  allen wählbaren `extrausers`-Gruppen und erzwingt TOTP konservativ, sobald
  eine wählbare Gruppe TOTP verlangt.
- **Version**: 0.8.24. **Tests**: `tests/phase64_unit.py`; VM-Live-Prüfung von
  Migration, Firewall-Ansichten, OpenConnect-Tabs/Konfigtest und `verify.sh`.

## Phase 63 - Firewall-Menü IPv4/IPv6 und aktuelle Kernel-Routen

- **Firewall-Navigation**: Links **Firewall** → **IPv4/IPv6** → **Filter /
  NAT / Adresslisten**; jede Seite trägt `family=ipv4|ipv6` und zeigt nur
  Filterregeln der passenden Familie (gemeinsame Regeln in beiden) sowie nur
  Adresslisten dieser Familie. NAT ist IPv4-only; unter IPv6 erscheint ein
  Hinweis statt NAT-Formularen.
- **Formulare/Redirects**: Hidden-Feld `family` in allen Firewall-Formularen;
  Fehler-/Erfolgsmeldungen und Bearbeiten-Links bleiben in der Familie.
  Gefilterte Reorder-Aufrufe ordnen nur die sichtbaren Regeln und lassen die
  Positionen der anderen Familie unverändert.
- **Kernel-Routen live**: Der Tab **Kernel-Routen** listet zusätzlich die
  aktuelle `main`-Tabelle (`ip -j -4/-6 route show table main`) in einer
  schreibgeschützten Karte. Dynamische Routen (DHCP, RA, BGP/OSPF/FRR),
  Connected-Routen und Multipath-Nexthops sind sichtbar; Badges unterscheiden
  **verwaltet** von **System/dynamisch**. Keine Bearbeitungsbuttons, keine
  State-Änderung.
- **Version**: 0.8.23. **Tests**: `tests/phase63_unit.py`; VM-Live-Prüfung.

## Phase 62 - Eigene Beschreibungen für die Standard-Firewallregeln

- **Beschreibungen** (`rules.py`): Die eingebauten Default-Regeln tragen eigene,
  kürzere Texte ohne `defconf:`-Präfix und ohne MikroTik-Formulierungen; die
  Regeln, IDs (`defconf-*`), Hooks, Aktionen und Matches bleiben unverändert.
- **Migration Schema 26** (`migrations._migrate_v26`): `filter-rules.json` wird
  auf die neuen Beschreibungen aktualisiert, aber nur bei `default: true` und
  altem `defconf:`-Präfix; benutzerdefinierte Beschreibungen und eigene Regeln
  bleiben erhalten. `refresh_default_rule_descriptions()` ist idempotent.
- **Doku/Wiki**: Formulierungen zu „MikroTik-ähnlich“ durch eigene
  Basis-/Standardregel-Beschreibung ersetzt.
- **Version**: 0.8.22. **Tests**: `tests/phase62_unit.py`; Phase 41/43/44/55
  an die neuen Beschreibungen und Schema 26 angepasst.

## Phase 61 - Optionaler NDP-Proxy für Shared-/64

- **Zweck**: Wenn der WAN-Router nur ein `/64` on-link bereitstellt, können
  LAN-Clients dennoch Adressen aus diesem `/64` per SLAAC/DHCPv6 erhalten.
  `ndppd` beantwortet NDP-Anfragen (Neighbor Solicitation) auf dem WAN für
  die LAN-Clients und leitet sie ins LAN weiter (RFC-4389-Proxy).
- **Konfiguration** (`/etc/scutarius/interfaces.json`): pro IPv6-Server am
  Interface `ipv6_server.ndp_proxy: true` und optional
  `ipv6_server.ndp_upstream: "<wan-iface>"` (leer = automatisch das WAN mit
  gleichem `/64` bzw. dynamischem IPv6). GUI: **DHCP → IPv6-Server**,
  Checkbox **NDP-Proxy aktiv (Shared-/64, WAN → LAN)** und WAN-Auswahl.
- **Validierung** (`interfaces.py`): aktiver IPv6-Server, LAN-`/64`-Präfix,
  WAN-Zone, nicht gleiches Interface, WAN mit passendem IPv6-Netz oder
  `dhcp6`/`accept_ra`. Die normale Subnetz-Überlappungsprüfung erlaubt ein
  gemeinsames `/64` ausschließlich für das aufgelöste LAN→WAN-Paar.
- **Netplan** (`interfaces.render_netplan`): Bei Shared-/64 werden die
  betroffenen IPv6-Adressen auf WAN und LAN als `/128` gerendert und Routen
  ergänzt: LAN-`/64` `scope: link`, Metrik 100; WAN-Gateway `/128`
  `scope: link`, Metrik 50; Default-Route bleibt über `gateway6`. Ohne
  NDP-Proxy bleibt die Ausgabe unverändert.
- **ndppd** (`interfaces.render_ndppd`): `/etc/ndppd.conf` mit `proxy <wan>`
  (`router no`, timeout 500, ttl 30000) und `rule <lan-prefix> { iface <lan> }`.
  Paket `ndppd` in `provision/install.sh`; Unit
  `/etc/systemd/system/scutarius-ndppd.service` wird vom Root-Helfer
  geschrieben, vor Apply getestet (`timeout 1 ndppd -c ...`), bei Bedarf
  enabled/neu gestartet und sonst disabled/entfernt. Backup, Restore und
  Rollback umfassen `/etc/ndppd.conf`, Unit und Enabled-Status.
- **Status/Tests**: `dhcp-leases` liefert `services.ndppd`; DHCP-Seite zeigt
  den Dienststatus. `tests/phase61_unit.py`, Phase-12-Defaults erweitert;
  VM-Live-Test mit Shared-/64, aktivem ndppd und NDP-Antwort/Forwarding.

## Phase 60 - UI- und Diagnose-Verbesserungen (Theme, DHCP-Optionen, Logs, Torch, IP-Scan)

- **Hell/Dunkelmodus**: Button zeigt wieder nur Sonne/Mond (☀/🌙) ohne sichtbaren
  Text (Aria-Label/Tooltip bleiben für Barrierefreiheit).
- **DHCPv4-Optionen pro Interface** (`interfaces.py`, `dhcp_v4_panel.html`,
  `/dhcp/interface`): zusätzlich zu Start/Ende/Lease jetzt DNS-Server,
  NTP-Server, Gateway/Router, Domain und MTU (0/leer = aus, 576–9000). Werte
  werden validiert (IPv4-Listen, Gateway im Subnetz und nicht in der Range,
  Domain per Hostname-Regeln) und als dnsmasq-Optionen mit Interface-Tag
  (`option:dns-server`, `option:ntp-server`, `option:router`,
  `option:domain-name`, `option:interface-mtu`) gerendert; Defaults bleiben
  automatisches Router/DNS-Verhalten.
- **Logs**:
  - **Audit-Log** ist jetzt ein Tab unter **Logs** (`/logs?tab=audit`); der
    alte `/system?tab=audit` leitet dorthin um; System-Steuerung enthält nur
    Reboot/Shutdown.
  - **Dienst-Logs**: Quelle wählbar (**Dienst** `journalctl -u`, **Gesamtes
    System-Journal** `journalctl`, **Syslog** `/var/log/syslog`), Filter
    (grep-ähnlich/Regex, journalctl `--grep --case-sensitive=no` bzw.
    Python-Regex für Syslog), Zeilen 10–2000.
  - **Follow-Mode**: Checkbox aktiviert automatische Aktualisierung alle 2 s
    über `/api/logs` (ohne Seitenreload), hält URL/Query aktuell und scrollt
    ans Ende.
  - **Verarbeitungsanzeige**: sichtbare Badges „Lade Logs…“/„Verarbeite Logs…“,
    Button „Lade…“ während Request/Filter/Audit/Block-Log und Torch-Refresh;
    Fehler werden angezeigt statt still leer zu wirken.
  - **Block-Log**: zusätzlich zu nftables-Drops werden **Suricata**-Alerts mit
    blockierender Aktion (`blocked`/`drop`/`reject`) aus `eve.json` als
    Einträge mit Badge „Suricata“ und Grund `Suricata: <Signatur>` angezeigt
    (Aktion `allowed` erscheint nicht im Block-Log).
- **Torch / Conntrack**:
  - **Ursache leerer Tabelle**: das Torch-JS rief `tr()` auf, das nur in einer
    anderen IIFE definiert war → `ReferenceError`, sodass Verbindungen nie
    gerendert wurden. Torch hat jetzt einen eigenen `tr()`-Helper; zusätzlich
    Fallback auf `conntrack -L`, `/proc/net/nf_conntrack`/`ip_conntrack` und
    `modprobe nf_conntrack`.
  - Filter für Interface (per Subnetz-Zuordnung der Endpunkte), IP/CIDR,
    Port(s) (einzeln/kommagetrennt/Bereiche), Protokoll und max. Zeilen
    (10–500, Standard 100) über `/api/torch`; Anzeige als „Verbindungen
    (Conntrack)“ mit Interface-Spalte, Trefferzahl und Quellen-/Fehlerhinweis.
- **IP-Scan**:
  - Discovery nutzt `nmap -sn -oX -` und parst antwortende Hosts sortiert nach
    IP; zusätzlich werden NetBIOS-Namen per NBSTAT-UDP-Abfrage (Port 137,
    parallel, Timeout 0,4 s) und MAC/Hersteller aus dem Nmap-XML ermittelt.
  - Ergebnis als Tabelle (IP, NetBIOS-Name, Hostname, MAC, Hersteller) mit
    Nmap-Rohausgabe im Aufklappbereich; Portprofile bleiben optional.
- **Version**: 0.8.20. **Tests**: `tests/phase60_unit.py` (phase16/43/53/57/59
  angepasst); VM-Live: Theme, DHCP-Render, Logs/Filter/Follow/API, Audit unter
  Logs, Suricata-Block-Log, Torch-Filter, IP-Scan/NetBIOS.

## Phase 59 - Audit-Log als eigener Tab, aufbereitet

- **GUI**: Das Audit-Log ist jetzt ein eigener System-Tab **Audit-Log**
  (`/system?tab=audit`); der bisherige Tab **Steuerung & Audit** heißt
  **Steuerung** und enthält nur noch Reboot/Shutdown.
- **Aufbereitung**: Statt `<pre>`-Rohtext zeigt eine Tabelle die neuesten
  Einträge (neueste zuerst) mit Zeit, Benutzer, Bereich-Badge, Aktion
  (Code + lesbares Label für bekannte Aktionen), IP und Details. Suche über
  Benutzer/Aktion/IP/Detail/Bereich und Zeilenauswahl 100–1000; Datei bleibt
  `/var/log/scutarius/audit.log`.
- **Parser** (`security.parse_audit_line()`, `read_audit_entries()`):
  strukturiertes Parsen des Zeilenformats
  `Zeit user=… action=… ip=… detail=…`, Fallback für unbekannte Zeilen,
  Kategorien (Anmeldung/Zugriff, Update, Benutzer, Backup, PKI, System,
  Firewall/NAT, Netzwerk, VPN, DNS/DHCP, Routing/Sicherheit, IDS/IPS,
  Automatisierung/Diagnose, Sonstige) inkl. Badge/Severity und Filter.
- **Version**: 0.8.19. **Tests**: `tests/phase59_unit.py` (phase16/23
  angepasst); VM-Live: `/system?tab=audit` rendert Tabelle/Einträge.

## Phase 58 - Benutzer-anlegen-Button direkt an der Tabelle

- **GUI**: Unter **System → Benutzer & Rollen** sitzt der Button **+ Hinzufügen**
  jetzt direkt in der Karte der GUI-Benutzer-Tabelle oberhalb der Tabelle
  (eingeklapptes `<details class="add-rule">`). Ein Klick klappt das
  Eingabeformular direkt über der Tabelle auf; die separate Karte für den
  Hinzufügen-Button entfällt. Das Formular nutzt das kompakte `form-grid` und
  bleibt geschlossen, bis es geöffnet wird. Passwort-zurücksetzen bleibt in
  einer eigenen Karte darunter.
- **Version**: 0.8.18. **Tests**: `tests/phase58_unit.py` (phase16/23-Panel-
  prüfungen bleiben grün).

## Phase 57 - Torch/Conntrack: Accounting und robuste Top-Verbindungen

- **Ursache**: Ohne `net.netfilter.nf_conntrack_acct = 1` liefert `conntrack -L -o extended`
  keine Paket-/Byte-Zähler (alle Flows 0 Bytes); außerdem konnte ein fehlendes/zu langsames
  `conntrack`-Kommando die Flow-Liste leer lassen.
- **Fix**:
  - Installer schreibt `net.netfilter.nf_conntrack_acct = 1` in
    `/etc/sysctl.d/99-fw01.conf` (inkl. `modprobe nf_conntrack` vor `sysctl --system`).
  - Root-Helfer `torch_data` aktiviert das Accounting zusätzlich zur Laufzeit
    (`/proc/sys/net/netfilter/nf_conntrack_acct`), nutzt 20 s Timeout für
    `conntrack -L -o extended` und fällt bei Fehler/Timeout auf
    `/proc/net/nf_conntrack` zurück; `flows_error`/`accounting` werden
    zurückgegeben.
  - Conntrack-Parser verarbeitet Paket-/Byte-Zähler und sortiert weiterhin nach
    Bytes (max. 40); UI-Hinweis in Diagnose → Torch entsprechend ergänzt.
- **Version**: 0.8.17. **Tests**: `tests/phase57_unit.py`; VM-Live:
  `torch-data` mit Zählern, Accounting-Sysctl aktiv, GUI-API.

## Phase 56 - GUI-Update: Versionsprüfung und Installation

- **System → Update**:
  - **Nach Updates suchen** fragt die Remote-Version aus
    `webgui/app/config.py` im GitHub-Repository `Inboxes-CIG/Scutarius`
    (Zweig `main`, raw.githubusercontent.com) ab und vergleicht sie mit der
    installierten `PRODUCT_VERSION`. Ergebnis/Zeit/Fehler werden in
    `/var/lib/scutarius/update-check.json` gespeichert.
  - Bei neuerer Remote-Version erscheint **Update auf X installieren**.
    Der Root-Helfer lädt das GitHub-main-Archiv, prüft Größe/Einträge
    (nur regelmäßige Dateien/Ordner, kein Path-Traversal/Symlinks), entpackt
    nach `/var/lib/scutarius/update-src` und prüft, dass
    `webgui/app/config.py`/`provision/install.sh` vorhanden sind und die
    Archivversion der Remote-Version entspricht.
  - Installation läuft als unabhängige transient systemd-Unit
    (`scutarius-update-*` → `scutarius-root update-run <token>`), damit sie
    einen WebGUI-Neustart durch `install.sh --update` überlebt. Status/Log
    liegen in `/var/lib/scutarius/update-status.json` und
    `/var/log/scutarius/update.log`; die GUI zeigt Zustand, Versionen, Fehler,
    Log-Auszug und aktualisiert die Seite während des Laufs automatisch.
  - `install.sh --update` erstellt weiterhin das Pre-Installationsbackup,
    behält Konfiguration/State bei und startet Dienste neu. Fehler werden als
    Status `failed` mit Exit-Code/Log gemeldet; Quellverzeichnis wird danach
    aufgeräumt.
  - Voraussetzung: Internetzugang zu github.com/raw.githubusercontent.com;
    GUI-Routen sind wie `/system` nur für Administratoren und CSRF-geschützt.
- **Version**: 0.8.16. **Tests**: `tests/phase56_unit.py`; VM-Live:
  `update-check`/`update-status`, kein Update bei gleicher Version, GUI-Tab.

## Phase 55 - Geo-IP nur für eingehende Verbindungen

- **Regel-Semantik** (`rules._geoip_fragments()`): Geo-IP (Blocklist und
  Allowlist) filtert ausschließlich **eingehende neue Verbindungen** anhand der
  Quell-IP (`ct state new ip saddr ...` / `ct state new ip6 saddr ...`) in den
  Chains `input` und `forward`.
  - Keine Ziel-Prüfungen (`ip daddr`) und **keine Geo-IP-Regeln in `output`**;
    ausgehende Verbindungen der Firewall und aus LAN/VPN bleiben unberührt.
  - Antwortpakete/established Verbindungen werden wegen `ct state new` nicht
    von Geo-IP erfasst und danach wie bisher von den Regeln für
    `Allow established and related input` bzw.
    `Allow established and related forward` akzeptiert.
  - Allowlist behält die lokalen Ausnahmen (`geo_local_ipv4/6`) für neue
    LAN/VPN-Verbindungen; Whitelist-Einträge befreien weiterhin Quell-IPs.
- **GUI/Doku**: Texte unter `/geoip` und Übersetzungen beschreiben ausdrücklich
  „nur eingehende neue Verbindungen; ausgehende Verbindungen bleiben unberührt“.
- **Hinweis**: IP-Blocklisten verhalten sich unverändert (Quelle/Ziel in
  `input`/`forward`/`output`).
- **Version**: 0.8.15. **Tests**: `tests/phase55_unit.py` (phase43/52/53/54
  angepasst); VM-Live: ausgehende Verbindung von/nach nicht ausgewähltem Land
  funktioniert, eingehender Drop wird geloggt.

## Phase 54 - Geo-IP-Whitelist für einzelne IPs/CIDRs

- **State** (`geoip.json`: `whitelist`): Liste einzelner IPs/CIDRs (IPv4/IPv6,
  max. 256, dedupliziert/normalisiert; `0.0.0.0/0` und `::/0` sind verboten).
  Alte `geoip.json` ohne Feld werden mit leerer Whitelist normalisiert.
- **Wirkung** (`rules._geoip_fragments()`): Whitelist-Einträge werden als
  nftables-Sets `geo_whitelist_ipv4`/`geo_whitelist_ipv6` gerendert und aus
  allen Geo-IP-Drop-Bedingungen ausgenommen:
  - Blocklist: `ct state new ip saddr @geo_ipv4 ip saddr != @geo_whitelist_ipv4 drop` usw.
  - Allowlist: `ct state new ip saddr != @geo_ipv4 ip saddr != @geo_local_ipv4 ip saddr != @geo_whitelist_ipv4 drop` usw.
  - Gilt für eingehende Quell-IPs in `input`/`forward` (seit Phase 55 nur
    eingehende neue Verbindungen) und damit auch in den Log-Regeln;
    Whitelist-Einträge werden im Block-Log nie als Geo-IP-Drop geloggt.
- **GUI** (`/geoip`): Textfeld **Whitelist** (eine IP/CIDR pro Zeile oder
  kommagetrennt), Status-Zeile mit Anzahl, Erklärung in den Hinweisen;
  Speichern/Anwenden übernimmt die Whitelist in `geoip.json` und wendet die
  Firewall an; Audit-Log enthält die Whitelist-Anzahl.
- **Hinweis**: Die Whitelist gilt nur für Geo-IP, nicht für IP-Blocklisten
  oder Firewall-Regeln. Private/LAN-/VPN-Netze sind im Allowlist-Modus
  weiterhin generell ausgenommen.
- **Version**: 0.8.14. **Tests**: `tests/phase54_unit.py`; VM-Live:
  Allowlist + Whitelist-IP wird nicht als Geo-IP-Drop geloggt, Nicht-Whitelist-
  IP schon, nft `-c`.

## Phase 53 - Externer GUI-Zugriff und Block-Log

- **Externer GUI-Zugriff** (`config.json`: `gui_access_enabled`, `gui_access_ips`;
  GUI **System → GUI-Zugriff**):
  - Erlaubte Quell-IPs/CIDRs werden validiert (IPv4/IPv6, max. 64,
    `0.0.0.0/0` und `::/0` verboten; aktiviert erfordert mindestens einen
    Eintrag).
  - Firewall (`rules.py`): pro WAN-Interface
    `iifname "<wan>" ip|ip6 saddr <CIDR> tcp dport <gui_port> accept comment "gui access"`.
    Der Zugriff ist damit auf die aufgeführten Quell-IPs auf WAN-Interfaces
    beschränkt; Management-/LAN-Zugriff bleibt unverändert.
  - Listener (`provision/helper/scutarius-serve`, Python/uvicorn): ohne
    externen Zugriff bindet die WebGUI nur an die Management-IP; mit aktivem
    Zugriff und mindestens einer Quelle an `0.0.0.0` sowie (falls verfügbar)
    `::` (zwei Sockets, IPv6 `V6ONLY`). Das Ein-/Ausschalten plant einen
    abgesicherten WebGUI-Neustart nach ca. 2 s (`gui-restart`); reine
    Listen-Änderungen werden sofort per `firewall-apply` angewendet.
  - `install.sh` setzt die Defaults (auch bei Updates); `verify.sh` prüft bei
    externem Zugriff Wildcard-Listener und `gui access`-Regeln in
    `/etc/nftables.conf`.
  - Sicherheitshinweis: nur feste, vertrauenswürdige Quell-IPs freigeben und
    ein passendes TLS-Zertifikat (PKI/ACME) verwenden.
- **Block-Log** (`/logs?tab=blocks`):
  - Automatische Drop-Regeln erhalten ratenbegrenzte nftables-Log-Regeln
    (`limit rate 60/minute burst 120 packets`, Prefix `scutarius:BLOCK:<grund>`):
    IP-Blockliste, Geo-IP (Blocklist/Allowlist), OpenConnect-Gruppenregeln
    (Drop/Reject/Default-Deny), Standard-Drop-Regeln (z. B. WAN-Forward ohne
    DNAT, ungültiger Status) sowie die Input-/Forward-Policy am Kettenende.
  - Filterregeln mit aktivierter Logging-Option nutzen
    `scutarius:RULE:<aktion>:<beschreibung>`.
  - `blocklog.py` parst `journalctl -k -o short-iso` (aktueller Boot) über den
    Root-Helfer `block-log` in strukturierte Einträge (Zeit, Aktion, Grund,
    Quelle/Ziel, Ports, Protokoll, Interface) inkl. deutscher/englischer
    Grund-Labels; die Seite bietet Textsuche und Zeilenauswahl.
  - Hinweis: Kernel-Journal ist nicht dauerhaft über Reboots; sehr alte
    Ereignisse können durch Journal-Rotation entfallen.
- **Version**: 0.8.13. **Tests**: `tests/phase53_unit.py` (phase3/16
  angepasst); VM-Live: Listener-Wildcard + nft-Regeln, echter
  Allowlist-Drop im Block-Log, GUI-Rücksetzung, `verify.sh`.

## Phase 52 - Geo-IP-Allowlist (nur ausgewählte Länder zulassen)

- **Modus** (`geoip.json` Feld `mode`, Default `block`):
  - `block`: Eingehende neue Verbindungen von Quell-IPs aus den ausgewählten
    Ländern werden in `input`/`forward` verworfen (seit Phase 55 ohne Ziel-/
    Output-Filterung).
  - `allow`: Eingehende neue Verbindungen sind nur von Quell-IPs aus den
    ausgewählten Ländern erlaubt; alle anderen öffentlichen Quell-IPs werden
    verworfen. Ausgehende Verbindungen bleiben unberührt. Private/LAN-/VPN-/
    Link-Local-/Multicast-Netze (`geo_local_ipv4`/`geo_local_ipv6`) bleiben
    ausgenommen, damit LAN, DHCP, VPN und lokale Dienste weiter funktionieren.
- **Fail-open pro IP-Familie**: Allowlist-Regeln werden nur für IP-Familien
  erzeugt, für die geladene Netze der ausgewählten Länder existieren. Fehlen
  Feeds (z. B. direkt nach dem Umschalten vor dem Auto-Download), bleibt diese
  Familie ungefiltert; die GUI warnt und `geoip-update` lädt fehlende Feeds
  automatisch nach und wendet die Firewall erneut an. So gibt es beim
  Aktivieren keinen Lockout durch noch fehlende Feeds.
- **GUI**: `/geoip` bietet Filtermodus **Ausgewählte Länder blockieren
  (Blocklist)** / **Nur ausgewählte Länder zulassen (Allowlist)**, zeigt den
  aktiven Modus in der Statusübersicht und erklärt beide Modi. Allowlist mit
  aktivem Filter benötigt mindestens ein ausgewähltes Land.
- **Hinweis**: Im Allowlist-Modus muss auch die DNS-/NTP-/Update-Kommunikation
  der Firewall in ausgewählten Ländern liegen (oder das jeweilige Land/z.B.
  DNS-Upstream ergänzt werden), sonst werden ausgehende Verbindungen der
  Firewall selbst verworfen.
- **Version**: 0.8.12. **Tests**: `tests/phase52_unit.py`; VM-Live: nft `-c`,
  Allowlist-Regeln mit DE, LAN-Zugriff weiter erlaubt, Nicht-DE-Drop-Test.

## Phase 51 - FQDN statt fw01 und eigener TOTP-Tab

- **FQDN als Standardidentität**: `config.effective_fqdn()` liefert die
  konfigurierte FQDN (`config.json`, Fallback `hostname.lan`):
  - TOTP-QR/otpauth-URI nutzt `<FQDN> VPN` als Issuer
    (`openconnect.default_totp_issuer()` / `build_otpauth_uri(..., issuer=...)`).
  - RADIUS-NAS-Identifier-Standard ist die FQDN (max. 64 Zeichen).
  - Site-to-Site-Lokale-ID ist im neuen Verbindungsformular und in
    Normalisierung/Render-Fallbacks die FQDN; bestehende explizite Werte
    bleiben erhalten.
  - PKI-CA-Formular ist mit `<FQDN> CA` vorausgefüllt.
- **TOTP eigener Tab**: OpenConnect hat jetzt getrennte Tabs **RADIUS** und
  **TOTP**. TOTP-Formulare/Links/Redirects nutzen `?tab=totp`,
  RADIUS-Aktionen `?tab=radius`; alte `?tab=auth`-Links werden
  weiterhin unterstützt (auf RADIUS bzw. bei `edit_totp` auf TOTP gemappt).
- **Version**: 0.8.11. **Tests**: `tests/phase51_unit.py`, `tests/phase5_unit.py`.

## Phase 50 - Suricata-Start auf langsamen CPUs (Timeout-Fix)

- **Problem**: Nach Regel-/Kategorie-/Modus-Änderungen meldete die GUI
  „Suricata nicht bereit: …“ und die Änderung wurde zurückgerollt, obwohl
  Suricata auf langsameren CPUs nur noch den Regelsatz lud (dabei ist 100 %
  CPU während des Ladens normal). `_wait_suricata_ready()` wartete fest nur
  50 s; außerdem waren Web- und Hilfs-Timeouts zu knapp.
- **Fix**:
  - `_suricata_ready_timeout()`: Standard **300 s**, per Umgebung
    `SCUTARIUS_SURICATA_READY_TIMEOUT` (30–1800 s) überschreibbar;
    `_wait_suricata_ready()`/`_restart_suricata_ready()` nutzen sie und lesen
    das Log per Seek-Tail (kein komplettes Einlesen alle 0,5 s).
  - Fehlermeldung nennt die Wartezeit: `Suricata nicht bereit nach 300s: …`.
  - `systemctl restart suricata` 120 s, `suricata -T` 120 s,
    `suricata-update --offline` 300 s, `suricata-update` 1200 s,
    `suricatasc reload-rules` 300 s. Der Web-Apply reicht den Env-Wert als
    Argument an den Helfer weiter; das Web-Timeout ist `max(900, ready + 300)` s.
  - `main.py`: `/ids`-Apply-Aufrufe mindestens 900 s (dynamisch), Regelupdate 1560 s;
    `install.sh`: `suricata -T` 900 s.
- **Version**: 0.8.10. **Tests**: `tests/phase50_unit.py`; VM-Live:
  `suricata-apply` erfolgreich, Ready-Timeout-Konfiguration und Log-Tail
  geprüft.

## Phase 49 - OpenConnect-Gruppenfilter und DNS-Zugriff auf die Firewall

- **Problem**: Gruppen-Filterregeln wurden nur in der Forward-Chain gerendert.
  Traffic von VPN-Clients an eine IP der Firewall selbst (z. B. DNS UDP/TCP 53
  auf `192.168.88.1`) läuft aber durch die Input-Chain und wurde dort von der
  Default-DROP-Policy verworfen, obwohl die Gruppe UDP 53 erlaubte. Zusätzlich
  lauschte dnsmasq nur auf den LAN-/DMZ-Interfaces (`interface=br0`), nicht auf
  den OpenConnect-TUN-Devices `vpns*`.
- **Firewall**: `_render()` setzt die OpenConnect-Gruppenfilter (gleiche Regeln
  inkl. Default-Deny-Drop) zusätzlich in der **Input-Chain** nach den
  Management-/VPN-Basisregeln und vor den verwalteten Input-Regeln ein.
  Built-in SSH auf `vpns*` bleibt weiterhin für alle Gruppen erlaubt; explizite
  Gruppen-Regeln wie `accept udp dport 53 dest <Firewall-IP>` öffnen den Dienst
  für die Gruppe, Default-Deny- Gruppen blockieren den Rest ihres Pools.
- **dnsmasq**: `render_dnsmasq(state, include_vpn=False)` fügt bei aktiviertem
  OpenConnect `interface=vpns*` hinzu (dnsmasq unterstützt Wildcard-Interfaces
  mit `bind-dynamic`) und startet dnsmasq bei Bedarf auch ohne LAN-DNS/DHCP.
  `roothelper` übergibt `include_vpn` in Apply-/Plan-Pfaden und
  `ocserv_apply()` schreibt/startet die dnsmasq-Konfiguration bei jedem
  OpenConnect-Apply neu (auch beim Enable/Disable). Das Ziel der Gruppe/Clients
  muss eine Firewall-IP sein, auf der der DNS-Server aktiviert ist (z. B.
  `192.168.88.1` im br0/DMZ-Interface).
- **GUI**: Hinweis im Gruppen-Filter-Abschnitt, dass Regeln auch für Traffic an
  die Firewall selbst gelten und dnsmasq auf `vpns*` lauscht.
- **Version**: 0.8.9. **Tests**: `tests/phase49_unit.py`; VM-Live mit
  Dummy-`vpns0`/Netns: UDP-53-Antwort von dnsmasq an `192.168.88.1` durch die
  Input-Chain.

## Phase 48 - Aufbereitete Suricata-EVE-Ansicht in der GUI

- **EVE-Log-Tab** (`/ids?tab=eve`): liest die neuesten 300 Events aus
  `/var/log/suricata/eve.json` (standardmäßig ohne `stats`, `stats` per
  Event-Typ-Filter gezielt, dann max. 50) und zeigt Zeit, Typ, Quelle/Ziel,
  Proto/App, Interface und eine menschenlesbare Zusammenfassung je Event-Typ
  (Alert mit Signatur/SID/Aktion, DNS Query/Antwort, HTTP Methode/Host/URL/
  Status, TLS SNI/Version, Flow/Netflow Pakete/Bytes, Anomalie, Datei, DHCP,
  SSH, SMTP, FTP, Stats). Pro Zeile ist das pretty-gedruckte Roh-JSON
  aufklappbar (bei >16 KB gekürzt).
- **Filter**: Event-Typ, Quelle (IP/CIDR/Text), Ziel (IP/CIDR/Text) und
  Volltextsuche über Zusammenfassung/Roh-JSON; Interface wird wie bei Alerts
  aus Quell-/Ziel-Subnetz abgeleitet, wenn `in_iface` fehlt.
- **Tail-Reader** (`roothelper._eve_tail_events`): liest rückwärts in
  256-KB-Chunks (max. 64 MB), überspringt `stats`-Zeilen günstig vor dem
  JSON-Parsing und stoppt bei genügend Treffern. Dadurch verstecken große
  `stats`-Blöcke keine Alerts/Events mehr; auch `suricata-alerts` nutzt den
  Reader.
- **API/GUI**: Root-Helfer-Aktion `suricata-eve <limit> <event_type>`;
  `suricata.py` mit `eve_event_summary()`, `format_eve_event()`,
  `parse_eve_events()`, `filter_eve_events()`, `EVE_EVENT_TYPES`. Der
  EVE-Tab wird als Link-Tab geladen, damit die Seite mit 300 Events nicht bei
  jedem IDS-Aufruf mitgeladen wird.
- **Version**: 0.8.8. **Tests**: `tests/phase48_unit.py`, aktualisierte
  Phase-39-Tabs; VM-Live: EVE-Tab mit realem eve.json, Filter, JSON-Details.

## Phase 47 - systemd-resolved deaktivieren und /etc/resolv.conf verwalten

- **Problem**: Ubuntu verlinkt `/etc/resolv.conf` auf den
  systemd-resolved-Stub (`127.0.0.53`). Auf der Appliance überschreibt
  systemd-resolved die lokale Auflösung, obwohl Scutarius DNS selbst über
  dnsmasq und die konfigurierten Upstreams verwaltet.
- **Modul** `resolver.py`: `state_nameservers()` nimmt zuerst WAN-`dns_servers`
  (falls konfiguriert), danach `dns.upstream`, dedupliziert, filtert ungültige
  IPs, begrenzt auf 3 Nameserver und fällt auf `1.1.1.1, 9.9.9.9` zurück.
  `render_resolv_conf()` erzeugt eine statische `/etc/resolv.conf` mit
  `options timeout:2 attempts:2`; `render_tmpfiles_override()` liefert
  `/etc/tmpfiles.d/systemd-resolve.conf`, das die Symlink-Regel aus
  `/usr/lib/tmpfiles.d/systemd-resolve.conf` überschreibt.
- **Root-Helfer**: `_apply_resolver_state()` schreibt den tmpfiles-Override,
  stoppt/deaktiviert/maskiert `systemd-resolved.service` und
  `systemd-resolved.socket`, entfernt den `/etc/resolv.conf`-Symlink und
  schreibt die statische Datei (0644 root). Wird bei jedem Netzwerk-Apply
  (`_apply_network`) aufgerufen und ist als `resolver-apply` verfügbar.
  Der systemd-resolved-Paketrest bleibt installiert (Abhängigkeit von
  `ubuntu-server-minimal`), ist aber vollständig inaktiv/maskiert.
- **Installer/Verify**: `install.sh` ruft `scutarius-root resolver-apply` nach
  der Netzwerkkonfiguration auf (auch im `--update`-Modus) und prüft die
  statische Datei; `verify.sh` prüft statische `/etc/resolv.conf`, inaktive
  Units, Maskierung und tmpfiles-Override.
- **Version**: 0.8.7. **Tests**: `tests/phase47_unit.py`; VM-Live: `resolv.conf`
  statisch, systemd-resolved inaktiv/maskiert, `systemd-tmpfiles --create`
  erzeugt keinen Symlink, Namensauflösung funktioniert.

## Phase 46 - Let's Encrypt mit aktivem Port-80-DNAT

- **Problem**: Bei aktiven DNAT-Regeln (Firewall/NAT oder Legacy-Portforward)
  für TCP-Port 80 landet HTTP-01-Validation nicht beim lokalen certbot
  (`--standalone`); Ausstellung/Erneuerung schlug fehl.
- **Automatik**: Der Root-Helfer liest vor jedem certbot-Lauf
  `nft -a list chain ip nat prerouting`, erkennt alle DNAT-Regeln mit
  TCP-Zielport 80 (Einzelport, Bereich, Set) über
  `acme.parse_dnat_rules_for_port()`, entfernt sie temporär aus der Live-Chain
  und fügt eine Accept-Regel für TCP/80 am Anfang von `inet fw input` ein
  (`comment "acme-http01"`). Im `finally` wird der unveränderte persistente
  Firewall-State per `apply_firewall()` neu angewendet, wodurch alle
  Port-80-DNAT-Regeln exakt wiederhergestellt und die temporäre Regel entfernt
  wird; bei Fehler gibt es einen manuellen Fallback (Handle löschen, DNAT-Regeln
  per `shlex` wieder einfügen). State-Dateien werden nicht verändert.
- **Rückmeldung**: `acme-issue`/`acme-renew` liefern `port80_suspended` und
  `port80_restored`; die GUI-Meldungen weisen auf pausierte/wiederhergestellte
  Regeln hin, die PKI-Seite erklärt das Verhalten. Fehlertexte enthalten einen
  Hinweis, dass die NAT-Regeln wiederhergestellt wurden.
- **Version**: 0.8.6. **Tests**: `tests/phase46_unit.py`; VM-Live: temporäre
  Port-80-DNAT-Regel anlegen, Context betreten (Regel weg, Input-Accept da),
  Context verlassen (DNAT zurück, kein acme-http01, State unverändert).

## Phase 45 - Geo-IP-Ländersuche und Suricata-Systemd-Warnung

- **Geo-IP-Ländersuche**: Die Liste zeigt lokalisierte Ländernamen (Deutsch
  über iso-codes/gettext, Englisch bei EN-UI); jedes Land trägt ein
  durchsuchbares `search`-Feld mit englischem Namen, deutschem Namen und
  ISO-Code. Die Suche filtert per `input`/`search`/`keyup` und setzt zusätzlich
  `display:none` (robust gegen CSS), zeigt **Keine Länder gefunden.** bei leerem
  Ergebnis und funktioniert damit z. B. mit „Deutschland“, „Germany“ oder
  „DE“. Platzhalter entsprechend angepasst.
- **Cache-Busting**: `/static/app.js`, `theme.js`, `style.css` und
  `favicon.svg` werden mit `?v={{ product_version }}` eingebunden, damit
  Browser nach einem Update nicht die alte JS-Datei weiterverwenden.
- **Suricata-Systemd-Warnung**: Die wiederholte Meldung
  `PIDFile= references a path below legacy directory /var/run/` wurde durch die
  Paket-Unit `/usr/lib/systemd/system/suricata.service` ausgelöst (systemd
  warnt schon beim Parsen, auch wenn das Drop-in `PIDFile=` leert).
  Scutarius generiert nun zusätzlich eine lokale Unit
  `/etc/systemd/system/suricata.service` (Type=simple, ExecStart je Modus,
  kein PIDFile, `/run`-frei) über `suricata.render_systemd_unit()`, schreibt
  sie in `suricata_apply()`, installiert sie im Installer und sichert sie in
  Config-Backups/Preinstall-Backups. Das bestehende Drop-in bleibt kompatibel.
- **Version**: 0.8.5. **Tests**: `tests/phase45_unit.py`, aktualisierte
  Phase-23/41/42/43-Tests; VM-Live: `daemon-reload` ohne neue Warnung,
  Geo-IP-Suche mit Deutschland/Germany, Browser-JS mit Cache-Busting.

## Phase 44 - Standardregeln einzeln in der GUI und Geo-IP-Komfortfunktion

- **Default-Firewallregeln**: Die eingebauten Standardregeln werden als
  einzelne, bearbeitbare Einträge in `filter-rules.json` gespeichert (stabile
  IDs `defconf-*`, Felder `default`, `hook`, `stage`) und in der Filter-Tabelle
  mit Badge **Standard** angezeigt. Sie lassen sich aktivieren/deaktivieren,
  bearbeiten (inkl. Aktion, Protokoll, Quelle/Ziel, Port, `icmp_types`,
  `hoplimit`, `@bad_ipv6`, Logging) und entfernen. Die Position bleibt je Hook
  erhalten (Input: vor/nach User-Regeln; Forward: Pre-Checks, Auth/ICMP/HIP
  nach User-Regeln, WAN-Drop am Ende). Neues Regelmodell unterstützt
  `proto=hip`, `icmp_types` (ICMP/ICMPv6-Typen), `hoplimit` (0-255) und
  `@bad_ipv6` als Quell-/Ziel-Set. **Standardregeln wiederherstellen**
  (`POST /firewall/filter/defaults`) ergänzt fehlende Default-IDs, ohne
  bestehende oder angepasste Regeln zu überschreiben. Schema-Migration **25**
  seedet fehlende Default-Regeln (WAN-Drop je konfiguriertem WAN-Interface).
- **Geo-IP**: Beim Speichern mit aktiviertem Filter werden fehlende
  Länder-Feeds automatisch geladen (`geoip-update` mit Modus `missing`) und die
  Firewall neu angewendet. Die Seite zeigt Warnhinweise, wenn Länder gewählt
  aber der Filter deaktiviert ist, keine Länder gewählt sind oder noch keine
  Netze geladen wurden. Grund für "funktioniert nicht" war häufig ein
  deaktiviertes Häkchen **Geo-IP-Filter aktiv** und ein nicht ausgeführtes
  Update; beides wird jetzt abgefangen bzw. deutlich angezeigt.
- **Version**: 0.8.4. **Tests**: `tests/phase44_unit.py`, aktualisierte
  Phase-3/41/43-Tests; VM-Live: Schema 25, Default-Regeln in GUI bearbeitbar,
  Geo-IP-Speichern lädt DE-Feeds automatisch, `nft -c` und Drop-Test.

## Phase 43 - Geo-IP, mehrere WAN-IPs, OpenConnect-Bind-IP, Installer-Topologie/DHCP/DNS und Default-Firewall

- **Geo-IP-Filter** (`/geoip`, Sidebar **Sicherheit → Geo-IP**): Länderauswahl
  aus ISO-3166-1 (Suche/Filter), State `/etc/scutarius/geoip.json` (Version 1,
  `enabled`, `countries`, `feeds`, `updated_at`). Der Root-Helfer lädt die
  aggregierten IPv4-/IPv6-Zonenlisten von `ipdeny.com` (private/reservierte
  Netze werden verworfen, Netze zusammengefasst), speichert sie mit Rollback
  und wendet die Firewall an. `rules.py` erzeugt die nftables-Sets
  `geo_ipv4`/`geo_ipv6` und Drop-Regeln für eingehende neue Verbindungen
  (Quell-IP in `input`/`forward`, seit Phase 55 ohne Ziel-/Output-Filterung).
  Fehler bei einzelnen Feeds erhalten die
  zuletzt geladenen Netze; Timer `scutarius-geoip.timer` aktualisiert täglich.
  Schema-Migration **24** legt `geoip.json` an; Backup/Restore und `verify.sh`
  berücksichtigen State, Timer und Units.
- **Mehrere IP-Adressen pro Interface**: `normalize_interface()` erlaubt
  mehrere IPv4-/IPv6-Adressen (dedupliziert); DHCPv4 darf mit zusätzlichen
  statischen Adressen kombiniert werden (z. B. DHCP-WAN mit weiteren WAN-IPs;
  Gateways bleiben bei DHCP ausgeschlossen). Der Interface-Editor bietet
  `address4`/`address6` plus `address4_extra`/`address6_extra`. Neue Helfer
  `address_entries()`/`wan_address_entries()` liefern Auswahl-Labels
  `name: IP` (bzw. Anzeigename) für Firewall, NAT und OpenConnect.
- **Firewall/NAT**: Quell-/Ziel-/SNAT-Felder nutzen eine Datalist der
  WAN-Adressen; `dstnat` hat ein optionales Feld `ext_ip` (nur diese WAN-Ziel-IP
  per DNAT umsetzen). Regeln werden mit `ip daddr <ext_ip>` gerendert.
- **OpenConnect-Bind-IP**: `openconnect.json` speichert optional `bind_ip`;
  `render_config()` schreibt `listen-host = <ip>`, der Root-Helfer prüft, dass
  die IP einer konfigurierten WAN-Adresse entspricht. Die Firewall öffnet
  Port/TCP+UDP nur für `ip daddr <bind_ip>`, sodass derselbe Port auf einer
  anderen WAN-IP z. B. per DNAT genutzt werden kann.
- **Konsolen-Installer**: fragt alle Felder ab, die früher der GUI-Erststart
  abfragte (Hostname/FQDN, WAN inkl. DHCP/statisch/IPv6/Gateways, optionales
  Management-Interface, optionale Bridge, LAN-IPv4/IPv6) sowie **DHCPv4-Server**
  (Bereich/Lease) und **DNS** (aktiv/Upstreams). `install_form_json()` übergibt
  die Antworten an den Initial-State; `installer.build_state()` erzeugt den
  übernommenen `interfaces.json`-State, der Root-Helfer wendet ihn über die neue
  Aktion `interfaces-apply-initial` (ohne Rollback-Timer) an. `install.sh`
  schreibt Netplan/Firewall/dnsmasq und startet DHCP/DNS. Der GUI-Assistent
  (`templates/installer.html`, `/installer/preview`, `/installer/apply`) wurde
  entfernt; `/installer` leitet auf `/interfaces` um, die Sidebar zeigt kein
  **Einrichtung** mehr.
- **Eigene Basis-Default-Firewall**: Set `bad_ipv6`, `ct state invalid
  drop`, `established,related` accept, UDP-Traceroute,
  DHCPv6-Client (fe80::/10), ICMPv6/HIP, Drop ungültiger IPv6-Quellen/-Ziele
  im Forward, ICMPv6-Hop-Limit-1-Drop und ein WAN-Drop am Ende der
  Forward-Chain für nicht per DSTNAT freigegebene Pakete.
- **Version**: 0.8.3. Tests: `tests/phase43_unit.py`; Live-Prüfung auf VM
  (Update, Geo-IP-Roundtrip mit DE, nft-Syntax, HTTP DE/EN, State-Erhalt).
- **Tests**: `tests/phase43_unit.py`; bestehende Tests für Version, Installer-
  Prompts, GUI-Wizard-Entfernung und Schema 24 aktualisiert.

## Phase 42 - Virtuelle NICs (virtio) und Autonegotiation

- **Problem**: Bei Proxmox/KVM mit `virtio_net` (z. B. `ens18`) unterstützt
  die NIC keine Autonegotiation. Der L2-Helfer rief bei der ersten
  Netzwerkübernahme `ethtool -s ens18 autoneg on` auf und brach mit
  „autoneg fuer ens18 fehlgeschlagen“ ab.
- **Fix**: `render_l2_script()` erzeugt die Hilfsfunktion
  `ethtool_autoneg_supported()` (prüft `ethtool <dev>` auf
  `Supports auto-negotiation: Yes`). Nur dann wird `autoneg on` gesetzt;
  andernfalls wird der Aufruf mit Hinweis übersprungen. Explizites
  `autoneg off` mit Geschwindigkeit/Duplex bleibt ein Fehler, wenn die NIC es
  nicht unterstützt.
- **Version**: 0.8.2.
- **Tests**: `tests/phase42_unit.py`.

## Phase 41 - Sprachumschaltung, Umlaut-Fix und Standard-Blocklisten

- **Installer**: Standardsprache ist jetzt **Englisch**; `--de` (bzw. `--deutsch`)
  schaltet Hilfe, interaktiven Assistenten, Validierung, Zusammenfassungen und
  Abschlussprüfung auf Deutsch, `--en` zurück auf Englisch. Die Umschaltung
  erfolgt über die Hilfsfunktion `t` in `install.sh`/`console_wizard.sh`.
- **WebGUI**: Umschalter **DE/EN** in Sidebar/Topbar und Login-Seite; die
  Auswahl wird im Cookie `scutarius_lang` gespeichert. Die Route
  `/language/{de|en}?next=...` setzt das Cookie und leitet sicher zurück.
  Standard ist Deutsch; englische Templates werden beim Laden über
  `i18n.py`/`i18n_catalog.py` übersetzt, dynamische Labels zusätzlich über
  `translate_rendered_html`. JavaScript-Meldungen sind sprachabhängig.
- **Umlaut-Fix**: Fehlerhafte `?`-Ersatzzeichen in der IDS-Kategorienansicht
  (`W?hlt`, `Pr?fung`, `verf?gbar`, `15?20`) wurden auf korrekte UTF-8-Texte
  (`Wählt`, `Prüfung`, `verfügbar`, `15–20 s`) korrigiert; Templates werden auf
  gültiges UTF-8 geprüft.
- **Blocklisten-Standard**: `blocklists.default_state()` enthält die üblichen
  Vorlagen (FireHOL Level 1, Spamhaus DROP/DROPv6, abuse.ch Feodo Tracker)
  **deaktiviert** und ohne Einträge. Migration Schema **23** ergänzt diese
  Vorlagen bei bestehenden Installationen mit leerem Blocklisten-State und
  lässt bereits konfigurierte Listen unverändert.
- **Suricata-Kategorien-Fix**: Regeln mit `noalert`/`flowbits:noalert` bleiben
  bei `suricata-update --drop-conf` absichtlich auf `alert`, erzeugen aber keine
  Alerts. `categories_still_alert()` ignoriert sie jetzt, sodass
  `ET EXPLOIT`, `ET EXPLOIT_KIT` und `ET MALWARE` nicht mehr fälschlich als
  fehlgeschlagene Drop-Umstellung gemeldet werden.
- **Versionierung**: Produktversion **0.8.1**; bis auf weiteres wird nur die
  letzte Stelle erhöht (`0.8.1` → `0.8.2` …).
- **Tests**: `tests/phase41_unit.py`.

## Phase 40 - IP-Blocklisten und Regel-Kategorieverwaltung

- **IP-Blocklisten** (`/blocklists`, Sidebar **Sicherheit → Blocklisten**):
  HTTP/HTTPS-Quellen (IPv4/IPv6, maximal 20 Listen, 20.000 Einträge je Liste,
  50.000 gesamt, 4 MB Download) werden per Root-Helfer geladen, validiert,
  zusammengefasst und in `/etc/scutarius/blocklists.json` gespeichert.
  Unterstützt werden einfache IP-/CIDR-Listen, Hosts-Zeilen sowie `#`- und
  `;`-Kommentare (z. B. Spamhaus DROP). Private, Loopback-, Link-Local-,
  Multicast- und sonstige nicht-globale Netze werden immer verworfen.
  Vorlagen: FireHOL Level 1, Spamhaus DROP/DROPv6, abuse.ch Feodo Tracker.
- **Anwendung**: `rules.render_firewall(..., blocklists=...)` erzeugt die
  nftables-Sets `bl_ipv4`/`bl_ipv6` und automatische Drop-Regeln in
  `input` (Quelle), `forward` (Quelle und Ziel) und `output` (Ziel). Button
  **Quellen aktualisieren** lädt aktive Listen und wendet die Firewall neu an;
  der tägliche Timer `scutarius-blocklists.timer` (`scutarius-root
  blocklist-update`) aktualisiert automatisch. Fehlerhafte Quellen behalten
  ihre zuletzt geladenen Einträge; Listen-Toggle/Löschen/Anlegen wird sofort
  angewendet (Rollback bei Firewall-Fehler).
- **Regelkategorien**: Tab **Regelkategorien** auf `/ids`, State-Feld
  `drop_categories` in `suricata.json` v3 (Migration Schema 22), Generierung
  von `/etc/suricata/drop.conf`, Root-Helfer `suricata-categories` und
  `--drop-conf` beim Offline-Basissatz sowie beim **Regeln aktualisieren**.
- **Tests**: `tests/phase40_unit.py`; Live-Prüfung auf VM (Kategorie `ET CNC`
  auf `drop`/zurück, lokale Test-Blockliste mit `bl_ipv4`-Sets/Drop-Regeln,
  Deaktivieren/Löschen, State-Restore).

## Phase 39 - IDS-Alerts, Interface-Anzeigenamen und Installer-Update

- **IDS-Alerts**: `/ids` ist in die Tabs **Status & Modus**, **Custom-Regeln**,
  **SID-Deaktivierung** und **Alerts** gegliedert. Der Alerts-Tab lädt bis zu
  500 Ereignisse und filtert serverseitig nach **Aktion**, **Quelle** (IP, CIDR
  oder Text) und **Ziel**; die Tabelle zeigt Zeit, Schwere, **SID/Regelnummer**
  (inkl. rev), Aktion, Signatur, Quelle/Ziel getrennt nach IP/Port, Proto und
  Interface. Suricata-EVE-Ereignisse im NFQUEUE-/IPS-Modus enthalten oft kein
  `in_iface`; der Root-Helfer leitet das Interface dann aus dem Quell- (dann
  Ziel-) Subnetz der konfigurierten Interfaces ab (in der GUI mit `*` markiert).
  Die EVE-Auswertung liegt testbar in `suricata.py` (`parse_eve_alerts`,
  `resolve_alert_interfaces`, `filter_alerts`), der Root-Helfer nutzt sie in
  `suricata-alerts`.
- **Interface-Anzeigenamen**: `interfaces.json` akzeptiert pro Interface ein
  optionales `label` (Alias, max. 32 Zeichen); `interface_choice()`/`interface_choices()`
  in `main.py` erzeugen Auswahltexte mit Alias, Zone und Typ (z. B.
  `enp1s0 (WAN)`, `br0 (DMZ, Bridge)`, `wg0 (VPN, WireGuard)`). Das
  Interface-Formular hat ein Feld **Anzeigename**; Listen/Dashboard/DHCP/DNS/
  IDS nutzen ihn. Kein State-/Schema-Bump (Feld ist optional).
- **Installer-Update**: `provision/install.sh --update` erkennt eine bestehende
  Installation an `/etc/scutarius/config.json` und `users.json`,
  `load_existing_config()` liest die gespeicherten Werte (überschreibt
  widersprüchliche Umgebungsvariablen), `wiz_print_update_summary()` zeigt die
  Update-Zusammenfassung, Bootstrap-Netzplan und LAN-IP-Zwang entfallen im
  Update-Modus. Pakete/Code/Helfer/Units werden aktualisiert und Dienste neu
  angewendet; bestehende venv, Konfiguration, Benutzer, Zertifikate und States
  bleiben erhalten. `wait_apt_lock()` wartet bis 180 s auf laufende
  APT-/DPKG-Transaktionen. `--update --dry-run` prüft nur und ändert nichts.
- **Tests**: `tests/phase39_unit.py`; Live-Prüfung auf der VM inkl.
  vollständigem `--update`-Lauf (alle Dienstprüfungen grün, State-Hashes
  unverändert).

## Updates

- Sicherheitsupdates automatisch (unattended-upgrades, kein Auto-Reboot)
- Manuell:
  ```bash
  sudo apt update && sudo apt full-upgrade
  sudo reboot
  ```
- Suricata-Regeln: GUI-Button oder `sudo suricata-update`

---

## Aussperr-Schutz

Für Netzwerkänderungen gilt der eingebaute Schutz:

- 120 s Bestätigungsfenster; sonst automatischer Rollback
- Konsolen-CLI `sudo scutarius-ctl net confirm <TOKEN>` / `net rollback`
- Vor Änderungen an WAN/LAN: VirtualBox-Konsole und eine zweite SSH-Sitzung
  bereithalten
- Vorher einen VM-Snapshot anlegen

Für reine Firewall-Änderungen:

```bash
# Rollback in 5 Minuten, falls die Verbindung abreisst
sudo systemd-run --on-active=300 --unit=fw-rollback \
  /bin/bash -c 'cp /root/nftables.backup /etc/nftables.conf && nft -f /etc/nftables.conf'
sudo cp /etc/nftables.conf /root/nftables.backup
```

Zusätzlich immer eine zweite SSH-Sitzung und die VirtualBox-Konsole offen
halten. Bei Total-Lockout: Konsole öffnen, mit `fwadmin` einloggen,
`sudo nft flush ruleset` (temporär) und Regeln korrigieren.

---

## Bekannte Grenzen (v1)

- **Genau ein WAN-Interface** (NAT-Ziel); Multi-WAN/Load-Balancing folgt später.
- **Mehrere WAN-Interfaces** sind zulässig (Failover/Balance, Phase 11); pro
  Provider wird eine eigene Routing-Tabelle mit Connmark-Auswahl geführt,
  die Firewall erlaubt Ausgang/NAT über alle WAN-Interfaces.
- **IPv4 + IPv6** pro Interface: je eine Adresse oder DHCPv4/DHCPv6/SLAAC.
- **Kein allgemeines NAT66** (LAN/WAN-IPv6 wird geroutet); DHCPv6-/SLAAC-Server
  sind seit Phase 12 pro Interface verfügbar (radvd/Kea, ohne NAT66). Nur der
  optionale OpenConnect-IPv6-Pool wird für WAN-Outbound in `table ip6 nat`
  maskiert.
- NAT (srcnat/dstnat) ist IPv4-only; Filterregeln unterstützen IPv4 und IPv6.
- Bridge-Ports/Bond-Slaves sind erstklassige Interfaces ohne L3; Bridges
  unterstützen physische NICs, VLANs, Bonds und VXLANs, RSTP über mstpd.
- VXLAN: Local/Remote IPv4 oder IPv6; Parent physische NIC, Bridge, Bond oder
  VLAN; MTU max. Parent-MTU − 50.
- DHCP/DNS: ein dnsmasq, globale Upstreams; eigener DHCP-Menüpunkt mit
  DHCPv4-Server, IPv6-Server (DHCPv6/RA, Phase 12), statischen Leases und
  aktuellen Leases (dnsmasq/Kea); DNS-Server pro Interface und statische
  DNS-Einträge unter **DNS** (A/AAAA/CNAME).
- Site-to-Site wird in der GUI verwaltet (Phase 13, PSK oder PKI-Zertifikate);
  Remote-Netz ggf. von der Masquerade ausnehmen (siehe oben).
- Zertifikats-PKI wird intern verwaltet (Phase 13: CA, CSR, Widerruf/CRL,
  Zuweisung an GUI/ocserv); keine OCSP-/CRL-Verteilung per HTTP.
- OpenConnect: ein IPv4-Pool und optional ein IPv6-Pool pro Gruppe, ein
  Benutzer = eine Gruppe pro Sitzung; Clients erhalten IPv4 und optional eine
  IPv6-Adresse (`/128`). Gruppen-Filter gelten für IPv4 und IPv6 und für
  ausgehenden Transit-Verkehr der VPN-Clients; IPv6-Internet-Outbound wird für
  den VPN-Pool per NAT66 maskiert.
- LDAP/AD: Authentifizierung über den PAM-Helfer (`pam_exec` + `python3-ldap3`,
  Simple Bind, kein Kerberos/SSO/SASL, keine verschachtelten Gruppen);
  Gruppenauflösung über explizite Zuordnung, LDAP-Gruppen-Mapping
  (direkte Mitgliedschaft via `member`/`uniqueMember`/`memberUid`) oder
  Standardgruppe. RADIUS (RFC 2865 PAP, kein Accounting/CoA/Challenge) und
  TOTP (RFC 6238 SHA1/6/30, zustandslos ohne Replay-Cache) sind über den
  PAM-Helfer integriert. Lokale VPN-Benutzer sind keine Linux-Login-Konten (nur
  `extrausers`-Stubs für NSS). Serverzertifikat ist self-signed.
- Kein HA/Cluster.
- GUI-Benutzerverwaltung mit Rollen (Admin/Operator/Read-only) im System-Tab;
  Linux-/SSH-Konten werden weiterhin separat verwaltet.
