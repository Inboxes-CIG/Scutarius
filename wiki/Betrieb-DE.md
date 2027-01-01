# Betrieb und Fehlerbehebung (Deutsch)

[English](Operations-EN) · [Installation](Installation-DE) · [Zum Wiki-Start](Home)

![Interfaces-Seite](assets/interfaces.png)

## Wichtige Pfade und Dienste

| Pfad / Dienst | Zweck |
|---|---|
| `/opt/scutarius/app`, `/opt/scutarius/venv` | WebGUI und Python-Umgebung |
| `/etc/scutarius/` | Zustand, Konfiguration, Schlüssel, PKI, Backups |
| `/var/backups/scutarius/` | Pre-Installations-Backups (`0600 root:root`) |
| `/etc/scutarius/backups/` | Konfigurations-Backups (0600 root) |
| `/etc/netplan/60-scutarius.yaml` | von Scutarius verwaltete Netplan-Konfiguration |
| `/var/log/scutarius/` | Audit- und Auth-Log |
| `scutarius` | WebGUI (nur Management-/LAN-Adresse) |
| `nftables`, `suricata`, `dnsmasq`, `frr` | Netzwerk- und Sicherheitsdienste |
| `strongswan`, `ocserv`, `wg-quick@wg0` | IPsec/OpenConnect/WireGuard — **standardmäßig deaktiviert**, erst nach Konfiguration in der WebGUI aktiv |

## Grundprüfungen

```bash
sudo systemctl status scutarius
sudo journalctl -u scutarius -f
sudo tail -f /var/log/scutarius/audit.log
sudo systemctl is-active nftables suricata
sudo nft list ruleset | head -100
```

Der Screenshot oben stammt von der Entwicklungs-VM; auf einer Neuinstallation
sind WireGuard/IPsec/OpenConnect im Dashboard zunächst als deaktiviert erkennbar
und die VPN-Portregeln fehlen entsprechend.

## WebGUI-Designsystem und Firewall-Referenz

- Die WebGUI nutzt ein gemeinsames Designsystem mit semantischen Light-/Dark-
  Tokens (Abstände, Typografie, Flächen, wenige Akzentfarben, Statusfarben),
  konsistenten Inline-SVG-Icons statt Emojis sowie wiederverwendbaren
  Komponenten für Buttons, Status, Formulare, Tabellen, Tabs, native Dialoge,
  Side Drawer, Feedback/Banner und Toasts. Es gibt keine SPA-/CDN-Abhängigkeit.
- Die **Firewall-Seite** ist als Referenz migriert: einheitlicher Seitenkopf
  mit Titel, Beschreibung, Status und Aktionen; Tab-Leisten als echte Links;
  Filterleisten mit Suche und Filtern; Tabellen mit Sortierung, Sticky Header,
  Ergebniszähler, Leerzuständen und einheitlichen Zeilenaktionen. Ketten-,
  Filter-, NAT- und Adresslisten-Formulare öffnen in nativen Dialogen
  (`?dialog=…` bzw. `edit_*` dient als Fallback ohne JavaScript).
- **Konsolidierung**: Es gibt genau ein Stylesheet (`style.css`) mit flachen
  Slate-/Graphit-Flächen, 1px-Trennlinien, klarer Typografie und elektroblauem
  Akzent; Farbverläufe, Glows, Backdrop-Blur und dekorative Animationen sind
  entfernt. Die Sidebar hat einen flachen Firewall-Einstieg; IPv4/IPv6 und
  Filter/NAT/Adresslisten werden auf der Firewall-Seite umgeschaltet.
- **Themes**: Fünf wählbare Designs mit je einer Hell- und Dunkel-Variante (Refined Flat Ops, Nightwatch, Daylight, Ironclad, Terra) teilen sich das eine Stylesheet; Fira Sans/Fira Code bleiben lokal gebündelt.
- **Refined Flat Ops (0.8.62)**: Fira Sans (UI) und Fira Code (Daten) sind als
  lokale WOFF2-Dateien (SIL OFL) gebündelt und funktionieren offline. Sidebar
  mit scrollbarer Navigation und festem Benutzer-Footer, Seitenkopf mit
  Icon-Kachel, Terminal-Panels, Tab-Counts und
  Formularspalten sind auf allen Fachseiten konsistent; doppelte Kopf-Badges
  und redundante Untertitel wurden entfernt, das Login ist eine schlichte
  Karte ohne Zusatztexte.
- **Migrierte Seiten**: Firewall, OpenConnect (inkl. LDAP/RADIUS/TOTP und
  Gruppenregeln), Dashboard, Interfaces (inkl. Interface-Add-Assistent, VRRP
  und Zonen), IDS/IPS, Logs, Blocklisten, Geo-IP, Multi-WAN, QoS, Konto,
  WireGuard, IPsec, DHCP, DNS, Skripte & Cron, Diagnose, System und Routing
  nutzen den gemeinsamen Seitenkopf, Dialoge/Drawer, Link-Tabs, Filterleisten
  und Tabellenkomponenten. Alle `<details class="add-rule">`-Add-Panels sind
  entfernt; Dialoge/Drawer öffnen per `?dialog=…` auch ohne JavaScript, und
  Tabellen sind auf kleinen Displays horizontal scrollbar.
- **Interaktionen**: Native Dialoge/Drawer mit Esc, Fokus-Rückgabe und
  Warnung bei ungespeicherten Änderungen; auf Smartphones vollflächig;
  Bestätigungsdialoge benennen das konkrete Objekt; native `alert`/`confirm`
  werden nicht mehr verwendet. Netzwerkänderungen mit Pending-Token zeigen ein
  prominentes Banner mit Token, Ablauf, Restzeit-Countdown sowie Bestätigen und
  sofortigem Rollback. Logs pausieren den Follow-Modus beim manuellen Scrollen
  und bieten „Neue Einträge anzeigen“ an.

- **VPN-Protokolle & Dienste**: WireGuard hat die Tabs **Interfaces**,
  **Peers** und **Verbindungsprotokoll**; OpenConnect den Tab
  **Verbindungsprotokoll**. Ein 15-s-Timer erfasst An-/Abmeldungen mit Quell-IP,
  Gruppe/Peer und Dauer. Das Dashboard zeigt eine konsolidierte VPN-Karte
  (WireGuard-Peers/OpenConnect-Clients) und letzte VPN-Verbindungen; TUN-/
  WireGuard-/VXLAN-Interfaces (`vpns0`, `wg0`) erscheinen als `up`.
- **Interfaces/Firewall/Routing/DNS/QoS/Syslog**: Zonen-Tabelle, tab-synchrone
  Kopf-Aktionen, Firewall-Regeltabs (Basis/Quelle & Ziel/Protokoll & Ports/
  Erweitert), Statische Kernel-Routen zuerst, DNS-Filter ohne Größen-/Domain-
  limit (inkl. dnsmasq-Listen), QoS mit Protokoll-/Portfiltern, Remote-Syslog
  mit mehreren Zielen und Quellenauswahl pro Ziel sowie Skripte/Cron mit drei
  Tabs.

- **2-Node-Cluster (0.8.62)**: Unter **System → Cluster** lassen sich zwei Scutarius-Nodes als Active/Passive-Cluster betreiben: VRRP-VIPs (IPv4/IPv6, Unicast, Health-Checks, Track-Interfaces, manueller Master-Wechsel), master-autoritativer Shared-Config-Sync über SSH (Cluster-Key, Host-Pinning, Manifest/SHA-256, Historie/Rollback), DHCP-Lease-Sync (dnsmasq/Kea), Fail2ban-Ban-Sync (bidirektional, persistent, Unban gewinnt), conntrackd über dediziertes Sync-Netz, GUI über LAN-VIP + Node-IPs, Standby-GUI read-only und Split-Brain-Warnung. VPN-Sitzungen werden nicht migriert (Reconnect); Konfiguration/Schlüssel werden repliziert. Die Cluster-UI stößt auch das rollierende Update an (Standby aktualisieren, Master wechseln, alten Master aktualisieren). Eine Schritt-für-Schritt-Anleitung für den Aufbau und Test mit zwei Nodes steht in `docs/CLUSTER-SETUP.md`.
- **Scutarius Custos Sender unter rsyslog (0.8.62)**: Unter **System → Überwachung → Remote-Syslog** lässt sich als Zieltyp **Scutarius Custos (Sender)** wählen. Der Sender überträgt Suricata `eve.json`, `audit.log`, `auth.log` und gefiltertes `kern.log` mit den Custos-Tags/Facilities und eigenen Disk-Queues per TCP (Standard 514) an den Custos-Empfänger; die Quellen sind einzeln wählbar.
- **WebGUI-Texte & rsyslog-Ausschluss (0.8.62)**: Die WebGUI-Texte behaupten nicht mehr, die GUI sei im LAN/VPN erreichbar (Footer/Login bereinigt, Dashboard zeigt **nur LAN/Management**; VPN-Zugriff nur per eigener Firewall-Regel). Ausgehender rsyslog-Traffic wird von Firewall-Logging und Suricata ausgenommen (Output-Bypass per UID `syslog`, IPS-NFQUEUE-Bypass, IDS-BPF-Filter auf die Zielports), damit keine Log-Schleife entsteht.
- **Firewall-Defaults mit WAN-Zone & Listen ohne Zusatz-Scroll (0.8.62)**: Die Standardregeln **Forward invalid**, **established** und **Block WAN traffic** nutzen die Quell-Zone **WAN** (der WAN-Drop als ein IPv4-/IPv6-Paar für alle WAN-Interfaces); die HIP-Standardregeln wurden entfernt (HIP bleibt als eigenes Protokoll wählbar). Migration Schema 29 aktualisiert bestehende Defaults. Die Tabellen unter **Filter** sowie **srcnat**/**dstnat** wachsen mit dem Inhalt, statt einen eigenen vertikalen Scrollbereich zu erzeugen.
- **OpenConnect standardmäßig deaktiviert (0.8.62)**: Nach einer Neuinstallation ist OpenConnect deaktiviert; ocserv läuft nicht und die Firewall öffnet keinen OpenConnect-Port. Aktivierung und Konfiguration erfolgen unter **OpenConnect → Server** (Checkbox **OpenConnect-Server aktiv**), lokale Benutzer unter **Lokale Benutzer**; bestehende OpenConnect-Konfigurationen bleiben bei Updates erhalten.
- **Firewall-Regeln – Phase 86 (0.8.62)**: Filterregeln unterstützen zusätzlich SCTP, GRE, ESP, AH, IGMP (nur IPv4), PIM, VRRP und sonstige IP-Protokollnummern 0–255; TCP-Flags können als gesetzt/nicht gesetzt gewählt und ein Rate-Limit (Pakete pro Sekunde/Minute/Stunde/Tag, optionaler Burst) gesetzt werden. Überschuss wird von den Folgeregeln geprüft.
- **Standardregeln ohne pauschales untracked-Accept – Phase 88 (0.8.62)**: Die eingebauten Regeln `Allow untracked input traffic` und `Allow untracked forwarded traffic` (`ct state untracked accept`) wurden entfernt; Migration Schema 28 entfernt sie auch aus bestehenden Installationen. `untracked` bleibt als Connection-State für eigene Regeln wählbar.
- **Firewall-NAT ohne Legacy-IPsec-Pool – Phase 87 (0.8.62)**: Die System-Masquerade nimmt nur noch `remote_ts`-Netze aktivierter policy-basierter IPsec-Verbindungen aus; der alte Default `10.20.0.0/24` (`ipsec_pool`) wird nicht mehr verwendet. Auch Multi-WAN, Suricata-`HOME_NET`, WireGuard-/Interface-Reservierungen, Installer/Wizard und die NAT-Systemzeile führen ihn nicht mehr; alte `ipsec_pool`-Schlüssel in `config.json` werden ignoriert.
- **BGP-Filter & next-hop-self – Phase 89 (0.8.62)**: Route-Maps wirken als BGP-Filterketten mit Inline-Prefix (CIDR, optional `ge`/`le`), Prefix-/Community-Listen, AND je Sequenz, OR über mehrere Permit-Sequenzen und implizitem Deny am Ende; Familienprüfung IPv4/IPv6, Sequenzen bearbeiten/verschieben, `next-hop-self` pro Neighbor.
- **Theme-Auswahl (0.8.62)**: Unter **System → Darstellung** lassen sich fünf Themes (Refined Flat Ops, Nightwatch, Daylight, Ironclad, Terra) jeweils in Dunkel oder Hell wählen; die Schnellwahl im Kopfbereich wechselt das Theme, Sonne/Mond den Modus. Die Auswahl wird browser-lokal gespeichert.
- **UI-Feinschliff (0.8.62)**: Die Kennzahlenleisten unter dem Seitenkopf wurden auf allen Unterseiten entfernt; die Tab-Leisten stehen wieder direkt oben unter dem Seitenkopf. Dashboard und Login bleiben unverändert.
- **UI-Update „Refined Flat Ops“ (0.8.62)**: Einheitliches Slate-/Elektroblau-Design mit lokal gebündelten Schriften Fira Sans/Fira Code (offline, SIL OFL); überarbeitete Sidebar, Seitenkopf, Karten, Tabellen, Formulare, Tabs, Dialoge/Drawer, Status-Badges sowie Terminal-Panels auf allen Fachseiten; schlankeres Login und bereinigte Kopfbereiche.
- **OpenConnect-Schutz & Protokoll (0.8.62)**: Unter **OpenConnect → Server**
  ist der Brute-Force-Schutz konfigurierbar (Standard: aktiv, 5 Fehlversuche,
  15 Minuten Sperre je Quell-IP); der PAM-Helfer führt den Zustand in
  `/etc/scutarius/vpn-auth-state.json`. Fehlgeschlagene Anmeldeversuche stehen
  mit versuchtem Benutzernamen, Quell-IP, Grund und Sperrzeit im
  **Verbindungsprotokoll**; aktive IP-Sperren lassen sich dort aufheben. Die
  Tabelle **Aktive Sitzungen** bietet je Sitzung **Trennen**.
- **Mobiles Menü (0.8.62)**: Unter 900 px öffnet der Menü-Button in der
  Kopfleiste die Navigation als Drawer (Schließen per X, Scrim, Escape oder
  nach Auswahl); die Menüpunkte werden nicht mehr oben ausgebreitet.

- **TOTP-QR-Code (0.8.62)**: In der Tabelle **TOTP** öffnet der Button
  **QR-Code** je Eintrag einen Dialog mit großem QR-Code, Benutzername,
  Beschreibung und otpauth-URI; die Tabelle bleibt kompakt.

- **Ubuntu-Systemupdates (0.8.62)**: Unter **System → Update** zeigt die
  WebGUI verfügbare Ubuntu- und Sicherheitsupdates, `unattended-upgrades` und
  einen Neustart-Hinweis. **Nach Ubuntu-Updates suchen** führt `apt-get update`
  und `apt list --upgradable` aus; **Ubuntu-Updates installieren** startet
  `apt-get dist-upgrade` nichtinteraktiv im Hintergrund (Log/Status, Auto-
  Refresh, Konflikt-Schutz mit dem Scutarius-Update).

- **Passwort-Hashes (0.8.62)**: Beim Anlegen/Bearbeiten lokaler
  OpenConnect-Benutzer kann statt eines Passworts ein Hash hinterlegt werden
  (`pbkdf2`, `nt-encrypted`, `encrypted`; bei `encrypted` optional mit
  Bindungsbenutzername). Hashes werden getrennt root-only gespeichert und nie
  angezeigt; Passwort setzen, Umbenennen und Loeschen halten den Eintrag
  synchron.

- **IPsec & TOTP & grosse DNS-Listen (0.8.62)**: IKE-/ESP-Proposals sind
  getrennte Listen; der Proposal-Dialog baut Kombinationen per Baukasten und
  haelt sie sortierbar. Start-Aktionen heissen Auto/Always-On/Receiver,
  MOBIKE/Mobility. Ein OpenConnect-TOTP-Secret erzwingt 2FA automatisch.
  Sehr grosse DNS-Quellen werden gestreamt und dateibasiert verarbeitet.

- **OpenVPN, Hintergrund-DNS und IPsec-UI (0.8.62)**: Neuer Menüpunkt
  **OpenVPN** mit **User-VPN** (IPv4 + IPv6, ohne Client-Zertifikate,
  Benutzername + Passwort, optional TOTP, eigene Benutzerverwaltung mit
  statischen IPs, `.ovpn`-Download) und **Site-to-Site** (Server mit
  Peer-Zertifikaten und Peer-`.ovpn`, ausgehende Clients mit Zertifikaten).
  **Quellen aktualisieren** im DNS-Filter startet einen Hintergrund-Job, der
  auch ohne geöffnete WebGUI weiterläuft, seinen Fortschritt anzeigt und bei
  HTTP 429/5xx automatisch erneut versucht. IPsec-Baukasten zeigt echte
  Aktions-Icons; **ESP hinzufügen** wählt ESP und setzt den Dialog zurück.

- **IPsec-PSK pro Verbindung & OpenVPN-Standard aus (0.8.62)**: Ein eigener
  PSK pro Site-to-Site-Verbindung wird jetzt über beide Peer-IDs gebunden und
  damit zuverlässig vor dem globalen Shared-PSK bevorzugt; beim Bearbeiten
  bleibt er erhalten (Checkbox zum Entfernen). OpenVPN ist standardmäßig
  deaktiviert, die Oberfläche zeigt **User-VPN aus**; Installer/Updater zeigen
  OpenVPN im Abschlussstatus.

- **CPU-Temperatur im Dashboard (0.8.62)**: Das Dashboard liest die
  CPU-Temperatur aus Sysfs (hwmon/thermal, z. B. coretemp, k10temp oder
  x86_pkg_temp) und zeigt sie in der CPU-Karte mit Sensorname an; ohne Sensor
  bleibt die Zeile ausgeblendet. Live-Aktualisierung alle 2 Sekunden.

- **IPsec-Aktivtab & einheitliches VPN-Log (0.8.62)**: Unter **IPsec** zeigt
  der Tab **Aktive Verbindungen & SAs** aktive IKE-SAs sowie Child-SAs mit
  Traffic-Selektoren, Zählern, Laufzeiten und Modus/VTI. Das **VPN-Log**
  (`/logs?tab=vpn`, Datei `/var/log/scutarius/vpn.log`) fasst Aufbau und Ende
  aller VPN-Dienste (WireGuard, OpenConnect, OpenVPN User-VPN, OpenVPN
  Site-to-Site/Clients, IPsec) inklusive Grund und Dauer in einem eigenen Log
  zusammen. Die Weitergabe per rsyslog ist unter **System → Überwachung** als
  Quelle **VPN-Verbindungsprotokoll** wählbar.

- **Konfigurierbare SSH-Anmeldung (0.8.62)**: Unter **System → SSH** lässt
  sich zwischen **Nur SSH-Schlüssel** (Standard) und **Passwort-Anmeldung
  zusätzlich zu SSH-Schlüsseln** wählen; Root-Login bleibt deaktiviert. Die
  Auswahl wird in `/etc/scutarius/ssh.json` gespeichert, erzeugt
  `/etc/ssh/sshd_config.d/00-fw01.conf`, wird mit `sshd -t` geprüft und lädt
  `ssh.service`/`sshd.service` neu (bei `ssh.socket` gilt sie ab der nächsten
  Verbindung). Installer/Update behalten die GUI-Auswahl bei.

- **Firewall-Regeln mit Quell- und Ziel-Zone (0.8.62)**: Im Filterregel-
  Dialog unter **Quelle & Ziel** lassen sich **Quell-Zone** und **Ziel-Zone**
  wählen; die Zonen werden aus `interfaces.json` auf die L3-Interfaces
  abgebildet (`iifname`/`oifname`-Sets, ohne Bridge-/Bond-Slaves). Zone und
  Interface sind pro Seite nicht kombinierbar; die Tabelle zeigt Zonen-Badges.

- **Vereinfachter Installationsweg (0.8.62)**: Statt Git-Checkout genügt
  `curl -fsSL https://raw.githubusercontent.com/Inboxes-CIG/Scutarius/main/get.sh -o /tmp/get.sh` und `sudo bash /tmp/get.sh`. `get.sh` lädt das aktuelle Quellarchiv, entpackt es
  temporär und startet den Installer; bestehende Installationen werden ohne
  Modus-Flag automatisch mit `--update` aktualisiert.

- **IPsec-Partner ohne feste IP (0.8.62)**: Site-to-Site-Verbindungen können
  als dynamischer Responder (`remote_addrs = %any`) angelegt werden:
  Checkbox **Keine feste Remote-IP – Partner baut Verbindung auf**, IKEv2 +
  Policy-based + Receiver + MOBIKE, Remote-ID-Pflicht und explizite Netze.

- **Dynamisches Suricata HOME_NET (0.8.62)**: Suricata übernimmt die internen
  Netze automatisch aus `/etc/scutarius/interfaces.json` (alle L3-Interfaces
  außerhalb der Zone `wan`, IPv4/IPv6, ohne Bridge-/Bond-Slaves) sowie aus
  aktivierten WireGuard-, OpenConnect-/Gruppen- und OpenVPN-Pools, lokalen
  OpenVPN-S2S-Netzen und IPsec-`local_ts`. Remote-Partner-Netze
  und Wildcards (`0.0.0.0/0`, `::/0`) werden nie eingetragen. Änderungen an
  Interface-IPs/-Netzen oder VPN-Einstellungen aktualisieren
  `/etc/suricata/suricata.yaml` nach `suricata -T`-Prüfung und Suricata-Neustart;
  Fehler und Rollbacks stellen das alte `HOME_NET` wieder her. Installer und
  `verify.sh` nutzen dieselbe Ableitung.

- **Suricata lokaler Traffic & IDS auf allen Interfaces (0.8.62)**: Im
  IPS-Modus binden die nftables-Chains `ips_input`/`ips_output` zusätzlich zu
  `ips` (forward) auch lokalen Input-/Output-Traffic außer Loopback in NFQUEUE 0
  ein (Drop/Reject blockiert inline, `queue flags bypass` bleibt als Fail-open).
  Im IDS-Modus gibt es die Auswahl **Alle Interfaces (außer Loopback)**
  (`ids_interface=all`): Suricata startet mit `--af-packet` und einer
  automatisch gepflegten `af-packet`-Liste in `suricata.yaml` (ohne `lo`,
  Bridge-Ports/Bond-Slaves, eindeutige `cluster-id`). Interface-/VPN-Änderungen
  aktualisieren die Liste.

- **IPsec-Policy-Schutz & FRR nur bei Bedarf (0.8.62)**: Policy-based
  IPsec-Verbindungen werden auf dem WAN-Interface nur noch für tatsächlich per
  IPsec entschlüsselte Pakete (`ipsec in`) und je Verbindung auf
  `remote_ts` → `local_ts` begrenzt freigegeben (IPv4 und IPv6); gespoofte
  Klartext-Pakete mit Quell-IP aus `remote_ts` werden abgewiesen. FRR läuft nur
  noch bei aktivierten statischen Routen oder aktiviertem BGP/OSPF/OSPFv3 und
  setzt `bgpd`/`ospfd`/`ospf6d` nach Bedarf (`staticd` startet FRR immer mit);
  Prefix-/Community-Listen und Route-Maps allein starten den Dienst nicht.
  Beim Deaktivieren der letzten Routing-Konfiguration wird `frr.service`
  gestoppt und deaktiviert.

## DHCP, DNS und aktuelle Leases

- **DHCP** ist ein eigener Menüpunkt (`/dhcp`) mit den Tabs
  **DHCPv4-Server**, **IPv6-Server (SLAAC/DHCPv6)**, **Statische Leases**
  und **Aktuelle Leases**. Der IPv6-Server unterstützt optional einen
  **NDP-Proxy (Shared-/64)** mit WAN-Upstream-Auswahl, wenn der WAN-Router
  das /64 on-link bereitstellt.
- Der Tab **Aktuelle Leases** zeigt aktive IPv4-Leases aus
  `/var/lib/misc/dnsmasq.leases` und IPv6-Leases aus
  `/var/lib/kea/kea-leases6.csv` inkl. Interface, Hostname, Ablauf und
  Restlaufzeit. Abgelaufene und historische Kea-Einträge (State ≠ 0) werden
  ausgeblendet; **Aktualisieren** lädt die Anzeige neu.
- **DNS-Server pro Interface** wird unter **DNS → DNS-Server** aktiviert.
  Der Interface-Editor konfiguriert kein DHCP/DNS mehr und behält vorhandene
  Einstellungen beim Speichern.
- Prüfung auf der Konsole:

```bash
sudo /usr/local/sbin/scutarius-root dhcp-leases | jq .
sudo cat /var/lib/misc/dnsmasq.leases
sudo cat /var/lib/kea/kea-leases6.csv
```

## Geo-IP-Filter: Blocklist und Allowlist

- **Blocklist**: Ausgewählte Länder werden bei **eingehenden neuen Verbindungen** blockiert (Quell-Land; ausgehende Verbindungen bleiben unberührt).
- **Allowlist**: Bei eingehenden neuen Verbindungen werden nur ausgewählte Länder zugelassen;
  alle anderen öffentlichen Quell-IPs werden verworfen; ausgehende Verbindungen
  bleiben unberührt. Private/LAN-/VPN-/Link-Local-Netze bleiben ausgenommen.
- **Geo-IP-Whitelist**: Einzelne IPs/CIDRs (max. 256, kein `/0`) werden im Blocklist- und Allowlist-Modus nie durch Geo-IP verworfen (nur eingehende Quell-IPs); gilt nur für Geo-IP, nicht für IP-Blocklisten.
- Allowlist-Regeln greifen je IP-Familie erst, wenn Netze geladen sind
  (Fail-open, kein Lockout); fehlende Feeds lädt Scutarius beim Speichern
  automatisch nach. Im Allowlist-Modus müssen auch DNS/NTP/Update-Ziele in
  ausgewählten Ländern liegen.

## Externer GUI-Zugriff und Block-Log

- **System → GUI-Zugriff** erlaubt die WebGUI für einzelne Quell-IPs/CIDRs über
  WAN (IPv4/IPv6, kein `0.0.0.0/0` oder `::/0`). Die Firewall öffnet den
  GUI-Port nur auf WAN-Interfaces für diese Quellen; die WebGUI bindet nur bei
  aktivem Zugriff auf alle Interfaces. Ein-/Ausschalten startet die WebGUI kurz
  neu (ca. 2 s), Listenänderungen wirken sofort.
- **Logs → Block-Log** (`/logs?tab=blocks`) zeigt blockierte Pakete aus dem
  Kernel-Journal mit Grund (Blockliste, Geo-IP, OpenConnect-Gruppen,
  Standardregeln, Policy, Filterregel-Logging) sowie Quelle/Ziel/Ports und
  bietet eine Suche. Automatische Drops werden auf 60 Einträge/Minute pro Regel
  begrenzt.

## GUI-Update

Unter **System → Update** kann die WebGUI nach einer neuen Version auf GitHub (`Inboxes-CIG/Scutarius`, Zweig `main`) suchen und diese installieren. Das Update läuft im Hintergrund, zeigt Status und Log, erstellt ein Pre-Installationsbackup und behält die Konfiguration; die Seite aktualisiert sich während des Laufs automatisch.

## IDS-Alerts und sprechende Interface-Namen

- Auf `/ids` bündelt der Tab **Alerts** die Suricata-Ereignisse; Filter nach
  **Aktion**, **Quelle** und **Ziel** (IP, CIDR oder Text) sind in der Seite
  enthalten. Die Tabelle zeigt die **SID/Regelnummer** (inkl. Revision),
  Aktion, Signatur, getrennte IP/Ports und Interface.
- Suricata liefert im NFQUEUE-/IPS-Modus oft kein `in_iface` im EVE-Event.
  Scutarius leitet das Interface dann aus dem Quell- (sonst Ziel-) Subnetz der
  konfigurierten Interfaces ab; ein `*` kennzeichnet diese Ableitung.
- Im Interface-Editor kann pro Interface ein **Anzeigename** (z. B. `wan0`
  oder `lan0` statt `enp1s0`) vergeben werden. Firewall-Auswahlen zeigen
  zusätzlich Zone und Typ, z. B. `lan0 (LAN)` oder `br0 (DMZ, Bridge)`.

## Geo-IP-Länderfilter

- **Geo-IP** (`/geoip`, Sidebar **Sicherheit → Geo-IP**): Länder auswählen,
  **Geo-IP-Einstellungen speichern** – fehlende Länder-Feeds werden dabei
ya automatisch geladen und die Firewall neu angewendet; **Geo-IP aktualisieren**
lädt die Feeds manuell neu.
  Der Root-Helfer lädt aggregierte IPv4-/IPv6-Listen von `ipdeny.com`
  und wendet nftables-Sets `geo_ipv4`/`geo_ipv6` mit Drop-Regeln an.
  Der Timer `scutarius-geoip.timer` aktualisiert die Feeds täglich.
  Ist das Häkchen **Geo-IP-Filter aktiv** nicht gesetzt oder sind noch keine
  Netze geladen, zeigt die Seite einen deutlichen Warnhinweis.
  Das Suchfeld filtert live nach deutschem/englischem Ländernamen und ISO-Code
  (z. B. „Deutschland“, „Germany“, „DE“).
  Standardmäßig ist Geo-IP deaktiviert; private/reservierte Netze werden
  ignoriert. Änderungen an der Länderauswahl werden beim Speichern auf die
  Firewall angewendet; neue Netze kommen erst durch das Aktualisieren dazu.

- **Mehrere WAN-IPs** werden im Interface-Editor unter **Interfaces** als
  zusätzliche IPv4-/IPv6-Adressen gepflegt (auch zusätzlich zu DHCP). In
  Firewall- und NAT-Formularen erscheinen sie als Auswahl `name: IP`; DNAT
  kann optional auf eine bestimmte WAN-Ziel-IP (`ext_ip`) gebunden werden.

- **OpenConnect-Bind-IP**: unter **OpenConnect → Server** optional eine
  WAN-Adresse wählen, damit ocserv und die Firewall-Freigabe nur diese IP
  nutzen und der Port auf anderen WAN-IPs frei bleibt.

## Standard-Firewallregeln

- Die eingebauten Standardregeln (invalid/established/related,
  ICMP/ICMPv6, Traceroute, DHCPv6-Client, bad-IPv6-Drops, Hop-Limit 1,
  WAN-Drop ohne DSTNAT) stehen als **einzelne Regeln mit Badge „Standard“** in
  der Filter-Tabelle unter **Firewall → IPv4/IPv6 → Filter**. **Forward
  invalid**, **established** und **Block WAN traffic** sind standardmäßig auf
  die Quell-Zone **WAN** begrenzt; der WAN-Drop gilt als ein IPv4-/IPv6-Paar
  für alle WAN-Interfaces. Eine HIP-Standardregel gibt es nicht mehr (HIP
  bleibt als Protokoll für eigene Regeln wählbar). Jede Regel gehört genau
  **einer** Adressfamilie (`ipv4` oder `ipv6`); gemischte Regeln gibt es nicht
  mehr. Jede Familienansicht zeigt nur die Regeln und Adresslisten ihrer
  Familie (Standardregeln familiengetrennt als IPv4-Original und IPv6-Kopie);
  NAT ist nur unter IPv4 verfügbar, IPv6 wird geroutet (kein NAT66). Sie
  lassen sich deaktivieren, bearbeiten und entfernen; **Standardregeln
  wiederherstellen** ergänzt fehlende Regeln, ohne eigene Anpassungen zu
  überschreiben. Die Filter- und NAT-Tabellen wachsen mit dem Inhalt und
  erzeugen keinen zusätzlichen vertikalen Scrollblock.

### Suricata-Log-Warnung

- Die lokale Unit `/etc/systemd/system/suricata.service` ersetzt die
  Ubuntu-Paket-Unit und vermeidet deren wiederholte systemd-Warnung zu
  `PIDFile= ... /var/run/...` bei jedem `daemon-reload`.

## Let's Encrypt und aktive Port-80-NAT-Regeln

- Bei Ausstellung oder Erneuerung eines Let's-Encrypt-Zertifikats werden
  aktive DNAT-Regeln für TCP-Port 80 (Firewall/NAT oder Portforwards)
  automatisch kurz pausiert, damit HTTP-01 den lokalen certbot erreicht.
  Danach stellt Scutarius die ursprünglichen Regeln automatisch wieder her.

## DNS-Resolver der Appliance

- Scutarius deaktiviert und maskiert `systemd-resolved.service` sowie
  `systemd-resolved.socket` und schreibt `/etc/resolv.conf` statisch aus den
  konfigurierten DNS-Upstreams (bzw. WAN-DNS-Servern, maximal 3 Nameserver).
  Der Installer richtet das bei Neuinstallation und `--update` ein; jedes
  Netzwerk-Apply aktualisiert die Datei. `verify.sh` prüft den Zustand.

## Suricata IPS-/IDS-Umfang

- **IPS (NFQUEUE 0)** prüft weitergeleiteten Traffic **sowie** lokalen
  Input-/Output-Traffic der Firewall (z. B. GUI, SSH, DNS, VPN-Endpunkte),
  jeweils außer Loopback. Drop/Reject blockiert inline; die Firewall-Policy
  bleibt zusätzlich aktiv. Fällt Suricata aus oder fehlt der Listener, greift
  `queue flags bypass to 0` (Fail-open). Eine fehlerhafte Drop-Regel kann auch
  Management-Zugriffe blockieren – bei Änderungen zweite SSH-Sitzung/Konsole
  bereithalten.
- **IDS (AF_PACKET, nur Alerts)** kann ein einzelnes Interface oder **Alle
  Interfaces (außer Loopback)** überwachen. Bei `all` nutzt Suricata die
  automatisch gepflegte `af-packet`-Liste in `/etc/suricata/suricata.yaml`
  (System-Interfaces ohne `lo`, Bridge-Ports und Bond-Slaves, eigene
  `cluster-id` je Interface); Interface-/VPN-Änderungen aktualisieren die
  Liste und starten den Dienst neu.
- Prüfung: `sudo bash provision/verify.sh` prüft
  `IPS: lokaler Input-/Output-Traffic in NFQUEUE eingebunden`,
  `Suricata AF_PACKET-Interfaces synchron` und ggf.
  `IDS: AF_PACKET auf allen Interfaces`.

## Suricata HOME_NET

- `HOME_NET` in `/etc/suricata/suricata.yaml` wird von Scutarius automatisch
  gepflegt und bei jedem Interface-Apply, an den VPN-Apply-Pfaden sowie bei
  Installation/Update aus dem aktuellen Zustand neu berechnet.
- Enthalten sind alle L3-Interfaces außerhalb der Zone `wan` (IPv4 und IPv6,
  ohne Bridge-Ports/Bond-Slaves), aktivierte WireGuard-Interfaces, aktivierte
  OpenConnect-Pools inkl. Gruppen-Netzen, aktivierte OpenVPN-Pools und lokale
  S2S-Netze und `local_ts` aktivierter IPsec-Verbindungen. Remote-Partner-Netze (`remote_ts`, OpenVPN-Remote-Netze),
  Wildcards und Link-Local-/Loopback-Bereiche werden ausgeschlossen;
  enthaltene Subnetze werden zusammengefasst.
- Nach einer Änderung prüft der Root-Helfer die Kandidaten-YAML mit
  `suricata -T`, schreibt die Datei und startet Suricata neu. Bei Fehler oder
  Netzwerk-Rollback wird das alte `HOME_NET` wiederhergestellt. Manuelle
  Änderungen an der `HOME_NET`-Zeile werden bei Apply/Update überschrieben.
- Prüfung: `sudo bash provision/verify.sh` meldet
  **Suricata HOME_NET synchron (Interfaces + VPN)**. Aktuellen Wert anzeigen:
  `sudo grep -n HOME_NET /etc/suricata/suricata.yaml`.

## Suricata EVE-Log

- Unter **IDS / IPS → EVE-Log** werden die neuesten Events aus
  `/var/log/suricata/eve.json` aufbereitet angezeigt (Alerts, DNS, HTTP, TLS,
  Flow, Netflow, Anomalien, Dateien, DHCP, SSH, SMTP, FTP, Stats). Filter nach
  Event-Typ, Quelle, Ziel und Volltext; das Roh-JSON jedes Events ist
  aufklappbar. Standardmäßig werden `stats` ausgeblendet (gezielt wählbar).

## IP-Blocklisten und Suricata-Regelkategorien

- **Blocklisten** (`/blocklists`, Sidebar **Sicherheit → Blocklisten**):
  HTTP/HTTPS-IP-Listen (IPv4/IPv6) anlegen, aktivieren/deaktivieren und über
  **Quellen aktualisieren** laden; FireHOL Level 1, Spamhaus DROP/DROPv6 und
  abuse.ch Feodo Tracker sind bereits **deaktiviert** vorkonfiguriert (Migration
  Schema 23 ergänzt sie bei leerer Liste). Aktive Listen werden als
  nftables-Sets `bl_ipv4`/`bl_ipv6` mit automatischen Drop-Regeln in
  `input`/`forward`/`output` angewendet; private/Loopback-/Link-Local-Netze
  werden ignoriert. Der Timer `scutarius-blocklists.timer` aktualisiert
  täglich. Konsole:
  ```bash
  sudo /usr/local/sbin/scutarius-root blocklist-update | jq .
  sudo cat /etc/scutarius/blocklists.json
  sudo nft list table inet fw | grep -E 'set bl_|@bl_'
  ```
- **Regelkategorien** (`/ids` → **Regelkategorien**): aktive Basiskategorien
  (z. B. `ET MALWARE`, `ET CNC`, `ET EXPLOIT`) auswählen; sie werden in
  `/etc/suricata/drop.conf` geschrieben und per `suricata-update --drop-conf`
  auf `drop` umgestellt. Nur im IPS-Modus wirksam; Änderungen erzeugen den
  Basissatz offline neu und starten Suricata neu (~15–20 s). `ET POLICY`,
  `ET INFO`, `ET SCAN`, `ET HUNTING` und `ET ADWARE_PUP` sind wegen
  Fehlalarmen mit Vorsicht zu behandeln.

## Deutsch/Englisch und Versionierung

- **Installer**: Standard ist Englisch; `--de` schaltet auf Deutsch, `--en`
  zurück auf Englisch (`sudo bash provision/install.sh --update --de`).
- **WebGUI**: Oben rechts bzw. auf der Login-Seite schaltet **DE/EN** die
  komplette Oberfläche um; die Auswahl bleibt im Browser gespeichert. Standard
  ist Deutsch.
- **Virtuelle NICs (Proxmox/KVM/virtio)**: Der L2-Helfer prüft vor
  `ethtool -s ... autoneg on`, ob die NIC Autonegotiation unterstützt, und
  überspringt den Aufruf bei `virtio_net` (z. B. `ens18`).
- **Version**: aktuell **0.8.62**; bis auf weiteres wird nur die letzte Stelle
  erhöht (`0.8.7` → `0.8.62` …).

## Bestehende Installation aktualisieren

```bash
sudo bash provision/install.sh --update           # aktualisiert Pakete/Code/Helfer/Dienste
sudo bash provision/install.sh --update --dry-run # nur prüfen, nichts ändern
```

`--update` erkennt die bestehende Installation, liest die gespeicherte
Konfiguration (keine Abfragen), erstellt ein Backup und bewahrt Konfiguration,
Benutzer, Zertifikate und States.

## Häufige Probleme

### Aktuelle Leases bleiben leer

- Läuft `dnsmasq` bzw. `kea-dhcp6-server`? `systemctl status dnsmasq kea-dhcp6-server`
- Ist DHCP auf dem Interface aktiv und wurde die Änderung über
  **Interfaces → Vorschau und Anwenden** bestätigt?
- Enthält die Lease-Datei aktive Einträge? Abgelaufene Einträge und
  historische Kea-Zeilen (State ≠ 0) werden absichtlich nicht angezeigt.
  `sudo /usr/local/sbin/scutarius-root dhcp-leases | jq .` zeigt Quellen und
  Dienststatus.

### WebGUI nicht erreichbar

- Läuft `scutarius`? `systemctl status scutarius`
- Hört sie nur auf der Management-/LAN-IP? `ss -tlnp | grep 8443`
- Ist die LAN-IP aus dem Installer die erreichbare
  Management-IP? Der X/Wizard speichert `config.json`
  (`management_ip`, `gui_port`); Neustart des Dienstes übernimmt sie.
- Firewall im LAN prüfen (Management-Zonen erlauben SSH/GUI).

### WireGuard ist inaktiv

Normal nach Neuinstallation. Interface in der GUI aktivieren; dann prüft man:

```bash
sudo wg show
sudo systemctl status wg-quick@wg0
sudo journalctl -u wg-quick@wg0 -n 50 --no-pager
```

### Installer bricht bei „ssh.service is not active, cannot reload“ ab

Ubuntu 26.04 nutzt socket-aktiviertes SSH (`ssh.socket`); ohne aktive
SSH-Verbindung ist `ssh.service` inaktiv und ein `systemctl reload ssh` schlägt
fehl. Der aktuelle Installer lädt nur einen laufenden Dienst neu und akzeptiert
sonst `ssh.socket`; die neue `sshd_config` wird bei der nächsten SSH-Verbindung
geladen. Repo aktualisieren und `sudo bash provision/install.sh` erneut
ausführen.
### Installer bricht bei „IDS-Interface 'wan0' ist nicht konfiguriert“ ab

Dieser Fehler tritt auf älteren Installern auf, wenn die realen NIC-Namen
(z. B. `enp1s0`) von `wan0` abweichen. Der Installer setzt `suricata.json`
jetzt auf das konfigurierte WAN-Interface und repariert bestehende IPS-Zustände
beim erneuten Lauf; im IPS-Modus ist das IDS-Interface ohnehin inaktiv. Einfach
Repo aktualisieren und `sudo bash provision/install.sh` erneut ausführen.

### strongSwan ist inaktiv

Normal nach Neuinstallation. In der GUI einen globalen PSK speichern oder
eine Site-to-Site-Verbindung anlegen; danach prüft man:

```bash
sudo swanctl --list-conns
sudo swanctl --list-sas
sudo ip -d link show type vti
sudo /usr/local/sbin/scutarius-root ipsec-status
systemctl status strongswan
```

### OpenConnect-Login schlägt fehl

- Ist OpenConnect unter **OpenConnect → Server** aktiviert und läuft ocserv
  (`systemctl status ocserv`)?
- Existiert der Benutzer in `/etc/ocserv/ocpasswd` und in der passenden
  Gruppe?
- PAM/extrausers synchron? `ocserv-apply` über die GUI ausführen.
- TOTP-Pflicht der Gruppe und Secret zum Benutzer prüfen.
- Logs: `journalctl -u ocserv -f`, `journalctl -t scutarius-vpn-auth`.

### Nach dem Installer kam kein Hinweis auf generierte Passwörter

Generierte Werte werden nur einmal am Ende angezeigt. Admin-Benutzer können
in der GUI zurückgesetzt werden (System → Benutzer); IPsec-PSK wird in der
GUI unter **IPsec** gesetzt.

## Sicherheitshinweise

- Keine Standardpasswörter; generierte Geheimnisse sicher verwahren und in
  der GUI ändern.
- SSH ist nach Provisioning standardmäßig nur per Schlüssel erreichbar
  (`PasswordAuthentication no`, `PermitRootLogin no`); **System → SSH** erlaubt
  optional Passwort + Schlüssel (Root-Login bleibt deaktiviert).
- Die WebGUI bindet nie ans WAN.
- Vor produktivem Einsatz TLS ersetzen, Admin-Passwort ändern, VPN-Zugänge
  prüfen und ein Konfigurationsbackup erstellen (siehe
  [Backup und Wiederherstellung](Backup-und-Restore-DE)).
