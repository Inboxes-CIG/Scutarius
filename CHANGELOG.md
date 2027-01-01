# Changelog

## 0.8.63 - 2027-01-01

### Release 0.8.63 - verify.sh: rsyslog-IPS-Regel numerisch pruefen (Phase 101)

- **Fix**: `verify.sh` prueft die rsyslog-Conntrack-Mark-Regel mit `grep -Eq`
  (`meta skuid ("syslog"|[0-9]+) ct mark set 0x40000000`), da `nft list
  ruleset` die UID numerisch (`meta skuid 101`) ausgibt. Zuvor meldete
  `verify.sh` im IPS-Modus faelschlich eine einseitige rsyslog-Ausnahme.
- **Produktversion**: `0.8.63`.

## 0.8.62 - 2027-01-01

### Release 0.8.62 - rsyslog/Custos unter Suricata-IPS: Rueckpakete nicht mehr verworfen (Phase 101)

- **Ursache**: `meta skuid "syslog" return` in `ips_output` nahm nur den
  ausgehenden rsyslog-Traffic aus der NFQUEUE. Die eingehende SYN-ACK wurde
  weiterhin an Suricata uebergeben; im IPS-Modus verwarf Suricata den Flow ohne
  gesehenen SYN als Midstream-Flow (`tcp.midstream drop_flow`). Ergebnis:
  TCP-Verbindungsaufbau blieb in `SYN_RECV` haengen, rsyslog meldete
  `Connection timed out`.
- **Fix**: rsyslog-Verbindungen werden in `ips_output` mit dem Conntrack-Mark
  `0x40000000` markiert und in `ips_input` anhand dieses Marks ebenfalls an
  Suricata vorbeigefuehrt (symmetrische IPS-Ausnahme). `output`-Filter und
  Log-Schleifenschutz fuer UID `syslog` bleiben unveraendert.
- **Verify**: `verify.sh` prueft die symmetrische rsyslog-Ausnahme im IPS-Modus.
- **Produktversion**: `0.8.62` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase101_unit.py`, VM-Test (TCP-Verbindung als UID `syslog`
  unter aktivem IPS), Browser-/Verify-Pruefung.

## 0.8.61 - 2027-01-01

### Release 0.8.61 - DHCP-Option Default-Route (an/aus) pro Interface (Phase 100)

- **Interface/DHCP**: Bei aktivem DHCPv4- oder DHCPv6-Client gibt es die Option
  **Default-Route (DHCP)** mit **An/Aus** (`dhcp_use_routes`, Standard `an`).
  Im Formular erscheint sie nur, wenn DHCPv4 oder DHCPv6 aktiviert ist.
- **Netplan**: Bei `Aus` werden `dhcp4-overrides: {use-routes: false}` bzw.
  `dhcp6-overrides: {use-routes: false}` gerendert; die Interface-Adresse und
  DNS-Einstellungen kommen weiterhin per DHCP, aber DHCP-Routen (inkl.
  Default-Route) werden nicht uebernommen. Bestehende Netplan-Dateien werden
  beim Einlesen entsprechend erkannt.
- **Produktversion**: `0.8.61` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase100_unit.py`, Browser-/VM-Pruefung.

## 0.8.60 - 2027-01-01

### Release 0.8.60 - Hot-Add-NICs bleiben unmanaged (Phase 99)

- **Unkonfigurierte NICs**: Neue systemd-networkd-Konfiguration
  `/etc/systemd/network/99-scutarius-unmanaged.network` (`Unmanaged=yes`, sortiert
  nach netplan `10-netplan-*.network` und vor dracut
  `zzzz-dracut-default.network`) verhindert, dass hot-added oder nicht in
  Scutarius konfigurierte NICs per DHCP eine Adresse und Default-Route erhalten.
- **Add Interfaces**: `unused_physical` blendet physische NICs nicht mehr aus,
  nur weil sie bereits eine (auch Link-Local-)Adresse haben; neue NICs
  erscheinen nach Reload der Seite unter **Interface hinzufügen**. Button
  **Aktualisieren** und Hinweis bei leerer Liste ergaenzt.
- **Apply/Installer/Verify**: `_apply_network` schreibt die Catch-all-Datei,
  `install.sh` installiert sie und laedt systemd-networkd neu
  (`networkctl reload`), `verify.sh` prueft sie. Ein Reload reicht, um auch
  bereits hot-added NICs sofort unmanaged zu machen (DHCP-Lease/Adresse/Route
  werden entfernt); kein Neustart notwendig.
- **Produktversion**: `0.8.60` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase99_unit.py`, Hot-Add-Test auf VM (`enp0s16`), Browser-
  und Verify-Pruefung.

## 0.8.59 - 2026-12-31

### Release 0.8.59 - Installer beruecksichtigt Cluster-Rolle (Phase 98)

- **Master-only-Dienste beim Update**: `install.sh --update` startet `dnsmasq`
  auf einem Cluster-Standby nicht mehr (Rollenpruefung ueber `cluster-role`);
  nach dem Update gleicht `cluster-vrrp-notify` die Master-only-Dienste
  (DNS/DHCP/RA/Kea/ndppd) und conntrackd mit der aktuellen VRRP-Rolle ab.
- **Rollierendes Update**: Nach dem Update des alten Masters bleibt der
  Standby frei von `dnsmasq`; der Cluster-Zustand ist anschliessend konsistent.
- **Produktversion**: `0.8.59` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase98_unit.py`, Zwei-Node-VM-Test, rollierendes Update
  `0.8.58 -> 0.8.59`.

## 0.8.58 - 2026-12-31

### Release 0.8.58 - Installer-Backup-Fix fuer rollierendes Update (Phase 97)

- **Pre-Installations-Backup**: Auf Cluster-Nodes aktualisieren die Sync-Timer
  regelmaessig `/etc/scutarius/cluster-runtime.json`; `tar` brach dadurch mit
  Exit 1 (`file changed as we read it`) ab und `install.sh --update` scheiterte
  mit `Pre-install backup failed`. Das Backup schliesst jetzt die volatilen
  Runtime-Dateien (`cluster-runtime.json`, `pending.json`) aus und wiederholt
  den tar-Lauf bei Bedarf bis zu fuenfmal.
- **Rollierendes Update**: Damit laeuft das rollierende Update ueber die
  Cluster-UI durch (Standby-Update, Master-Wechsel, Update des alten Masters).
- **Produktversion**: `0.8.58` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase97_unit.py`, Zwei-Node-VM-Test, rollierendes Update
  `0.8.56 -> 0.8.58`.

## 0.8.57 - 2026-12-31

### Release 0.8.57 - Cluster-Nachbesserungen und Zwei-Node-Anleitung (Phase 96)

- **Cluster-Dienste**: `cluster-apply` und empfangene Syncs synchronisieren die
  Master-only-Dienste immer; der Standby haelt `dnsmasq`/RA/Kea/ndppd aus.
- **Host-Pinning**: `known_hosts` nutzt die effektive Sync-Peer-IP auch beim
  Scan ueber die Management-Adresse.
- **conntrackd-Failover**: VRRP-Notify committet/resynct die conntrackd-Caches
  beim Master-Wechsel (`-c -f -R -B`), Backup nutzt `-t -n`.
- **VRRP-Notify**: Eigener `scutarius-vrrp-notify-stop` fuer
  `notify_stop`/`notify_fault` (Backup erzwingen, per `systemd-run`
  entkoppelt); `cluster-switch` setzt Force-Flags nur bei lokaler Prioritaet
  >= Peer und Master-Transitionen loeschen sie; Status warnt bei inaktivem
  Keepalived trotz VRRP-Konfiguration.
- **UI/Verify**: Deaktivierte Submit-Buttons bleiben im Browser deaktiviert;
  `verify.sh` akzeptiert `dnsmasq` auf dem Cluster-Standby als inaktiv und
  prueft den neuen Stop-Helper.
- **Anleitung**: [docs/CLUSTER-SETUP.md](docs/CLUSTER-SETUP.md) beschreibt
  Aufbau, Tests und Fehlerbehebung des Zwei-Node-Clusters (`fw01`/`fw02`).
- **Produktversion**: `0.8.57` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase96_unit.py`, `tests/phase95_unit.py`, bestehende
  Phase-Tests, Zwei-Node-VM-Test und Browser-Pruefung.

## 0.8.56 - 2026-12-31

### Release 0.8.56 - 2-Node-Cluster: VRRP, Config-/Lease-/Fail2ban-Sync, conntrackd (Phase 95)

- **Cluster-Konfiguration/UI**: Neues Modul `cluster.py` und Tab **System → Cluster**
  mit Status (Node, Rolle, VRRP/Master, Peer, letzter Sync, Lease-/Fail2ban-Sync,
  conntrackd, Historie, Warnungen), Cluster-Key/Peer-Key, Host-Key-Scan,
  manuellem Sync, Master-Wechsel und Rollback. Standby-GUI ist fuer gemeinsame
  Konfiguration read-only; node-lokale Netzwerk-/Cluster-Einstellungen bleiben
  bearbeitbar. Split-Brain wird erkannt und gewarnt (VRRP-Standard, kein Fencing).
- **VRRP**: VRRP-Instanzen unterstuetzen zusaetzlich Unicast (`unicast_src_ip`
  automatisch aus dem Interface, `unicast_peer`), `track_interfaces`,
  Health-Checks (Ping/TCP pro Instanz mit Intervall/Timeout/Fehlversuchen/Gewicht),
  `router_id` aus dem Hostnamen, Notify-Hooks fuer Master-only-Dienste
  (DNS/DHCP/RA/Kea/ndppd nur auf dem Master) und manuellen Master-Wechsel per
  GUI/CLI (`/run/scutarius/vrrp-force-backup-*`).
- **Shared Config Sync**: Master-autoritativer Push ueber SSH mit eigenem
  Cluster-Key, Host-Pinning, Manifest/SHA-256 und Historie/Rollback. Repliziert
  werden alle gemeinsamen States inkl. Secrets, TLS/PKI/Zertifikate/ACME sowie
  als Overlays geteilte `config.json`-Felder, Zonen, statische DHCP/DNS-Daten
  und DHCP/DNS-Serverfelder pro Interface; physische Interfaces/IPs/VRRP bleiben
  node-lokal. Empfaenger wendet nur geaenderte Module an (Rollback bei Fehler).
  Sync-Trigger: nach jedem Apply, Timer, Boot/Heartbeat und manuell.
- **DHCP-Leases**: dnsmasq-IPv4- und Kea-IPv6-Leases werden master→standby
  ueber den Cluster-Kanal gespiegelt (Datei-Watcher + 15-s-Timer, finaler
  Abgleich vor manuellem Wechsel); Standby zeigt sie mit Herkunftshinweis.
- **Fail2ban-Bans**: bidirektionaler Abgleich aller aktiven Jails (sofort per
  Log-Watcher + 15-s-Timer), Unban gewinnt, Bans werden in der Fail2ban-DB
  persistiert.
- **Rollierendes Update**: **System → Cluster** stößt das rollierende Update
  an: Standby aktualisieren (ueber den Cluster-Kanal), Master-Wechsel mit
  finalem Lease-Abgleich, Update des alten Masters. Der Update-Status des
  Peers wird ueber die Cluster-Statusabfrage verfolgt.
- **conntrackd/Firewall/GUI**: conntrackd-Konfiguration (FTFW/UDP, Systemd
  notify) und Firewall-Freigaben fuer Cluster-SSH/conntrackd auf dem
  Sync-Interface; WAN-SNAT nutzt die WAN-VRRP-VIP; WebGUI bindet LAN-VIP und
  Node-IPs (`IP_FREEBIND`). Installer installiert `conntrackd`, VRRP-Helfer und
  Cluster-Sudoers-Eintrag; `verify.sh` prueft Cluster/Keys/Units.
- **Grenzen**: VPN-Sitzungen werden nicht synchronisiert (Konfiguration/Schluessel
  schon; WireGuard auf beiden Nodes mit identischen Keys, OpenConnect/OpenVPN/
  IPsec reconnecten). Kein Fencing.
- **Produktversion**: `0.8.56` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase95_unit.py`, bestehende Phase-Tests, VM- und
  Browser-Pruefung.

## 0.8.55 - 2026-12-31

### Release 0.8.55 - Scutarius Custos Sender als rsyslog-Option (Phase 94)

- **Zieltyp Scutarius Custos**: Remote-Syslog-Ziele unterstuetzen neben
  Standard-Syslog den Typ `custos` (`Scutarius Custos (Sender)`). Die
  WebGUI bietet die Auswahl im Anlegen-/Bearbeiten-Dialog; das Protokoll ist
  fest TCP (Standardport 514), die Custos-Quellen sind einzeln auswaehlbar.
- **Custos-konformer Sender**: `monitoring.render_syslog_conf()` erzeugt die
  vier `imfile`-Eingaben (Suricata `eve.json` -> `suricata-eve`/local0,
  `audit.log` -> `auditd`/local1, `auth.log` -> `custos-auth`/local2,
  gefiltertes `kern.log` -> `custos-kern`/local3) und je Quelle eine
  TCP-`omfwd`-Action mit `RSYSLOG_ForwardFormat`, eigenem Disk-Queue
  (`queue.type="Disk"`, 512m/256m, `queue.saveonshutdown="on"`, unbegrenzter
  Retry) und Scutarius-/nftables-Filter (`SCT_`, `scutarius:`, `SRC=`).
- **Integration**: `monitoring.json` normalisiert `kind` (`syslog`/`custos`),
  bestehende Ziele bleiben unveraendert als `syslog`; Firewall-/Suricata-
  Log-Schleifenschutz nutzt weiter die Zielports. i18n DE/EN, READMEs, Wiki
  und Dokumentation aktualisiert.
- **Produktversion**: `0.8.55` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase94_unit.py`, bestehende Phase-Tests, VM- und
  Browser-Pruefung.

## 0.8.54 - 2026-12-31

### Release 0.8.54 - WebGUI-Texte bereinigt und rsyslog-Traffic ausgenommen (Phase 93)

- **WebGUI-Texte**: Footer und Login-Hinweis behaupten nicht mehr, die WebGUI
  sei im LAN/VPN erreichbar; der Login nennt nur noch
  `Fehlversuche werden protokolliert.` Das Dashboard zeigt fuer die
  WAN-Freigabe `nur LAN/Management`, die SSH-Zeile bleibt `LAN/VPN`.
  i18n DE/EN, READMEs und Wiki angepasst.
- **rsyslog-Ausschluss (Firewall)**: `rules.py` nimmt ausgehenden
  rsyslog-Traffic (`meta skuid "syslog" return`) in der `output`-Chain vor
  Blocklisten-/Geo-IP-/Benutzerregeln und in `ips_output` vor NFQUEUE aus
  (Log-Schleifenschutz, IPS- und IDS-Modus).
- **rsyslog-Ausschluss (Suricata IDS)**: `monitoring.syslog_bpf_filter()`
  erzeugt aus den Zielports aktiver Remote-Syslog-Ziele einen
  AF_PACKET-BPF-Filter (`not (dst port ...)`); `suricata.update_af_packet()`
  schreibt `bpf-filter` je Interface, `parse_af_packet_bpf_filter()` liest
  ihn. `monitoring-apply` aktualisiert die YAML (Neustart nur bei aktivem
  IDS-Dienst), `suricata-apply`, `_sync_suricata_home_net`, Installer und
  `verify.sh` synchronisieren den Filter.
- **Produktversion**: `0.8.54` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase93_unit.py`, bestehende Phase-Tests, VM- und
  Browser-Pruefung.

## 0.8.53 - 2026-12-31

### Release 0.8.53 - Firewall-Defaults mit WAN-Zone, HIP entfernt, Listen ohne Zusatz-Scroll (Phase 92)

- **Default-Regeln**: `default_filter_rules()` liefert 19 Regeln. **Forward
  invalid**, **established** und **Block WAN traffic** nutzen standardmaessig
  die Quell-Zone `wan`; der WAN-Drop ist ein IPv4-/IPv6-Paar fuer alle
  WAN-Interfaces. Die Standard-HIP-Regeln (`defconf-forward-hip`, `-v6`) und
  ihre Beschreibung wurden entfernt; `hip` bleibt als Protokoll fuer eigene
  Regeln waehlbar. `render_firewall()` loest die WAN-Zone dynamisch auf und
  nutzt im Legacy-Modus einen `wan_if`/`lan_if`-Fallback.
- **Migration Schema 29**: Entfernt Standard-HIP-Regeln, setzt unveraenderte
  Forward-invalid-/established-Defaults auf Quell-Zone `wan` und fasst alte
  WAN-Drop-Regeln je Interface zu einem Zone-Paar zusammen; Benutzerregeln
  bleiben erhalten. `install.sh`/`verify.sh` pruefen Schema >= 29;
  Block-Log-Label versteht neue und alte WAN-Drop-IDs.
- **WebGUI**: Filter-, srcnat- und dstnat-Tabellen nutzen
  `.ds-table-wrap--grow` (`max-height: none`) und wachsen mit dem Inhalt, ohne
  einen zusaetzlichen vertikalen Scrollblock zu erzeugen; horizontales
  Scrollen auf kleinen Displays bleibt erhalten. README und Wiki aktualisiert.
- **Produktversion**: `0.8.53` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase92_unit.py`, bestehende Phase-Tests, VM- und
  Browser-Pruefung.

## 0.8.52 - 2026-12-31

### Release 0.8.52 - OpenConnect standardmaessig deaktiviert (Phase 91)

- **Standardzustand**: `openconnect.default_settings()` und der Installer-Seed
  setzen `enabled: false`; nach einer Neuinstallation laeuft kein ocserv-Dienst,
  die Firewall oeffnet keinen OpenConnect-Port und dnsmasq bindet nicht an
  `vpns*`. Bestehende `openconnect.json`-Zustaende bleiben bei `--update`
  erhalten.
- **Installer/Verify**: Wizard, Installer-Zusammenfassung, MOTD,
  Abschlusspruefung und `verify.sh` melden OpenConnect als standardmaessig
  deaktiviert (inkl. Pruefung, dass ocserv bei deaktiviertem Zustand nicht
  laeuft) und nennen weiterhin keinen Standardbenutzer.
- **WebGUI/Texte**: OpenConnect-Seite weist auf den deaktivierten Standard hin
  und beschreibt Dienst/Firewall-Freigabe nur fuer den aktivierten Zustand;
  i18n DE/EN, README und Wiki (Installation, Home, Funktionen/Features,
  OpenConnect, Betrieb/Operations) sowie Dokumentation angepasst.
- **Produktversion**: `0.8.52` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase91_unit.py`, bestehende Phase-Tests, VM- und
  Browser-Pruefung.

## 0.8.51 - 2026-12-30

### Release 0.8.51 - Wiki-, Installer- und WebGUI-Texte aktualisiert (Phase 90)

- **Wiki/README**: Funktionsuebersichten (DE/EN), Installation, Home, IPsec,
  Backup, Routing sowie Betrieb/Operations auf den Stand 0.8.51 gebracht:
  BGP-Filter ueber Route-Maps inkl. next-hop-self, fuenf Themes mit Hell/Dunkel,
  erweiterte Firewall-Protokolle/TCP-Flags/Rate-Limits, kein pauschales
  `untracked`-Accept, kein Legacy-`ipsec_pool`, OpenConnect-Defaults,
  OpenVPN-Standard aus und aktualisierter Installer-Ablauf. Veraltete
  Kennzahlenleisten-/Stat-Strip-Texte entfernt.
- **Installer/Verify**: `install.sh`, `console_wizard.sh` und `verify.sh`
  nennen keine Entwicklungs-Phasen mehr; NAT-Text passt zu VPN-Clients und
  ausgenommenen IPsec-Policy-Netzen, Wizard/Summary nennen OpenVPN sowie
  OpenConnect (TCP/UDP 443, kein Standardbenutzer), Schema-Pruefung auf >= 28.
- **WebGUI**: NAT-Systemzeile, Routing-Hinweise (Route-Maps als BGP-Filter),
  WireGuard-Standardwerte und i18n DE/EN bereinigt.
- **Produktversion**: `0.8.51` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase90_unit.py`, bestehende Phase-Tests, VM- und
  Browser-Pruefung.

## 0.8.50 - 2026-12-30

### Release 0.8.50 - BGP-Filter (Route-Maps) und next-hop-self (Phase 89)

- **BGP-Filter ueber Route-Maps**: Route-Map-Sequenzen unterstuetzen
  zusaetzlich Inline-Prefix-Match (`match_prefix` CIDR mit optional
  `match_ge`/`match_le`, z. B. `0.0.0.0/0 le 24` fuer `dst-len <= 24`).
  Kombination mit Prefix- und Community-Listen bleibt moeglich; Match-Kriterien
  einer Sequenz wirken als AND, mehrere Permit-Sequenzen als OR, am Ende
  verwirft FRR nicht passende Routen implizit. Inline-Prefixe werden als
  deterministische interne Prefix-Listen (`scutrm_<hash>_<seq>`) gerendert.
- **Familienpruefung**: Route-Maps leiten ihre Familie (`ipv4`/`ipv6`/beliebig)
  aus Prefix-Listen oder Inline-Prefixen ab; gemischte Familien werden
  abgelehnt. Referenzen in BGP-Neighbors, BGP-Networks/-Redistribution sowie
  OSPFv2-/OSPFv3-Redistribution pruefen die Familienpassung.
- **GUI**: Route-Map-Sequenzen lassen sich jetzt bearbeiten und per
  Hoch/Runter verschieben; Match-Anzeige, Familien-Badges und Hinweise zu
  implizitem Deny/OR sind ergaenzt. Neighbor-Formulare beschriften Route-Maps
  als **BGP-Filter (Route-Map) eingehend/ausgehend**.
- **next-hop-self**: Neuer Schalter pro BGP-Neighbor; Rendering als
  `neighbor <adresse> next-hop-self` in der jeweiligen Address-Family.
- **Produktversion**: `0.8.50` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase89_unit.py`, bestehende Phase-Tests, VM-`vtysh -C`-
  und Browser-Pruefung.

## 0.8.49 - 2026-12-30

### Release 0.8.49 - Default-Regeln fuer ungetrackten Traffic entfernt (Phase 88)

- **Problem**: Die eingebauten Standardregeln `Allow untracked input traffic`
  und `Allow untracked forwarded traffic` (`ct state untracked accept`)
  stammten aus dem urspruenglichen Baseline, ohne Interface-/Quell-
  beschraenkung. Die Appliance nutzt kein `notrack`; im Forward haette die
  Regel ungetrackten Traffic sogar vor dem WAN-Drop akzeptiert.
- **Fix**: Beide Default-Regeln und ihre Beschreibungen wurden entfernt
  (`default_filter_rules()` liefert 21 statt 25 Einzelregeln). Ungetrackte
  Pakete laufen ohne explizite Regel durch die normalen Pruefungen bis Policy-
  bzw. WAN-Drop. `untracked` bleibt als Connection-State im Regel-Dialog
  waehlbar, sodass eigene Regeln ungetrackten Traffic bewusst erlauben koennen.
- **Migration Schema 28**: Entfernt die alten unveraenderten Default-Regeln
  (`defconf-input-untracked`, `defconf-forward-untracked`, auch `-v6`) aus
  bestehenden `filter-rules.json`; Benutzerregeln und individuell angepasste
  Defaults bleiben erhalten. Migration ist idempotent.
- **Produktversion**: `0.8.49` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase88_unit.py`, bestehende Phase-Tests, VM-`nft -c`-
  und Browser-Pruefung.

## 0.8.48 - 2026-12-30

### Release 0.8.48 - Legacy-IPsec-Pool entfernt (Phase 87)

- **Hintergrund**: Der Default `ipsec_pool: 10.20.0.0/24` stammte aus der
  fruehen IPsec-Roadwarrior-Konfiguration. Seit es keinen Roadwarrior mehr
  gibt, wurde der Wert nur noch als NAT-Ausnahme, HOME_NET-/Reservierungs-
  Eintrag und Multi-WAN-Ausnahme mitgeschleppt und erschien ohne aktives Netz
  in der System-Masquerade.
- **Firewall/NAT**: Die System-Masquerade nimmt nur noch IPv4-`remote_ts`-Netze
  aktivierter policy-basierter IPsec-Verbindungen aus (`ipsec_policy_nets_from_state()`).
  Ohne Policy-Netze wird schlicht `oifname "<wan>" masquerade` erzeugt; die
  NAT-Systemzeile auf der Firewall-Seite zeigt die tatsaechlichen Ausnahmen
  oder `any`.
- **Weitere Pfade**: `multiwan.render_apply_script()` nimmt nur noch
  `extra_exempt_nets`; Suricata-`HOME_NET`, WireGuard-Overlap/Netzvorschlag,
  Interface-Reservierungen, `DEFAULT_CONFIG`, `install.sh` und
  `console_wizard.sh` verwenden kein Legacy-`ipsec_pool` mehr. Vorhandene
  `ipsec_pool`-Schluessel in alten `config.json` werden ignoriert.
- **Produktversion**: `0.8.48` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase87_unit.py`, bestehende Phase-Tests, VM-`nft -c`-
  und Browser-Pruefung.

## 0.8.47 - 2026-12-30

### Release 0.8.47 - Firewall-Regeln: erweiterte Protokolle, TCP-Flags und Rate-Limits (Phase 86)

- **Erweiterte Protokolle**: Firewall-Filterregeln unterstuetzen zusaetzlich
  SCTP (132), GRE (47), ESP (50), AH (51), IGMP (2, nur IPv4), PIM (103) und
  VRRP (112) sowie **Sonstiges** fuer eine freie IP-Protokollnummer 0-255
  (`proto = other` + `ip_proto`); das Rendering nutzt `meta l4proto <nummer>`.
- **TCP-Flags**: Im Tab **Protokoll & Ports** lassen sich TCP-Flags als
  **gesetzt** und/oder **nicht gesetzt** waehlen (syn, ack, fin, rst, psh,
  urg, ecn, cwr; nur Protokoll TCP). Rendering als
  `tcp flags & (<maske>) == <wert>` bzw. `== 0`.
- **Rate-Limit**: Im Tab **Erweitert** begrenzt eine optionale Paketrate
  (1-1000000 pro Sekunde/Minute/Stunde/Tag) mit optionalem Burst
  (1-1000000 Pakete) die Treffer der Regel (`limit rate N/<einheit>
  [burst M packets]`); Ueberschuss wird von den Folgeregeln geprueft.
- **Validierung und GUI**: Normalisierung lehnt ungueltige Protokollnummern,
  Flag-Kombinationen, Raten, Einheiten und Bursts ab; Anlegen-/Bearbeiten-
  Dialoge und Filtertabelle zeigen die neuen Felder und Badges, i18n
  Deutsch/Englisch ist ergaenzt. Bestehende Regeln ohne neue Felder werden
  unveraendert normalisiert und gerendert; `nft -c` prueft vor dem Anwenden.
- **Produktversion**: `0.8.47` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase86_unit.py`, bestehende Phase-Tests, VM-`nft -c`-
  und Browser-Pruefung.

## 0.8.46 - 2026-12-30

### Release 0.8.46 - Theme-System mit fuenf Designs und Hell/Dunkel-Varianten (Phase 85)

- **Fuenf Themes**: Refined Flat Ops (Standard), Nightwatch, Daylight,
  Ironclad und Terra sind als echte Themes im gemeinsamen Stylesheet
  implementiert; jedes Theme bietet eine Hell- und eine Dunkel-Variante
  (10 Varianten) mit eigenen Farb-, Radius-, Schatten-, Fokus- und
  Schriftwerten.
- **Auswahl unter System -> Darstellung**: Neuer Tab **Darstellung** mit fuenf
  Theme-Karten (Vorschau beider Paletten) und Dunkel/Hell-Buttons; der
  Kopfbereich bietet eine Schnellwahl (Theme-Select) neben dem bestehenden
  Sonne/Mond-Schalter.
- **Speicherung**: Browser-lokal in `localStorage` (`scutarius-design` und
  `scutarius-theme`), Anwendung vor dem ersten Paint ohne Server-Aenderung.
- **Designs**: Nightwatch (dunkles Cyan-/Slate-NOC mit heller Variante),
  Daylight (helles Enterprise-Blau mit dunkler Variante, unterstrichene Tabs),
  Ironclad (Oliv/Phosphor-Lime, Fira Code, kantige Tabs) und Terra
  (Papier/Terrakotta, Serif-Titel, unterstrichene Tabs).
- **Kompatibilitaet**: Bestehende `data-theme`-Tokens, die lokalen
  Fira-Schriften und die Flat-Design-Regeln (keine Gradienten, Glows,
  Backdrop-Blur oder Keyframes) bleiben erhalten.
- **Produktversion**: `0.8.46` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase85_unit.py`, bestehende Phase-Tests, Browser-Pruefung
  aller zehn Varianten (Settings, Dashboard, Firewall, Persistenz).

## 0.8.45 - 2026-12-30

### Release 0.8.45 - UI-Feinschliff: Kennzahlenleisten entfernt, Tabs oben (Phase 84)

- **Stat-Strips entfernt**: Die Kennzahlenleisten (`.ds-stat-strip`) unter dem
  Seitenkopf wurden auf allen Unterseiten entfernt; die zugehoerigen
  CSS-Regeln und nur dafuer berechneten Template-Variablen wurden bereinigt.
- **Tabs wieder oben**: Die Tab-Schalter (Firewall, Interfaces, IDS/IPS,
  Routing, System, Diagnose, OpenConnect, OpenVPN, WireGuard, IPsec, DHCP,
  DNS, Skripte, Logs) stehen wieder direkt unter dem Seitenkopf bzw. den
  Feedback-Meldungen und vor den Inhalten.
- **Unveraendert**: Dashboard, Login, Designsystem, lokale Fira-Schriften und
  Flat-Design-Regeln bleiben bestehen.
- **Produktversion**: `0.8.45` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase84_unit.py`, bestehende Phase-Tests, Browser-Checks
  (Tabs oben, keine Stat-Strips mehr).

## 0.8.44 - 2026-12-29

### Release 0.8.44 - Refined Flat Ops UI mit lokalen Fira-Schriften (Phase 83)

#### Ueberblick

- **Refined Flat Ops**: Die WebGUI behaelt ihre flache Linie und erhaelt ein
  verfeinertes Slate-/Elektroblau-Design mit klarer Typografie, praeziser
  Flaechenhierarchie, besseren Tabellen/Formularen und konsistenten
  Kennzahlenleisten auf allen Fachseiten.
- **Lokale Schriften**: Fira Sans (UI) und Fira Code (Daten/Monospace) sind als
  WOFF2-Dateien inklusive SIL-OFL-Lizenzen unter `webgui/app/static/fonts/`
  gebuendelt. Keine externen Schrift-/CDN-Anfragen; die Appliance bleibt
  offlinefaehig.
- **Schlankere Texte**: Marketingtexte beim Login sowie doppelte Kopf-Badges
  und redundante Untertitel wurden entfernt; das Login ist eine schlichte
  Karte mit Marke, Anmeldung und einem kurzen Hinweis.

#### Designsystem und Schriften

- `webgui/app/static/style.css` definiert weiterhin genau ein Stylesheet mit
  den vorhandenen Dark-/Light-Tokens; neue Tokens ergaenzen Slate-Flaechen,
  elektroblauen Akzent (`--ds-accent-solid: #2563eb`), Fira Sans/Fira Code
  und semantische Statusfarben mit geprueftem Kontrast.
- Zehn lokale WOFF2-Dateien (Fira Sans 400/500/600/700, Fira Code 400/500/600,
  jeweils latin/latin-ext) werden ueber `@font-face` mit `/static/fonts/...`
  geladen; `FiraSans-OFL.txt` und `FiraCode-OFL.txt` liegen bei.
- Flache Designregeln bleiben aktiv: keine Gradienten, Glows, Backdrop-Blur
  oder Keyframes; `box-shadow: none` fuer Flaechen bleibt erhalten.
- Verfeinert wurden Sidebar (scrollbare Navigation, fester Benutzer-Footer,
  mobiler Drawer), Seitenkopf (Icon-Kachel, Breadcrumb, Titel, Status, Aktionen),
  Karten, Kennzahlenleisten (`.ds-stat-strip`), Tabellen mit Sticky-Header und
  Zeilenaktionen, Formulare/Formularspalten, Tabs mit Counts, Status/Badges,
  Banner, Dialoge/Drawer, Toasts, Hilfen und Terminal-Panels (`.ds-terminal`).
- Fokusringe, `prefers-reduced-motion`, mobile Vollbild-Dialoge und groessere
  Touch-Ziele auf groben Zeigern bleiben erhalten.

#### Seiten

- **Login**: schlichte zentrierte Karte mit Marke/Hostname, Versionszeile,
  Benutzername/Passwort, Anmelden-Button und einem kurzen Hinweis; die
  Marketing-/Feature-Texte wurden entfernt.
- **Dashboard**: operative Statuskarten (WAN, Management-Zugriff, IDS/IPS,
  VPN-Dienste, Kritische Alerts, Netzwerkbestaetigung), Interface-Traffic,
  VPN-/Sicherheitsuebersicht, Systemressourcen und eingeklappte Prozess-/
  Dienstdetails im neuen Design; doppelte Live-Anzeigen entfernt.
- **Alle Fachseiten**: Firewall, Interfaces, IDS/IPS, Routing, System,
  Diagnose, OpenConnect, OpenVPN, WireGuard, IPsec, DHCP, DNS, QoS, Skripte &
  Cron, Logs, Blocklisten, Geo-IP, Multi-WAN und Konto wurden visuell und
  strukturell ueberarbeitet (konsistente Kennzahlenleisten, Tab-Icons,
  Terminal-Ausgaben, bereinigte Kopfbereiche).
- **i18n**: Alle neuen UI-Texte sind in Deutsch und Englisch vorhanden
  (`TEXT_EN`/`RUNTIME_EN`).

#### Verifikation und Version

- **Tests**: `tests/phase83_unit.py` prueft gebuendelte Schriften, Tokens,
  Komponenten, Template-Balance, i18n, Doku und die `verify.sh`-Pruefung;
  Phase-65-Designregeln und alle bestehenden Phase-Tests bleiben aktiv.
- **Browser-Checks**: Dark/Light, 1440 px und 375 px, Deutsch/Englisch,
  Dialoge/Drawer, mobiles Menue, lokale Fonts geladen, keine horizontalen
  Ueberlaeufe.
- **Produktversion**: `0.8.44` (`webgui/app/config.py`), Patch-Versionierung.
- **Kompatibilitaet**: Keine Aenderungen an State-Schema, Diensten, Firewall-
  Regeln, VPN-Konfigurationen oder bestehenden Routen/CSRF/Hooks.

## 0.8.43 - 2026-12-29

### Release 0.8.43 - IPsec-Policy-Spoofing-Schutz und FRR nur bei Bedarf (Phase 82)

#### Ueberblick

- **Sicherheitsfix IPsec Policy-based**: Eingehender Traffic fuer Policy-basierte
  Site-to-Site-Verbindungen wird am WAN-Interface nur noch akzeptiert, wenn er
  tatsaechlich per IPsec entschluesselt wurde (`ipsec in`) und die
  Traffic-Selector-Paare der jeweiligen Verbindung passen (`remote_ts` als
  Quelle, `local_ts` als Ziel). Ein Angreifer kann damit keine Quell-IP aus
  `remote_ts` mehr spoofen und unverschluesselten Traffic ins interne Netz
  leiten.
- **IPv6-Policy-Selektoren**: IPv4 und IPv6 werden in der Forward-Chain
  getrennt abgebildet (`ip`/`ip6`, nftables-Sets bei mehreren Netzen); die
  NAT-Ausnahmen bleiben fuer IPv4-Remote-Netze erhalten.
- **FRR nur bei Bedarf**: `frr.service` laeuft nur noch, wenn mindestens eine
  statische Route aktiviert ist oder BGP/OSPFv2/OSPFv3 eingeschaltet ist.
  Reine Prefix-/Community-Listen oder Route-Maps starten den Dienst nicht.
  Beim Deaktivieren der letzten Routing-Konfiguration wird FRR gestoppt und
  deaktiviert.

#### IPsec Policy-based: Spoofing-Schutz und Selector-Bindung

- `rules.py` rendert fuer jede aktive Policy-Verbindung getrennte Regeln:
  - IPv4: `iifname "<wan>" ipsec in ip saddr <remote_ts> ip daddr <local_ts> accept`
  - IPv6: `iifname "<wan>" ipsec in ip6 saddr <remote_ts> ip6 daddr <local_ts> accept`
  - Mehrere Netze werden als nftables-Set `{ ... }` gerendert; jede Verbindung
    behaelt ihre eigene `remote_ts`/`local_ts`-Zuordnung (kein Cross-Produkt
    zwischen Verbindungen).
- `remote_ts`-Eintraege mit Prefix `/0` (`0.0.0.0/0`, `::/0`) werden nicht
  freigegeben. Ist `local_ts` leer oder enthaelt es `0.0.0.0/0` bzw. `::/0`,
  bleibt die `ipsec in`-Pruefung bestehen und nur die Zielbeschraenkung
  entfaellt fuer diese Adressfamilie; bei unpassender Adressfamilie wird
  fail-closed keine Regel erzeugt.
- `roothelper.py` liest die Verbindungspaare ueber
  `_ipsec_policy_conns_from_state()` aus dem IPsec-State und uebergibt sie
  zusammen mit den bisherigen `ipsec_policy_nets` (IPv4-Remote-Netze fuer
  NAT-Ausnahmen) an `apply_firewall()` bzw. `_render_firewall_for()`.
- `rules.render_firewall()` akzeptiert weiterhin `ipsec_policy_nets` allein
  (Altaufrufer erhalten eine `ipsec in`-Regel ohne Zielbeschraenkung) und
  zusaetzlich `ipsec_policy_conns`. Die Multi-WAN-NAT-Ausnahmen bleiben
  unveraendert auf IPv4-Remote-Netze bezogen.
- **Hintergrund**: Bisher erlaubte `iifname "<wan>" ip saddr <remote_net> accept`
  auch Klartext-Pakete mit gespoofter Quell-IP aus `remote_ts`; `rp_filter=2`
  (loose) verhinderte das nicht.

#### FRR nur bei Bedarf starten

- Neue reine Funktionen in `routing.py`:
  - `frr_daemon_flags()` / `frr_required_daemons()`: `bgpd` nur bei aktivem
    BGP, `ospfd` nur bei OSPFv2, `ospf6d` nur bei OSPFv3. `staticd` wird von
    FRRs Init-Skript immer zusammen mit `zebra`/`mgmtd` gestartet, sobald
    `frr.service` laeuft, und daher fuer den aktiven Dienst als erforderlich
    gefuehrt (im Leerlauf laeuft kein Daemon).
  - `frr_needed()`: `true` bei aktivierten statischen Routen oder aktivem
    BGP/OSPF/OSPFv3.
  - `render_frr_daemons()`: aktualisiert die verwalteten Schalter in
    `/etc/frr/daemons` (`bgpd`, `ospfd`, `ospf6d`), entfernt veraltete
    `staticd=`-Zeilen (FRR startet `staticd` ohnehin immer mit), ergaenzt
    fehlende Zeilen und laesst `zebra`, `mgmtd`, `watchfrr` unveraendert.
- `roothelper.routing_apply()`:
  - Bei Bedarf: Daemons passend setzen (`bgpd`/`ospfd`/`ospf6d`; `staticd`
    laeuft automatisch mit), `frr` aktivieren, neu starten, auf `active`
    warten, Running-Config pruefen und benoetigte Daemons inkl. `staticd`
    per `pgrep` verifizieren.
  - Ohne Bedarf: `frr.conf`/`daemons` schreiben, `systemctl disable --now frr`
    ausfuehren und den inaktiven Zustand pruefen. Der Rollback stellt
    Konfiguration, Daemons und den vorherigen Dienstzustand wieder her.
  - Rueckgabe enthaelt `needed`, `daemons`, `service` und `changed`.
- `routing_status()` liefert `needed`/`daemons`; bei inaktivem Dienst werden
  `vtysh`-Abfragen uebersprungen (Kernel-Routen bleiben sichtbar). Die
  Routing-Statuskarte zeigt im Leerlauf **inaktiv (keine Routing-Konfiguration)**
  und dokumentiert den bedarfsgesteuerten Start.
- `provision/install.sh` erzwingt keine `=yes`-Daemons mehr, sondern ruft
  `routing-apply` auf und prueft je nach Ergebnis aktive Bedarfsdaemons oder
  den deaktivierten Zustand; `provision/verify.sh` prueft denselben Bedarf,
  unerwartete Daemons und den Autostart-Status.
- **Hinweis**: FRR-Konfiguration (inkl. Prefix-/Community-Listen und
  Route-Maps) wird weiterhin validiert und geschrieben; nur der Dienst startet
  erst bei tatsaechlich benoetigter Routing-Funktion. BGP/OSPF/Static-Routen
  werden beim Aktivieren automatisch wirksam.

#### Version und Tests

- **Produktversion**: `0.8.43` (`webgui/app/config.py`), Patch-Versionierung.
- **Tests**: `tests/phase82_unit.py` (IPsec-Regeln IPv4/IPv6/Paare/Wildcards,
  NAT-Ausnahmen, FRR-Bedarf/Daemon-Flags/Daemons-Rendering, UI/i18n,
  Installer/Verify-Verdrahtung), bestehende Phase-Tests, VM-Live-Test.
- **Kompatibilitaet**: State-Schema unveraendert; bestehende Policy- und
  VTI-Verbindungen sowie Routing-States bleiben gueltig. Bestehende
  `ids_interface`-/Netzwerk-Konfigurationen sind nicht betroffen.

## 0.8.42 - 2026-12-29

### Release 0.8.42 - Suricata erfasst lokalen Traffic und alle IDS-Interfaces (Phase 81)

Dieses Release erweitert den Suricata-Betrieb der Appliance so, dass im
IPS-Modus auch Pakete der Firewall selbst geprueft und im IDS-Modus alle
relevanten Interfaces gleichzeitig ueberwacht werden koennen. Die interne
`HOME_NET`-Pflege aus 0.8.41 bleibt dabei aktiv und wird mit der
AF_PACKET-Interface-Liste synchronisiert.

#### Ueberblick

- **IPS (Inline, NFQUEUE 0)**: Weitergeleiteter Traffic **und** lokaler
  Input-/Output-Traffic der Firewall laufen durch Suricata. Drop-/Reject-Regeln
  blockieren inline; die normale nftables-Firewall-Policy bleibt zusaetzlich
  aktiv. Loopback (`lo`) ist ausgenommen.
- **IDS (AF_PACKET, Alert-only)**: Neuer Capture-Modus **Alle Interfaces
  (ausser Loopback)**. Suricata ueberwacht alle aktuellen, nicht gesklavten
  System-Interfaces ueber eine automatisch gepflegte `af-packet`-Liste in
  `/etc/suricata/suricata.yaml`. Einzel-Interface-Auswahl bleibt erhalten.
- **Betriebssicherheit**: Alle neuen NFQUEUE-Regeln nutzen
  `queue flags bypass to 0`; bei fehlendem Listener bleibt der Traffic
  durchleitbar. Interface-/VPN-/Suricata-Aenderungen aktualisieren beide
  Konfigurationsbereiche und validieren die Kandidaten-YAML vor dem Neustart.

#### IPS inklusive lokaler Firewall-Pakete

- Drei nftables-Basis-Chains mit Prioritaet `-10`:
  - `ips` (Hook `forward`) fuer weitergeleiteten Traffic,
  - `ips_input` (Hook `input`, `iifname != "lo"`) fuer Pakete an die Firewall,
  - `ips_output` (Hook `output`, `oifname != "lo"`) fuer Pakete von der Firewall.
- Alle drei Chains stellen Pakete in NFQUEUE 0 (`queue flags bypass to 0`).
  Damit erreichen auch SSH, WebGUI, DNS, NTP, Routing-Protokolle und
  VPN-Endpunkte auf der Firewall den Regelabgleich von Suricata.
- Die nachgelagerten Firewall-Chains (`input`, `forward`, `output`) behalten
  ihre Policy; ein Suricata-`accept` umgeht die Policy nicht.
- **Wichtig fuer den Betrieb**: Fehlerhafte Custom-Drop-Regeln koennen nun auch
  Management-Verbindungen (SSH/WebGUI) blockieren. Bei Regel- oder
  Modus-Aenderungen zweite SSH-Sitzung bzw. Konsole bereithalten. Faellt der
  NFQUEUE-Listener aus (Suricata gestoppt/abgestuerzt), greift der Bypass;
  laufende oder neue Verbindungen bleiben erreichbar (live getestet).

#### IDS auf allen Interfaces

- Neue Auswahl im GUI unter **IDS / IPS -> Betriebsmodus & Capture**:
  **Alle Interfaces (ausser Loopback)** (`ids_interface="all"` im State).
- Systemd-Override und lokale Unit starten im Modus `all` mit
  `--af-packet` ohne Device; Suricata verwendet dann die `af-packet`-Liste aus
  `/etc/suricata/suricata.yaml`.
- `live_capture_interfaces()` ermittelt die aktuellen System-Interfaces ohne
  `lo` sowie ohne Bridge-Ports/Bond-Slaves (erkannt ueber
  `/sys/class/net/<name>/master`), sortiert und dedupliziert sie.
- `update_af_packet()` ersetzt den `af-packet`-Block idempotent durch diese
  Liste und vergibt je Interface eine eindeutige `cluster-id`
  (`cluster_flow`, `defrag: yes`); `parse_af_packet_interfaces()` liest die
  Liste fuer Pruefungen zurueck.
- Aenderungen an Interfaces oder VPNs aktualisieren die Liste ueber
  `_sync_suricata_home_net()` bzw. `suricata-apply()` und starten Suricata neu;
  die `HOME_NET`-Aktualisierung aus 0.8.41 laeuft im selben Vorgang.
- Einzel-Interface-Betrieb (`--af-packet=<interface>`) bleibt unveraendert und
  wird weiterhin von `render_systemd_override()`/`render_systemd_unit()`
  erzeugt. Der Default-State bleibt aus Kompatibilitaetsgruenden `wan0`;
  **Alle Interfaces** wird im GUI bewusst ausgewaehlt.
- **Hinweis zur Last**: AF_PACKET auf allen Interfaces erzeugt mehr
  CPU-Last und deutlich mehr EVE-Events als die Einzel-Interface-Erfassung;
  Log-Rotation und Plattenplatz entsprechend dimensionieren.

#### Technische Aenderungen

- `webgui/app/suricata.py`:
  - `ALL_INTERFACES = "all"` und Akzeptanz in `normalize_state()` (auch fuer
    bestehende Aufrufer mit Interface-Allowlist).
  - `normalize_capture_interfaces()`, `live_capture_interfaces()`,
    `update_af_packet()`, `parse_af_packet_interfaces()`.
  - Systemd-Unit/Override fuer IDS `all` mit `--af-packet` ohne `=`.
- `webgui/app/rules.py`: IPS-Block um `ips_input`/`ips_output` mit
  Loopback-Ausnahme und Bypass erweitert; IDS-Modus bleibt ohne NFQUEUE-Chains.
- `webgui/app/roothelper.py`: `_sync_suricata_home_net()` und
  `suricata_apply()` aktualisieren und validieren `HOME_NET` **und**
  `af-packet`-Liste; Ergebnis enthaelt `capture_interfaces`.
- `webgui/app/main.py`, `webgui/app/templates/ids.html`,
  `webgui/app/i18n_catalog.py`: neue Option, aktualisierte Hilfetexte,
  IDS-`all`-Meldung und DE/EN-Uebersetzungen.
- `provision/install.sh`: Installer/Update pflegt die `af-packet`-Liste ueber
  `update_af_packet(new, live_capture_interfaces())`.
- `provision/verify.sh`: neue Pruefungen fuer `AF_PACKET`-Synchronitaet,
  IPS-Chains `ips_input`/`ips_output` und IDS-Start mit `--af-packet` ohne
  Device bei `ids_interface=all`.
- `tests/phase81_unit.py`: Unit-Tests fuer IPS-Chains, Loopback-Ausnahme,
  IDS-`all`, `af-packet`-YAML-Roundtrip/Idempotenz/Eindeutigkeit, GUI/i18n
  und Installer/Verify-Verdrahtung; Versionsbump auf 0.8.42 in bestehenden
  Tests/Doku.

#### Upgrade und Kompatibilitaet

- Update ueber `get.sh` (curl + `sudo bash`) oder
  `sudo bash provision/install.sh --update`; State-Schema bleibt unveraendert.
- Bestehende `suricata.json`-Zustaende mit konkretem `ids_interface` werden
  weiter akzeptiert; `ids_interface="all"` ist additiv. IPS- und IDS-Modus
  koennen in der WebGUI weiterhin umgeschaltet werden; `suricata-apply`
  validiert die Kandidaten-YAML inkl. Kandidatenregeln vor dem Schreiben.
- Die Aenderung ist fuer Neuinstallation und Update wirksam; bestehende
  Custom-Regeln, SID-Disable-/Drop-Kategorien und VPN-Konfigurationen bleiben
  erhalten. Netzwerk-Rollbacks stellen `HOME_NET` und AF_PACKET-Liste ueber den
  Synchronisierungspfad wieder her.

#### Tests und Verifikation (Release 0.8.42)

- **Unit-Tests**: `tests/phase81_unit.py`; auf der VM liefen **80
  Phase-Unit-Suiten** ohne Fehler (Phase 81 nach Anpassung des
  hostabhaengigen Slave-Tests erneut bestaetigt). Lokal liefen alle 79 unter
  Windows ausfuehrbaren Suiten (ohne `phase5` wegen `fcntl`).
- **Installation/Update auf VM**: `provision/install.sh --update --en`
  erfolgreich auf 0.8.42; `suricata.yaml` enthielt die gepflegte
  `HOME_NET`-Zeile und die sechs AF_PACKET-Interfaces.
- **IPS-Live-Test**: Temporaere Custom-Regeln (Alert auf TCP/8443 Input und
  Output, Drop auf ICMP Input) ueber `suricata-apply` geladen; HTTPS-Zugriff
  auf die GUI erzeugte Alerts `1000081`/`1000082` mit `action=allowed`,
  Ping auf die Firewall wurde durch `1000083` blockiert (`action=blocked`).
  SSH und WebGUI blieben erreichbar.
- **Fail-open-Live-Test**: Suricata gestoppt (automatischer Neustart
  eingeplant); neue SSH-Verbindung und WebGUI (HTTP 200) funktionierten
  waehrend der Dienst inaktiv war, anschliessend startete Suricata automatisch
  und war wieder `active`.
- **IDS-`all`-Live-Test**: Umschaltung auf `mode=ids`, `ids_interface=all`;
  Suricata startete mit `--af-packet` und Logeintraegen fuer `br0`, `lan0`,
  `lan0.20`, `vxlan100`, `wan0`, `wg0`. HTTPS-Alert wurde mit `in_iface=lan0`
  erkannt; die zuvor als Drop markierte Regel blockierte im IDS-Modus nicht
  (`action=allowed`, Ping erfolgreich).
- **Verify**: `provision/verify.sh` meldete im IPS- und im IDS-`all`-Modus
  jeweils **0 Fehler / 0 Warnungen**; geprueft wurden u.a.
  `Suricata HOME_NET synchron`, `Suricata AF_PACKET-Interfaces synchron`,
  `IPS: lokaler Input-/Output-Traffic in NFQUEUE eingebunden` bzw.
  `IDS: AF_PACKET auf allen Interfaces`.
- **Aufraeumen**: Testregeln, Test-Alerts, temporaere Dateien und
  Test-SIDs wurden entfernt; der ausgelieferte VM-Zustand ist wieder
  `IPS`, `ids_interface=wan0`, 0 Custom-Regeln; VM-Snapshot
  `phase81-v0.8.42`.

#### Version

- **Produktversion**: `0.8.42` (`webgui/app/config.py`), Patch-Versionierung.
- **Commit**: `038c0af` (Phase 81) auf `main`.

## 0.8.41 - 2026-12-29

### Dynamisches Suricata HOME_NET (Phase 80)

- **Automatische Ableitung**: `HOME_NET` in `/etc/suricata/suricata.yaml`
  wird aus dem aktuellen Netzwerk-/VPN-Zustand berechnet: alle L3-Interfaces
  ausser WAN (IPv4 + IPv6, ohne Bridge-Ports/Bond-Slaves), aktivierte
  WireGuard-, OpenConnect-/Gruppen- und OpenVPN-Pools, lokale OpenVPN-S2S-Netze,
  IPsec-`local_ts` aktiver Verbindungen sowie der konfigurierte IPsec-Pool.
  Remote-Partner-Netze (`remote_ts`, OpenVPN-Remote-Netze), Wildcards
  (`0.0.0.0/0`, `::/0`) und Link-Local-/Loopback-Bereiche werden nie
  aufgenommen; enthaltene Subnetze werden zusammengefasst.
- **Apply und Rollback**: Jeder Interface-Apply (`_sync_suricata_home_net`)
  aktualisiert `HOME_NET` nach dem Schreiben des neuen Zustands, validiert
  die Kandidaten-YAML mit `suricata -T`, schreibt sie und startet Suricata neu.
  Schlaegt das fehl, wird der Netzwerk-Apply zurueckgerollt; ein
  Netzwerk-Rollback (auch automatischer Timer) stellt das alte `HOME_NET`
  wieder her. VPN-Apply-Pfade (WireGuard, OpenConnect, OpenVPN, IPsec) und
  `suricata-apply` synchronisieren ebenfalls; `suricata-apply` validiert die
  Kandidaten-YAML mit Kandidatenregeln statt der alten Datei.
- **Installation/Update/Verify**: `install.sh` setzt keinen statischen Wert mehr,
  sondern leitet `HOME_NET` aus den vorhandenen States ab; `verify.sh` prueft,
  dass `HOME_NET` exakt zur erwarteten Liste aus `interfaces.json` und
  VPN-States passt.
- **Version**: 0.8.41. **Tests**: `tests/phase80_unit.py`, bestehende
  Phase-Tests, VM-Live-Test (HOME_NET-Aenderung nach Interface-/Netzaenderung,
  Kandidatenpruefung, Rollback, `verify.sh`).

## 0.8.40 - 2026-12-29

### IPsec-Partner ohne feste IP (dynamisch / %any, Phase 79)

- **Dynamischer Remote-Partner**: In der Site-to-Site-Verbindung gibt es die
  Option **Keine feste Remote-IP - Partner baut Verbindung auf (dynamisch /
  %any)**. Damit entfaellt der Remote-Host; die Appliance antwortet als
  Responder auf IKE-Verbindungen des Partners (`remote_addrs = %any`).
- **Erzwungene Randbedingungen**: IKEv2, Policy-based Modus (kein VTI, da VTI
  eine feste Remote-IP benoetigt), Start-Aktion **Receiver** (`start_action =
  none`), MOBIKE aktiv, explizite Remote-ID (Pflicht, kein Fallback auf
  `%any`), explizite lokale/Remote-Traffic-Selector-Netze ohne `0.0.0.0/0`
  bzw. `::/0`, VTI-Felder werden deaktiviert/geleert.
- **Konfiguration**: `render_connections()` schreibt `remote_addrs = %any`;
  per-Verbindung-PSK-Secrets binden weiterhin `id1` (lokale ID) und `id2`
  (Remote-ID). Profile mit IKEv1/Always-On werden fuer dynamische Verbindungen
  auf IKEv2/Receiver/MOBIKE abgebildet.
- **GUI/Tabelle**: Checkbox im Verbindungsformular mit JS-Hinweisen und
  Pflichtfeldsteuerung, dynamischer Modus in der Tabelle als `dynamisch / %any`
  mit Remote-ID; im Tab **Aktive Verbindungen & SAs** erscheint nach dem
  Verbindungsaufbau die tatsaechliche Partner-IP. Die WAN-Firewall öffnet
  weiterhin UDP 500/4500 sowie ESP/AH; Policy-Netze werden ueber `remote_ts`
  freigegeben und von NAT ausgenommen.
- **Sicherheitshinweis**: `%any` akzeptiert IKE von beliebigen WAN-Quell-IPs;
  die Authentifizierung muss ueber eine eindeutige Remote-ID + starken
  verbindungsspezifischen PSK oder Zertifikate erfolgen. Die WAN-Adresse der
  Appliance muss fuer den Partner erreichbar sein (feste IP oder DNS).
- **Version**: 0.8.40. **Tests**: `tests/phase79_unit.py`, bestehende
  Phase-Tests, VM-Live-Test (Anlegen ueber die GUI, `swanctl --load-all`,
  Konfigurationspruefung, Aufraeumen).

## 0.8.39 - 2026-12-29

### Vereinfachter Installationsweg mit get.sh (Phase 78)

- **Ein-Befehl-Installer**: Neues Skript `get.sh` im Repository. Aufruf:
  `curl -fsSL https://raw.githubusercontent.com/Inboxes-CIG/Scutarius/main/get.sh -o /tmp/get.sh`
  und `sudo bash /tmp/get.sh`. Es benoetigt nur `curl`, `tar` und `bash`,
  laedt das aktuelle Quellarchiv von GitHub (`main`), entpackt es in ein
  temporaeres Verzeichnis (mit Aufraeumen per Trap) und startet
  `provision/install.sh` mit allen uebergebenen Argumenten.
- **Update-Erkennung**: Besteht bereits `/etc/scutarius/config.json` und
  `users.json` und wurde kein Modus-Flag (z. B. `--interactive`,
  `--non-interactive`, `--dry-run`, `--help`) angegeben, ergaenzt `get.sh`
  automatisch `--update`; bestehende Konfiguration, Benutzer und Zertifikate
  bleiben erhalten.
- **Robustheit**: Root-/sudo-Weiterstart, amd64-Pruefung, klare Fehlermeldungen
  fuer Download/Archiv/fehlende Dateien, DE/EN-Ausgabe (`--de`/`--en`),
  ueberschreibbare Umgebungsvariablen `SCUTARIUS_REPO`, `SCUTARIUS_BRANCH`,
  `SCUTARIUS_GET_ARCHIVE_URL` (fuer Forks/Tests).
- **Doku**: README, Wiki-Installationsseiten, Betrieb/Architektur und
  CAPABILITIES beschreiben den curl/bash-Schnellstart; der Git-Checkout bleibt
  als Alternative dokumentiert.
- **Version**: 0.8.39. **Tests**: `tests/phase78_unit.py`, `bash -n get.sh`,
  VM-Live-Test (Download/Extraktion, automatischer Update-Modus, Temp-Aufraeumen).

## 0.8.38 - 2026-12-29

### Firewall-Filterregeln mit Quell- und Ziel-Zone (Phase 77)

- **Zonen in Filterregeln**: Im Dialog **Regel hinzufuegen** und **Regel
  bearbeiten** (Tab **Quelle & Ziel**) stehen jetzt **Quell-Zone** und
  **Ziel-Zone** zur Auswahl. Die Zonen werden dynamisch aus
  `/etc/scutarius/interfaces.json` gelesen und auf die L3-Interfaces der Zone
  abgebildet (Bridge-/Bond-Slaves ausgenommen): Quell-Zone erzeugt
  `iifname { ... }`, Ziel-Zone `oifname { ... }`. Regeln ohne Zonen bleiben
  unveraendert.
- **Validierung**: Unbekannte oder leere Zonen werden abgelehnt; Quell-Zone
  und Eingangsinterface bzw. Ziel-Zone und Ausgangsinterface sind auf
  derselben Seite nicht kombinierbar (Backend und JS-Hinweis). Bei leeren
  Zonen wird niemals eine alles-treffende Regel erzeugt.
- **Anzeige**: Die Filterregel-Tabelle zeigt Zonen-Badges in der
  Match-Spalte; die Suche findet auch Zonennamen. Erklaerungstext im
  Formular beschreibt die Abbildung auf `iifname`/`oifname`.
- **Version**: 0.8.38. **Tests**: `tests/phase77_unit.py` (Zonen-Mapping,
  Validierung, nftables-Ausgabe, Template/JS/i18n), bestehende Phase-Tests,
  VM-Live-Test (Regel mit Quell-/Ziel-Zone in der GUI anlegen, anwenden,
  nftables-Regelsatz pruefen, aufraeumen).

## 0.8.37 - 2026-12-29

### Konfigurierbare SSH-Anmeldung (Phase 76)

- **System -> SSH**: Neuer Tab zur Auswahl zwischen **Nur SSH-Schluessel**
  (Standard, `PasswordAuthentication no`) und **Passwort-Anmeldung zusaetzlich
  zu SSH-Schluesseln** (`PasswordAuthentication yes`). `PermitRootLogin no`,
  `PubkeyAuthentication yes`, `KbdInteractiveAuthentication no` und
  `MaxAuthTries 4` bleiben in beiden Modi erhalten.
- **Zustand und Anwendung**: Die Auswahl liegt in `/etc/scutarius/ssh.json`
  (Version 1, `password_auth`). Der Root-Helfer (`ssh-status`/`ssh-apply`,
  Modul `sshconfig.py`) rendert `/etc/ssh/sshd_config.d/00-fw01.conf`,
  validiert mit `sshd -t` und laedt `ssh.service`/`sshd.service` neu (bei
  `ssh.socket`-Aktivierung gilt die Datei ab der naechsten Verbindung).
  Fehler rollen die Konfiguration zurueck; Aenderungen werden im Audit-Log
  (`system.ssh.apply`) protokolliert und sind Teil der Konfigurationsbackups.
- **Installer/Verify**: Der Installer legt `ssh.json` nur an, wenn sie fehlt,
  und wendet die gespeicherte Richtlinie per `ssh-apply` an - eine in der
  WebGUI gewaehlte Passwort-Anmeldung bleibt bei Updates erhalten. `verify.sh`
  vergleicht das effektive `PasswordAuthentication` aus `sshd -T` mit
  `ssh.json` und prueft Root-Login sowie das Drop-in `00-fw01.conf`.
- **Version**: 0.8.37. **Tests**: `tests/phase76_unit.py`, bestehende
  Phase-Tests, VM-Live-Test (Umschalten ueber die GUI, `sshd -T`, Update,
  `verify.sh`, Browser DE/EN).

## 0.8.36 - 2026-12-29

### IPsec-Aktivtab und einheitliches VPN-Log (Phase 75)

- **IPsec aktive Verbindungen und SAs**: Neuer Tab **Aktive Verbindungen &
  SAs** auf der IPsec-Seite. Er liest den laufenden strongSwan-Daemon
  (`swanctl --list-sas`) und zeigt aktive IKE-SAs (Verbindung, Status, IKE-
  Version, lokale/Remote-Identitaet und Adresse, Aufbauzeit, Rekey, Proposal,
  Modus/VTI) sowie aktive Child-SAs (Status, Modus/Proposal, lokale/Remote-
  Traffic-Selektoren, Installationszeit, Rekey/Ablauf, Byte- und Paketzaehler
  in/out). Die Kopfzeile zeigt die Anzahl aktiver IKE-/Child-SAs.
- **Einheitliches VPN-Log**: Der 15-Sekunden-Sammler erfasst jetzt alle
  VPN-Dienste in einem Protokoll: WireGuard, OpenConnect, OpenVPN User-VPN,
  OpenVPN Site-to-Site (Server-Peers und ausgehende Clients mit root-
  geschuetztem Management-Socket) sowie IPsec. Erfasst werden Aufbau und Ende
  mit Grund (`unreachable` = nicht mehr erreichbar, `terminated` = beendet,
  `service_stopped` = Dienst gestoppt) und Dauer. Die Ereignisse liegen in
  `/etc/scutarius/vpn-sessions.json` und werden zusaetzlich als Textzeilen in
  die separate Datei `/var/log/scutarius/vpn.log` geschrieben (nicht ins
  Audit-Log; Logrotate ueber `/etc/logrotate.d/scutarius`).
- **WebGUI**: Neuer Tab **Logs -> VPN-Log** (`/logs?tab=vpn`) mit Suche,
  Zeilenauswahl und Daueranzeige; die Dashboard-Karte **Letzte VPN-
  Verbindungen** zeigt alle Dienste inklusive Grund und verlinkt das VPN-Log.
  Das OpenVPN-Verbindungsprotokoll verlinkt ebenfalls dorthin.
- **rsyslog-Weitergabe**: Neue Quelle **VPN-Verbindungsprotokoll** unter
  System -> Ueberwachung. Die generierte rsyslog-Konfiguration liest
  `/var/log/scutarius/vpn.log` per `imfile` mit Tag `scutarius-vpn` und
  leitet sie an Ziele mit Quelle `vpn` (oder `all`) weiter. Damit der als
  `syslog` laufende rsyslog die Dateien lesen kann, erhaelt
  `/var/log/scutarius` Durchquerungsrecht (`0751`) und die Logdateien die
  Gruppe `adm`; `verify.sh` prueft die Lesbarkeit des VPN-Logs.
- **Version**: 0.8.36. **Tests**: `tests/phase75_unit.py` (VPN-Log-Zustaende,
  Textformat, Suchfunktion, swanctl-Parser, OpenVPN-Client-Management-Status,
  rsyslog-Konfiguration, UI/Verdrahtung), bestehende Phase-Tests, VM-Live-Test.

## 0.8.35 - 2026-12-29

### Optionale CPU-Temperatur im Dashboard (Phase 74)

- **CPU-Temperatur**: Das Dashboard liest die CPU-Temperatur direkt aus dem
  Linux-Sysfs, sofern das System einen passenden Sensor bereitstellt
  (`/sys/class/hwmon`: `coretemp`, `k10temp`/`zenpower`, `cpu_thermal` usw.
  sowie `/sys/class/thermal/thermal_zone*` mit `x86_pkg_temp`/CPU-Zonen).
  Bevorzugt werden Package-/Tctl-Sensoren; unplausible Werte (ausserhalb
  -40..150 °C) werden verworfen.
- **Anzeige**: Die CPU-Karte zeigt **CPU-Temperatur: xx.x °C** inkl.
  Sensorname nur dann an, wenn ein Messwert abrufbar ist; ohne Sensor (z. B.
  in der VirtualBox-Test-VM) bleibt die Zeile ausgeblendet. Die Live-
  Aktualisierung alle 2 Sekunden aktualisiert den Wert mit.
- **Version**: 0.8.35. **Tests**: `tests/phase74_unit.py` (synthetische
  Sysfs-Baeume fuer coretemp, k10temp, thermal_zone, ungueltige Werte),
  bestehende Phase-Tests, VM-/Browser-Pruefung (API `cpu_temp: null` und
  ausgeblendete Zeile ohne Sensor).

## 0.8.34 - 2026-12-28

### IPsec PSK pro Verbindung und OpenVPN standardmaessig aus (Phase 73)

- **IPsec Site-to-Site PSK pro Verbindung**: Per-Connection-PSK-Secrets
  binden jetzt beide Peer-Identitaeten (`id1` = lokale ID, `id2` = Remote-ID).
  Zuvor enthielt das Secret nur die lokale ID; strongSwan bevorzugt bei
  vorhandenem globalem PSK (ohne ID) das Wildcard-Secret, sodass ein eigener
  PSK pro Verbindung nicht verwendet wurde. Mit beiden IDs ist das
  verbindungsspezifische Secret eindeutig bevorzugt; bei leerem Feld gilt
  weiterhin der globale PSK als Fallback. Der Bearbeiten-Dialog leert einen
  gesetzten Verbindungs-PSK nicht mehr versehentlich: leer = unveraendert,
  neuer Wert ersetzt ihn, separate Checkbox entfernt ihn zugunsten des
  globalen PSK. Mindestlaenge 8 Zeichen fuer Verbindungs-PSKs.
- **OpenVPN-Standard aus**: `default_settings()`/`normalize_settings()` starten
  User-VPN und Site-to-Site deaktiviert; die Oberflaeche zeigt **User-VPN aus**.
  Beim Update wird ein unberuehrtes 0.8.33-Default (aktiviert, aber ohne
  Benutzer, Peers, Clients und ohne S2S) automatisch deaktiviert; bestehende
  Konfigurationen mit Konten/Verbindungen bleiben unveraendert.
- **Installer/Updater-Status**: Die Abschlussausgabe zeigt jetzt wie bei
  WireGuard/IPsec/OpenConnect eine **OpenVPN**-Statuszeile (User-VPN-Port/
  Protokoll, Site-to-Site, aktiv/deaktiviert); die Abschlusspruefungen und
  `verify.sh` pruefen bei deaktiviertem Standard, dass die Dienste nicht
  laufen.
- **Version**: 0.8.34. **Tests**: `tests/phase73_unit.py`, bestehende
  Phase-Tests, VM-Live-Test (Installer-Migration, Statusausgabe, `verify.sh`,
  PSK-Formular/Secrets).

## 0.8.33 - 2026-12-28

### OpenVPN, Hintergrund-DNS-Update und IPsec-UI-Fixes (Phase 72)

- **OpenVPN User-VPN**: Eigener OpenVPN-Dienst (UDP/TCP 1194, IPv4 und
  optionales IPv6 /64) **ohne Client-Zertifikate**. Anmeldung mit Benutzername
  und Passwort; bei hinterlegtem TOTP-Secret wird der 6-stellige Code an das
  Passwort angehaengt und vom Auth-Helfer `scutarius-openvpn-auth` geprueft
  (Aufruf per `via-file`, Lockout pro Quell-IP, Ereignisprotokoll). Eigene
  Benutzerverwaltung mit PBKDF2-Passwort-Hash, TOTP-Secret, statischen
  IPv4/IPv6-Adressen (CCD), Aktiv/Inaktiv und Loeschen; `.ovpn`-Download mit CA
  und tls-crypt, ohne Zugangsdaten oder Client-Zertifikate.
- **OpenVPN Site-to-Site**: Server (Port 1195, IPv4/IPv6 /64,
  `ccd-exclusive`, `iroute`/`route`) mit automatisch erzeugten
  Peer-Zertifikaten und herunterladbaren Peer-`.ovpn`-Dateien (CA, Zertifikat,
  Key, tls-crypt). Ausgehende Site-to-Site-Clients mit eigenen CA-/Zertifikats-
  und Key-Angaben ueber `scutarius-openvpn-client@<id>.service` und Interface
  `ovpnc...` inkl. Dual-Stack-Routen; Loeschen/Deaktivieren stoppt die Unit.
  Management-Sockets nur fuer root (`management-client-user/group root`).
- **Firewall, Dashboard, Diagnose, Backup, Installer**: OpenVPN-Regeln werden
  statisch in `rules.py` erzeugt (WAN-Ports, Forwarding `ovpns0`/`ovpns1`/
  `ovpnc*`, NAT inkl. IPv6, SSH auf `ovpns0`); Dashboard-Karte, Services,
  Journal-Units, Backup/Restore der OpenVPN-State-/PKI-/Konfigurationsdateien,
  Paket `openvpn`, Systemd-Units, Auth-Helfer und Abschlusspruefungen sind
  integriert.
- **DNS-Filter: Hintergrund-Update**: **Quellen aktualisieren** startet ueber
  den Root-Helfer einen abgekoppelten Hintergrund-Job und kehrt sofort zurueck;
  Download, Zusammenfuehren, Anwenden (mit Rollback bei Fehler) und Aufraeumen
  laufen ohne geoeffnete WebGUI weiter. Status/Fortschritt (Quelle, MB,
  Domains, Wartezeit) steht unter `/run/scutarius-dnsfilter-update.json`, wird
  im Tab **DNS-Filter** angezeigt und per `/dnsfilter/update/status` automatisch
  gepollt. Bei HTTP 429/502/503/504 wird automatisch erneut versucht
  (`Retry-After` bzw. 60 s/120 s, maximal 3 Versuche).
- **IPsec-UI-Fixes**: Die Aktions-Buttons der Kombinationsliste (Bearbeiten,
  Hoch, Runter, Entfernen, Drag-Handle) verwenden jetzt die echten Inline-SVG-
  Icons der UI-Bibliothek statt des Info-Fallbacks. **ESP hinzufuegen** waehlt
  im Proposal-Dialog tatsaechlich ESP und setzt Baukasten/Liste zurueck; der
  IKE-Button setzt entsprechend auf IKE zurueck.
- **Version**: 0.8.33. **Tests**: `tests/phase72_unit.py`, alle Unit-Tests,
  VM-Live-Tests (OpenVPN User-VPN mit TOTP und statischen IPv4/IPv6-Adressen,
  Site-to-Site-Peer und ausgehender Client, DNS-Hintergrund-Job mit 429-Retry
  und 260.000-Domain-Quelle, Browser-Pruefung).

## 0.8.32 - 2026-12-28

### IPsec-Baukasten, TOTP-Auto-Pflicht und sehr grosse DNS-Listen (Phase 71)

- **IPsec Proposals**: Getrennte Listen **IKE-Proposals** und **ESP-Proposals**
  mit eigenem Hinzufuegen-Button. Proposal-Dialog mit Baukasten
  (Verschluesselung, Integritaet, PRF, DH-Gruppe bzw. kein PFS) und geordneter
  Kombinationsliste (Prioritaet, Duplikatschutz, Verschieben per Pfeilen/Drag,
  Entfernen, Bearbeiten); bestehende Komma-Listen und Vorlagen bleiben
  kompatibel, `value` bleibt das gespeicherte Format.
- **Start-Aktion / MOBIKE**: Anzeige **Auto** (`trap`), **Always-On**
  (`start`), **Receiver** (`none`) sowie **MOBIKE/Mobility** in Profil- und
  Site-to-Site-Formularen sowie Tabellen; interne Werte unveraendert.
- **OpenConnect TOTP**: Sobald fuer einen Benutzer ein TOTP-Secret hinterlegt
  ist, ist 2FA fuer ihn automatisch Pflicht (auch in Gruppen ohne
  Gruppenpflicht); Gruppenpflicht bleibt fuer alle Mitglieder erhalten.
  Benutzerliste zeigt 2FA-Badge, Hinweise/Texte angepasst.
- **DNS-Filter sehr grosse Listen**: Quellen werden gestreamt verarbeitet;
  bis 250.000 Domains inline im State, darueber dateibasiert unter
  `/etc/scutarius/dnsfilter-sources/` (kein Riesen-JSON/pipe-Transfer mehr).
  Abruf-Timeout 1800 s, gestreamtes Rendern, `domains_file`/`domain_count`,
  Aufraeumen nicht referenzierter Dateien, laengere `dnsmasq --test`/Restart-
  Timeouts. Getestet mit einer 10,8-Mio.-Domain-Liste (280 MB): Abruf ca.
  205 s, `dnsmasq --test` OK.
- **Version**: 0.8.32. **Tests**: `tests/phase71_unit.py`, bestehende
  Phase-Tests, VM-Live-Test mit sehr grosser Quelle.

## 0.8.31 - 2026-12-28

### Passwort-Hashes fuer lokale OpenConnect-Benutzer importieren (Phase 70)

- **Benutzer anlegen/bearbeiten**: Neue Passwortquelle **Hash hinterlegen**
  neben **Passwort setzen**. Hash-Typ waehlbar: `pbkdf2`, `nt-encrypted`,
  `encrypted`; bei `encrypted` optionaler Benutzername fuer die Hash-Bindung.
  Hashes werden nie zurueck angezeigt, nicht in Status/API/Audit/Logs
  ausgegeben und beim Speichern nur ueber stdin an den Root-Helfer uebergeben.
- **Verifikation**: Gemeinsames Modul `openconnect_hashes.py` validiert und
  prueft alle drei Formate (PBKDF2-HMAC-SHA512, NT-Hash Base64/Hex mit
  MD4-Fallback, 16-stelliger HASH64-Hash mit Benutzernamensbindung). Der
  PAM-Helfer prueft einen hinterlegten Hash vor dem `ocpasswd`-Platzhalter;
  Fehlversuche/Lockout, TOTP und Gruppenlogik bleiben unveraendert.
- **Speicherung/Sync**: `/etc/scutarius/openconnect-user-hashes.json`
  (0600 root:root, in Backup/Restore als sensibel eingestuft); Anlegen mit
  Hash verwendet ein zufaelliges Platzhalterpasswort in `ocpasswd`,
  Passwortwechsel entfernt den Hash, Umbenennen verschiebt den Eintrag und
  erhaelt bei `encrypted` die urspruengliche Bindung, Loeschen entfernt ihn.
  Benutzertabelle zeigt **Hash (typ)**; Bearbeiten zeigt den aktuellen Modus.
- **UI**: Passwort-/Hash-Felder werden per JavaScript passend umgeschaltet;
  zweisprachige Texte und Fehlermeldungen ergaenzt.
- **Version**: 0.8.31. **Tests**: `tests/phase70_unit.py`, bestehende
  Phase-Tests, VM-/Browser-Pruefung mit echter Anmeldung.

## 0.8.30 - 2026-12-24

### Ubuntu-Systemupdates unter System -> Update (Phase 69)

- **Ubuntu-Systemupdates**: Neue Karten im Tab **Update**: Systemname
  (`/etc/os-release`), verfügbare Updates, Sicherheitsupdates, letzte Prüfung,
  Status, automatische Updates (`unattended-upgrades`) und Neustart-Hinweis
  (`/run/reboot-required`).
- **Nach Ubuntu-Updates suchen**: Führt im Root-Helfer `apt-get update` und
  `apt list --upgradable` aus, speichert die paketierte Liste unter
  `/var/lib/scutarius/os-update-check.json` und zeigt Paket, Versionen, Quelle
  und Security-Markierung in einer aufklappbaren Liste.
- **Ubuntu-Updates installieren**: Startet `apt-get update` und
  `apt-get -y dist-upgrade` nichtinteraktiv (`DEBIAN_FRONTEND=noninteractive`,
  `NEEDRESTART_MODE=l`, `--force-confdef/--force-confold`, Lock-Timeout) als
  systemd-Transient-Unit `scutarius-osupdate-*` im Hintergrund; Log unter
  `/var/log/scutarius/os-update.log`, Status unter
  `/var/lib/scutarius/os-update-status.json`. Seite aktualisiert sich während
  des Laufs automatisch; Scutarius- und Ubuntu-Update blockieren sich
  gegenseitig. Nach Abschluss wird die Paketliste neu erfasst; ein fälliger
  Reboot wird angezeigt und verlinkt zur Steuerung.
- **Version**: 0.8.30. **Tests**: `tests/phase69_unit.py`, bestehende
  Phase-Tests, VM-/Browser-Pruefung.

## 0.8.29 - 2026-12-24

### TOTP-QR-Code im Dialog (Phase 68)

- **TOTP-Tabelle kompakt**: Statt eines aufgeklappten QR-/URI-Bereichs in der
  Aktionsspalte öffnet der Button **QR-Code** je Eintrag einen nativen Dialog
  (`ui.dialog`, `totp-qr-N`).
- **QR-Dialog**: Großer QR-Code (240 px, skaliert auf schmalen Bildschirmen),
  Benutzername, optionale Beschreibung, otpauth-URI mit Zeilenumbruch sowie
  **Schließen**-Button; Schließen per Button, X, Escape oder Klick außerhalb.
  Dialoge werden außerhalb der Tabelle gerendert; die Tabellenstruktur bleibt
  unverändert.
- **Uebersetzungen**: Dialogtitel `TOTP QR code`, Button `Close`; alle
  Template-Schlüssel abgedeckt.
- **Version**: 0.8.29. **Tests**: `tests/phase68_unit.py`, bestehende
  Phase-Tests, Browser-/VM-Pruefung.

## 0.8.28 - 2026-12-24

### OpenConnect-Schutz/Protokoll, Trennen-Button und mobiles Aufklappmenü (Phase 67)

- **OpenConnect Brute-Force-Schutz**: Unter **OpenConnect → Server** konfigurierbar
  (Standard: aktiv, 5 Fehlversuche, 15 Minuten). Der PAM-Helfer zählt
  Fehlversuche je Quell-IP, sperrt die IP nach der eingestellten Anzahl für die
  gewählte Dauer und lehnt weitere Anmeldeversuche bis zum Ablauf ab. Die
  Richtlinie steht in `/etc/ocserv/auth.json` (`lockout`), der Zustand in
  `/etc/scutarius/vpn-auth-state.json`. Aktive Sperren können im
  Verbindungsprotokoll aufgehoben werden. Passwörter werden nie protokolliert.
- **Fehlversuche im OpenConnect-Protokoll**: Fehlgeschlagene Anmeldeversuche
  erscheinen mit Zeitpunkt, verwendetem Benutzernamen, Quell-IP, Grund und ggf.
  Sperrzeit; blockierte Versuche als „IP gesperrt“. Anonyme `(none)`-Sitzungen
  aus älteren Protokollen werden ausgeblendet und nicht mehr erfasst.
- **Aktive Sitzungen trennen**: Die Tabelle **Aktive Sitzungen** hat je Sitzung
  einen Button **Trennen** (`occtl disconnect id/user`) mit Bestätigung und
  Audit-Eintrag.
- **Mobiles Menü**: Auf schmalen Bildschirmen (≤900 px) werden die Menüpunkte
  nicht mehr oben ausgebreitet; eine Kopfleiste mit Menü-Button öffnet die
  Sidebar als Drawer mit Scrim (Schließen per X, Scrim, Escape, Navigation oder
  Fensterverbreiterung).
- **Version**: 0.8.28. **Tests**: `tests/phase67_unit.py` (Lockout-Konfiguration,
  PAM-Helfer, Protokoll-/Trennen-Routen, anonyme Filterung, mobiles Menü) und
  bestehende Phase-Tests.

## 0.8.27 - 2026-12-24

### Dashboard, VPN-Protokolle, Interfaces, Firewall-Tabs, DNS-Filter, QoS und Remote-Syslog (Phase 66)

- **Dashboard konsolidiert**: Nur noch eine Karte **VPN-Dienste** mit
  getrennten Zahlen (WireGuard-Peers, OpenConnect-Clients); die doppelte
  VPN-Karte entfällt. Neue Karte **Letzte VPN-Verbindungen** aus dem
  persistenten Sitzungsprotokoll. Interface-Status normalisiert TUN/TAP-,
  WireGuard- und VXLAN-Schnittstellen mit `IFF_UP`/Carrier korrekt als `up`
  statt `unknown` (u. a. `vpns0`, `wg0`, `vxlan100`).
- **Interfaces**: Texte im Bearbeiten-Drawer bereinigt (Umlaute, klare
  Verweise auf **DHCP → DHCPv4-Server / IPv6-Server** und **DNS → DNS-Server**);
  Zonen als Tabelle mit Inline-Bearbeitung statt Karten; tababhängige
  Kopf-Aktionen werden beim Tab-Wechsel ohne Reload aktualisiert, sodass
  „Zone hinzufügen“ / „VRRP hinzufügen“ sofort funktionieren.
- **Firewall**: Filterregel-Dialoge (Anlegen/Bearbeiten) in thematische Tabs
  **Basis**, **Quelle & Ziel**, **Protokoll & Ports** und **Erweitert**
  gegliedert; alle Felder und Validierungen bleiben erhalten.
- **Routing**: Tab **Statische Kernel-Routen** an erster Stelle und als
  Standard-Tab; übrige Tabs unverändert.
- **DNS-Filter**: 2-MB-Limit sowie Domain-Obergrenzen pro Quelle/Gesamt
  entfernt (Timeout 60 s); Parser unterstützt dnsmasq-Listen
  (`local=/domain/`, `address=/domain/0.0.0.0`) neben Hosts-/Adblock-Listen.
  Verifiziert mit HaGeZi Multi PRO (~240.000 Domains, ~6,7 MB, ohne Kürzung).
- **QoS**: Verständlichere Fehlermeldungen (Vorprüfung fehlender Interfaces,
  gefilterte Journal-Fehler statt Systemd-Rauschen); Klassen um Flower-Filter
  für Protokoll sowie Quell-/Zielport erweitert.
- **WireGuard**: Eigene Tabs **Interfaces**, **Peers** und
  **Verbindungsprotokoll** (Peer-Tabelle im eigenen Tab). **OpenConnect**
  erhält den Tab **Verbindungsprotokoll**. Neuer Root-Helfer-Action und
  15-s-Timer (`scutarius-vpnlog.timer`) erfassen An-/Abmeldungen, Quell-IPs,
  Gruppen/Peers und Verbindungsdauern in `/etc/scutarius/vpn-sessions.json`
  (WireGuard über Handshake-Fenster 180 s, OpenConnect über `occtl`).
- **IPsec**: IKE-/ESP-Proposals in der Site-to-Site-Konfiguration als
  Dropdowns mit Standard-Presets oder eigenen Proposals; manuelle Auswahl
  setzt das Profil zurück; Standard-Vorlagen im Proposal-Dialog.
- **Diagnose/Torch**: Conntrack-Verbindungen zeigen `vpns*`-Schnittstellen
  korrekt an (Live-Adressen und Routen-Netze fließen in die Interface-
  Zuordnung ein; `in=`/`out=` werden zusätzlich ausgewertet).
- **System/Überwachung**: Remote-Syslog mit mehreren Zielen und Auswahl der
  Quellen pro Ziel (Alles, Audit-Log, Authentifizierung, Firewall/Kernel,
  IDS/IPS-Alerts, Skript-/Monitoring-/Netzwerk-Logs); UI mit Ziel-Tabelle,
  Dialog/Drawer, Aktivieren/Deaktivieren und Löschen; rsyslog-Drop-in mit
  `imfile`-Tail für Datei-Logs, Validierung und Rollback; Altformat wird
  automatisch migriert.
- **Skripte & Cron**: Tabs **Skripte**, **Cron-Jobs** und
  **Ausführungsprotokoll**; Tab-Aktionen und Redirects bleiben im jeweiligen
  Tab.
- **Version**: 0.8.27 (Patch-Stand erhöht). **Tests**: neuer
  `tests/phase66_unit.py`; lokale und VM-Unit-Suites, erweiterte
  `verify.sh`, Browser-Prüfung und Live-Checks (Details in den Docs).

## 0.8.26 - 2026-12-23

### Versionskennzeichnung des vollständig migrierten Phase-65-Stands

- **Produktversion 0.8.26**: Die Version wurde von 0.8.25 auf 0.8.26 erhöht,
  damit der in Schritt 7 abgeschlossene, vollständig auf Dialoge/Drawer und
  Seitenkopf migrierte Stand eindeutig von 0.8.25 unterscheidbar ist.
  Inhaltlich gelten die unter 0.8.25 dokumentierten Änderungen der Phase 65
  (inklusive Schritt 7: WireGuard, IPsec, DHCP, DNS, Skripte, Diagnose, System,
  Routing, Interfaces-Add-Assistent und OpenConnect-Zuordnungen; keine
  `<details class="add-rule">`-Panels mehr). `PRODUCT_VERSION = "0.8.26"`.
- **Doku/Tests**: Versionsangaben in README, AGENDA, Docs, Wiki und
  Versionsprüfungen der Unit-Tests auf 0.8.26 aktualisiert.
- **Version**: 0.8.26. **Tests**: lokal 59 Tests bestanden (5 optionale
  Abhängigkeiten übersprungen), VM 64 Tests bestanden, Browser- und
  `verify.sh`-Prüfungen ohne Fehler.

## 0.8.25 - 2026-12-23

### Konsolidiertes Designsystem, Referenzseiten und Interaktionsregeln (Phase 65)

- **Ein maßgebliches Stylesheet** (`webgui/app/static/style.css`): Die getrennte
  `design-system.css` wurde entfernt und vollständig in `style.css`
  zusammengeführt. Semantische Light/Dark-Tokens (`--ds-*`), flache
  Graphit-/Blaugrau-Flächen, 1px-Trennlinien, kompakte Typografie, wenige
  Akzentfarben, keine Farbverläufe/Glows/Animationen, nur kontrollierte
  Kompatibilitätsaliases. Inline-SVG-Icons in `_ui.html` statt Emojis; keine
  SPA-, CDN- oder Webfont-Abhängigkeiten.
- **Globale Shell** (`base.html`, `_top_actions.html`): flache Sidebar mit
  einem Firewall-Einstieg; IPv4/IPv6 und Filter/NAT/Adresslisten liegen als
  Segmented Control und Link-Tabs auf der Firewall-Seite (Deep Links bleiben
  gültig). Gemeinsamer Seitenkopf mit Titel, Beschreibung, Aktionen,
  optionalem Status und Tabs.
- **Firewall-Referenz**: Filterleisten, sortierbare Tabellen mit Sticky
  Header, Suche/Filter, Leerzustände, Zeilenaktionen sowie native Dialoge mit
  Query-Fallback für Chains, Filterregeln, NAT-Regeln und Adresslisten.
  Bestehende URLs, CSRF-Schutz, Familienfelder und serverseitige Validierung
  bleiben erhalten; Fehler-Ziele öffnen den Dialog erneut.
- **OpenConnect als zweite Referenz**: kompakter Seitenkopf, Link-Tabs,
  lokale Benutzer in nativen Dialogen (Anlegen/Bearbeiten), Gruppen im Side
  Drawer, Gruppenfilterregeln in eigener Inline-Ansicht statt in verschachtelten
  Dialogen, Suche/Sortierung für Benutzer/Sitzungen/Gruppen, lange Hilfetexte
  und „Erweitert“-Felder eingeklappt.
- **Dashboard operativ**: Reihenfolge Operativer Zustand (WAN, Management,
  IDS/IPS, VPN-Dienste, kritische Alerts, Netzwerkbestätigung) → Interfaces/
  Traffic → VPN-/Sicherheitsübersicht → Systemressourcen (CPU/RAM/Disk/System,
  fehlende Werte als „unbekannt“) → eingeklappte Prozesse und Dienste.
- **Interfaces/IDS/Logs**: Interfaces mit Link-Tabs, Interface- und
  VRRP-Editoren als Side Drawer sowie prominentem Pending-/Rollback-Banner;
  IDS/IPS mit Link-Tabs, Custom-Regeln in Dialogen und eingeklappten
  Hilfetexten; Logs mit gemeinsamen Filterleisten/Tabellen und Follow-Pause
  bei manuellem Scrollen inkl. „Neue Einträge anzeigen“.
- **Interaktionsregeln** (`ui.js`): native Dialoge mit Esc, Fokus-Rückgabe,
  sichtbarem Schließen und Warnung bei ungespeicherten Änderungen; mobile
  Dialoge/Drawer vollflächig; Feld- und Zusammenfassungsfehler bei
  Browser-Validierung; Entwurfswiederherstellung nach Serverfehlern für
  verfügbare Formulare; Schutz vor doppeltem Absenden; konsistente
  Bestätigungsdialoge mit konkretem Objektnamen und Toasts statt
  `confirm`/`alert`.
- **Weitere migrierte Seiten (Schritt 6)**: **Blocklisten** mit einheitlichem
  Seitenkopf, Status-Metadaten, einklappbaren Hinweisen, Filterleiste,
  sortierbarer Tabelle und nativem Dialog für das Anlegen
  (`?dialog=bl-add`-Fallback); **Geo-IP** mit Status/Warnungen, Filterleiste
  für die Ländersuche, eingeklappten Hinweisen und Formular im
  `ds-form-grid`; **Multi-WAN** mit Provider-Tabelle (Suche/Filter/Sortierung),
  Statuszusammenfassung inkl. UP/DOWN-Zählung, Modus-/Prüfaktionen sowie
  Provider-Anlegen/-Bearbeiten in nativen Side Drawern (`provider-add` bzw.
  `edit-provider`); **QoS** mit Listenansicht, Detailansicht des Interfaces
  inklusive Klassen-Tabelle und nativen Dialogen/Drawern für Interface- und
  Klassenformulare (`qos-add`, `class-add`, `edit-class`); **Konto** mit
  einheitlichem Kopf, Status und Passwortformular. Bestehende Routen,
  CSRF-Schutz, Validierung und Query-Fallbacks bleiben erhalten.
- **Weitere migrierte Seiten (Schritt 7)**: **WireGuard** (Interfaces/Peers in
  Drawern, Client-Peer-Seite), **IPsec** (S2S-, Proposal- und Profil-Dialoge),
  **DHCP** (Link-Tabs für DHCPv4, IPv6/SLAAC, statische und aktuelle Leases;
  Interface-Konfiguration in Drawern, Lease-Formulare in Dialogen), **DNS**
  (Link-Tabs für Server, DNS-Filter und Dynamic DNS; Statik-, Filter- und
  DDNS-Formulare in Dialogen/Drawern), **Skripte & Cron** (Skript-/Cron-Formulare
  in Drawern), **Diagnose** (Link-Tabs Terminal, Aktive Diagnosen, Torch/Live-
  Traffic, Netwatch; Netwatch in Drawern), **System** (neun Link-Tabs inkl.
  Benutzer, GUI, Update, NTP, Überwachung, Backup, PKI/Zertifikate und Steuerung;
  Benutzer-/PKI-Dialoge, Zertifikats-Drawer), **Routing** (sechs Link-Tabs inkl.
  BGP, OSPF/OSPFv3, statische und Kernel-Routen, Listen/Route-Maps und
  Policy-Routing; alle Anlegeformulare und Bearbeiter in nativen Dialogen/
  Drawern) sowie **Interfaces** (Interface-Add-Assistent, VRRP- und
  Zonen-Formulare) und die restlichen **OpenConnect**-Zuordnungen (LDAP, RADIUS,
  TOTP, Gruppen-Filterregeln) auf Seitenkopf, Link-Tabs, Filterleisten/Tabellen
  und native Dialoge/Drawer umgestellt. Es verbleibt kein
  `<details class="add-rule">`-Panel; bestehende Routen, CSRF-Schutz, Felder und
  `?dialog=…`-Query-Fallbacks bleiben erhalten, Fehler öffnen den passenden Tab
  bzw. Dialog erneut. Tabellen sind für horizontales Scrollen auf kleinen
  Displays gekapselt; in Dialogen/Drawern liegen keine verschachtelten
  Bestätigungsdialoge mehr.
- **Version**: 0.8.25 (Patch-Stand unverändert). **Tests**:
  `tests/phase65_unit.py`, `tests/phase65_consolidation_unit.py` sowie
  angepasste Phase-16/23/24/27/28/58/64/65-Tests; lokal 59 Tests bestanden
  (5 optionale Abhängigkeiten übersprungen), auf der VM 64 Tests bestanden.
  Browser-Prüfung (Headless Chrome, 66 Routen/Tabs, Desktop 1440 px und Mobil
  390 px, Light/Dark) ohne horizontales Überlaufen oder Konsolenfehler inkl.
  Dialog-/Drawer-Fallback, Dirty-Guard, Validierungszusammenfassung,
  Bestätigungsdialog, Typauswahl (Interface/Zertifikat/DDNS) und englischer
  Darstellung; VM-Live/verify.sh 0 Fehler/0 Warnungen sowie
  `install.sh --update`.

## 0.8.24 - 2026-12-23

### Firewall-Regeln strikt IPv4/IPv6, OpenConnect-Tabs und optionale Gruppenauswahl

- **Firewall strikt getrennt**: Jede Filterregel hat genau eine Familie
  (`ipv4` oder `ipv6`); gemischte Regeln entfallen. `normalize_filter_rule()`
  lehnt Widersprüche ab, `_filter_conditions()` setzt je Regel explizit
  `meta nfproto ipv4|ipv6`. Standardregeln sind in 25 Einzelregeln aufgeteilt
  (gemeinsame Regeln als IPv4-Original + `-v6`-Kopie, WAN-Drop je WAN als
  IPv4+IPv6-Paar). Die IPv4-/IPv6-Ansichten zeigen nur noch Regeln der eigenen
  Familie (keine Familien-Spalte); familienfremde Update-/Delete-Aufrufe werden
  abgelehnt. **Migration Schema 27** teilt bestehende Regeln idempotent auf.
- **OpenConnect-Tabs**: **Lokale Benutzer** und **Aktive Sitzungen** sind jetzt
  eigene Tabs; Benutzer-Links, Redirects und Bearbeiten-Formulare bleiben im
  Tab `users`.
- **Optionale Gruppen-Auswahl im Client**: Neue Checkbox `group_select`
  (Standard aus) im Server-Tab schreibt `select-group = vpn-<id>[<Label>]` je
  Gruppe in `ocserv.conf` und `group_select` in `auth.json`. Der PAM-Helfer
  trägt bei Aktivierung Zusatzmitgliedschaften in allen wählbaren
  `extrausers`-Gruppen ein (Entfernung bei Deaktivierung) und erzwingt TOTP
  für alle Logins, sobald eine wählbare Gruppe TOTP verlangt.
- **OpenConnect-Gruppenregeln**: Filterregeln pro Gruppe sind jetzt
  **bearbeitbar** (Aktion, Protokoll, Ziel, Port, Beschreibung, Aktiv) und
  **verschiebbar** (Drag-Griff und ▲/▼); die Reihenfolge wird per
  `/openconnect/groups/filter/reorder` gespeichert und sofort angewendet.
- **Version**: 0.8.24 (nur letzte Stelle erhöht). **Tests**:
  `tests/phase64_unit.py`; VM-Live-Prüfung und `verify.sh`.

## 0.8.23 - 2026-12-23

### Firewall-Menü nach IPv4/IPv6 getrennt und aktuelle Kernel-Routen

- **Firewall-Navigation**: Links dreistufig **Firewall → IPv4/IPv6 →
  Filter/NAT/Adresslisten**. Die Filteransicht zeigt nur Regeln der gewählten
  Familie (familienneutrale Regeln in beiden, mit Familien-Spalte), die
  Adresslisten nur die jeweilige Familie; NAT bleibt IPv4 und zeigt unter
  IPv6 einen Hinweis statt NAT66. Formulare, Links und Redirects behalten
  die Familie; gefiltertes Umsortieren verschiebt keine Regeln der anderen
  Familie.
- **Routing → Kernel-Routen**: Zusätzliche schreibgeschützte Tabelle mit den
  **aktuellen Kernel-Routen** der `main`-Tabelle aus `ip -j -4/-6 route show
  table main` – inklusive dynamischer Routen (DHCP, RA, BGP/OSPF/FRR),
  Connected- und Multipath-Routen. Badges **verwaltet**, **dynamisch** und
  **System**; keine Bearbeitung.
- **Version**: 0.8.23 (nur letzte Stelle erhöht). **Tests**:
  `tests/phase63_unit.py`; VM-Live-Prüfung und `verify.sh`.

## 0.8.22 - 2026-12-22

### Eigene Beschreibungen für die Standard-Firewallregeln

- Die eingebauten Default-Regeln haben eigene, klarere Beschreibungen ohne
  `defconf:`-Präfix und ohne MikroTik-Formulierungen (z. B. „Drop invalid
  input connection state“, „Allow ICMPv6 forwarding“, „Block WAN traffic
  unless explicitly allowed“).
- **Migration Schema 26**: bestehende `filter-rules.json`-Einträge mit
  `default: true` und altem `defconf:`-Text werden auf die neuen Beschreibungen
  aktualisiert; eigene Beschreibungen und Benutzerregeln bleiben unverändert.
  Interne stabile IDs (`defconf-*`) bleiben für Restore/Kompatibilität erhalten.
- **Version**: 0.8.22 (nur letzte Stelle erhöht). **Tests**:
  `tests/phase62_unit.py` sowie angepasste Phase-41/43/44/55-Tests.

## 0.8.21 - 2026-12-22

### Optionaler NDP-Proxy für IPv6-Server (Shared-/64)

- **IPv6-Server → NDP-Proxy**: Pro Interface mit statischer IPv6-Adresse
  optional aktivierbar (`ndp_proxy`) inkl. Auswahl des WAN-Upstream-Interfaces
  (leer = automatisch das WAN mit passendem `/64`). Voraussetzung ist ein
  `/64` am LAN-Interface und ein WAN-Interface mit IPv6-Konfiguration aus
  demselben Präfix.
- **ndppd** wird als Paket installiert und über die verwaltete Unit
  `scutarius-ndppd.service` mit `/etc/ndppd.conf` betrieben (Konfigtest,
  Backup/Restore, Rollback, Statusanzeige im IPv6-Tab).
- **Netplan**: Bei Shared-/64 erhalten WAN- und LAN-Adressen `/128` plus
  explizite Routen (LAN-`/64` link-scope mit Metrik 100, WAN-Gateway `/128`
  link-scope mit Metrik 50); ohne NDP-Proxy bleibt die bestehende
  Netplan-Ausgabe unverändert.
- **Validierung**: NDP-Proxy verlangt aktiven IPv6-Server, `/64`-LAN-Netz,
  WAN-Upstream und erlaubt die Überlappung von WAN- und LAN-`/64` nur für
  genau dieses Proxy-Paar.
- **Version**: 0.8.21 (nur letzte Stelle erhöht). **Tests**:
  `tests/phase61_unit.py`, Phase-12-Defaults angepasst; VM-Live-Test von
  Netplan, `ndppd` und NDP-Antworten.

## 0.8.20 - 2026-12-22

### Theme, DHCP-Optionen, Logs, Torch-Filter und IP-Scan

- **Hell/Dunkelmodus**: Button zeigt wieder nur Sonne/Mond-Symbol (☀/🌙) ohne
  sichtbare Beschriftung.
- **DHCPv4 pro Interface**: DNS-Server, NTP-Server, Gateway/Router, Domain und
  MTU (576–9000) zusätzlich zu Pool/Lease; Validierung und dnsmasq-Optionen;
  leere Felder behalten Router/DNS-Automatik.
- **Logs**: Audit-Log jetzt als Tab unter **Logs** (`/logs?tab=audit`, alter
  System-Link leitet um). Dienst-Logs mit Quelle Dienst/System-Journal/Syslog,
  grep-ähnlichem Regex-Filter, Follow-Mode (Auto-Refresh alle 2 s über
  `/api/logs`) und sichtbarer Lade-/Verarbeitungsanzeige. Block-Log zeigt jetzt
  auch Suricata-Block/Drop/Reject-Events aus `eve.json`.
- **Torch/Conntrack**: eigener `tr()`-Helper behebt die leere Tabelle
  (ReferenceError im Browser-JS); zusätzliche Fallbacks für Conntrack-Abruf.
  Filter nach Interface, IP/CIDR, Port(s), Protokoll und Zeilenlimit über
  `/api/torch`; neue Spalte Interface und Trefferhinweis.
- **IP-Scan**: Discovery ermittelt antwortende IPs im Netzbereich als Tabelle
  inkl. NetBIOS-Name (NBSTAT UDP/137), Hostname, MAC und Hersteller.
- **Version**: 0.8.20 (nur letzte Stelle erhöht).
- **Tests**: `tests/phase60_unit.py`; VM-Live.

## 0.8.19 - 2026-12-22

### Audit-Log als eigener Tab und aufbereitet

- **System → Audit-Log** ist jetzt ein eigener Tab; **Steuerung** enthält nur
  noch Reboot/Shutdown. Das Audit-Log wird als strukturierte Tabelle mit Zeit,
  Benutzer, Bereich-Badge, Aktion (Code + lesbares Label), IP und Details
  angezeigt; Suche über Benutzer/Aktion/IP/Detail/Bereich und Auswahl der
  Zeilenzahl (100–1000).
- Neuer Parser in `security.py` für Audit-Zeilen inkl. Kategorien, Badges und
  Fallback für unbekannte Zeilen; bekannte Aktionen (Login, Zugriff, Update,
  Benutzer, GUI-Zugriff, Power, Firewall-Defaults) erhalten lesbare Labels.
- **Version**: 0.8.19 (nur letzte Stelle erhöht).
- **Tests**: `tests/phase59_unit.py`; VM-Live `/system?tab=audit`.

## 0.8.18 - 2026-12-22

### Benutzer & Rollen: Hinzufügen-Button an der Tabelle

- Der **+ Hinzufügen**-Button für GUI-Benutzer sitzt jetzt direkt in der Karte
  der Benutzer-Tabelle oberhalb der Tabelle; ein Klick klappt das kompakte
  Eingabeformular direkt über der Tabelle auf. Die separate Karte für den
  Button entfällt; „Passwort zurücksetzen“ bleibt eine eigene Karte.
- **Version**: 0.8.18 (nur letzte Stelle erhöht).
- **Tests**: `tests/phase58_unit.py`.

## 0.8.17 - 2026-12-22

### Torch/Conntrack: Zähler und leere Top-Verbindungen behoben

- `nf_conntrack_acct` wird jetzt persistent in `/etc/sysctl.d/99-fw01.conf`
  gesetzt und vom Root-Helfer zur Laufzeit aktiviert; dadurch liefert
  `conntrack -L -o extended` Paket-/Byte-Zähler und die Top-Verbindungen sind
  nach Bytes aussagekräftig sortiert.
- `torch_data` wartet bis zu 20 s auf `conntrack` und fällt bei Fehler/Timeout
  auf `/proc/net/nf_conntrack` zurück, statt eine leere Liste ohne Hinweis zu
  liefern; die Antwort enthält `accounting` und `flows_error`.
- Hinweis in **Diagnose → Torch** zur Aktivierung der Paket-/Byte-Zähler
  ergänzt.
- **Version**: 0.8.17 (nur letzte Stelle erhöht).
- **Tests**: `tests/phase57_unit.py`; VM-Live `torch-data`.

## 0.8.16 - 2026-12-22

### GUI-Update: Versionsprüfung und Installation

- Neuer Tab **System → Update**: **Nach Updates suchen** prüft die Remote-Version
  im GitHub-Repository `Inboxes-CIG/Scutarius` (`main`) und zeigt verfügbare
  Version, Prüfzeit und Fehler. Bei neuerer Version kann das Update direkt
  gestartet werden.
- Die Installation lädt/extrakts das GitHub-Archiv sicher (Größen-/Eintrags-
  limits, keine Symlinks/Path-Traversal, Quell-/Versionsprüfung) und läuft als
  unabhängige systemd-Unit im Hintergrund (`install.sh --update`), damit sie
  einen WebGUI-Neustart überlebt. Status, Exit-Code, Fehler und Log-Auszug
  werden in der GUI angezeigt; die Seite aktualisiert sich während des Laufs
  automatisch. Konfiguration bleibt erhalten, der Installer erstellt vorher
  ein Pre-Installationsbackup.
- Fehler (keine Internetverbindung, falsche Archivversion, Installationsfehler)
  werden angezeigt und auditiert; parallele Updates werden abgelehnt.
- **Version**: 0.8.16 (nur letzte Stelle erhöht).
- **Tests**: `tests/phase56_unit.py`; VM-Live Update-Check/Status.

## 0.8.15 - 2026-12-22

### Geo-IP nur für eingehende Verbindungen

- Der Geo-IP-Filter (Blocklist und Allowlist) wertet nur noch **eingehende neue
  Verbindungen** anhand der Quell-IP aus (`ct state new ip saddr ...` in
  `input`/`forward`). Ziel-Prüfungen und Geo-IP-Regeln in `output` entfallen;
  ausgehende Verbindungen der Firewall/LAN/VPN sowie Antwortpakete bestehender
  Verbindungen funktionieren weiter.
- Whitelist-Einträge befreien weiterhin eingehende Quell-IPs; die
  Allowlist-Lokalausnahmen für LAN/VPN bleiben erhalten.
- **Version**: 0.8.15 (nur letzte Stelle erhöht).
- **Tests**: `tests/phase55_unit.py`, `tests/phase43_unit.py`,
  `tests/phase52_unit.py`, `tests/phase53_unit.py`, `tests/phase54_unit.py`;
  VM-Live (ausgehend erlaubt, eingehender Block wird geloggt).

## 0.8.14 - 2026-12-22

### Geo-IP-Whitelist für einzelne IPs/CIDRs

- Unter **Sicherheit → Geo-IP** gibt es jetzt eine **Whitelist** für einzelne
  IPs/CIDRs (IPv4/IPv6, eine pro Zeile oder kommagetrennt, max. 256;
  `0.0.0.0/0` und `::/0` sind nicht erlaubt). Diese Einträge werden im
  Blocklist- **und** Allowlist-Modus niemals durch Geo-IP verworfen – als
  Quelle und als Ziel.
- Technisch ergänzen die nftables-Sets `geo_whitelist_ipv4`/`geo_whitelist_ipv6`
  alle Geo-IP-Drop- und Log-Bedingungen; die Whitelist gilt nur für Geo-IP
  (nicht für IP-Blocklisten oder Firewall-Regeln). Alte `geoip.json` ohne
  Whitelist bleiben kompatibel (leere Liste).
- **Version**: 0.8.14 (nur letzte Stelle erhöht).
- **Tests**: `tests/phase54_unit.py`; VM-Live Allowlist + Whitelist-Drop-Test.

## 0.8.13 - 2026-12-22

### Externer GUI-Zugriff und Block-Log

- **Externer GUI-Zugriff**: Unter **System → GUI-Zugriff** können einzelne
  Quell-IPs/CIDRs (IPv4/IPv6, kein `0.0.0.0/0` oder `::/0`) für den Zugriff auf
  die WebGUI über WAN freigegeben werden. Die Firewall erlaubt TCP `gui_port`
  nur auf WAN-Interfaces für diese Quellen; die WebGUI bindet nur bei aktivem
  Zugriff auf `0.0.0.0`/`::` (sonst weiter nur Management-IP). Ein-/Ausschalten
  startet die WebGUI nach ca. 2 s neu; Listenänderungen wirken sofort.
- **Block-Log**: Neue Registerkarte **Block-Log** unter **Logs** (`/logs?tab=blocks`)
  zeigt blockierte Pakete/Regelereignisse aus dem Kernel-Journal mit Grund
  (IP-Blockliste, Geo-IP-Blocklist/Allowlist, OpenConnect-Gruppenregeln,
  Standard-Drop-Regeln, Input-/Forward-Policy, Filterregel-Beschreibung),
  Quelle/Ziel/Ports/Protokoll/Interface und Suche. Automatische Drop-Logs sind
  auf 60 Einträge/Minute (Burst 120) pro Regel begrenzt; Filterregeln mit
  Logging-Option nutzen `scutarius:RULE:<aktion>:<beschreibung>`.
- **Version**: 0.8.13 (nur letzte Stelle erhöht).
- **Tests**: `tests/phase53_unit.py`, `tests/phase3_unit.py`,
  `tests/phase16_unit.py`; VM-Live (Listener, nft-Regeln, echter Block-Log-
  Eintrag, Verify).

## 0.8.12 - 2026-12-22

### Geo-IP: Allowlist „nur ausgewählte Länder zulassen“

- Neuer Filtermodus **Blocklist** (bisher: ausgewählte Länder blockieren) und
  **Allowlist** (nur ausgewählte Länder zulassen). Im Allowlist-Modus wird
  öffentlicher Traffic aus/in nicht ausgewählte Länder in `input`, `forward`
  (Quelle + Ziel) und `output` verworfen; private/LAN-/VPN-/Link-Local- und
  Multicast-Netze bleiben ausgenommen.
- Allowlist-Regeln greifen je IP-Familie erst, wenn Netze der ausgewählten
  Länder geladen sind (Fail-open ohne Feed, GUI-Warnung); fehlende Feeds werden
  beim Speichern weiterhin automatisch geladen. Allowlist mit aktivem Filter
  benötigt mindestens ein ausgewähltes Land.
- Hinweis: Ausgehende Firewall-Dienste (DNS/NTP/Update) müssen im Allowlist-
  Modus ebenfalls in ausgewählten Ländern liegen.
- **Version**: 0.8.12 (nur letzte Stelle erhöht).
- **Tests**: `tests/phase52_unit.py`; VM-Live `nft -c`/Allowlist-Regeln.

## 0.8.11 - 2026-12-22

### FQDN statt fw01 und eigener TOTP-Tab

- TOTP-QR/otpauth-URI nutzt die konfigurierte FQDN als Issuer (`<FQDN> VPN`)
  statt `fw01 VPN`.
- RADIUS-NAS-Identifier, Site-to-Site-Lokale-ID (neues Formular sowie
  Normalisierung/Render-Fallback) und PKI-CA-Prefill verwenden die FQDN statt
  `fw01`; bestehende explizite Werte bleiben unverändert.
- OpenConnect hat jetzt einen eigenen Tab **TOTP** neben **RADIUS**;
  TOTP-Aktionen/Links nutzen `?tab=totp`, RADIUS `?tab=radius`, alte
  `?tab=auth`-Links werden weitergeleitet.
- **Version**: 0.8.11 (nur letzte Stelle erhöht).
- **Tests**: `tests/phase51_unit.py`, `tests/phase5_unit.py`.

## 0.8.10 - 2026-12-22

### Suricata-Regelsätze auf langsameren CPUs aktivieren

- Die Bereitschafts-Wartezeit nach Suricata-Neustarts wurde von 50 s auf
  standardmäßig 300 s erhöht (`SCUTARIUS_SURICATA_READY_TIMEOUT`, 30–1800 s);
  die Log-Prüfung liest nur noch den Tail per Seek. Auf langsameren CPUs dauert
  das Laden von ~54.000 Regeln länger, währenddessen ist 100 % CPU normal.
- Timeouts angehoben: `suricata -T` 120 s (Installer 900 s),
  `suricata-update --offline` 300 s, `suricata-update` 1200 s,
  `suricatasc reload-rules` 300 s, Suricata-Restart 120 s, Web-Apply
  `max(900, Ready-Timeout + 300)` s (Env-Wert wird als Helfer-Argument
  weitergegeben), Regelupdate 1560 s. Fehlermeldung nennt die Wartezeit.
- **Version**: 0.8.10 (nur letzte Stelle erhöht).
- **Tests**: `tests/phase50_unit.py`; VM-Live `suricata-apply`.

## 0.8.9 - 2026-12-22

### OpenConnect: DNS-Server der Firewall über VPN erreichbar

- OpenConnect-Gruppenfilterregeln gelten jetzt zusätzlich in der Input-Chain
  (Traffic an die Firewall selbst). Damit funktioniert z. B. eine
  Gruppen-Freigabe für UDP/TCP 53 auf eine Firewall-IP, auch bei
  Standardaktion „verweigern“; SSH auf `vpns*` bleibt als Basisregel erhalten.
- dnsmasq bindet bei aktivem OpenConnect automatisch auch an `vpns*`
  (`interface=vpns*`) und wird bei jedem OpenConnect-Apply aktualisiert.
- Hinweis im Gruppen-Filter der GUI aktualisiert.
- **Version**: 0.8.9 (nur Patch-Stelle erhöht).
- **Tests**: `tests/phase49_unit.py`; VM-Live mit Dummy-`vpns0`/Netns.

## 0.8.8 - 2026-12-22

### Aufbereitete Suricata-EVE-Ansicht in der GUI

- Neuer Tab **EVE-Log** unter **IDS / IPS**: zeigt die neuesten Events aus
  `/var/log/suricata/eve.json` (standardmäßig ohne `stats`, `stats` gezielt)
  mit typspezifischer Zusammenfassung (Alert, DNS, HTTP, TLS, Flow, Netflow,
  Anomalie, Datei, DHCP, SSH, SMTP, FTP, Stats), Quell-/Ziel-Endpunkten,
  Interface und aufklappbarem Roh-JSON.
- Filter nach Event-Typ, Quelle, Ziel (IP/CIDR/Text) und Volltextsuche;
  Interface-Fallback aus Subnetzen wie bei Alerts.
- Root-Helfer liest `eve.json` rückwärts in Chunks, überspringt Stats-Zeilen
  vor dem JSON-Parsing und begrenzt auf 64 MB; auch die Alerts-Ansicht nutzt
  diesen Reader und findet Alerts trotz großer Stats-Blöcke.
- **Version**: 0.8.8 (nur Patch-Stelle erhöht).
- **Tests**: `tests/phase48_unit.py`, aktualisierte Phase-39-Tabs; VM-Live mit
  realem eve.json.

## 0.8.7 - 2026-12-22

### systemd-resolved deaktiviert und /etc/resolv.conf statisch verwaltet

- Scutarius stoppt, deaktiviert und maskiert `systemd-resolved.service` und
  `systemd-resolved.socket`, überschreibt die tmpfiles-Symlink-Regel und
  schreibt `/etc/resolv.conf` statisch aus den konfigurierten DNS-Upstreams
  (bzw. WAN-DNS-Servern), maximal 3 Nameserver.
- Installer (`--update` und Neuinstallation) ruft `resolver-apply` auf; jedes
  Netzwerk-Apply aktualisiert `/etc/resolv.conf`; `verify.sh` prüft Datei,
  Units, Maskierung und tmpfiles-Override.
- **Version**: 0.8.7 (nur Patch-Stelle erhöht).
- **Tests**: `tests/phase47_unit.py`; VM-Live (Auflösung, tmpfiles, Verify).

## 0.8.6 - 2026-12-22

### Let's Encrypt trotz aktivem Port-80-DNAT

- Bei Ausstellung und Erneuerung (HTTP-01/certbot standalone) werden aktive
  DNAT-Regeln für TCP-Port 80 (Firewall/NAT und Legacy-Portforwards)
  automatisch kurz aus der Live-Firewall entfernt und eine temporäre
  Input-Accept-Regel für Port 80 gesetzt. Danach stellt Scutarius den
  unveränderten Firewall-State vollständig wieder her (auch bei Fehlern).
- GUI-Meldungen und PKI-Seite weisen auf die temporäre Pause/Wiederherstellung
  hin; Fehlerhinweise bestätigen die Wiederherstellung.
- **Version**: 0.8.6 (nur Patch-Stelle erhöht).
- **Tests**: `tests/phase46_unit.py`; VM-Live Context-Roundtrip mit
  Port-80-DNAT-Regel.

## 0.8.5 - 2026-12-22

### Geo-IP-Ländersuche und Suricata-Log-Spam behoben

- **Geo-IP-Suche**: Das Suchfeld filtert die Länderliste jetzt zuverlässig
  nach deutschem und englischem Namen sowie ISO-Code (z. B. „Deutschland“,
  „Germany“, „DE“), zeigt lokalisierte Namen und „Keine Länder gefunden.“ bei
  leerem Ergebnis. Statische JS/CSS-Dateien erhalten `?v=<version>` gegen
  veraltete Browser-Caches.
- **Suricata-Systemd-Warnung**: Die wiederholte Meldung zu
  `PIDFile=... /var/run/...` wird durch eine lokale Unit
  `/etc/systemd/system/suricata.service` (Type=simple, kein PIDFile) statt der
  Paket-Unit beseitigt. Installer, Root-Helfer (Snapshot/Rollback) und
  Konfigurations-/Preinstall-Backups verwalten die Unit.
- **Version**: 0.8.5 (nur Patch-Stelle erhöht).
- **Tests**: `tests/phase45_unit.py`, aktualisierte Versions-Tests; VM-Live:
  `systemctl daemon-reload` ohne neue Warnung, Geo-IP-Ländersuche.

## 0.8.4 - 2026-12-22

### Standardregeln einzeln in der GUI und Geo-IP-Komfortfunktion

- **Default-Firewallregeln** sind jetzt einzelne, bearbeitbare Regeln in der
  Filter-Tabelle (Badge **Standard**): deaktivieren, bearbeiten, entfernen und
  über **Standardregeln wiederherstellen** fehlende Regeln ergänzen. Neue
  Felder: ICMP-Typen, IPv6-Hop-Limit, Protokoll HIP und `@bad_ipv6` als
  Quelle/Ziel. Die feste Position je Hook bleibt erhalten (Pre-Checks,
  Auth/ICMP/HIP, WAN-Drop am Ende). Schema-Migration 25 seedet Default-Regeln
  je konfiguriertem WAN-Interface, ohne bestehende Regeln zu überschreiben.
- **Geo-IP**: Beim Speichern mit aktiviertem Filter werden fehlende
  Länder-Feeds automatisch geladen und die Firewall neu angewendet; die Seite
  zeigt Warnhinweise bei deaktiviertem Filter, fehlenden Ländern oder noch
  nicht geladenen Netzen. Damit funktioniert der Filter direkt nach
  Länderauswahl + Aktivieren + Speichern.
- **Version**: 0.8.4 (nur Patch-Stelle erhöht).
- **Tests**: `tests/phase44_unit.py`, aktualisierte Phase-3/41/43-Tests;
  VM-Live: Update, GUI-Bearbeitung der Standardregeln, Geo-IP-Autosave mit DE,
  nft -c und Drop-Test.

## 0.8.3 - 2026-12-22

### Geo-IP, mehrere WAN-IPs, OpenConnect-Bind-IP und Installer

- **Geo-IP-Filter** (`/geoip`, Sidebar **Sicherheit → Geo-IP**): Länderauswahl
  (ISO 3166-1, Suche), ipdeny.com-Feeds für IPv4/IPv6, nftables-Sets
  `geo_ipv4`/`geo_ipv6` mit Drop-Regeln in `input`/`forward`/`output`,
  täglicher Timer `scutarius-geoip.timer`, State `geoip.json` (Migration
  Schema 24), Backup/Restore und `verify.sh`-Prüfungen.
- **Mehrere WAN-IPs**: mehrere IPv4-/IPv6-Adressen pro Interface (auch
  zusätzlich zu DHCP), Auswahl `name: IP` in Firewall-/NAT-Feldern, optionales
  DNAT-Feld `ext_ip` für eine bestimmte WAN-Ziel-IP.
- **OpenConnect-Bind-IP**: optional `bind_ip` (`listen-host`), Firewall öffnet
  den Port nur auf dieser WAN-Adresse; andere WAN-IPs können denselben Port
  z. B. per DNAT nutzen.
- **Konsolen-Installer**: fragt Hostname/FQDN, WAN (DHCPv4/statisch,
  IPv4/IPv6/Gateways), Management, Bridge, LAN (IPv4/IPv6), DHCPv4-Server
  (Bereich/Lease) und DNS-Upstreams ab; baut den übernommenen
  `interfaces.json`-State und wendet Netplan, Firewall und dnsmasq an. Der
  GUI-Ersteinrichtungsassistent wurde entfernt (`/installer` leitet auf
  `/interfaces` um).
- **Default-Firewall**: Eigene Basis-Default-Firewall (`bad_ipv6`, invalid,
  established/related/untracked, UDP-Traceroute, DHCPv6-Client, ICMPv6, HIP,
  Hop-Limit-1-Drop, bad-IPv6-Forward-Drops, WAN-Drop ohne DSTNAT).
- **Version**: 0.8.3 (nur Patch-Stelle erhöht).
- **Tests**: `tests/phase43_unit.py`; VM-Live: `install.sh --update`,
  Geo-IP-Roundtrip mit DE und Zurücksetzen, `nft -c`, HTTP DE/EN, State-Hashes
  unverändert, `verify.sh` 0 Fehler/0 Warnungen.

## 0.8.2 - 2026-12-21

### Virtuelle NICs / virtio bei der Ersteinrichtung

- Der generierte L2-Helfer prüft mit `ethtool_autoneg_supported()`, ob eine
  physische NIC Autonegotiation unterstützt. Bei `virtio_net` (Proxmox/KVM,
  z. B. `ens18`) wird `ethtool -s ... autoneg on` übersprungen statt mit
  „autoneg fuer ens18 fehlgeschlagen“ die Netzwerkübernahme abzubrechen.
- Manuell erzwungene Geschwindigkeit/Duplex (`autoneg off`) bleibt bei nicht
  unterstützenden NICs ein klarer Fehler.
- **Version**: 0.8.2 (nur Patch-Stelle erhöht).
- **Tests**: `tests/phase42_unit.py`.

## 0.8.1 - 2026-12-21

Versionierung: Bis auf weiteres wird nur die letzte Stelle erhöht
(`0.8.1` → `0.8.2` …).

### Deutsch/Englisch, Umlaut-Fix und Standard-Blocklisten

- **Installer**: Standardsprache Englisch; `--de` schaltet Hilfe, Assistent,
  Validierung, Zusammenfassung und Abschlussprüfung auf Deutsch (`--en`
  Englisch). Alle bestehenden Sicherheits- und Update-Funktionen bleiben
  unverändert.
- **WebGUI**: DE/EN-Umschalter in Sidebar/Topbar und Login; Cookie
  `scutarius_lang`, Standard Deutsch, englische Templates und dynamische
  Meldungen (`i18n.py`, `i18n_catalog.py`), sprachabhängige JS-Meldungen.
- **Umlaute**: `?`-Ersetzungen in der IDS-Kategorienansicht behoben;
  UTF-8-Prüfung der Templates.
- **Blocklisten**: FireHOL Level 1, Spamhaus DROP/DROPv6 und abuse.ch Feodo
  Tracker sind deaktiviert vorkonfiguriert; Migration Schema 23 ergänzt sie
  bei leerem State, bestehende Listen bleiben unverändert.
- **Suricata-Kategorien-Fix**: `categories_still_alert()` ignoriert Regeln mit
  `noalert`/`flowbits:noalert`. Diese bleiben nach `suricata-update
  --drop-conf` absichtlich auf `alert` und lösten sonst fälschlich
  „Drop-Kategorien konnten nicht umgestellt werden“ aus (z. B. `ET EXPLOIT`,
  `ET EXPLOIT_KIT`, `ET MALWARE`).
- **Version**: Produktversion 0.8.1 (nur Patch-Stelle wird erhöht).
- **Tests**: `tests/phase41_unit.py`.

### IP-Blocklisten und Suricata-Regelkategorieverwaltung

- Neue Seite **Sicherheit → Blocklisten** (`/blocklists`): HTTP/HTTPS-Quellen
  für IPv4-/IPv6-IP-Blocklisten (Vorlagen FireHOL Level 1, Spamhaus
  DROP/DROPv6, abuse.ch Feodo Tracker), Toggle/Löschen/Anlegen und manuelles
  **Quellen aktualisieren**. Geladene Netze werden zusammengefasst und als
  nftables-Sets `bl_ipv4`/`bl_ipv6` mit automatischen Drop-Regeln in
  `input`, `forward` und `output` angewendet; private/reservierte Netze werden
  immer ignoriert. Täglicher Update-Timer `scutarius-blocklists.timer`.
- `/ids` hat den neuen Tab **Regelkategorien**: aktive Basiskategorien
  (ET/GPL/SURICATA) mit Regelanzahl und Empfehlungshinweis; ausgewählte
  Kategorien werden als `/etc/suricata/drop.conf` gerendert und über
  `suricata-update --drop-conf` in Drop-Regeln umgewandelt (nur IPS-Modus).
  State `suricata.json` v3 + Schema-Migration 22; Backup/Restore und
  `verify.sh` berücksichtigen Blocklisten, `drop.conf` und Timer.
- **Tests**: `tests/phase40_unit.py`; Live-Prüfung auf VM inkl.
  Kategorie-Drop-Roundtrip und lokaler Test-Blockliste.

### IDS-Alerts-Tab, Interface-Anzeigenamen und Installer-Update

- **IDS**: Alerts sind jetzt ein eigener Tab auf `/ids` (neben Status & Modus,
  Custom-Regeln und SID-Deaktivierung), filterbar nach Aktion, Quelle und Ziel
  (IP/CIDR/Text). Die Tabelle zeigt die Regelnummer (SID inkl. Revision),
  Aktion, Signatur, Quelle/Ziel mit Ports und Interface. Fehlt `in_iface` im
  EVE-Event (typisch im NFQUEUE-/IPS-Modus), wird das Interface aus dem
  Quell-/Ziel-Subnetz abgeleitet und mit `*` markiert.
- **Interfaces**: optionaler Anzeigename/Alias pro Interface (z. B. `wan0`
  oder `lan0` für `enp1s0`) im Interface-Editor; Anzeige in Listen, Dashboard,
  DHCP/DNS, IDS und Firewall-Auswahlen. Firewall-Dropdowns zeigen zusätzlich
  Zone und Typ (`lan0 (LAN)`, `br0 (DMZ, Bridge)`).
- **Installer**: neues `sudo bash provision/install.sh --update` erkennt eine
  bestehende Installation, übernimmt die gespeicherte Konfiguration ohne
  Abfragen, erstellt ein Pre-Installations-Backup und aktualisiert Pakete,
  WebGUI-Code, Helfer und Dienste. Konfiguration, Benutzer, Zertifikate,
  States und die bestehende Python-venv bleiben erhalten; belegte
  APT-/DPKG-Locks werden abgewartet. Ohne Installation bricht `--update` mit
  Hinweis ab.
- **Tests**: `tests/phase39_unit.py`; Live-Prüfung auf der VM inkl.
  vollständigem `--update`-Lauf mit unveränderten State-Hashes.

### Eigener DHCP-Menüpunkt, aktuelle Leases und DNS pro Interface

- Neuer Sidebar-Punkt **DHCP** (`/dhcp`) mit den Tabs **DHCPv4-Server**,
  **IPv6-Server (SLAAC/DHCPv6)**, **Statische Leases** und **Aktuelle Leases**.
  Der Interface-Editor konfiguriert kein DHCP/DNS mehr und behält bestehende
  Einstellungen beim Speichern bei.
- **Aktuelle Leases**: IPv4-Leases aus `/var/lib/misc/dnsmasq.leases` und
  IPv6-Leases aus `/var/lib/kea/kea-leases6.csv` werden über den Root-Helfer
  (`dhcp-leases`) gelesen und mit Interface-Zuordnung, Adresse, MAC/HWAddr,
  Hostname, Ablauf und Restlaufzeit angezeigt. Abgelaufene und nur historische
  Kea-Einträge werden ausgeblendet; die Seite bietet einen Aktualisieren-Button.
- **DNS-Server pro Interface** wurde von der Interface-Seite in den Punkt
  **DNS > DNS-Server** (`POST /dns/interface`) verschoben.
- Alte Links (`/interfaces?tab=dns`, Lease-/DNS-Bearbeitungslinks) leiten auf
  die neuen Seiten um; die bisherigen POST-Pfade bleiben als Aliase erhalten.
  Kein State-/Schema-Bump.

### OpenConnect mit IPv6

- Optionales globales IPv6-ULA-Netz (`/48`–`/64`, leer = aus) in den
  OpenConnect-Servereinstellungen; DNS unterstützt IPv4 und IPv6.
- Pro VPN-Gruppe optionaler IPv6-Pool (`/48`–`/112`, automatisch nächstes
  freies `/64` aus dem globalen Netz); Clients erhalten je eine Adresse
  (`/128`).
- IPv6 in Split-Tunnel-Routen, `no-route`-Ausnahmen und DNS pro Gruppe;
  Auto-Routen berücksichtigen interne IPv6-Netze.
- Gruppen-Filter mit IPv6-Zielen und `icmpv6`; Default-Deny für IPv4- und
  IPv6-Pools. NAT66 (`table ip6 nat`) maskiert den OpenConnect-IPv6-Pool ins
  WAN.
- WebGUI-Formulare, Validierung und Doku/Wiki (DE/EN) aktualisiert.

### BGP- und OSPF-Prefixlisten-Filter

- BGP-Neighbors können Prefix-Listen direkt eingehend (`in`) und ausgehend
  (`out`) anwenden; Familienprüfung (IPv4/IPv6) und Kombination mit
  Route-Maps bleiben möglich.
- OSPFv2 und OSPFv3 unterstützen Area-Filter per Prefix-Liste in beide
  Richtungen (`out` aus dieser Area, `in` in diese Area); z. B. private Netze
  aus Area 0 nicht in andere Areas annoncieren.
- Referenzschutz für verwendete Prefix-Listen; GUI-Karten, Validierung,
  Doku/Wiki (DE/EN) und Tests ergänzt.

### Fehlerbehebung: Installer auf Systemen mit realen NIC-Namen

- Der Installer initialisiert `suricata.json` jetzt mit dem tatsächlich
  konfigurierten WAN-Interface statt fest `wan0`.
- Bestehende IPS-Zustände mit nicht konfiguriertem/altem `ids_interface`
  werden beim Provisioning repariert; im IPS-Modus blockiert ein inaktives
  IDS-Interface nicht mehr `firewall-apply` (im IDS-Modus bleibt die Prüfung
  streng).
- Root-Helfer berücksichtigt die konfigurierten WAN-/LAN-Interface-Namen aus
  `config.json` auch vor der ersten Netzwerk-Übernahme.
- **SSH-Härtung**: `systemctl reload ssh` wird nur noch bei aktivem
  `ssh.service` ausgeführt; bei socket-aktiviertem SSH (`ssh.socket`, Standard
  auf Ubuntu 26.04) wird kein inaktiver Dienst reloadet, sondern die neue
  Konfiguration greift automatisch bei der nächsten Verbindung. `verify.sh`
  akzeptiert `ssh.service` oder `ssh.socket`.

## 0.1.0 - 2026-12-19

Erstes Release von **Scutarius by Inboxes** (Firewall-, Router- und
VPN-Appliance auf Ubuntu 26.04 LTS).

### Installer und Betrieb

- **Interaktiver Konsolen-Installer** (`sudo bash provision/install.sh`) mit
  erkannten Netzwerk-Interfaces, Abfragen für Hostname/FQDN, WAN-/LAN-Interface,
  LAN-IP/-Netz, optionalem Bootstrap-Netzplan (WAN DHCP oder statisch),
  WebGUI-Port sowie Admin-Benutzer und optionalem Admin-Passwort.
- **Automatisches Pre-Installations-Backup** vor jeder Installation unter
  `/var/backups/scutarius/preinstall-<zeitstempel>.tar.gz`
  (`0600 root:root`, Symlink `preinstall-latest.tar.gz`) inklusive State, PKI/TLS,
  Netzwerk-/VPN-/Systemkonfiguration und Helfern.
- **Optionen**: `--interactive`, `--non-interactive`, `--dry-run`,
  `--backup-only`, `--help`; nicht-interaktiver Betrieb über
  Umgebungsvariablen bleibt möglich.
- **Keine Abfragen für WireGuard/IPsec** im Installer.
- **WireGuard und IPsec standardmäßig deaktiviert**: Auf Neuinstallationen
  startet weder `wg-quick@wg0` noch strongSwan; Ports/Forward-Regeln bleiben zu,
  bis WireGuard oder IPsec in der WebGUI konfiguriert werden. Bestehende
  Konfigurationen bleiben beim Re-Provisioning erhalten.
- **Kein Standard-OpenConnect-Benutzer** und keine Standardpasswörter; das
  Admin-Passwort wird zufällig erzeugt und einmal am Ende angezeigt, sofern
  nicht vorgegeben.

### Funktionen

- **Firewall/NAT**: nftables-Zonen, Filter-Chains/Regeln, Adresslisten,
  Source-/Destination-NAT, IPv4/IPv6, Default-DROP am WAN.
- **Interfaces/L2**: VLANs, Bridges inkl. RSTP, Bonds/LACP, VXLAN, VRRP,
  Geschwindigkeit/Duplex, MTU, MAC-Override, ARP-Modi.
- **Routing/Multi-WAN/QoS**: FRR (BGP, OSPFv2/v3, statische Routen, Route-Maps),
  Policy-Routing, Kernel-Routen, bis zu acht WAN-Provider mit Failover/Balance
  und Health-Checks, QoS mit HTB/Flower/Ingress-Limits.
- **VPNs**: WireGuard mit mehreren Interfaces, Peers, Split-/Full-Tunnel,
  optionaler MTU, Schlüsselrotation, JSON-Import/Export und Read-only-Schutz;
  IPsec ausschließlich Site-to-Site/LAN-to-LAN mit pro Verbindung wählbarem
  **VTI (route-based)** oder **Policy-based**; OpenConnect (ocserv) mit Gruppen,
  LDAP/AD, RADIUS, TOTP und Benutzer-/Zuordnungsbearbeitung.
- **Sicherheit/Monitoring**: Suricata IDS/IPS, interne PKI/ACME, DNS-Filter,
  Dynamic DNS, SNMP/Syslog/Webhook, Netwatch, verwaltete Skripte/Cron,
  Diagnose-Tools, fail2ban, SSH-Härtung und rollenbasierte WebGUI
  (`admin`, `operator`, `readonly`).
- **Backup & Restore**: validierte Konfigurationsarchive mit Manifest/SHA-256,
  Restore mit Pre-Restore-Backup/Rollback sowie optional zeitgesteuerte Backups
  per Systemd-Timer mit Aufbewahrungsregel.

### Installation (Kurzfassung)

```bash
sudo apt-get update
sudo apt-get install -y git ca-certificates
sudo git clone --branch v0.1.0 https://github.com/Inboxes-CIG/Scutarius.git /opt/scutarius-src
cd /opt/scutarius-src
sudo bash provision/install.sh
```

Auf Konsole oder per `ssh -t` startet der interaktive Installer. Details,
Voraussetzungen und Automatisierung stehen in [README.md](README.md) und
[docs/OPERATIONS.md](docs/OPERATIONS.md).
