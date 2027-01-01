# Phase 0 – Machbarkeit, Entscheidungen und Grenzen

Stand: 18.12.2026 (vor GUI-Neubau Phase 1). VM-Snapshot `pre-gui-phase1`,
Konfig-Backup `/root/fw01-pre-gui-phase1.tar.gz` und lokales Repo-Backup wurden
vor den Änderungen angelegt.

## Entscheidungen (mit dem Betreiber abgestimmt)

| Thema | Entscheidung |
|---|---|
| Firewall | Eigene Firewall-Struktur mit Zonen (Zonen bleiben organisatorische Hülle/Migration; Chains, Adresslisten/Objects, Regeln/NAT) |
| OpenConnect-Profile | Profil pro Benutzer/Gruppe (Policy-Bundle pro Gruppe, Benutzer zugeordnet) |
| RADIUS | RADIUS-Client (externer Server, GUI konfiguriert Server/Port/Secret) |
| TOTP | Pro Profil/Gruppe als zweiter Faktor |
| IPv6 | Volles IPv6 ohne NAT66 (DHCPv6/RA, IPv6-Pools, Routing/Filter/OSPFv3/BGP-IPv6) |
| Routing | BGP/OSPF sofort vollständig mit FRR (inkl. Prefix-Listen/Route-Maps/Communities/Redistribution) |
| QoS | Egress-Shaping + einfache Klassen/Prioritäten + Rate-Limits (tc) |
| Web-Terminal | Eingeschränkte Diagnosekonsole (Allowlist über Root-Helfer, kein freier Root-Shell-Zugriff) |
| Scripts/Cron | Admin-Rolle + Audit + Bestätigung; Netwatch-Trigger inklusive |
| Aktive Diagnose | IP-Scan, Packet Capture, Torch/Live-Traffic, Netwatch |
| GUI-Benutzer | Rollen Admin/Operator/Read-only; Linux/SSH bleibt separat (`fwadmin` mit Key) |
| Migration | Bestehende Einstellungen migrieren + Backup vorher |
| Start | Phase 0 (Spikes) + Phase 1 (GUI-Fundament) zuerst |
| Testgegenstellen | Network-Namespaces/Test-VMs im Labor erlaubt |

## System- und Paketbefunde (Ubuntu 26.04.1, 18.12.2026)

- Kernel 7.0.0-48, Python 3.14.4 (kein `crypt`-Modul → `libcrypt` per ctypes im PAM-Helfer)
- systemd 259, ethtool 6.19, chrony 4.8, Suricata 8.0.3, ocserv 1.3.0
- Verfügbare Pakete (Kandidaten): `keepalived` 2.3.4, `ppp` 2.5.2, `xl2tpd`
  1.3.20, `frr` 10.5.1, `strongswan-swanctl` 6.0.4, `mtr-tiny` 0.95, `tcpdump`
  4.99.6, `arp-scan` 1.10.0, `nmap` 7.98, `kea-dhcp4-server`/`kea-dhcp6-server`
  3.0.3, `radvd` 2.20, `freeradius` 3.2.8, `libpam-oath` 2.6.14, `oathtool`
  2.6.14, `python3-pyrad` 2.4; `tc` ist Teil von `iproute2` 6.19 (kein
  separates Paket).
- Netzwerk-Interfaces in VirtualBox: `wan0`, `lan0`, `dmz0`, `lan0.20`, `br0`,
  `vxlan100`, `wg0`. `ethtool` meldet 1000Mb/s Full Duplex, Autoneg on,
  Pause RX on/TX off; `ethtool -s lan0 autoneg on` wird akzeptiert.
  **Grenzen:** Speed/Duplex/Pause/Offloads hängen vom NIC-Treiber und der
  VirtualBox-Emulation ab (RX/TX-VLAN-Offload z. B. `fixed`); Loop-Protect ist
  eine Switch-Funktion und wird über STP/RSTP + BPDU-Guard/Loop-Detection
  abgebildet.
- Chrony: `/etc/chrony/chrony.conf` bindet `confdir /etc/chrony/conf.d` und
  `sourcedir /etc/chrony/sources.d` ein; Ubuntu-Default nutzt NTS-Pools in
  `sources.d/ubuntu-ntp-pools.sources` und `conf.d/ubuntu-nts.conf`.
  Phase 1 verwaltet `sources.d/scutarius.sources` und `conf.d/scutarius.conf`,
  verschiebt die Ubuntu-Standardquelle nach `scutarius-disabled/` und prüft mit
  `chronyd -p -f /etc/chrony/chrony.conf`.
- Suricata: NFQUEUE-Inline-IPS ist aktiv; IDS-Modus (AF_PACKET/Alert-only) und
  Regelverwaltung folgen in Phase 6.
- OpenConnect: kein natives LDAP; `plain`+`pam` nicht mischbar; RADIUS ist
  gelinkt (libradcli). Profile/Auth pro Gruppe, TOTP und RADIUS im PAM-Helfer
  bzw. Vhosts werden in Phase 5 gespikt/umgesetzt; IPv6-Pools erfordern
  Erweiterung der Gruppen-/Firewalllogik.
- scutarius-Unit hat `PrivateTmp=yes`; CA-Zertifikate für LDAP müssen außerhalb
  von `/tmp` liegen (z. B. `/etc/ssl/certs/...`).

## Phase 1 – umgesetzter Umfang

- Neue GUI-Shell mit gruppierter Navigation, Rollenanzeige und überarbeitetem
  Dark-Theme; bestehende Seiten (Interfaces, Firewall, VPN, IDS/IPS, Logs)
  bleiben funktional und sind in die neue Navigation integriert.
- Dashboard: Live-Traffic je Interface (RX/TX-Raten, Pakete/s, Summen,
  Sparklines), CPU/RAM/Disk/Swap, Load, Uptime und btop-artige Prozessliste
  (Top 40 nach CPU/RAM, read-only), Live-Aktualisierung alle 2 Sekunden über
  `/api/dashboard`.
- GUI-Benutzer mit Rollen `admin`, `operator`, `readonly` (scrypt-Hashes,
  Migration bestehender Benutzer auf Rolle `admin`, letzter Admin geschützt,
  eigenes Passwort ändern). Read-only wird bei POSTs blockiert; `/system` ist
  Admin-only; Operator darf Konfiguration/Firewall/VPN bedienen.
- Audit-Log `/var/log/scutarius/audit.log` (Login, POST-Aktionen, Benutzer-/
  Systemänderungen, Zertifikate, NTP, Power) und Anzeige im System-Tab.
- NTP (chrony): Client-Quellen, Pool/Server-Modus, NTS, NTP-Server mit
  Allow-Netzen und lokaler Stratum; Validierung/Rollback; automatische
  Firewall-Freigabe UDP 123 für Allow-Netze (IPv4/IPv6); Status/Tracking in
  der GUI.
- Zertifikatsspeicher (`/etc/scutarius/certificates`, root 0700): Liste mit
  Hinzufügen-Buttons für selbstsignierte Zertifikate und eigene Zertifikate
  (CSR, Private-Key, Zertifikat und Intermediate-Zertifikat; Cert-/Key-,
  CSR-/Key- und Kettenprüfung), Liste mit Subject/Issuer/SAN/Ablauf/Fingerprint
  sowie CSR-/Intermediate-Kennzeichnung, Löschen; Dienstzuweisung folgt in
  späteren Phasen.
- Reboot/Shutdown mit Bestätigung und 2-Sekunden-Verzögerung (systemd).
- Schema-/State-Migration (`schema.json`, Backups unter
  `/etc/scutarius/migration-backups/`), automatisch beim App-Start und beim
  Provisioning.

## Phase 2 – Interfaces/L2 (umgesetzt)

- **Ethernet**: Speed/Duplex/Autonegotiation (fest oder auto), Flow-Control/
  Pause (auto oder manuell RX/TX), MAC-Override, MTU, ARP-Modus und Loop-Protect.
  Loop-Protect ist als BPDU-Guard (`bridge link guard on` + `mstpctl
  setbpduguard`) auf Bridge-Ports mit aktivem STP/RSTP abgebildet; ohne
  Bridge-Mitgliedschaft/STP wird die Konfiguration abgelehnt.
- **ARP-Modi**: `enabled`, `disabled` (`ip link set arp off`), `proxy-arp`
  (`proxy_arp=1`), `reply-only` (`arp_ignore=1`, `arp_announce=2`),
  `local-proxy-arp` (`proxy_arp=1`, `proxy_arp_pvlan=1`, `arp_ignore=1`,
  `arp_announce=2`). Linux kennt kein exaktes RouterOS-ARP; die Modi sind
  sysctl-basiert angenähert und werden im L2-Helfer gesetzt.
- **VLAN**: ID, Parent (physisch/Bridge/Bond/VXLAN), MTU (≤ Parent), MAC,
  ARP; Name `<parent>.<id>`.
- **Bridge**: Ports aus physischen NICs, VLANs, Bonds und VXLANs; STP
  `none/stp/rstp` + Priorität (0–61440 in 4096er-Schritten); PVID/Ethertype
  (8100/802.1Q, 88a8/802.1ad); Bridge-VLAN-Filtering mit PVID, tagged und
  zusätzlichen untagged VLANs pro Port; Bridge-/Port-MTU ≤ Port-MTU.
- **Bond**: physische Slaves, Modi (`802.3ad`, `active-backup`, `balance-rr`,
  `balance-xor`, `broadcast`, `balance-tlb`, `balance-alb`), Link-Monitoring
  MII/ARP inkl. Ziele/Validierung, Transmit-Hash-Policy (vom Netplan
  unterstützte Werte), Min-Links, LACP-Rate, LACP active/passive und
  LACP-User-Key (via `ip link set type bond`), MTU/MAC/ARP.
- **VXLAN**: VTEP Local/Remote IPv4 oder IPv6, VNI, UDP-Port, DF set/unset,
  MTU (Default 1450, max. Parent-MTU − 50), MAC/ARP, optional als Bridge-Port
  mit PVID. VXLANs auf VXLANs und Elternports, die selbst Bridge-Port/Bond-Slave
  sind, werden abgelehnt; Zyklen werden erkannt.
- **VRRP (keepalived 2.3.4)**: Interface, VRID, Priorität, Advert-Intervall,
  Preempt, Auth none/simple(PASS)/ah (nur VRRPv2, Passwort 1–8 ASCII-Zeichen),
  Version 2 (nur IPv4) oder 3 (IPv4/IPv6, ohne Auth gem. RFC 5798); virtuelle
  IPs (CIDR, max. 16, Familienprüfung). nftables erlaubt IP-Protokoll 112
  automatisch pro verwendetem Interface/Familie. Keepalived-Konfiguration wird
  vor Apply mit `keepalived -t` geprüft; Dienst wird nur bei Instanzen gestartet.
- **RSTP**: `mstpd` 0.2.0 (kleines, gepinntes Ubuntu-Paket im Provisioning-
  Bundle, da nicht im Resolute-Index) übernimmt Bridges mit `stp_mode=rstp`
  über `/etc/bridge-stp.conf` (`MSTP_BRIDGES` nur RSTP-Bridges,
  `MANAGE_MSTPD='y'`); Kernel-STP bleibt für `stp`. Priorität wird für mstpd
  auf 0–15 abgebildet; `stp_state=2` (user_stp), `mstpctl setforcevers rstp`.
- **Persistenz/Apply**: `/usr/local/sbin/scutarius-l2-apply` + `scutarius-l2.service`
  (enabled, `After=network-online.target`) setzen ethtool, ARP-Sysctls,
  Bridge-VLANs, RSTP/BPDU-Guard, Bond-LACP und VXLAN-DF nach Netplan-Apply und
  beim Boot. Root-Helper löscht verwaiste VLAN/Bridge/Bond/VXLAN-Devices
  explizit (systemd-networkd entfernt alte Netdevs nicht zuverlässig), prüft
  `bash -n`/`keepalived -t`, sichert Netplan/State/Firewall/dnsmasq sowie
  Keepalived-, bridge-stp- und L2-Dateien und rollt bei Fehlern vollständig
  zurück.
- **State**: `schema.json` Version 3; `/etc/scutarius/interfaces.json` Version 4
  mit `vrrp`-Liste, L2-Feldern sowie `dhcp_static` und `dns_static`. Alte
  States werden nicht-destruktiv migriert (Backups unter
  `migration-backups/schema-before-2-*` bzw. `schema-before-3-*`); physische
  Bridge-Ports aus Altstates werden aus Inventar/`member_macs` als
  Interface-Einträge ergänzt. Bridge-Ports/Bond-Slaves sind erstklassige
  Interfaces ohne L3-Konfiguration und werden in Firewall/dnsmasq nicht als
  L3-Interfaces behandelt.
- **Statische DHCP-Leases / DNS-Einträge**: validierte Listen `dhcp_static`
  (Interface mit aktivem DHCP-Server, MAC, IPv4 im Interface-Subnetz, optional
  Hostname; MAC/IP pro Interface eindeutig) und `dns_static` (Name, A/AAAA/
  CNAME, Familienprüfung, max. ein A und ein AAAA pro Name bzw. CNAME allein).
  dnsmasq rendert `dhcp-host`, `host-record` und `cname`; DNS-Einträge werden
  auf Interfaces mit aktiviertem DNS beantwortet. GUI im Tab **DHCP →
  Statische Leases** (seit Phase 38) mit Anlegen/Bearbeiten/Löschen; bei
  Fehlern zeigt die Seite die Validierungsmeldung, nichts wird gespeichert.
- **Darstellung**: umschaltbares Hell-/Dunkel-Theme (`theme.js`, CSS-Variablen
  für beide Paletten, Speicherung in `localStorage`, initial
  `prefers-color-scheme`) für alle Seiten inkl. Login; der globale
  `[hidden]`-Schutz stellt sicher, dass im Dialog „Interface hinzufügen“ nur
  das gewählte Typ-Formular sichtbar ist.

## Phase 3 – Firewall/NAT und Adresslisten (umgesetzt)

- **Adresslisten** (`/etc/scutarius/address-lists.json` bzw. GUI-Tab
  **Adresslisten**): Name (`a-z`, `0-9`, `_`), Familie `ipv4`/`ipv6`, Einträge
  (IP oder CIDR, Komma/Zeilen; max. 256, werden mit `collapse_addresses`
  zusammengefasst), Beschreibung. nft-Sets `al_<name>` mit `flags interval`
  werden in `table inet fw` und für IPv4 zusätzlich in `table ip nat`
  generiert. Löschen ist gesperrt, solange Filter-/NAT-Regeln die Liste
  referenzieren.
- **Filterregeln**: `chain` jetzt `input`, `forward`, `output` oder Custom-
  Chain; pro Regel optional `iif`/`oif`, `ct_state`-Liste
  (`new`/`established`/`related`/`invalid`/`untracked`), Quelle/Ziel als
  CIDR **oder** Adressliste (nicht beides), TCP/UDP-Port/Range, `log`
  (`log prefix "scutarius: <beschreibung> "`), `desc`, `enabled`. Benutzerregeln
  in `forward` werden nach `ct state invalid drop` und vor
  `ct state established,related accept` sowie vor den Zonen-/OpenConnect-/
  VPN-Regeln eingefügt. GUI mit Anlegen, Bearbeiten und Löschen.
- **NAT**: `srcnat` (masquerade/snat) und `dstnat` (DNAT-Portfreigaben)
  unterstützen zusätzlich IPv4-Adresslisten (`source_list`/`dest_list` bzw.
  `source_list` bei dstnat); NAT bleibt IPv4-only, IPv6-Listen werden
  abgelehnt. Bei DNAT mit Quellliste enthält auch die automatische
  Forward-Accept-Regel den Quellfilter. Implementierung in `rules.py`,
  GUI-Routen in `main.py`, Root-Helfer lädt Listen bei jedem Firewall-Apply
  (auch aus Interface-/NTP-Apply).
- **Regelprüfung/Rollback**: Adresslisten- und Regeländerungen werden vor dem
  Speichern normalisiert/validiert, danach `firewall-apply` mit `nft -c`
  ausgeführt; bei Fehler wird die vorherige State-Datei wiederhergestellt.
  `rules.py` erzeugt für Jump-Zyklen weiterhin einen Fehler.
- **Bearbeiten/Sortieren**: Filter-, srcnat- und dstnat-Regeln haben
  Editierformulare (`/firewall/filter/update`, `/firewall/nat/srcnat/update`,
  `/firewall/nat/dstnat/update`). Die Reihenfolge wird über
  `POST /firewall/reorder` (`{"kind":"filter"|"srcnat"|"dstnat","ids":[...]}`,
  CSRF-geschützt) gespeichert; die Route prüft, dass die ID-Liste exakt dem
  aktuellen State entspricht, speichert die neue Reihenfolge, ruft
  `firewall-apply` und rollt die State-Datei bei Fehler zurück. Die GUI nutzt
  HTML5-Drag-and-Drop am Griff `⋮⋮` plus ▲/▼-Buttons; die Tabellenzeilen sind
  je Nat-Art bzw. global für Filterregeln sortierbar (Filter-Reihenfolge wirkt
  je Chain). srcnat/dstnat-Arrays bestimmen die nft-Reihenfolge in
  Postrouting/Prerouting und bei DNAT die Forward-Accept-Reihenfolge.
- **Live getestet**: Listen-Collapse, Forward-Regel mit Adressliste/
  CT-State/Log, IPv6-Input-Regel mit IPv6-Liste, srcnat/dstnat mit
  Adressliste inkl. Forward-Accept, Ablehnung von IPv6-Listen in NAT,
  Löschsperre verwendeter Listen, `nft -c` und Live-Ruleset; Testregeln/
  -listen danach entfernt, bestehende NAT-Regel `Test` blieb erhalten.

## Phase 4 – Routing (FRR) und QoS (tc) (umgesetzt)

- **State**: Schema-Version 4; `/etc/scutarius/routing.json` (Version 1:
  `static_routes`, `prefix_lists`, `community_lists`, `route_maps`, `bgp`,
  `ospf`, `ospf6`) und `/etc/scutarius/qos.json` (Version 1: `interfaces` mit
  `egress_kbps`, `ingress_kbps`, `classes`). Migration legt fehlende Dateien
  an, bestehende bleiben unverändert.
- **Routing-Validierung** (`routing.py`): IPv4/IPv6-Familienkonsistenz bei
  statischen Routen, Prefix-Listen (Sequenz eindeutig, `ge`/`le` ≤ Maximal-
  Präfixlänge, `ge` ≥ Prefix-Länge und ≤ `le`), Community-Listen
  (`standard`: `AS:VAL`/well-known, `expanded`: ASCII-Regex), Route-Maps
  (Sequenz eindeutig, referenzierte Prefix-/Community-Listen vorhanden,
  Next-Hop-Familie passt zur Prefix-Liste, Community additiv nur mit Werten),
  BGP (ASN/Router-ID, Neighbor-Adressen eindeutig, Remote-AS, optionale
  Update-Source, Passwort 1–80 druckbare ASCII-Zeichen, eBGP-Multihop 0–255,
  Route-Map-Referenzen mit Sequenzen, Redistribution je Familie), OSPFv2
  (IPv4-Networks/Area, Passive-Interfaces, Quellen `connected`/`static`/`bgp`)
  und OSPFv3 (Interfaces eindeutig/konfiguriert, Area, Cost 0–65535, passiv,
  Redistribution). Löschen referenzierter Listen/Route-Maps wird abgelehnt.
- **FRR-Rendering/Apply** (`roothelper.py`): vollständige `frr.conf` aus dem
  State (`frr version 10.5`, `frr defaults traditional`, `service
  integrated-vtysh-config`, Prefix-/Community-Listen, Route-Maps, statische
  Routen, `router bgp`, `router ospf`, `router ospf6` inkl. Top-Level-
  `interface <if>` mit `ipv6 ospf6 area/cost/passive`, `line vty`). Kandidat
  `/etc/frr/scutarius-candidate.conf` (`frr:frr` 0640) wird mit `vtysh -C -f`
  geprüft, danach werden `/etc/frr/frr.conf` und die Daemons-Aktivierung
  (`bgpd/ospfd/ospf6d/staticd=yes`) geschrieben und `frr.service` neu
  gestartet (Backup unter `/etc/scutarius/backups/routing-*`; Rollback bei
  Fehler). Ein Drop-in `/etc/systemd/system/frr.service.d/10-scutarius-startlimit.conf`
  deaktiviert das Start-Limit, damit schnelle Änderungen nicht blockieren.
- **QoS-Validierung** (`qos.py`): pro Interface eindeutig, Egress/Ingress
  0–100.000.000 kbit/s; aktiviert sind mindestens eine Rate > 0 nötig;
  Klassen nur mit Egress > 0, maximal 32, eindeutige Namen/IDs, Priorität
  0–7, Rate > 0, Ceil ≥ Rate und ≤ Egress, Summe der Klassen-Raten ≤ Egress,
  genau eine Standardklasse ohne Quell-/Zielnetz, Match-Netze als CIDR
  gleicher IP-Familie. Renderer erzeugt HTB-Root (`1:`, Default-Klasse),
  Root-Klasse `1:1`, Kindklassen `1:10, 1:20, ...` mit `fq_codel`-Leaves,
  Flower-Filter (`protocol ip|ipv6`, `src_ip`/`dst_ip`, `classid`), Ingress-
  Qdisc `ffff:` und `u32`/`police ... drop flowid :1` (Burst aus Rate
  abgeleitet, 16–8192 KiB). Skript wird mit `bash -n` geprüft, nach
  `/usr/local/sbin/scutarius-qos-apply` geschrieben und über
  `scutarius-qos.service` (oneshot, Start-Limit aus, Boot-Persistenz) angewendet;
  Rollback bei Fehler.
- **GUI**: `/routing` mit Tabs BGP, OSPF/OSPFv3, Statische Routen, Listen &
  Route-Maps und FRR-Status (`show ip bgp summary`, IPv6-Summary, OSPF/
  OSPFv3-Neighbors, `ip route`); `/qos` mit Interface-Konfiguration,
  Klassen-CRUD und Live-`tc qdisc/class`-Ausgabe. Alle Mutationen sind
  CSRF-geschützt, speichern normalisierten State und rufen den Root-Helfer
  sofort auf; bei Fehler wird der vorherige State wiederhergestellt.
- **Tests**: `tests/phase4_unit.py` (Routing-/QoS-Validierung und Renderer)
  und `tests/phase4_live.py` (157 Checks: GUI-CRUD, FRR-Apply, Kernel-
  Routen, BGP-/OSPF-Konfiguration, Referenzschutz, OSPF-Filterregel für
  IP-Protokoll 89 in nft, QoS/tc-Klassen/Filter/Police, Cleanup auf
  Ausgangszustand). Live-Test räumt alle Testdaten auf
  und stellt den initialen Routing-/QoS-/Filter-State wieder her. Zusätzlich
  wurde die Boot-Persistenz geprüft (statische FRR-Route im Kernel sowie
  HTB/Ingress-QoS auf `vxlan100` nach Reboot automatisch aktiv).
- **Grenzen**: FRR wird als integrierte Konfiguration verwaltet (keine
  manuellen Edits an `/etc/frr/frr.conf`); BGP-Passwörter werden im Klartext
  in `/etc/frr/frr.conf` (0640 `frr:frr`) und im State (`/etc/scutarius`,
  0600 `scutarius`) gehalten; QoS ist Egress-Shaping/Klassen + Ingress-Police
  (kein vollständiger Traffic-Classifier/Queue-Disziplin-Katalog). Die
  INPUT-Policy bleibt DROP: BGP (TCP 179) und OSPF/OSPFv3 (IP-Protokoll 89)
  müssen für eingehende Sessions per Filterregel freigegeben werden
  (Filterregel-Protokoll `ospf` rendert `meta l4proto 89` für IPv4/IPv6).

## Phase 5 – OpenConnect RADIUS und TOTP (umgesetzt)

- **State**: Schema-Version 5; neu `/etc/scutarius/openconnect-radius.json`
  (enabled, server, port, secret, timeout, retries, nas_id, default_group,
  user_groups) und `/etc/scutarius/openconnect-totp.json` (`entries` mit
  username, secret, desc, created_at). Migration v5 legt fehlende Dateien an
  und ergänzt bestehende Gruppen nicht-destruktiv um `radius_groups` und
  `totp_required` (Backup unter `migration-backups/schema-before-5-*`).
  Bestehende OpenConnect-/LDAP-/Gruppen-/Benutzerdaten bleiben erhalten.
- **Gruppenprofil** (`openconnect.py`): pro Gruppe `totp_required` (bool) und
  `radius_groups` (Liste von `Filter-Id`/`Class`-Werten, max. 32, druckbares
  ASCII, case-insensitive dedupliziert). `render_auth_config()` schreibt
  Gruppenprofil, RADIUS-Konfiguration (Benutzer-/Standardgruppe auf
  `vpn-<id>` abgebildet, Secret, NAS-ID) und TOTP-Secrets (casefold →
  Base32) nach `/etc/ocserv/auth.json` (root 0600).
- **RADIUS-Validierung**: Server als Hostname/IPv4/IPv6; Port 1–65535;
  Secret 1–128 druckbare ASCII-Zeichen (nur bei enabled erforderlich);
  Timeout 1–15 s; Versuche 1–5; NAS-Identifier `[A-Za-z0-9._-]` (max. 64);
  Default-/Benutzergruppen müssen existieren; Benutzernamen eindeutig
  (casefold), max. 2000 Zuordnungen.
- **TOTP**: Base32-Secrets (≥ 10 Byte, kanonisch ohne Padding), automatisch
  160 Bit (`secrets.token_bytes(20)`), RFC 6238 SHA1/6 Ziffern/30 s,
  Verifikation ±1 Schritt; Username-Regeln wie LDAP (`[A-Za-z0-9][A-Za-z0-9_.@-]`),
  eindeutig casefold; `otpauth://totp/fw01%20VPN:<user>?...` und QR-Code in
  der GUI.
- **PAM-Helfer** (`provision/helper/scutarius-vpn-auth`, unabhängig vom
  App-Code): Authentifizierungsreihenfolge lokale `ocpasswd`-Benutzer →
  RADIUS (wenn aktiv, RFC 2865 Access-Request mit `User-Password`/PAP,
  Response-Authenticator-Prüfung, Retries/Timeout, Filter-Id/Class- und
  explizite Gruppenauflösung, Default-Gruppe) → LDAP/AD-Fallback. TOTP wird
  vor der Passwortprüfung abgespalten (letzte 6 Ziffern, nur bei gültigem
  Code), das Basis-Passwort geht an lokale/LDAP-/RADIUS-Prüfung; Gruppen mit
  `totp_required` akzeptieren nur Logins mit verifiziertem TOTP. RADIUS-Test
  (`--test-radius`) prüft Erreichbarkeit + Shared Secret über eine
  Access-Accept/Reject-Antwort. Keine Passwort-/Secret-Logs.
- **Root-Helfer/GUI**: `ocserv_apply` lädt RADIUS/TOTP-State, prüft
  Systembenutzer-Kollisionen, schreibt `auth.json` und synchronisiert
  `extrausers` inkl. expliziter RADIUS-Benutzer; `ocserv-status` liefert
  `radius_enabled`/`totp_entries`; `ocserv-radius-test` ruft den Helfer.
  Drop-in `/etc/systemd/system/ocserv.service.d/10-scutarius-startlimit.conf`
  deaktiviert das Start-Limit für schnelle GUI-Änderungen. GUI-Routen unter
  `/openconnect/radius*` und `/openconnect/totp/*` (CSRF, Zustands-Rollback),
  neuer Tab **RADIUS & TOTP**; Gruppenformular um TOTP/RADIUS-Felder
  erweitert; Löschen einer Gruppe ist gesperrt, solange RADIUS-Zuordnungen
  (Default oder explizit) sie referenzieren.
- **Tests**: `tests/phase5_unit.py` (68 Checks: Gruppen-/RADIUS-/TOTP-
  Validierung, RFC-6238-Vektoren, Auth-Rendering, unabhängige RADIUS-
  Passwortkodierung, Response-Authenticator, Gruppenauflösung, Migration v5)
  und `tests/phase5_live.py` (86 Checks: GUI-CRUD, RADIUS- und TOTP-Flows
  über den echten PAM-Helfer, lokaler Fake-RADIUS-Server mit unabhängigem
  RFC-2865-Decoder, RADIUS+TOTP, Testbutton, vollständiges Cleanup).
- **Grenzen**: RADIUS nutzt PAP (`User-Password`), kein RADIUS-Accounting/
  CoA und kein Access-Challenge/EAP; TOTP ist SHA1/6/30 mit statischem
  Secret (±1 Fenster, kein Replay-Cache), Client sendet `Passwort+Code`;
  Secrets sind für GUI-Admin/Operator sichtbar und liegen in
  `/etc/scutarius` (scutarius 0600) bzw. `/etc/ocserv/auth.json` (root 0600).

## Phase 6 – Suricata IDS/IPS und Regelverwaltung (umgesetzt)

- **State**: Schema-Version 7; `/etc/scutarius/suricata.json` (Version 2:
  `mode: "ips"|"ids"`, `ids_interface`, `rules`, `disabled_sids`). Migration
  v6 legt die Datei an, `_migrate_v7` hebt Version-1-States nicht-destruktiv
  auf Version 2 (Backup `schema-before-7-*`); bestehende Netzwerk-/Firewall-/
  VPN-/Routing-States bleiben unverändert.
- **Custom-Regelmodell** (`suricata.py`): Aktion `alert`/`drop`/`reject`/`pass`,
  Protokoll aus fester Liste (`ip`, `tcp`, `udp`, `icmp`, `http`, `dns`, `tls`,
  …), Quelle/Ziel `any`/CIDR/`$HOME_NET`/`$EXTERNAL_NET` (IPv4/IPv6,
  normalisiert), Port/Range 1–65535, Richtung `->`/`<>`, Meldung (1–160
  Zeichen, keine `"`/`\`/`;`/Steuerzeichen), Optionen (max. 1000 Zeichen, keine
  Steuerzeichen, kein eigenes `sid`/`rev`/`msg`), SID 1.000.000–1.999.999,
  Revision 1–65535, aktiv. Max. 500 Regeln, IDs/SIDs eindeutig; `suggest_sid()`
  schlägt die nächste freie SID vor.
- **Rendering/Validierung**: `render_rule_line()` erzeugt
  `action proto src sport direction dst dport (msg:"…"; <options> sid:N; rev:R;)`,
  `render_custom_rules()` schreibt Header + aktive Regeln nach
  `/etc/suricata/rules/scutarius-custom.rules`; `ensure_custom_rule_file()` trägt
  die Datei idempotent in `rule-files` von `/etc/suricata/suricata.yaml` ein.
  Root-Helfer prüft SID-Kollisionen gegen den Basissatz (`base_sid_collisions`)
  und validiert Kandidaten mit `suricata -T -c suricata.yaml -S <Kandidat>`
  (schnell, ~0,1 s, ohne 45-MB-Basissatz zu laden).
- **SID-Deaktivierung (Basissatz)**: `disabled_sids` im State (max. 5000,
  eindeutig, sortiert; pro Eintrag `sid`, `note` max. 160 Zeichen ohne
  Steuerzeichen, `created_at`; Konflikt mit Custom-Regel-SIDs wird
  abgelehnt). `render_disable_conf()` erzeugt `/etc/suricata/disable.conf`
  (Header + Notiz-Kommentar + eine SID pro Zeile), `parse_disable_sids()`
  liest den aktiven SID-Satz. `lookup_base_rules()` und `search_base_rules()`
  parsen den 45-MB-Basissatz (auch auskommentierte Regeln; SID exakt/Prefix
  oder Textsuche in Meldung/Zeile, max. 50 Treffer); der Root-Helfer bietet
  dafür `suricata-base-search`/`suricata-base-lookup` (Datei ist nur für root
  lesbar). `suricata-apply` vergleicht den alten/neuen Disable-Satz und prüft,
  ob deaktivierte SIDs noch aktiv im Basissatz stehen; bei Bedarf wird
  `suricata-update --offline --disable-conf <Kandidat> --no-test --no-reload
  -o <tmp>` aus dem ET-Open-Cache ausgeführt (~3–4 s), das Ergebnis auf aktive
  SIDs geprüft, der Basissatz atomar ersetzt (mit Rollback-Kopie) und
  `disable.conf` geschrieben. `--no-test` spart den 26-s-Volltest; der
  Suricata-Restart mit `Engine started.` validiert das Ergebnis. Der normale
  Update-Button (`suricata-update`) liest `/etc/suricata/disable.conf`
  automatisch und erhält deaktivierte SIDs.
- **IDS/IPS-Umschaltung**: `render_systemd_override()` erzeugt
  `/etc/systemd/system/suricata.service.d/override.conf` mit
  `ExecStart=… -q 0` (IPS) oder `ExecStart=… --af-packet=<iface>` (IDS).
  Firewall-Rendering (`rules.render_firewall(..., suricata_ips=)`) enthält die
  Chain `ips` mit `queue flags bypass to 0` nur im IPS-Modus; im IDS-Modus
  wird sie weggelassen. `suricata-apply` validiert, sichert
  `/etc/scutarius/backups/suricata-*`, schreibt Custom-Datei/YAML/Disable-
  Datei/Override, führt `daemon-reload` aus, startet Suricata neu und wartet
  auf `Engine started.` der neuen MainPID (Regel-Ladezeit ~12 s). Reihenfolge:
  IPS → Listener starten, dann Firewall-Queue anwenden; IDS → Firewall-Queue
  entfernen, dann AF_PACKET-Restart. Rollback stellt Dateien (inkl. Basissatz
  bei Regenerierung) wieder her und wendet Firewall/Modus alt an.
- **GUI** (`/ids`, `ids.html`): Status (Dienst, Modus, IDS-Interface,
  Basisregeln, Custom-Regeln, deaktivierte SIDs, Regelstand, Version),
  Modusformular mit Interface-Auswahl und Bestätigung, Custom-Regel-Tabelle
  mit Bearbeiten/Aktivieren/Deaktivieren/Löschen, Regelformular mit Vorschau,
  SID-Deaktivierungs-Karte (Tabelle deaktivierter SIDs mit Regelinfo/Notiz/
  Angelegt/Status/Aktivieren, Formular SID+Notiz, Basissatz-Suche mit
  Ergebnisliste inkl. Deaktivieren/Aktivieren), Alert-Tabelle inkl. Aktion/
  Interface; Update-Button (`suricata-update` + Reload) bleibt. Routen
  `/ids/mode`, `/ids/rules/{add,update,delete,toggle}`,
  `/ids/sids/{disable,enable}` mit CSRF, Normalisierung und State-Rollback.
- **Status/Verify**: Root-Helfer `status` liefert `suricata.mode`,
  `ids_interface`, `custom_rules`, `custom_enabled`, `disabled_sids`;
  `suricata-alerts` ergänzt `in_iface`. `verify.sh` prüft State (Version 2
  inkl. `disabled_sids`), Custom-Datei/YAML-Einbindung, Synchronität von
  `disable.conf` mit dem State, dass deaktivierte SIDs im Basissatz nicht
  aktiv sind, modusabhängig nftables-Queue bzw. deren Abwesenheit,
  Prozessargumente (`-q 0` bzw. `--af-packet=<iface>`), Engine-Start und
  Regelanzahl.
- **Tests**: `tests/phase6_unit.py` (86 Checks: State-/Regel-/SID-Disable-
  Validierung, Renderer, YAML-Einbindung, Override, SID-Kollisionen,
  Basissatz-Suche/Lookup, Firewall-Rendering IPS/IDS inkl. Zonen-State,
  Migration v6/v7), `tests/phase6_live.py` (51 Checks: GUI-CRUD, ungültige
  Aktion/SID/Optionen/Suricata-Syntax mit Rollback, Custom-Datei,
  Edit/Toggle, echter Traffic im Test-Namespace für IPS-Alert/Drop, IDS
  AF_PACKET-Alert/Drop-nicht-blockierend, Rückwechsel IPS, Cleanup) und
  `tests/phase6_sid_live.py` (26 Checks: Suche, echte aktive Basis-SID
  deaktivieren → disable.conf/auskommentierte Regel/aktive Anzahl −1,
  Anzeige, Fehlerfälle, Aktivieren und vollständige Wiederherstellung).
  `verify.ps1` bleibt 0 Fehler / 0 Warnungen.
- **Grenzen**: Custom-Regeln decken die strukturierten Standardfelder plus
  freie Signatur-Optionen ab (kein vollständiger Rohregel-Editor mit
  mehrzeiligen Regeln); Basisregeln werden per `suricata-update` aktualisiert
  (keine GUI-Verwaltung von Update-Quellen/Kategorien; SID-Deaktivierung
  dagegen ja). Die Offline-Neuerzeugung benötigt den `suricata-update`-Cache
  (durch Provisioning/Update-Button angelegt); ohne Cache schlägt der Apply
  mit klarer Meldung fehl. Im IDS-Modus wird nur das gewählte Interface per
  AF_PACKET überwacht und `drop`/`reject` blockieren nicht (alert-only). Der
  Moduswechsel/die SID-Deaktivierung startet Suricata neu (~10–20 s Ladezeit);
  `suricata-update` (Update-Button) benötigt Netzwerkzugang.

## Phase 7 - Diagnose und verwaltete Automatisierung (umgesetzt)

- **State/Migration**: Schema-Version 8; `/etc/scutarius/scripts.json`
  (`version: 1`, `scripts`, `jobs`) und `/etc/scutarius/netwatch.json`
  (`version: 1`, `monitors`). `_migrate_v8` legt fehlende Dateien an (Backup
  `schema-before-8-*`); bestehende Firewall-/VPN-/Routing-/Suricata-States
  bleiben unverändert. Max. 100 Skripte, 100 Cron-Jobs, 50 Netwatch-Monitore;
  Skriptinhalt max. 16 KB, Timeout 1–300 s.
- **Diagnose-Modul** (`diagnostics.py`): reine Validierung/argv-Bau ohne Shell.
  Terminal-Allowlist: `ping`, `trace` (mtr), `dns` (dig), `routes`,
  `interfaces`, `neighbors`, `sockets`, `nft`, `wg`, `conntrack`, `journal`
  (feste Unit-Liste, 10–200 Zeilen). Hosts nur IP/Hostname (Reihenfolge-/
  Zeichenprüfung, keine Leerzeichen/Metazeichen), Interfaces nur bekannte
  Namen, Ports 1–65535 bzw. Bereiche (max. 128 Ports), Ziele für Scan als
  IP/CIDR mit IPv4 ≥ `/24` bzw. IPv6 ≥ `/120` (max. 256 Adressen), Profile
  discovery/top/ports, Capture-Protokolle any/tcp/udp/icmp/icmp6/arp mit
  Host nur als IP-Literal und Port nur bei TCP/UDP, 1–100 Pakete, 3–15 s.
  `clip_output()` begrenzt Ausgaben auf 64 KB (Kopf/Ende mit Kürzungsmarker);
  `parse_conntrack()` parst `conntrack -L -o extended` (Top-Flows nach Bytes);
  `probe_netwatch()` prüft TCP-Connect (Socket, Latenz) oder ICMP-Ping.
- **Automatisierungsmodul** (`automation.py`): Skript-Normalisierung (ID 4–32
  Zeichen `[a-z0-9_-]`, Name/Beschreibung ohne Steuerzeichen, CRLF→LF, Inhalt
  mit `bash -n`-Prüfung im Helfer), Cron-Normalisierung (5 Felder mit
  `*`/Listen/Bereichen/`*/n`, Grenzen je Feld; Makros `@hourly/@daily/
  @weekly/@monthly` werden in Felder übersetzt), Job-/Skript-Referenzprüfung,
  Netwatch-Normalisierung (ICMP/TCP, Host, Port bei TCP Pflicht, Intervall
  5–3600 s, Timeout 100–5000 ms, optionale Up-/Down-Skripte aus dem
  Skript-State), Renderer für Skriptdateien und `/etc/cron.d/scutarius-scripts`.
- **Root-Helfer** (`roothelper.py`): Aktionen `terminal-run`, `scan-run`,
  `capture-run`, `torch-data`, `scripts-apply`, `script-run`,
  `scripts-runtime`, `netwatch-apply`, `netwatch-run`, `netwatch-check`,
  `netwatch-status`. `scripts-apply` prüft alle Skripte mit `bash -n`, sichert
  bestehende `/usr/local/sbin/scutarius-script-*` und die Cron-Datei nach
  `/etc/scutarius/backups/scripts-*`, schreibt Skripte (0700 root) und Cron-Datei
  (0644 root), entfernt verwaiste Skripte, stellt `cron` sicher und rollt bei
  Fehler vollständig zurück. `script-run` führt mit `flock`, Timeout,
  Ausgabe-Clipping, Runtime-Datei und Log aus; `netwatch-run` prüft fällige
  Monitore (Intervall), protokolliert Statuswechsel und startet Up-/Down-
  Skripte nur bei `up ↔ down` (erster Status ohne Trigger), `netwatch-check`
  erzwingt alle Prüfungen; `netwatch-apply` prüft Skriptreferenzen, bereinigt
  Runtime und aktiviert den Timer. `torch-data` liest Interface-Zähler aus
  `/sys/class/net` und Conntrack-Flows (max. 40) über `conntrack`.
- **GUI/Rollen** (`main.py`, `diagnose.html`, `scripts.html`, `app.js`):
  `/diagnose` mit Tabs Terminal, IP-Scan & Capture, Torch, Netwatch; POSTs für
  Terminal/Scan/Capture für Operator/Admin (Read-only global gesperrt);
  Netwatch-Mutationen/-Sofortprüfung und `/scripts` (Skripte/Cron/Runtime-Log)
  sind per Middleware Admin-only, Ansicht von Netwatch bleibt für alle Rollen.
  `/api/torch` liefert JSON (Polling alle 2 s in `static/app.js`, CSP-konform
  ohne Inline-JS). Alle schreibenden Aktionen/Diagnoseaufrufe sind bestätigt
  (sofern destruktiv) und werden mit `security.audit_log` protokolliert.
- **Systemd/Provisioning**: statische Units `scutarius-netwatch.service`
  (`ExecStart=/usr/local/sbin/scutarius-root netwatch-run`, Timeout 900 s) und
  `scutarius-netwatch.timer` (`OnBootSec=20s`, `OnUnitActiveSec=10s`). `install.sh`
  installiert `bind9-dnsutils`, `nmap`, `conntrack`, `tcpdump`, `mtr-tiny`,
  `iputils-ping`, seedet `scripts.json`/`netwatch.json`, installiert die Units
  und ruft `scripts-apply`/`netwatch-apply`; `verify.sh` prüft Schema ≥ 8,
  Tools, States, Skriptdateien (`bash -n`, ausführbar), Cron-Sync, Units/Timer,
  Torch-Daten und Terminal-Allowlist. Logs: `/var/log/scutarius/scripts.log`,
  `/var/log/scutarius/netwatch.log` (root:scutarius 0640); Runtime:
  `/run/scutarius-script-runtime.json`, `/run/scutarius-netwatch-state.json`
  (0600 root).
- **Tests**: `tests/phase7_unit.py` (160 Checks) und `tests/phase7_live.py`
  (119 Checks: GUI-Tabs, Terminal-Allowlist/Injection-Abwehr, Scan 22/8443,
  echtes ICMP-Capture auf `lo`, Torch-API, Skript-CRUD inkl. Syntax-Rollback/
  Timeout/Audit, Cron-Rendering/Makros/Toggle, Netwatch-TCP-Monitor mit
  Up→Down→Up-Transitions-Triggern, Rollenprüfung, vollständiges Cleanup).
- **Grenzen**: kein freier Root-Shell, keine interaktiven Sessions, kein Pcap-
  Download, Scan auf 256 Adressen/128 Ports begrenzt, Capture nur Text (max.
  64 KB), Netwatch prüft sequenziell im 10-s-Takt; Skripte laufen als root
  (Admin-only) und erben bei GUI-Ausführung das `PrivateTmp` des scutarius-
  Dienstes (`/tmp` isoliert); für gemeinsame Dateien `/run` oder
  `/var/log/scutarius` verwenden.

## Phase 8 - DNS-Filter (umgesetzt)

- **State/Migration**: Schema-Version 9; `/etc/scutarius/dns-filter.json`
  (Version 1: `enabled`, `mode: "nullip"|"nxdomain"`, `custom_block`,
  `custom_allow`, `sources` mit `id`, `name`, `description`, `url`, `enabled`,
  `updated_at`, `error`, `domains`; scutarius 0600). `_migrate_v9` legt fehlende
  Datei an (Backup `schema-before-9-*`), bestehende Daten bleiben erhalten.
  Limits: 20 Quellen, 25.000 Domains/Quelle, 50.000 gesamt, 5.000 Custom-
  Einträge je Liste, 2.000 Domains pro Formulareingabe, max. 2 MB Download.
- **Modul `dnsfilter.py`**: `normalize_domain()` (Lowercase, Wildcard-`*.`/
  Adblock-`||domain^`-Bereinigung, IDN→Punycode, Label-/Längenprüfung, keine
  IPs/Einzel-Labels/numerische TLDs), `parse_domain_input()` (Zeilen/Komma/
  Semikolon), `normalize_source_url()` (nur http/https, Host/Pflichtport-
  Prüfung, keine Zugangsdaten, max. 500), `parse_blocklist()` (Hosts-Format
  mit IPv4/IPv6-Präfix, einfache Domainlisten, Adblock `||domain^`,
  Kommentare `#`/`!`, skippt ungültige Zeilen, kappt bei Limit mit
  `truncated`), `normalize_state()`/`normalize_source()`, `effective_rules()`
  (Allowlist gewinnt: blockierte Domains gleich/unter einer Allow-Domain
  entfallen; Allow-Unterdomains geblockter Parents bleiben als
  spezifischeres `server=/domain/#`), `render_filter_conf()` (deaktiviert =
  nur Header; aktiv nullip = `address=/d/0.0.0.0` + `address=/d/::`, nxdomain
  = `local=/d/`, Allow = `server=/d/#`) und `summary()`.
- **Root-Helfer**: `dns-filter-fetch` lädt aktive Quellen per urllib (http/
  https, max. 3 Redirects, Timeout 15 s, max. 2 MB), liefert pro Quelle
  Domains oder Fehlermeldung; fehlerhafte Quellen brechen andere nicht ab.
  `dns-filter-apply` validiert den State, rendert das Drop-in, prüft mit
  `dnsmasq --test -C <Kandidat>`, sichert die alte Datei nach
  `/etc/scutarius/backups/dnsfilter-*`, schreibt
  `/etc/dnsmasq.d/scutarius-filter.conf` (0644 root), startet dnsmasq bei Bedarf neu
  (`systemctl reset-failed` + `restart`, Warten auf aktiv) und rollt bei
  Fehler Datei + Dienst zurück; unveränderte Konfiguration wird nicht neu
  gestartet. `dns-filter-status` liefert Summary, dnsmasq-Status und
  Drop-in-Existenz. Drop-in `/etc/systemd/system/dnsmasq.service.d/
  10-scutarius-startlimit.conf` (`StartLimitIntervalSec=0`) verhindert
  Start-Limit-Fehler bei schnellen Änderungen.
- **GUI** (Tab **DNS-Filter** unter `/dns?tab=filter`, gemeinsamer Menüpunkt **DNS**, Partial `dnsfilter_panel.html`, `main.py`; Alt-URL `/dnsfilter` leitet um): Status-Karte (Modus,
  wirksame Sperrdomains, Quellen/Fehler, dnsmasq), Einstellungsformular
  (Enabled/Modus), Custom-Block- und Allowlist mit Bulk-Eingabe + Tabelle/
  Entfernen, Quellen-Tabelle (Name/URL/Status/Domains/Aktualisiert/Fehler/
  Toggle/Löschen) + Anlegen + „Quellen aktualisieren“. Rollen: Ansicht alle,
  Mutationen Operator/Admin (Read-only global blockiert), Middleware nicht
  nötig; Audit-Events `dnsfilter.settings`, `dnsfilter.custom.add`,
  `dnsfilter.custom.delete`, `dnsfilter.source.add`, `dnsfilter.source.delete`,
  `dnsfilter.source.toggle`, `dnsfilter.update`. Updates speichern Quellfehler im State,
  behalten alte Domains; Route meldet „x ok, y Fehler“.
- **Provisioning/Verify**: `install.sh` seedet `dns-filter.json`, installiert
  den dnsmasq-Drop-in zum Startlimit und ruft `dns-filter-apply` auf (auch
  bei Re-Provisioning mit bestehendem State); `verify.sh` prüft Schema ≥ 9,
  State-Struktur, Drop-in-Rechte 0644 root, `dnsmasq --test`,
  Renderer-Synchronität via `/opt/scutarius/venv/bin/python`, Root-Helfer-Status
  und Startlimit-Drop-in.
- **Tests**: `tests/phase8_unit.py` (76 Checks: Defaults, Domain-/IDN-Regeln,
  Eingabe-/URL-Validierung, Blocklisten-Parser inkl. Limits/Fehlerzähler,
  Quellen-/State-Normalisierung, Allow-Priorität, Renderer nullip/nxdomain/
  disabled, Summary, Migration v9 inkl. Erhalt bestehender Daten) und
  `tests/phase8_live.py` (97 Checks: GUI, Custom-Listen, Modi, lokaler
  HTTP-Blocklistenserver, Quellen-Update inkl. 404/Leerliste/2-MB-Limit,
  Quellen-Toggle, echte DNS-Abfragen für A/AAAA/NXDOMAIN/Subdomains/
  Allow-Override, Readonly-Rolle, Audit, Cleanup).
- **Grenzen**: dnsmasq-Domainmatching (Domain + Subdomains), keine Regex-/
  URL-Pfad-Filter oder Kategorien; Quellen nur manuell per Button; Download
  nur http/https ohne Zugangsdaten und mit Größen-/Domainlimits;
  DNS-Clients, die dnsmasq nicht nutzen oder DoH/DoT direkt sprechen, werden
  nicht gefiltert; bei inaktivem dnsmasq wird das Drop-in nur geschrieben.

## Phase 9 - Ueberwachung und Alarme (umgesetzt)

- **State/Migration**: Schema-Version 10; `/etc/scutarius/monitoring.json`
  (Version 1: `snmp` mit `enabled`, `community`, `allowed_networks`, `contact`,
  `location`; `syslog` mit `enabled`, `host`, `port`, `proto`; `webhook` mit
  `enabled`, `url`, `secret`, `events.netwatch`, `events.scripts`; scutarius
  0600). `_migrate_v10` legt fehlende Datei an (Backup `schema-before-10-*`),
  bestehende States bleiben erhalten.
- **Modul `monitoring.py`**: validiert Community (`[A-Za-z0-9._-]{1,64}`),
  erlaubte Netze (CIDR, max. 16, IPv4/IPv6, kein `/0`, dedupliziert/sortiert;
  aktiv erfordert mindestens ein Netz), Kontakt/Standort (`_safe_text`: max.
  160, keine `"`/`\`/`#`/Steuerzeichen), Syslog-Host (IP/Hostname), Port
  1–65535, Proto udp/tcp, Webhook-URL (http/https, max. 500, keine
  Zugangsdaten), Secret (max. 200, keine Steuerzeichen, optional) und Events
  (`netwatch`, `scripts`; aktiv erfordert URL + mindestens ein Event).
  Renderer `render_snmpd_conf()` (deaktiviert: Header; aktiv: `agentAddress
  udp:161,udp6:161`, `sysLocation`/`sysContact`/`sysName fw01`/`sysServices
  72`, `rocommunity`/`rocommunity6` je Netz), `render_syslog_conf()` (Header
  bzw. `*.* action(type="omfwd" target="..." port="..." protocol="...")`),
  `summary()` und `firewall_signature()`.
- **Firewall-Integration** (`rules.py`): `render_firewall(..., monitoring=)`
  nimmt die Monitoring-Konfiguration entgegen; `_snmp_lines()` erzeugt pro
  aktivem erlaubtem Netz `ip/ip6 saddr <cidr> udp dport 161 accept comment
  "snmp"` im Input-Bereich (deaktiviert `# SNMP disabled`). Alle Helper-
  Firewall-Pfade (`apply_firewall`, `_render_firewall_for`) laden
  `monitoring.json` und reichen sie durch.
- **Root-Helfer**: `monitoring-apply` (Payload `{previous}` für Rollback)
  rendert `/etc/snmp/snmpd.conf` (0640 root:Debian-snmp) und
  `/etc/rsyslog.d/60-scutarius-remote.conf` (0644 root, nur wenn aktiv),
  validiert rsyslog mit `rsyslogd -N1`, startet/stoppt snmpd (reset-failed,
  enable/disable/restart, `_wait_unit`), startet rsyslog bei Änderungen neu
  und wendet die Firewall mit dem neuen Monitoring-State an; Backup nach
  `/etc/scutarius/backups/monitoring-*`, vollständiger Rollback (Dateien,
  Dienste, Firewall mit vorherigem State), unveränderte Konfiguration ohne
  Neustart. `monitoring-status` liefert Summary/Dienste/Dateien; `webhook-test`
  sendet `{"event":"test",...}`. `_deliver_webhook()` sendet JSON per POST
  (Timeout 5 s, keine Redirects, optional `X-Scutarius-Secret`), `_send_webhook()`
  prüft Enabled/Event und loggt nach `/var/log/scutarius/monitoring.log`
  (root:scutarius 0640). Hooks: `script_execute` bei Fehlschlag/Timeout
  (`scripts`), `netwatch_run` bei Statuswechsel up↔down (`netwatch`, nicht
  Initialstatus).
- **GUI** (`main.py`, `system.html`): System-Tab „Überwachung“ (Admin-only via
  `/system`-Middleware) mit Karten SNMP, Remote-Syslog, Webhook inkl.
  Secret-Handling (leeres Feld = unverändert, Checkbox löschen), Event-
  Auswahl, Test-Button und Dienststatus. Routen `/system/monitoring/{snmp,
  syslog,webhook,webhook/test}` mit CSRF, State-Rollback bei Helper-Fehler
  und Audit `system.monitoring.*`.
- **Provisioning/Verify**: `install.sh` installiert `snmpd`/`snmp`, seedet
  `monitoring.json` und ruft `monitoring-apply` auf (Default deaktiviert,
  snmpd gestoppt, Firewall ohne SNMP-Regeln). `verify.sh` prüft Schema ≥ 10,
  State-Struktur, Renderer-Synchronität für `/etc/snmp/snmpd.conf` und
  Syslog-Drop-in, Rechte 0640 root:Debian-snmp, rsyslog, Helper-Status,
  snmpd-Status und nft-Freigaben passend zu `enabled`.
- **Tests**: `tests/phase9_unit.py` (78 Checks: Normalisierung/Renderer,
  Firewall-Regeln v4/v6, Signature/Summary, Migration v10) und
  `tests/phase9_live.py` (78 Checks: GUI, Webhook-Test/Secret/Fehlerfall,
  UDP/TCP-Syslog mit echtem rsyslog, SNMP-Konfiguration/Rechte/Dienst/
  nft-Regeln/snmpget/snmpwalk/falsche Community, Webhook aus Skript-Fehler und
  Netwatch-Transitions, Operator-Blockade, Audit, Cleanup).
- **Grenzen**: SNMP v2c read-only (kein v3/Auth/Privacy, kein Trap-Empfang);
  Remote-Syslog ohne TLS/Filter (alle Logs); Webhook ohne Retry-Queue und
  ohne E-Mail; Monitoring-Log ohne eigene Rotation.

## Phase 10 - Konfigurations-Backups (umgesetzt)

- **State/Migration**: Schema-Version 11; `_migrate_v11` stellt sicher, dass
  `/etc/scutarius/backups` existiert (0700 root, Backup `schema-before-11-*`);
  keine neue State-Datei. Backups liegen als
  `scutarius-config-<YYYYMMDD-HHMMSS>-<token>.tar.gz` (0600 root) dort.
- **Modul `configbackup.py`**: Allowlist für Archivpfade (State inkl.
  `secret.key`, Systemdateien aus `SYSTEM_FILES`, TLS, Zertifikatsspeicher
  `certificates/<hex-id>/{cert,key}.pem|meta.json`, generierte Skripte),
  Klassifikation sensitiv/nicht sensitiv, Kategorien, `validate_tar_bytes()`
  (max. 12 MB Archiv, 25 MB entpackt, 10 MB/Datei, 500 Dateien, nur reguläre
  Dateien, PATH-Traversal-/Link-Schutz, Manifest-Format/Schema ≤ aktuell,
  SHA-256-/Größenabgleich, keine Extradateien, JSON-Syntax der State-Dateien),
  `summarize_manifest()`, `select_prune()` und strikte Backup-ID-Prüfung.
  Netplan, generierte Skripte und `state/schema.json` sind im Backup
  enthalten, werden beim Restore aber übersprungen/deferred.
- **Root-Helfer**: `config-backup-create` (Optionen `include_system`,
  `include_secrets`; Manifest mit Erstellungszeit/Hostname/Schema/Dateiliste,
  atomares Schreiben), `config-backup-list` (Manifest-Summary je Datei, nur
  Manifest wird gelesen), `config-backup-read` (voll validiert, Base64 für
  die GUI), `config-backup-delete`, `config-backup-prune` (neueste N),
  `config-backup-inspect` (nur Validierung/Summary) und
  `config-backup-restore` (Bestätigung + optionale Geheimnisse erforderlich;
  Pre-Restore-Backup, Snapshot aller Ziel-Dateien mit Modi/Eigentümern,
  Schreiben, Schema-Migration via `migrations.ensure_current` mit `chown`
  scutarius, `daemon-reload` bei systemd-Dateien, Apply-Kette Skripte →
  DNS-Filter → Überwachung → NTP → Routing → QoS → WireGuard → IPsec →
  OpenConnect → Suricata → Firewall; bei Fehler Snapshot-Restore plus
  erneute Apply-Kette mit dem alten State).
- **GUI** (`main.py`, `system.html`): Admin-Tab `/system?tab=backup` mit
  Erstellen (System/Geheimnisse-Checkboxen), Liste (gültig/fehlerhaft,
  Geheimnis-Kennzeichnung), Download, Löschen, Aufräumen, Multipart-Prüfung
  und Restore (Upload, `confirm`-Checkbox, optional ohne Geheimnisse);
  Audit `system.backup.create|download|inspect|restore|delete|prune`;
  Operator/Read-only erhalten keine Änderung (Admin-Middleware `/system`).
- **Provisioning/Verify**: `install.sh` migriert auf Schema 11 (Backups-
  Verzeichnis); `verify.sh` prüft Schema ≥ 11, Verzeichnisrechte 0700 root,
  Liste über den Helper, Lesbarkeit des neuesten Archivs (falls vorhanden),
  Ablehnung leerer Archive und Traversal-IDs.
- **Tests**: `tests/phase10_unit.py` (69 Checks) und `tests/phase10_live.py`
  (61 Checks: GUI-Erstellung/Download/Liste, Backup ohne Geheimnisse,
  GUI-Prüfung, manipulierte Archive (Hash/Traversal), Mutation → Restore
  ohne/mit Geheimnissen, Rollback bei ungültigem State, Rollen/Audit,
  Prune/Löschen, Cleanup).
- **Grenzen**: Archive sind nicht verschlüsselt (Geheimnisse nur per Option
  ausschließbar); keine Zeitplan-/Offsite-Backups; nur Konfiguration (keine
  Logs/Datenbanken); Netplan wird nicht direkt angewendet (Interfaces-
  Bestätigungsfluss), TLS-/Management-Änderungen erst nach scutarius-Neustart
  wirksam; Restore ohne Geheimnisse kann Mischzustände erzeugen.

## Phase 11 - Multi-WAN (umgesetzt)

- **State/Migration**: Schema-Version 12; `/etc/scutarius/multiwan.json`
  (Version 1: `mode` failover/balance, `providers` max. 8 mit `id`, `name`,
  `iface`, `enabled`, `priority` (1 = primär), `weight` 1–10, `gateway`
  (IPv4 optional), `probe_type` ping/tcp/none, `probe_host`, `probe_port`
  1–65535, `probe_interval_s` 10–3600, `probe_timeout_ms` 100–5000,
  `table_id` 100–1000; scutarius 0600). `_migrate_v12` legt fehlende Datei an.
  Strikte Interfaces-Validierung erlaubt jetzt **mindestens ein**
  WAN-Interface (jedes mit DHCPv4 oder statischer IPv4-Adresse).
- **Modul `multiwan.py`**: Normalisierung (Interface-Allowlist aus dem
  Interfaces-State/Inventar, keine Duplikate bei Interface/Tabelle/Name),
  `effective_providers()` (gesunde Kandidaten: Failover = erster, Balance =
  alle), `selection_signature()`, `render_apply_script()` (Cleanup der
  Tabellen 100–107 plus Provider-Tabellen; je aktivem Provider Default-Route
  im eigenen Table via Gateway oder `default dev`, Subnetz-Route,
  `ip rule from <src>` + `fwmark`, nft `inet fw_multiwan` mit Connmark-
  Auswahl – Failover fixer Mark, Balance `meta random <= Schwelle` gewichtet
  – und Masquerade je Ausgang ohne policy-basierte S2S-Netze) und `summary()`.
- **Root-Helfer**: `multiwan-apply` prüft alle Provider sofort (Ping mit
  `-I <iface>`, TCP mit an Interface-IP gebundenem Socket, Linkstatus
  `none`), rendert `/usr/local/sbin/scutarius-multiwan-apply` plus
  `scutarius-multiwan.service`/`.timer` (10 s), aktiviert den Timer und führt
  das Skript aus (Snapshot/Rollback). `multiwan-run` (Timer) prüft fällige
  Provider und wendet bei Signaturwechsel neu an; `multiwan-check` erzwingt;
  `multiwan-status` liefert Summary/Runtime/Dienste. Runtime:
  `/run/scutarius-multiwan-state.json` (0600). Firewall (`rules.py`): Ausgangs-,
  Masquerade- und VPN-Freigaben (WireGuard/IPsec/OpenConnect) werden für
  **alle** Interfaces der Zone WAN erzeugt.
- **GUI** (`/multiwan`, `multiwan.html`): Modus-Formular, Provider-Tabelle
  (Health/Latenz/letzte Prüfung aus der Runtime), CRUD/Toggle, Sofortprüfung,
  Audit `multiwan.*`. Ohne Provider bleibt das Ein-WAN-Verhalten unverändert.
- **Tests**: `tests/phase11_unit.py` (46 Checks) und `tests/phase11_live.py`
  (50 Checks: Dummy-Backup-WAN, simulierter Primär-Ausfall, Connmark/
  Policy-Routing/NAT in nft + `ip rule`, Balance-Random, Toggle, Rollen).

## Phase 12 - IPv6-Server (umgesetzt)

- **State/Migration**: Schema-Version 13; Interfaces-State v5 mit
  `ipv6_server` je Interface (`enabled`, `mode`
  slaac/dhcpv6-stateless/dhcpv6-stateful/slaac-dhcpv6, `dns_servers` max. 4,
  `lease_time_s` 60–604800, `ra_interval_s` 4–1800, `router_lifetime_s`
  0–86400, `pool_start`/`pool_end`). `_migrate_v13` füllt Defaults.
  Aktiv erfordert statische IPv6-Adresse und eine Nicht-WAN-Zone; ein Pool
  wird validiert (im Subnetz, ohne Router-Adresse) oder bei Präfix ≤ /120
  automatisch als `.100`–`.200` abgeleitet.
- **Renderer** (`interfaces.py`): `render_radvd()` (Max/MinRtrAdvInterval,
  Managed/Other/Autonomous-Flags je Modus, Prefix on-link, MTU, RDNSS mit
  konfigurierten oder Router-DNS-Servern) und `render_kea_dhcp6()` (JSON:
  Interfaces, Memfile-Leases `/var/lib/kea/kea-leases6.csv`, Subnetz mit
  Interface, Pool und DNS-Option). Nur stateful-Modi erzeugen eine
  Kea-Konfiguration.
- **Apply** (`roothelper.py`): In `_apply_network` werden radvd/Kea-Texte
  vor dem Anwenden validiert (`radvd -c -C <Kandidat>`, `kea-dhcp6 -t` als
  `_kea` auf Pfad in `/etc/kea`), danach geschrieben/entfernt und die
  Dienste `radvd`/`kea-dhcp6-server` aktiviert/neu gestartet bzw.
  deaktiviert; Backup/Rollback des Netzwerk-Applys umfasst beide Dateien
  und Aktivierungszustände. Firewall: `udp dport 547 accept` je
  IPv6-Server-Interface.
- **GUI**: DHCP-Seite, Tab **IPv6-Server**, je Interface mit IPv6 ein
  Formular (`POST /dhcp/ipv6-server`; Alias `/interfaces/ipv6-server`) über den
  bestehenden Apply-/Bestätigungsfluss (120 s); Audit `interfaces.ipv6_server`.
- **Tests**: `tests/phase12_unit.py` (37 Checks) und `tests/phase12_live.py`
  (31 Checks: radvd-Config/Dienst, Netns-SLAAC-Client erhält globale
  `fd00:88::`-Adresse, Kea-Config/Dienst, ISC-dhclient `-N` erhält Lease aus
  dem Pool, Lease-Datei wird geschrieben, Deaktivierung entfernt alles).

## Phase 13 - PKI und Site-to-Site (umgesetzt)

- **State/Migration**: Schema-Version 14; `/etc/scutarius/pki.json` (Version 1:
  `ca` mit Metadaten, `certificates` mit id/name/cn/sans/type/days/serial/
  fingerprint/status/has_key/source) und `ipsec.json` v2
  (`psk` + `connections`). `_migrate_v14` legt `pki.json` an und hebt
  `ipsec.json` von `{psk}` auf v2 (PSK bleibt erhalten).
- **Modul `pki.py`**: CN-/SAN-Normalisierung (DNS/IP, Punycode über Host-
  Validierung), Typen server/client/ipsec-server/ipsec-client/peer/custom,
  `render_ca_config()` (OpenSSL-CA mit Index/Serial unter
  `/etc/scutarius/pki/ca`) und `render_extensions()` (BasicConstraints, KeyUsage,
  EKU je Typ, SANs). Dateien: CA (`ca.crt`/`ca.key` 0600 root), ausgestellte
  Zertifikate unter `/etc/scutarius/pki/issued/<id>/{cert.pem,key.pem,req.csr}`.
- **Root-Helfer PKI**: `pki-ca-create` (RSA 2048/3072/4096, CA:TRUE),
  `pki-issue` (direct mit neuem Schlüssel, csr-create pending, csr-sign aus
  gespeicherter oder eingefügter CSR; jeweils `openssl ca` + `openssl verify`),
  `pki-revoke` (`openssl ca -revoke` + `-gencrl` nach `ca.crl`),
  `pki-read` (cert/key/csr/ca/ca-key Downloads), `pki-assign` (GUI-TLS mit
  scutarius-Neustart über transienten Dienst, ocserv über
  `/etc/ocserv/ssl` + `ocserv_apply`), `pki-status`.
- **Modul `s2s.py` + Helfer**: Validierte Verbindungen (Name, Remote-Host/IDs,
  IKEv1/v2, PSK oder Pubkey mit PKI-Zertifikaten, Proposals, Traffic-Selector,
  DPD, MOBIKE), `render_connections()`/`render_secrets()` für
  `/etc/swanctl/conf.d/30-scutarius-s2s.conf` und `50-scutarius-s2s-secrets.conf`;
  `ipsec-s2s-apply` kopiert Zertifikate/Schlüssel nach
  `/etc/swanctl/x509|private`, entfernt verwaiste `scutarius-*`-Kopien,
  validiert mit `swanctl --load-all` und rollt bei Fehler zurück.
- **GUI**: System-Tab **PKI (CA)** (CA-Formular/Status + Download, Ausstellen/
  CSR-Erzeugen/CSR-Signieren, Tabelle mit Download/Signieren/Zuweisen/
  Widerrufen; Audit `system.pki.*`) und IPsec-Seite mit S2S-CRUD/Toggle
  (Audit `ipsec.s2s.*`); globaler PSK bleibt als Fallback für PSK-S2S erhalten
  (seit Phase 30 ausschließlich Site-to-Site, kein Roadwarrior).
- **Tests**: `tests/phase13_unit.py` (54 Checks) und `tests/phase13_live.py`
  (63 Checks: CA erstellen, direkt ausstellen + `openssl verify`, CSR
  erzeugen/signieren, externe CSR, GUI-/ocserv-Zuweisung per Fingerabdruck,
  Serial + CRL nach Widerruf, S2S-PSK/Pubkey mit bereitgestellten
  `swanctl --list-conns`, Rollen/Audit, Cleanup).
- **Grenzen**: Keine CA-Löschung/-Rotation über die GUI (bewusst: aktive
  Zertifikate hängen daran), kein OCSP, CRL wird nur lokal erzeugt (nicht per
  HTTP verteilt), Schlüssel unverschlüsselt 0600 root, S2S nur
  Verbindungskonfiguration (Tunnelaufbau zur Gegenseite bleibt Sache der
  Gegenseite/Routen).

## Phase 14 - Let's Encrypt / ACME (umgesetzt)

- **State/Migration**: Schema-Version 15; `/etc/scutarius/acme.json`
  (Version 1: `email`, `domains` (max. 10, keine IPs/Wildcards),
  `key_type` rsa2048/rsa4096/ecdsa256/ecdsa384, `server`
  production/staging, `agree_tos`, `targets.gui`/`targets.ocserv`,
  `last_run`/`last_error` (gekürzt)/`last_deploy`; scutarius 0600).
  `_migrate_v15` legt fehlende Datei an.
- **Modul `acme.py`**: Domain-/E-Mail-Validierung,
  `validate_issue_ready()`, `build_issue_args()` (certbot certonly
  --standalone HTTP-01, Server-URL, Key-Type, `--cert-name` = erste Domain)
  und `build_renew_args()` (inkl. `--dry-run`), `live_dir()`/`summary()`.
- **Root-Helfer**: `acme-apply` (Renewal-Units
  `scutarius-acme-renew.service`/`.timer` schreiben, daemon-reload, Timer aktiv),
  `acme-status`, `acme-issue` und `acme-renew` laufen mit temporärer
  nftables-Regel `tcp dport 80 accept comment "acme-http01"` (Handle wird aus
  der Chain-Liste gelesen und danach gelöscht; Fehler werden gekürzt in
  `last_error` gespeichert), `acme-deploy` kopiert
  `/etc/letsencrypt/live/<Domain>/{fullchain,privkey}.pem` nur bei
  geändertem Fingerabdruck nach `/etc/scutarius/tls` (GUI-Neustart verzögert)
  bzw. `/etc/ocserv/ssl` (ocserv-Apply). Bei fehlgeschlagener Ausstellung
  bleibt die gespeicherte Konfiguration mit Fehlereintrag erhalten.
- **GUI** (`system.html`, System-Tab PKI): Status (Domains, Server/Schlüssel,
  Ziele, Zertifikatsgültigkeit, Timer, letzter Fehler) und Formular mit
  Speichern/Ausstellen sowie Jetzt-bereitstellen/Erneuern/Trockenlauf;
  Audit `system.acme.save|issue|renew|deploy`.
- **Provisioning/Verify**: `install.sh` installiert `certbot`, seedet
  `acme.json`, installiert die Renewal-Units und ruft `acme-apply`;
  `verify.sh` prüft Schema ≥ 15, State, certbot, Units/Timer, Helper-Status
  und (falls vorhanden) Zertifikatsgültigkeit.
- **Tests**: `tests/phase14_unit.py` (40 Checks) und
  `tests/phase14_live.py` (37 Checks: Validierung, Staging-Fehlerpfad mit
  protokolliertem Fehler ohne Rest-Port-80-Regel, Deploy eines
  Fixture-Zertifikats auf GUI/ocserv mit Fingerabdruck/s_client, No-op-
  Deploy, Renewal-Fehlerpfad, Rollen).
- **Grenzen**: HTTP-01-Standalone (Domain muss öffentlich auf fw01 zeigen,
  TCP 80 erreichbar; keine Wildcards – DNS-01 nicht umgesetzt), keine
  ACME-Account-Verwaltung über die GUI, Erneuerung nur per certbot-Config
  der ausgestellten Linie.

## Phase 15 - Policy-Based Routing (umgesetzt)

- **State/Migration**: Schema-Version 16; `/etc/scutarius/pbr.json`
  (Version 1: `rules` max. 50 mit `id`, `name`, `description`, `enabled`,
  `priority` 1–100 eindeutig, `source`/`dest` IPv4-CIDR, `iface`,
  `proto` any/tcp/udp, `dport`, `target_type` provider/gateway,
  `provider_id` bzw. `gateway`/`gateway_iface`, `table_id`;
  scutarius 0600). `_migrate_v16` legt fehlende Datei an. Normalisierte
  Regeln mit `dport: 0` (kein Port, nur bei proto any) überstehen
  Roundtrips.
- **Modul `pbr.py`**: Normalisierung gegen Multi-WAN-Provider-IDs und
  Interface-Allowlist, `render_apply_script()` (Cleanup Prioritäten
  5000–5099 und Gateway-Tabellen 200–249; direkte `ip rule`-Selektoren für
  Quelle/Ziel/Interface, fwmark `20000+priority` + nft-Markierung
  `inet fw_pbr` für Port-Matches mit First-Match-Guard,
  Gateway-Default-Routen in dedizierten Tabellen) und `summary()`.
- **Root-Helfer**: `pbr-apply` führt zuerst Multi-WAN an (Provider-Tabellen
  aktuell), rendert `/usr/local/sbin/scutarius-pbr-apply` und
  `scutarius-pbr.service` (Boot: erst Multi-WAN-, dann PBR-Skript), aktiviert
  den Dienst, führt das Skript aus und schreibt die Runtime nach
  `/run/scutarius-pbr-state.json`; Rollback aus Snapshot. `pbr-status`
  liefert Summary/Runtime/Provider/`ip rule`-Auszug/Dienststatus.
  Backup-Restore führt `pbr-apply` nach Multi-WAN in der Kette aus.
- **GUI**: Routing-Seite, neuer Tab **Policy-Routing**
  (`/routing?tab=policy`): Provider-Übersicht mit Health, Regeln-Tabelle
  (Match, Ziel, Tabelle/ip-rule-Priorität, Toggle/Löschen) und
  Anlege-/Bearbeiten-Formular; Routen `/routing/policy/{add,update,delete,
  toggle}` mit State-Rollback und Audit `routing.policy.*`.
- **Tests**: `tests/phase15_unit.py` (36 Checks) und
  `tests/phase15_live.py` (37 Checks: Gateway-/Provider-/Port-Regeln mit
  echten `ip rule`-Einträgen, dedizierten Routing-Tabellen und nft-Marks,
  Toggle, Validierung, Read-only-Blockade, Cleanup bei erhaltenem
  Nutzer-Multi-WAN-Provider).

## Phase 16 - System-/Zertifikats-UI (umgesetzt)

- **System-Seite**: Panel-Struktur in `system.html` repariert (überzähliges
  `</div>` vor dem ACME-Abschnitt entfernt, Panels in Tab-Reihenfolge);
  Let’s Encrypt wird nur noch im Tab **PKI (CA)** gerendert.
- **Zertifikate-Tab**: Liste der Zertifikatsspeicher-Einträge mit genau zwei
  Hinzufügen-Buttons (**+ Selbstsigniert hinzufügen**, **+ Eigenes Zertifikat
  hinzufügen**), die jeweils ein Dialogformular öffnen. Das eigene Zertifikat
  benötigt CSR, Private-Key, Zertifikat und Intermediate-Zertifikat(er);
  OpenSSL prüft Zertifikat/Key, CSR/Key, CSR-Signatur und Kette gegen das
  Intermediate. Gespeichert werden `cert.pem`, `key.pem`, `req.csr`,
  `chain.pem`, `meta.json` (root 0600) im Zertifikatsspeicher; Liste zeigt
  Quelle, CSR- und Intermediate-Kennzeichnung.
- **Backup**: `req.csr` und `chain.pem` sind in der Zertifikatsspeicher-
  Allowlist für Backup/Restore enthalten.
- **Tests**: `tests/phase16_unit.py` und `tests/phase16_live.py` (Panel-
  Struktur/ACME-Standort, Dialog-Buttons, Selbstsigniert, Import mit
  CSR/Key/Cert/Intermediate, Fehlerfälle, Dateirechte, Löschen/Cleanup).

## Phase 17 - IPsec Proposals & Profile (umgesetzt)

- **Navigation**: Der separate Menüpunkt **LDAP / AD** ist aus der Sidebar
  entfernt; LDAP/AD bleibt als Tab in **OpenConnect** verfügbar.
- **State/Migration**: `/etc/scutarius/ipsec-profiles.json` (Version 1:
  `proposals` mit `id`, `name`, `kind` `ike`/`esp`, `value`, `description`;
  `profiles` mit `id`, `name`, `description`, `version` 1/2,
  `ike_proposal_id`, `esp_proposal_id`, `dpd_delay`, `dpd_action`,
  `start_action`, `mobike`; max. je 50). Schema-Version 17
  (`_migrate_v17`), in Backup/Restore-Allowlist enthalten.
- **Modul `ipsecprofiles.py`**: Validierung/Normalisierung, Profilauflösung
  (`profile_settings()`, `resolve_connection()`/`resolve_connections()`) und
  Summary; `s2s.py` speichert `profile_id` je Verbindung.
- **GUI**: IPsec-Seite mit Tabs **Site-to-Site** und **Proposals & Profile**
  (`/ipsec?tab=profiles`): Proposal-Liste/-Formular (IKE/ESP) und
  Profil-Liste/-Formular (IKE-Version, Proposal-Auswahl, DPD, Start, MOBIKE).
  Routen `/ipsec/proposals/{add,update,delete}` und
  `/ipsec/profiles/{add,update,delete}`, Audit `ipsec.proposal.*` /
  `ipsec.profile.*`. Verwendete Proposals/Profile sind gegen Löschen
  geschützt. Das S2S-Formular wählt ein Profil und übernimmt dessen Werte
  (Server-seitig, unabhängig von manuellen Feldern); Profil-/Proposal-
  Änderungen aktualisieren bestehende S2S-Verbindungen und laden strongSwan
  neu (Rollback bei Fehler).
- **Tests**: `tests/phase17_unit.py` (53 Checks) und `tests/phase17_live.py`
  (53 Checks: Navigation/OpenConnect-Tab, Proposal-/Profil-CRUD, S2S mit
  Profil, Propagierung, `swanctl`, Abhängigkeitsschutz, Audit, Cleanup).

## Phase 18 - Dynamic DNS (umgesetzt)

- **State/Migration**: `/etc/scutarius/ddns.json` (Version 1, `entries` max. 20
  mit `id`, `name`, `enabled`, `provider` `duckdns`/`dyndns2`/`custom`,
  `hostname`, `domain`, `username`, `password`, `token`, `url`, `interface`,
  `ip_url`; scutarius 0600, in Backups als sensibel eingestuft). Schema-Version
  18 (`_migrate_v18`).
- **Modul `ddns.py`**: Validierung (Provider-Felder, URLs/Platzhalter,
  Interface-Allowlist), `build_update_request()` für DuckDNS/DynDNS2/Custom,
  `redact()` für Fehlermeldungen, `summary()`.
- **Root-Helfer**: `ddns-apply` (schreibt `scutarius-ddns.service`/`.timer`,
  daemon-reload, Timer aktivieren), `ddns-run` (IP per Interface oder IP-URL,
  Update via curl, Skip bei unveränderter IP, Runtime
  `/run/scutarius-ddns-state.json`), `ddns-status`.
- **GUI**: Tab **Dynamic DNS** auf `/dns?tab=ddns` (gemeinsamer Menüpunkt **DNS**, Partial `ddns_panel.html`; Alt-URL `/ddns` leitet inkl. Query um) mit Status/Timer, Eintragsliste
  (maskierte Secrets, Runtime-Status, Fehler), Anlegen/Bearbeiten/Löschen/
  Toggle, Einzel- und Gesamt-Update; Routen `/ddns/{add,update,delete,toggle,
  run}`, Audit `ddns.*`.
- **Tests**: `tests/phase18_unit.py` (66 Checks) und `tests/phase18_live.py`
  (53 Checks: lokaler Test-Endpunkt, Custom-Update, Skip, Fehler/Redaction,
  Interface-IP, DynDNS2 Basic Auth, IPv64.net-Request/JSON-Fehler,
  Timer/Service, Cleanup).

## Phase 19 - IPv64.net und IPsec-Presets (umgesetzt)

- **Dynamic DNS**: Provider **IPv64.net** (`https://ipv64.net/nic/update`,
  optionaler Endpunkt), Domain + Update-Token; Request mit `key`, `domain`,
  `ip` (bzw. `ip6`), JSON-Antwort (`status`/`info` good/nochg) und redigierten
  Fehlermeldungen. Token wird bei leerem Feld beim Bearbeiten beibehalten.
- **IPsec-Presets** (`ipsecprofiles.py`): `default_state()` liefert 3 IKE- und
  3 ESP-Proposals sowie 3 Profile: **IKEv2 Modern (AES-GCM)**,
  **IKEv2 Standard (AES-CBC)**, **IKEv1 Kompatibel (Legacy)** (Version 1,
  MOBIKE aus). `_migrate_v19` befüllt bestehende leere States, lässt
  benutzerdefinierte Daten unangetastet; `normalize_state({})` bleibt leer.
- **Tests**: Presets in `tests/phase17_unit.py` (56 Checks), IPv64.net in
  `tests/phase18_unit.py` (66 Checks) und `tests/phase18_live.py` (53 Checks).

## Phase 20 - Kernel-Routen (umgesetzt)

- **GUI** (`/routing?tab=kernel`): Tab **Kernel-Routen** getrennt von
  **Statische Routen (FRR)**; Liste, Anlegen/Bearbeiten/Löschen/Toggle,
  „Jetzt anwenden“; Ziel inkl. `default`, Familie, Gateway, Interface,
  Metrik, ONLINK, Beschreibung, aktiv.
- **Modul `kernelroutes.py` / State**: `/etc/scutarius/kernel-routes.json` v1
  (max. 100 Routen, eindeutige Ziel+Metrik); Validierung von Familie, Netz,
  Gateway, Interface-Allowlist, Onlink; `render_command()` für
  `ip -4/-6 route replace|del`.
- **Root-Helfer**: `kernel-routes-apply` schreibt
  `scutarius-kernel-routes.service` (Boot), `kernel-routes-run` wendet Routen an,
  entfernt nicht mehr verwaltete Routen (Runtime
  `/run/scutarius-kernel-routes-state.json`) und rollt bei Fehlern zurück;
  `kernel-routes-status`.
- **Tests**: `tests/phase20_unit.py` (52 Checks) und `tests/phase20_live.py`
  (32 Checks: IPv4/IPv6, Default mit Metrik 5100, Update, Toggle, Reapply,
  Cleanup).

## Phase 21 - WireGuard Multi-Interface und Split-Tunnel (umgesetzt)

- **State `/etc/scutarius/wireguard.json` v2**: `interfaces` (Name `wg0`…`wg999`,
  Port, IPv4-Netz, Endpoint, Enabled) + `peers` (Interface, Adresse,
  Schlüssel, `full_tunnel`, `allowed_ips`, `dns`, created). Legacy-State wird
  per `_migrate_v21` auf v2 erweitert; `wg0` bleibt Pflicht.
- **Mehrere Interfaces**: eigenes Netz/Port/Endpoint/Key je Interface,
  `wg-quick@<name>`, Key unter `/etc/wireguard/<name>.key`, Pub unter
  `/etc/scutarius/wg-<name>.pub`; Löschen nur ohne Peers und nicht für `wg0`;
  Netze dürfen LAN/IPsec/andere WG-Netze nicht überlappen; Ports eindeutig.
- **Split-Tunnel**: manuelle Netze (CIDR; VPN-Netz wird automatisch ergänzt;
  Default-Routen verboten) und DNS-Server pro Peer; Full Tunnel nutzt
  weiterhin `0.0.0.0/0, ::/0` und DNS `1.1.1.1`.
- **Firewall/Routing/QoS**: `config()`/`rules.py` berücksichtigen alle
  WG-Interfaces (Ports freigeben, Forward/NAT-Quellnetze, Interface-Listen);
  GUI-Apply ruft zusätzlich `firewall-apply`; Backup enthält dynamisch
  `wireguard/wgN.{conf,key,pub}`.
- **Tests**: `tests/phase21_unit.py` (68 Checks) und `tests/phase21_live.py`
  (44 Checks inkl. bestehender Peers, Interface-Anlage, Firewall/NAT,
  Split-Netze/DNS, Toggle, Löschen/Cleanup).

## Phase 22 - Gemeinsamer DNS-Menüpunkt (umgesetzt)

- **Navigation**: Ein Sidebar-Punkt **DNS** (`/dns`) bündelt die drei Tabs
  **DNS-Server**, **DNS-Filter** und **Dynamic DNS**. Die Einzel-Menüpunkte
  **Dynamic DNS** (Netzwerk) und **DNS-Filter** (Sicherheit) entfallen;
  `templates/dns.html` bindet die Panels `dns_server_panel.html`,
  `dnsfilter_panel.html` und `ddns_panel.html` ein, `app.js` schaltet sie
  clientseitig und `?tab=server|filter|ddns` wählt den Start-Tab.
- **DNS-Server-Einstellungen**: Globale DNS-Upstreams und statische DNS-Einträge
  (A/AAAA/CNAME) wurden aus `interfaces.html` in den Tab **DNS-Server** verschoben;
  die bestehenden POST-Routen `/interfaces/dns` und
  `/interfaces/dns-static/{add,update,delete}` bleiben erhalten und leiten auf
  `/dns?tab=server` zurück. Der damalige Interfaces-Tab **DHCP & DNS**
  (`/interfaces?tab=dns`) behielt Per-Interface-DHCP/DNS, statische
  DHCP-Leases und IPv6-Server; Phase 38 ersetzt ihn durch den eigenen
  DHCP-Menüpunkt und DNS-Server pro Interface unter DNS.
- **Kompatibilität/Sicherheit**: `GET /dnsfilter` leitet mit 303 auf
  `/dns?tab=filter`, `GET /ddns` inklusive Query auf `/dns?tab=ddns` um;
  CSRF-, Rollen- und Audit-Verhalten der Formulare bleibt unverändert. Kein
  State-/Schema-Bump (Schema bleibt v21).
- **Tests**: `tests/phase22_unit.py` (18 Checks: Sidebar, Tab-/Panel-Reihenfolge,
  Formularziele, Alt-URL-Links, JS) und `tests/phase22_live.py` (31 Checks:
  Tabs/Sichtbarkeit, Redirects, Interfaces-Tab ohne Duplikate, Static-DNS- und
  Upstream-Formulare, CSRF-Ablehnung, Cleanup).

## Phase 23 - Scutarius 0.0.1_dev Branding, Umbenennung und Listen-Add-Panels (umgesetzt)

- **Produkt**: Anzeige **Scutarius by Inboxes** mit Version **0.8.62** unter Logo und
  Hostname in Sidebar und Login; zentrale Konstanten `PRODUCT_NAME`, `PRODUCT_VENDOR`,
  `PRODUCT_VERSION` in `config.py`, per Jinja-Globals in allen Templates verfügbar.
- **Technische Umbenennung**: Alle bisherigen `scutarius`-Bezeichner stammen aus der
  Umbenennung des früheren Brands; betroffen sind Quelltext, Tests, Dokumentation,
  Provisioning-Dateinamen, Benutzer/Gruppe, Dienste/Units (`scutarius.service`,
  `scutarius-ddns.timer`, `scutarius-l2.service`, ...), Verzeichnisse `/opt/scutarius`,
  `/etc/scutarius`, `/var/log/scutarius`, Root-Helfer `/usr/local/sbin/scutarius-root`,
  generierte Konfigurationen und Backup-Präfix `scutarius-config-`.
- **Migration**: `install.sh` erkennt den Altbestand, stoppt alte Units, benennt
  Benutzer/Gruppe mit gleicher UID/GID um, verschiebt Zustände/Logs/Installation,
  übernimmt CA/TLS/Zertifikate/VPN-Daten, bereinigt Alt-Unit-/Helfer-/Cron-/Sudoers-Pfade
  und ersetzt eingebettete Altpfade in CA-/PAM-/Suricata-Konfigurationen. Der neue
  Root-Helfer-Aufruf `interfaces-l2-regenerate` erzeugt `scutarius-l2-apply` und
  `scutarius-l2.service` aus dem persistierten Interface-State.
- **Listen-UI**: Alle 50 Anlegeformulare liegen in standardmäßig geschlossenen
  `<details class="add-rule">`-Panels mit `<summary class="btn primary">+ Hinzufügen</summary>`.
  Auch leere Listen zeigen nur den Button; die interaktiven Typauswahlen für Interfaces
  und Zertifikate nutzen dasselbe Panel (ohne `<dialog>`), gesteuert über `app.js`.
- **Tests**: `tests/phase23_unit.py` (25 Checks) und `tests/phase23_live.py` (41 Checks).

## Phase 24 - WireGuard-Keys/Peer-Bearbeitung und OpenConnect-Benutzer (umgesetzt)

- **Interface-Keys**: `wireguard.json` erlaubt pro Interface optionale Felder `private_key` und
  `public_key` (Base64, 44 Zeichen). Normalisierung erzwingt Paar-Praesenz; GUI/Helper pruefen
  die kryptografische Zuordnung per `wg pubkey`. Leere Eingabe beim Anlegen erzeugt ein neues
  Paar, reine Private-Key-Eingabe leitet den Public Key ab. Neue Helper-Aktion
  `wg-interface-keys` liefert die Schluessel fuer das Bearbeiten (inkl. Legacy-Dateien unter
  `/etc/wireguard/`).
- **Peer-Update**: Route `/wireguard/peer/update`, Helfer `_wg_peer_keys_from_edit_form()`,
  vollstaendiges Edit-Formular in `wireguard.html`, Bearbeiten-Links in Liste und
  `wireguard_peer.html`; Audit `wireguard.peer.update`.
- **OpenConnect-Benutzer-Update**: Route `/openconnect/users/update`, Edit-Karte
  `#edit-user` in `openconnect.html` (Gruppe + optionales Passwort, Benutzername readonly),
  Pruefung auf existierenden Benutzer, `ocserv-user-set`, Audit `openconnect.user.update`.
- **Redirect-Helfer**: `back()` haengt Query-Parameter vor Fragmente an.
- **Tests**: `tests/phase24_unit.py` (24 Checks) und `tests/phase24_live.py` (42 Checks).

## Phase 25 - Ersteinrichtungs-Assistent (Installer-Wizard, historisch - GUI in Phase 43 entfernt)

Seit Phase 43 uebernimmt der Konsolen-Installer die komplette Ersteinrichtung
(inkl. DHCP/DNS); die GUI-Routen und das Template wurden entfernt.

- **Assistent `/installer`**: Vier Schritte fuer Hostname/FQDN, WAN (DHCPv4
  oder statisch inkl. optionaler Gateways), optional dediziertes
  Management-Interface (Name oder aktive Link-Erkennung), LAN/Bridge (Name,
  Mitglieder per Auswahl oder Link-Erkennung, dynamisches Hinzufuegen weiterer
  Mitglieder) sowie IPv4-/IPv6-Adressen. Vorschau validiert Netplan, dnsmasq
  und Firewall; ungenutzte NICs bleiben in DMZ.
- **Validierung/Apply**: `webgui/app/installer.py` baut den normalisierten State;
  Root-Helfer `installer-plan`/`installer-apply`; Uebernahme nur vor der ersten
  Adoption, aktualisiert `config.json` (`site_name`, `hostname`, `fqdn`,
  `wan_if`, `lan_if`, `lan_ip`, `lan_net`, `wg_endpoint`), Systemhostname und
  `/etc/hosts` mit Backup/Rollback und bestehendem 120-s-Bestaetigungsflow.
- **Tests**: `tests/phase25_unit.py` und `tests/phase25_live.py`.


## Phase 26 - WireGuard-Interface-MTU (umgesetzt)

- **GUI/State**: Optionales MTU-Feld (576-65535; leer = automatisch) in den
  Interface-Formularen Anlegen/Bearbeiten, Anzeige in der Interface-Liste;
  `wireguard.json` speichert `mtu` optional pro Interface, Validierung und
  Legacy-Kompatibilität in `_optional_mtu()`/`_normalize_interface()`.
- **Apply**: `MTU = <Wert>` in `/etc/wireguard/<name>.conf` (nicht in der
  Fast-Config), live per `ip link set dev <name> mtu <Wert>`, Neustart von
  `wg-quick@<name>` beim Entfernen einer gesetzten MTU zur Wiederherstellung des
  automatischen Standards; Datei-Rollback bleibt erhalten.
- **Tests**: `tests/phase26_unit.py` und `tests/phase26_live.py`.


## Phase 27 - OpenConnect-Feinschliff (umgesetzt)

- **Zuordnungen bearbeiten**: Explizite LDAP-/AD- und RADIUS-Benutzerzuordnungen
  sind über `#edit-ldap-user`/`#edit-radius-user` (änderbarer Benutzername + Gruppe)
  bearbeitbar; Routen `/openconnect/{ldap,radius}/users/update`, case-insensitive
  Duplikatprüfung, Audit.
- **TOTP bearbeiten**: `#edit-totp`/`/openconnect/totp/update` ändert Benutzername,
  Beschreibung und optional das Secret (leer = behalten).
- **Lokale Benutzer umbenennen**: Optionales Feld `new_username`; Helfer
  `ocserv-user-rename` führt `ocpasswd`, `extrausers` und TOTP-Eintrag mit,
  wendet die Konfiguration an und rollt bei Fehlern zurück.
- **Tests**: `tests/phase27_unit.py` und `tests/phase27_live.py`.

## Phase 28 - WireGuard-Feinschliff (umgesetzt)

- **Schlüsselrotation**: Buttons in Interface- und Peer-Liste erzeugen ein neues
  Schlüsselpaar, wenden es an (Dateien/runtime) und protokollieren
  `wireguard.interface.rotate_key`/`wireguard.peer.rotate_key`; Preshared Key
  bleibt beim Peer erhalten.
- **Import/Export**: JSON-Export der vollständigen Konfiguration inkl. Keys,
  Import mit vollständiger Validierung (max. 2 MB) und Rollback.
- **Read-only**: blendet Schlüssel-Felder, Client-Konfiguration/QR, Export/
  Import und Änderungsaktionen aus; Config-Download/Export werden abgelehnt.
- **Tests**: `tests/phase28_unit.py` und `tests/phase28_live.py`.

## Phase 29 - Backup-Zeitplan und Retention-Policy (umgesetzt)

- **Zeitplan**: optionaler Systemd-Timer (`scutarius-config-backup.timer`,
  Intervall 1–168 h) mit Service `scutarius-config-backup.service`, gesteuert
  über `/system/backup/schedule`; **Jetzt ausführen** über
  `/system/backup/schedule/run`; Status in `backup-schedule.json`.
- **Retention**: geplante Läufe behalten die neuesten `retention_keep` Backups
  (1–1000); manuelles Aufräumen ist mit diesem Wert vorbelegt.
- **Tests**: `tests/phase29_unit.py` und `tests/phase29_live.py`.

## Phase 30 - IPsec nur Site-to-Site, VTI oder Policy pro LAN-to-LAN (umgesetzt)

- **Kein Roadwarrior/keine vorgefertigten Verbindungen**: `20-connections.conf`
  entfernt; `rw-ikev1`/`rw-ikev2`/`rw-pool` werden nicht erzeugt;
  `/etc/strongswan.d/scutarius.conf` setzt `install_routes = no` und deaktiviert
  connmark für VTI.
- **Modus pro Verbindung**: `mode = vti` (Standard, eigenes `vti-...`-Interface,
  Mark 50000-59999, `mark_in`/`mark_out`, automatische Routen für `remote_ts`,
  `disable_policy=1`) oder `mode = policy` (Traffic-Selector-Policies ohne VTI;
  Firewall/NAT-Ausnahmen für Remote-Netze inkl. Multi-WAN).
- **GUI/Apply**: Modusauswahl und VTI-Felder im S2S-Formular, Modus-Badges in
  der Liste, VTI-Status; `ipsec-s2s-apply` gleicht VTI/Routen/Firewall/Multi-WAN
  ab und rollt bei Fehlern zurück.
- **Tests**: `tests/phase30_unit.py` und `tests/phase30_live.py`.

## Phase 31 - OpenConnect ohne Standard-Benutzer (umgesetzt)

- **Provisioning**: kein automatisch angelegter OpenConnect-Benutzer und kein
  `OC_USER`/`OC_PASS` mehr; leere `ocpasswd` wird nur bei Bedarf erzeugt,
  bestehende Benutzer bleiben erhalten.
- **GUI/Helfer**: kein Standardbenutzer-Hinweis/Placeholder; lokale Benutzer
  werden ausschließlich explizit in der GUI/über Helfer angelegt.
- **Tests**: `tests/phase31_unit.py` und `tests/phase31_live.py`.

## Phase 32 - Interaktiver Konsolen-Installer und Pre-Installations-Backup (umgesetzt)

- **Konsolen-Assistent**: `sudo bash provision/install.sh` fragt auf einem
  Terminal automatisch Hostname/FQDN, erkannte WAN-/LAN-Interfaces, LAN-IP/-Netz,
  optional Bootstrap-Netzplan (WAN DHCP/statisch), GUI-Port und Admin
  (optionales Passwort) ab; keine Abfragen für WireGuard/IPsec (Standard aus);
  Zusammenfassung, Bestätigung und SSH-Key-Warnung.
- **Optionen**: `--interactive`, `--non-interactive`, `--dry-run`,
  `--backup-only`, `--update`, `--help`; Umgebungsvariablen bleiben für
  Automatisierung erhalten. `--update` erkennt bestehende Installationen,
  lädt gespeicherte Werte, aktualisiert Code/Pakete/Helfer/Units und bewahrt
  Konfiguration, Benutzer, Zertifikate und States (Details Phase 39).
- **Backup vor Installation**: automatisches `0600 root:root`-Archiv unter
  `/var/backups/scutarius/preinstall-<zeitstempel>.tar.gz` inkl.
  `preinstall-latest.tar.gz`, mit State/PKI/TLS, Netzwerk-/VPN-/Systemkonfiguration
  und Helfern.
- **Tests**: `tests/phase32_unit.py` und `tests/phase32_live.py`.

## Phase 33 - WireGuard und IPsec standardmäßig deaktiviert (umgesetzt)

- **WireGuard**: Neuinstallation legt `wg0` deaktiviert an; kein Start von
  `wg-quick@wg0`, keine Firewall-Freigabe/WG-Regeln, keine Schlüssel vor
  Aktivierung in der WebGUI; bestehende Konfigurationen bleiben beim
  Re-Provisioning unverändert.
- **IPsec**: kein automatisch erzeugter PSK; ohne PSK/Verbindungen bleibt
  strongSwan gestoppt/deaktiviert, Firewall-Ports 500/4500/ESP/AH und
  VTI/Policy-Regeln bleiben zu; erste Konfiguration in der WebGUI aktiviert
  Dienst und Firewall. Bestehende IPsec-Konfigurationen bleiben erhalten.
- **Tests**: `tests/phase33_unit.py`, aktualisierte `tests/phase32_*`.

## Phase 34 - OpenConnect mit IPv6 (umgesetzt)

- **Global/Gruppen**: optionales globales IPv6-ULA-Netz (`/48`–`/64`, leer =
  aus) in `openconnect.json`; pro Gruppe optionaler IPv6-Pool (ULA `/48`–`/112`,
  automatisch nächstes freies `/64` aus dem globalen Netz). Clients erhalten je
  eine Adresse (`/128`). IPv4-Verhalten und bestehende Zustände bleiben
  unverändert.
- **Routen/DNS/Filter**: `routes`, `no_routes` und `dns` akzeptieren IPv4 und
  IPv6; Split-Tunnel-Auto-Routen umfassen interne IPv6-Netze. Gruppen-Filter
  unterstützen IPv6-Ziele und `icmpv6`; Regeln ohne Ziel gelten für beide
  Familien, Default-Deny verwirft beide Pools.
- **Firewall/Root-Helper**: `ocserv`-Konfigurationen mit `ipv6-network` und
  `ipv6-subnet-prefix = 128`; IPv6-Pool-Validierung gegen interne Netze;
  nftables `ip6 saddr`/`ip6 daddr`/`ip6 nexthdr ipv6-icmp` sowie NAT66
  (`table ip6 nat`, Masquerade des globalen IPv6-Pools pro WAN-Interface).
- **GUI**: IPv6-Felder in Servereinstellungen und Gruppenformular (mit
  Auto-Pool-Vorschlag), IPv6-Beispiele für Routen/DNS, `icmpv6` und
  IPv6-Zielvalidierung im Filterformular, Anzeige beider Pools in der
  Gruppenübersicht.
- **Tests**: `tests/phase34_unit.py` und `tests/phase34_live.py` (WebGUI,
  nftables/NAT66 und echter OpenConnect-Client mit IPv6-Adresse, Routen, DNS).

## Phase 35 - Prefix-Listen fuer BGP und OSPF anwenden (umgesetzt)

- **BGP in/out-Filter**: Prefix-Listen können pro Neighbor direkt als
  `prefix_list_in` und `prefix_list_out` ausgewählt werden (FRR
  `neighbor <peer> prefix-list <name> in|out` in der jeweiligen Address-Family).
  Validierung prüft Existenz und Familienpassung (IPv4/IPv6), Route-Maps bleiben
  für Attribute und Redistribution kombinierbar; Filter erscheinen als Badges in
  der Neighbor-Tabelle.
- **OSPFv2-/OSPFv3-Area-Filter**: Pro Area und Richtung (`out` = aus dieser Area
  in andere Areas, `in` = von anderen Areas in diese Area) kann eine IPv4-
  (OSPFv2) bzw. IPv6-Prefix-Liste (OSPFv3) angewendet werden; FRR rendert
  `area <area> filter-list prefix <name> in|out`. Damit lassen sich z. B.
  private Netze aus Area 0 von anderen Areas fernhalten; externe
  Redistributionen werden über Route-Maps gefiltert.
- **Schutz**: Referenzierte Prefix-Listen sind vor Löschen geschützt; pro Area
  und Richtung ist nur ein Filter erlaubt; Familienfehler werden abgelehnt.
- **GUI/Doku**: Selects im BGP-Neighbor-Formular, Area-Filter-Karten im
  OSPF-Tab, Hinweise auf Prefix-Listen-/Redistributionskarten; Betriebs- und
  Wiki-Doku (DE/EN) mit Beispielkonfigurationen.
- **Tests**: `tests/phase35_unit.py`, `tests/phase35_live.py` (WebGUI,
  Familien-/Duplikatprüfung, FRR-Apply/Running-Config, exakter State-Restore).

## Phase 36 - Installer-Fix fuer reale Interface-Namen (umgesetzt)

- **Problem**: Frische Installationen mit realen NIC-Namen (z. B. `enp1s0`)
  brachen bei `firewall-apply` ab, weil `suricata.json` fest `wan0` als
  `ids_interface` enthielt und der Root-Helfer dieses Interface gegen das
  Inventar prüfte.
- **Fix**: Installer seedet `suricata.json` mit dem konfigurierten WAN-Interface
  und repariert bestehende IPS-Zustände mit veraltetem/unbekanntem
  `ids_interface`; `normalize_state()` lässt im IPS-Modus (inaktives
  IDS-Interface) einen Fallback auf ein bekanntes Interface zu, im IDS-Modus
  bleibt die strenge Prüfung. `_known_network_interfaces()` berücksichtigt
  `wan_if`/`lan_if` aus `config.json` vor Inventar/State.
- **SSH**: Härtung (`PasswordAuthentication no`, `PermitRootLogin no`) lädt
  `ssh.service` nur bei aktivem Dienst neu; bei socket-aktiviertem SSH
  (`ssh.socket`) wird der inaktive Dienst nicht reloadet (neue Verbindungen
  lesen die neue Konfiguration). `verify.sh` akzeptiert `ssh.service` oder
  `ssh.socket`.
- **Tests**: `tests/phase36_unit.py`, `tests/phase37_unit.py`, Regression
  `tests/phase6_unit.py`.

## Phase 37 - SSH-Härtung mit socket-aktiviertem SSH (umgesetzt)

- `install.sh` prüft `sshd -t` und lädt `ssh.service`/`sshd.service` nur bei
  aktivem Dienst neu; bei aktivem `ssh.socket` (Ubuntu 26.04) wird kein
  inaktiver Dienst reloadet. Im Fehlerfall Warnung statt Abbruch. `verify.sh`
  akzeptiert `ssh.service` oder `ssh.socket`.
- **Tests**: `tests/phase37_unit.py`.

## Phase 38 - Eigener DHCP-Menüpunkt, aktuelle Leases und DNS pro Interface (umgesetzt)

- **DHCP-Menü**: Sidebar-Punkt **DHCP** (`/dhcp`) mit Tabs **DHCPv4-Server**
  (`POST /dhcp/interface`), **IPv6-Server (SLAAC/DHCPv6)**
  (`POST /dhcp/ipv6-server`), **Statische Leases**
  (`/dhcp/static/{add,update,delete}`) und **Aktuelle Leases**. Alte Pfade
  `/interfaces?tab=dns`, `/interfaces/dhcp-static/*`,
  `/interfaces/ipv6-server` und Lease-Edit-Links bleiben als Weiterleitungen
  bzw. Aliase erhalten.
- **Aktuelle Leases**: `leases.py` parst aktive dnsmasq-Leases
  (`/var/lib/misc/dnsmasq.leases`) und Kea-Leases
  (`/var/lib/kea/kea-leases6.csv`, nur State 0, nicht abgelaufen), ordnet sie
  per Interface-Subnetz zu und liefert Restlaufzeit/Ablauf. Root-Helfer
  `dhcp-leases` inkludiert Dienststatus; die GUI zeigt IPv4- und IPv6-Tabellen
  mit Aktualisieren-Button.
- **DNS pro Interface**: Karte **DNS-Server pro Interface** unter **DNS >
  DNS-Server** (`POST /dns/interface`); der Interface-Editor konfiguriert kein
  DHCP/DNS mehr und bewahrt bestehende Einstellungen beim Speichern. Kein
  State-/Schema-Bump.
- **Tests**: `tests/phase38_unit.py`, aktualisierte Phase-22/23/33- und
  App-Smoke-Tests; Live-Prüfung auf der VM mit State-Restore.

## Phase 39 - IDS-Alerts, Interface-Anzeigenamen und Installer-Update (umgesetzt)

- **IDS-Alerts-Tab**: `/ids` mit Tabs Status & Modus, Custom-Regeln,
  SID-Deaktivierung und Alerts; Alerts-Tabelle mit SID/rev, getrennten
  Quelle-/Ziel-IPs+Ports und serverseitigem Filter nach Aktion, Quelle
  (IP/CIDR/Text) und Ziel. `parse_eve_alerts()`/`resolve_alert_interfaces()`/
  `filter_alerts()` in `suricata.py`; Root-Helfer `suricata-alerts` löst
  fehlendes `in_iface` (NFQUEUE/IPS) über Quell-/Ziel-Subnetze auf (`*`).
- **Anzeigenamen**: optionales `label` pro Interface (max. 32 Zeichen) im
  Interface-Editor; Anzeige in Listen/Dashboard/DHCP/DNS/IDS und
  Firewall-Dropdowns mit Zone/Typ (`enp1s0 (WAN)`, `br0 (DMZ, Bridge)`);
  technische Namen bleiben unverändert.
- **Installer `--update`**: erkennt bestehende Installation an
  `config.json`/`users.json`, liest gespeicherte Werte ohne Abfragen und
  ignoriert widersprüchliche Env-Variablen, erstellt Pre-Backup, aktualisiert
  Pakete/Code/Helper/Units/Dienste und bewahrt Konfiguration/Benutzer/
  Zertifikate/States sowie die vorhandene venv; APT-/DPKG-Lock wird bis 180 s
  abgewartet. `--update --dry-run` prüft nur.
- **Tests**: `tests/phase39_unit.py`; vollständiger `--update`-Live-Lauf auf
  der VM mit unveränderten State-Hashes und aktiven Diensten.

## Phase 101 - rsyslog/Custos unter Suricata-IPS (umgesetzt)

- **Symmetrische IPS-Ausnahme**: rsyslog-Verbindungen werden per
  Conntrack-Mark `0x40000000` in beiden Richtungen von der NFQUEUE
  ausgenommen; eingehende SYN-ACKs werden nicht mehr als Midstream-Flow
  verworfen, neue rsyslog-/Custos-TCP-Verbindungen bauen zuverlaessig auf.
- **Version**: 0.8.62. **Tests**: `tests/phase101_unit.py`, VM-Test.

## Phase 100 - DHCP-Option Default-Route (an/aus) pro Interface (umgesetzt)

- **DHCP-Clients**: Bei aktivem DHCPv4-/DHCPv6-Client kann die Uebernahme der
  DHCP-Default-Route pro Interface auf **An** oder **Aus** gestellt werden
  (`dhcp_use_routes`, Standard an); bei Aus bleiben Adresse/DNS per DHCP, aber
  DHCP-Routen werden verworfen (`use-routes: false`).
- **Version**: 0.8.62. **Tests**: `tests/phase100_unit.py`, Browser-/VM-Pruefung.

## Phase 99 - Hot-Add-NICs bleiben unmanaged (umgesetzt)

- **Schutz vor Auto-DHCP**: `99-scutarius-unmanaged.network` (`Unmanaged=yes`)
  verhindert auf hot-added/unkonfigurierten NICs DHCP-Adresse und Default-Route;
  `networkctl reload` macht auch bereits betroffene NICs sofort unmanaged.
- **Add Interfaces**: Physische NICs mit vorhandenen (Link-Local-)Adressen
  werden wieder angeboten; Refresh-Button/Hinweis ergaenzt.
- **Version**: 0.8.62. **Tests**: `tests/phase99_unit.py`, Hot-Add-Test auf VM,
  Browser-/Verify-Pruefung.

## Phase 98 - Installer beruecksichtigt Cluster-Rolle (umgesetzt)

- **Rollierendes Update**: Der Installer startet `dnsmasq` auf einem
  Cluster-Standby nicht und gleicht die Master-only-Dienste nach dem Update
  per `cluster-vrrp-notify` mit der VRRP-Rolle ab.
- **Version**: 0.8.62. **Tests**: `tests/phase98_unit.py`, Zwei-Node-VM-Test,
  rollierendes Update `0.8.58 -> 0.8.62`.

## Phase 97 - Installer-Backup-Fix fuer rollierendes Update (umgesetzt)

- **Rollierendes Update**: Das Pre-Installations-Backup ist gegen parallel
  aktualisierte Cluster-Runtime-Dateien abgesichert (Ausschluss volatiler
  Dateien, Retry), sodass `install.sh --update` auf Cluster-Nodes zuverlaessig
  durchlaeuft.
- **Version**: 0.8.62. **Tests**: `tests/phase97_unit.py`, Zwei-Node-VM-Test,
  rollierendes Update `0.8.56 -> 0.8.62`.

## Phase 96 - Cluster-Nachbesserungen und Zwei-Node-Anleitung (umgesetzt)

- **Stabilitaet**: Standby-Dienste werden bei Cluster-Apply/Sync konsequent
  deaktiviert; Host-Pinning nutzt die effektive Sync-Peer-IP; conntrackd-Caches
  werden beim Master-Wechsel committet/resynct; Keepalived-Stop/Fault erzwingt
  Backup ueber einen entkoppelten Helper; Force-Flags sind prioritaetsbewusst
  und werden beim Master-Werden entfernt; Standby-Buttons bleiben deaktiviert;
  `verify.sh` prueft rollenbewusst.
- **Anleitung**: `docs/CLUSTER-SETUP.md` beschreibt Aufbau, Adressplan,
  Funktionstests, Fehlerbehebung und Grenzen des Zwei-Node-Clusters.
- **Version**: 0.8.62. **Tests**: `tests/phase96_unit.py`,
  `tests/phase95_unit.py`, Zwei-Node-VM- und Browser-Pruefung.

## Phase 95 - 2-Node-Cluster (umgesetzt)

- **VRRP**: pro Instanz VRRPv2/v3, IPv4/IPv6, Multicast/Unicast
  (`unicast_peer`, `unicast_src` automatisch), `track_interfaces`,
  Health-Checks (Ping/TCP mit Intervall/Timeout/Fehlversuchen/Gewicht),
  `router_id` pro Node, Notify-Hooks, manueller Master-Wechsel (GUI/CLI).
- **Shared Config**: master-autoritativer Push ueber SSH (eigener Key,
  Host-Pinning, Manifest/SHA-256, Historie/Rollback), Trigger nach Apply,
  Timer, Boot/Heartbeat und manuell; gemeinsame States/Secrets/TLS/PKI/ACME
  sowie Overlays fuer geteilte Config-Keys, Zonen, statische DHCP/DNS-Daten
  und DHCP/DNS-Serverfelder pro Interface; Interfaces/IPs/VRRP bleiben lokal.
- **DHCP-Leases**: dnsmasq/Kea master→standby per Datei-Watcher + Timer,
  finaler Abgleich vor manuellem Wechsel, Herkunftshinweis im Standby.
- **Fail2ban**: bidirektionaler Ban-Abgleich aller Jails, sofort + Timer,
  Unban gewinnt, Persistenz in Fail2ban-DB.
- **conntrackd**: dediziertes Sync-Netz (FTFW/UDP, IPv4/IPv6), Firewall-Regeln
  nur Peer auf Sync-Interface.
- **Rollierendes Update**: Cluster-UI aktualisiert Standby, wechselt Master
  und aktualisiert den alten Master.
- **GUI/Netz**: LAN-VIP + Node-IPs, Standby read-only, WAN-SNAT auf WAN-VIP,
  Split-Brain-Warnung, kein Fencing; VPN-Sitzungen werden nicht migriert
  (Reconnect, WireGuard auf beiden Nodes mit identischen Keys).
- **Zwei-Node-Test**: Aufbau und Testanleitung in
  [CLUSTER-SETUP.md](CLUSTER-SETUP.md); auf zwei VMs wurden VRRP,
  manueller/automatischer/Health-Check-Failover, Config-/Lease-/Fail2ban-Sync,
  conntrackd-Commit, Standby-Read-only, Peer-Ausfall und Rollback geprueft.
- **Version**: 0.8.62. **Tests**: `tests/phase95_unit.py`, VM-/Browser-Pruefung.

## Phase 94 - Scutarius Custos Sender als rsyslog-Option (umgesetzt)

- **Zieltyp**: Remote-Syslog-Ziele haben `kind` `syslog` (Standard) oder
  `custos` (**Scutarius Custos (Sender)**); Custos erzwingt TCP (Standard
  514) und bietet die Quellen `suricata`, `audit`, `auth`, `firewall` sowie
  `all`.
- **Sender-Rendering**: Custos-konforme `imfile`-Eingaben mit Tags
  `suricata-eve`, `auditd`, `custos-auth`, `custos-kern` und Facilities
  local0-3; je Ziel/Quelle eine TCP-`omfwd`-Action mit
  `RSYSLOG_ForwardFormat`, eigenem Disk-Queue (512m/256m, saveonshutdown,
  unbegrenzter Retry) und gefiltertem `kern.log` (`SCT_`, `scutarius:`,
  `SRC=`). Generische und Custos-Ziele sind kombinierbar.
- **WebGUI/i18n**: Zieltyp-Auswahl, getrennte Quellenfelder, Badges und
  JS-Synchronisation; DE/EN-Uebersetzungen, READMEs, Wiki und Doku ergaenzt.
- **Version**: 0.8.62. **Tests**: `tests/phase94_unit.py`, VM-/Browser-Pruefung.

## Phase 93 - WebGUI-Texte bereinigt und rsyslog-Traffic ausgenommen (umgesetzt)

- **WebGUI**: LAN/VPN-Aussagen zu WebGUI-Erreichbarkeit aus Footer/Login
  entfernt, Dashboard zeigt `nur LAN/Management`, i18n bereinigt.
- **Firewall/Suricata**: Ausgehender rsyslog-Traffic (UID `syslog`) wird in
  Output- und IPS-NFQUEUE-Chain vor Logging/Queue ausgenommen; im IDS-Modus
  schliesst ein dynamischer AF_PACKET-BPF-Filter die Zielports aktiver
  Remote-Syslog-Ziele aus. Root-Helfer/Installer/Verify synchronisieren den
  Filter; keine Log-Schleife durch Remote-Syslog.
- **Version**: 0.8.62. **Tests**: `tests/phase93_unit.py`, VM-/Browser-Pruefung.

## Phase 92 - Firewall-Defaults mit WAN-Zone, HIP entfernt, Listen ohne Zusatz-Scroll (umgesetzt)

- **Default-Regeln**: 19 Standardregeln; Forward invalid, established und
  WAN-Drop nutzen die Quell-Zone `wan` (WAN-Drop als ein IPv4-/IPv6-Paar fuer
  alle WAN-Interfaces). Standard-HIP-Regeln entfernt, `hip` bleibt fuer eigene
  Regeln waehlbar.
- **Migration Schema 29**: Aktualisiert bestehende Defaults (Zone WAN,
  WAN-Drop-Zusammenfuehrung, HIP-Entfernung) und bewahrt Benutzerregeln;
  idempotent mit Backup. Block-Log-Label versteht neue und alte WAN-Drop-IDs.
- **Listen**: Filter-, srcnat- und dstnat-Tabellen wachsen mit dem Inhalt
  (`.ds-table-wrap--grow`, kein zusaetzlicher vertikaler Scrollblock).
- **Version**: 0.8.62. **Tests**: `tests/phase92_unit.py`, VM-/Browser-Pruefung.

## Phase 91 - OpenConnect standardmaessig deaktiviert (umgesetzt)

- **Default/Provisioning**: `openconnect.json` wird mit `enabled: false`
  angelegt; `openconnect.default_settings()` liefert deaktiviert. Ohne
  Aktivierung in der WebGUI laeuft kein ocserv, die Firewall oeffnet keinen
  OpenConnect-Port und dnsmasq bindet nicht an `vpns*`; bestehende
  Konfigurationen bleiben beim Update erhalten.
- **Texte/Pruefung**: Installer, Wizard, Verify, WebGUI/i18n, README und Wiki
  beschreiben OpenConnect als standardmaessig deaktiviert bis zur Aktivierung
  in der WebGUI; kein Standardbenutzer.
- **Version**: 0.8.62. **Tests**: `tests/phase91_unit.py`, VM-/Browser-Pruefung.

## Phase 90 - Wiki-, Installer- und WebGUI-Texte aktualisiert (umgesetzt)

- **Aktueller Stand**: Wiki/README, Installer-/Wizard-/Verify-Ausgaben und
  WebGUI-Texte an Version 0.8.62 angepasst (BGP-Filter/next-hop-self, Themes,
  Firewall-Erweiterungen, Default-Regeln ohne untracked-Accept, kein Legacy-
  ipsec_pool, OpenVPN/OpenConnect-Standards, Schema 28).
- **Version**: 0.8.62. **Tests**: `tests/phase90_unit.py`, VM-/Browser-Pruefung.

## Phase 89 - BGP-Filter (Route-Maps) und next-hop-self (umgesetzt)

- **Route-Map-BGP-Filter**: Inline-Prefix-Match (`match_prefix` + `ge`/`le`)
  zusaetzlich zu Prefix-/Community-Listen; AND je Sequenz, OR ueber mehrere
  Permit-Sequenzen, implizites Deny; Familienpruefung fuer IPv4/IPv6.
- **Komfort**: Sequenzen bearbeiten und per Hoch/Runter verschieben; Match-
  Zusammenfassung und Familien-Badges; Neighbor-Auswahl als BGP-Filter in/out.
- **next-hop-self** pro BGP-Neighbor (`neighbor <peer> next-hop-self`).
- **Version**: 0.8.62. **Tests**: `tests/phase89_unit.py`, VM-`vtysh -C`- und
  Browser-Pruefung.

## Phase 88 - Default-Regeln fuer ungetrackten Traffic entfernt (umgesetzt)

- **Standardregeln**: Die eingebauten `ct state untracked accept`-Regeln in
  `input` und `forward` wurden entfernt (21 statt 25 Default-Einzelregeln).
- **Migration Schema 28**: Entfernt die alten unveraenderten Default-Regeln
  auch aus bestehenden Installationen; explizite Benutzerregeln mit
  `ct state untracked` bleiben waehlbar und erhalten.
- **Version**: 0.8.62. **Tests**: `tests/phase88_unit.py`, VM-/Browser-Pruefung.

## Phase 87 - Legacy-IPsec-Pool entfernt (umgesetzt)

- **NAT-Ausnahmen**: Masquerade nimmt nur noch `remote_ts`-Netze aktivierter
  policy-basierter IPsec-Verbindungen aus; der alte Default `10.20.0.0/24`
  entfaellt.
- **Aufgeraeumt**: Installer/Wizard/Config-Default, Multi-WAN,
  Suricata-`HOME_NET`, WireGuard-/Interface-Reservierungen und
  Firewall-Systemzeile fuehren kein Legacy-`ipsec_pool` mehr.
- **Version**: 0.8.62. **Tests**: `tests/phase87_unit.py`, VM-/Browser-Pruefung.

## Phase 86 - Firewall-Regeln: erweiterte Protokolle, TCP-Flags und Rate-Limits (umgesetzt)

- **Protokolle**: any, tcp, udp, sctp, icmp, icmpv6, igmp (IPv4), gre, esp,
  ah, ospf, pim, vrrp, hip sowie sonstige IP-Protokollnummern 0-255.
- **TCP-Flags**: gesetzte und nicht gesetzte Flags (syn, ack, fin, rst, psh,
  urg, ecn, cwr) mit nftables-Maske.
- **Rate-Limit**: Paketrate pro Sekunde/Minute/Stunde/Tag mit optionalem
  Burst; Ueberschuss faellt an Folgeregeln.
- **Version**: 0.8.62. **Tests**: `tests/phase86_unit.py`, VM-/Browser-Pruefung.

## Phase 85 - Theme-System mit fuenf Designs und Hell/Dunkel-Varianten (umgesetzt)

- **Fuenf Themes**: Refined Flat Ops (Standard), Nightwatch, Daylight,
  Ironclad und Terra, jeweils in Hell und Dunkel (10 Varianten).
- **Auswahl**: Schnellwahl im Kopfbereich plus System-Tab **Darstellung** mit
  Vorschau-Karten und Dunkel/Hell-Buttons; Speicherung browser-lokal.
- **Version**: 0.8.62. **Tests**: `tests/phase85_unit.py`, Browser-Pruefung.

## Phase 84 - UI-Feinschliff: Kennzahlenleisten entfernt, Tabs oben (umgesetzt)

- **Aufgeraeumte Seiten**: Die Kennzahlenleisten unter dem Seitenkopf wurden
  auf allen Unterseiten entfernt; die Tab-Leisten stehen wieder direkt oben
  und fuehren die Inhalte an.
- **Version**: 0.8.62. **Tests**: `tests/phase84_unit.py`.

## Phase 83 - Refined Flat Ops UI und lokale Fira-Schriften (umgesetzt)

- **Design und Schriften**: Flaches Slate-/Elektroblau-Design mit lokal
  gebuendelten Schriften Fira Sans und Fira Code (WOFF2, SIL OFL, offline) und
  unveraenderter Ein-Stylesheet-Regel; Dark- und Light-Theme bleiben
  vollstaendig, ohne Gradienten/Glows/Blur/Keyframes.
- **Oberflaeche**: Neue Sidebar mit scrollbarer Navigation und festem
  Benutzer-Footer, Seitenkopf mit Icon-Kachel, Kennzahlenleisten, Terminal-
  Panels, Tab-Counts und Formularspalten; verfeinerte Karten, Tabellen,
  Formulare, Tabs, Status/Badges, Banner, Dialoge/Drawer und Toasts.
- **Seiten**: Reduziertes Login ohne Zusatztexte; ueberarbeitetes Dashboard
  und alle Fachseiten mit konsistenten Kennzahlen, Tab-Icons und Terminal-
  Ausgaben; doppelte Kopf-Badges und redundante Untertitel entfernt.
- **Version**: 0.8.62. **Tests**: `tests/phase83_unit.py`, Browser-Pruefung.

## Phase 82 - IPsec-Policy-Spoofing-Schutz und FRR nur bei Bedarf (umgesetzt)

- **IPsec Policy-based**: WAN-Forward-Regeln verlangen `ipsec in` und sind je
  Verbindung auf `remote_ts` -> `local_ts` begrenzt; IPv4 und IPv6 werden
  unterstuetzt. Gespoofte Klartext-Pakete mit Quell-IP aus `remote_ts` werden
  nicht mehr akzeptiert; NAT-Ausnahmen fuer IPv4-Remote-Netze bleiben.
- **FRR on demand**: `frr.service` laeuft nur bei aktivierten statischen
  Routen oder aktiviertem BGP/OSPF/OSPFv3; `bgpd`/`ospfd`/`ospf6d` werden
  einzeln nach Bedarf gesetzt, `staticd`/`zebra`/`mgmtd` startet FRR immer mit.
  Prefix-/Community-Listen und Route-Maps allein starten nicht. Deaktivieren
  stoppt/deaktiviert FRR; Routing-Statuskarte, Installer und `verify.sh`
  unterscheiden Bedarf/Leerlauf.
- **Version**: 0.8.62. **Tests**: `tests/phase82_unit.py`, VM-Pruefung.

## Phase 81 - Suricata lokaler Traffic und IDS auf allen Interfaces (umgesetzt)

- **IPS**: nftables-Chains `ips_input`/`ips_output` (Prioritaet -10, Bypass)
  binden lokalen Input-/Output-Traffic ausser Loopback zusaetzlich zu `ips`
  (forward) in NFQUEUE 0 ein; Firewall-Policy und Fail-open bleiben erhalten.
- **IDS**: Auswahl `all` (**Alle Interfaces (ausser Loopback)**) startet
  Suricata mit `--af-packet` und automatisch gepflegter `af-packet`-Liste in
  `suricata.yaml` (ohne `lo`, Bridge-/Bond-Slaves, eindeutige `cluster-id`);
  Interface-/VPN-Aenderungen aktualisieren die Liste. Einzel-Interface-Modus
  bleibt unveraendert.
- **Version**: 0.8.62. **Tests**: `tests/phase81_unit.py`, VM-Pruefung.

## Phase 80 - Dynamisches Suricata HOME_NET (umgesetzt)

- **Ableitung**: `HOME_NET` wird aus `interfaces.json` (nicht-WAN-L3-Netze,
  IPv4+IPv6, ohne Bridge-/Bond-Slaves) und aktivierten VPN-Pools/lokalen
  IPsec-Netzen berechnet; Remote-Partner-Netze, Wildcards und Link-Local-/
  Loopback-Bereiche werden ausgeschlossen, enthaltene Subnetze zusammengefasst.
- **Synchronisierung**: Interface-Apply, VPN-Apply-Pfade und `suricata-apply`
  aktualisieren `/etc/suricata/suricata.yaml` nach `suricata -T`-Pruefung und
  Suricata-Neustart; Fehler/Rollback stellen das alte `HOME_NET` wieder her.
  Installer und `verify.sh` nutzen dieselbe Ableitung; kein statischer Wert.
- **Version**: 0.8.62. **Tests**: `tests/phase80_unit.py`, VM-Pruefung.

## Phase 79 - IPsec-Partner ohne feste IP (dynamisch / %any, umgesetzt)

- **Dynamischer Responder**: IPsec-Site-to-Site-Verbindung ohne feste
  Remote-IP (`remote_addrs = %any`), Partner baut Verbindung auf; IKEv2,
  Policy-based, Receiver, MOBIKE, Remote-ID-Pflicht und explizite Netze.
- **GUI/Tabelle/Log**: Checkbox mit JS-Steuerung, Tabellen-Badge
  `dynamisch / %any`, tatsaechliche Partner-IP in Aktive SAs; PSK-Bindung an
  id1/id2. Sicherheitshinweis in Doku.
- **Version**: 0.8.62. **Tests**: `tests/phase79_unit.py`, VM-Pruefung.

## Phase 78 - Vereinfachter Installationsweg (umgesetzt)

- **get.sh**: Ein-Befehl-Installation/Update per `curl` + `sudo bash` ohne
  Git; laedt das Quellarchiv, entpackt temporaer und startet den bestehenden
  Installer mit allen Argumenten. Bestehende Installationen werden ohne
  Modus-Flag automatisch mit `--update` aktualisiert.
- **Doku/Tests**: README, Wiki, Betrieb/Architektur/CAPABILITIES,
  `tests/phase78_unit.py`, `bash -n` und VM-Live-Test.
- **Version**: 0.8.62.

## Phase 77 - Firewall-Filterregeln mit Quell- und Ziel-Zone (umgesetzt)

- **Quell-/Ziel-Zone** in Filterregeln, dynamisch auf L3-Interfaces der Zone
  abgebildet (`iifname`/`oifname`-Sets), mit Validierung gegen unbekannte,
  leere oder mit Interface-Feldern kollidierende Angaben.
- **Anzeige/JS/i18n**: Zonen-Badges in der Regel-Tabelle, gegenseitiges
  Deaktivieren von Zone/Interface, DE/EN-Uebersetzungen.
- **Version**: 0.8.62. **Tests**: `tests/phase77_unit.py`, VM-Pruefung.

## Phase 76 - Konfigurierbare SSH-Anmeldung (umgesetzt)

- **System -> SSH**: Umschaltung zwischen **Nur Schluessel** (Standard) und
  **Passwort + Schluessel**; Root-Login bleibt deaktiviert.
- **Anwendung**: `/etc/scutarius/ssh.json` + `00-fw01.conf`, `sshd -t`-
  Validierung, Reload/Rollback, Audit und Backup; Installer/Update erhalten
  die Auswahl, `verify.sh` prueft die effektive Richtlinie.
- **Version**: 0.8.62. **Tests**: `tests/phase76_unit.py`, VM-Pruefung.

## Phase 75 - IPsec-Aktivtab und einheitliches VPN-Log (umgesetzt)

- **IPsec-Aktivtab**: aktive IKE-Verbindungen und Child-SAs inkl. Traffic-
  Selektoren, Zaehlern, Rekey/Ablauf und Modus/VTI.
- **Einheitliches VPN-Log**: alle VPN-Dienste (WireGuard, OpenConnect, OpenVPN
  User/S2S/Client, IPsec) mit Aufbau, Ende, Grund und Dauer in einer separaten
  Datei `/var/log/scutarius/vpn.log` und im WebGUI-Tab **Logs -> VPN-Log**;
  Weitergabe per rsyslog als Quelle **VPN-Verbindungsprotokoll**.
- **Version**: 0.8.62. **Tests**: `tests/phase75_unit.py`, VM-Pruefung.

## Phase 74 - Optionale CPU-Temperatur im Dashboard (umgesetzt)

- Dashboard zeigt die CPU-Temperatur aus Linux-Sysfs (hwmon/thermal) mit
  Sensorname an, sofern das System einen Sensor liefert; ohne Sensor bleibt die
  Zeile ausgeblendet. Live-Aktualisierung alle 2 Sekunden.
- **Version**: 0.8.62. **Tests**: `tests/phase74_unit.py`, VM-/Browser-Prüfung.

## Phase 73 - IPsec-PSK pro Verbindung und OpenVPN-Standard aus (umgesetzt)

- **IPsec Site-to-Site**: Eigene PSKs pro Verbindung werden ueber Secrets mit
  beiden Peer-IDs (`id1`/`id2`) bindend bevorzugt; Bearbeiten behaelt den PSK
  (leer = unveraendert), explizite Checkbox entfernt ihn, globaler PSK bleibt
  Fallback. Mindestlaenge 8 Zeichen.
- **OpenVPN**: User-VPN und Site-to-Site standardmaessig deaktiviert; UI zeigt
  **User-VPN aus**; unberuehrte 0.8.33-Defaults werden beim Update deaktiviert.
- **Installer/Updater**: OpenVPN-Statuszeile in der Abschlussausgabe,
  Abschlusspruefungen und `verify.sh` fuer den ausgeschalteten Standard.
- **Version**: 0.8.62. **Tests**: `tests/phase73_unit.py`, VM-Live-Test.

## Phase 72 - OpenVPN, Hintergrund-DNS-Update und IPsec-UI-Fixes (umgesetzt)

- **OpenVPN User-VPN**: eigener Dienst, IPv4 + optionales IPv6 /64, keine
  Client-Zertifikate, Benutzer/Passwort + optionales TOTP (Code an Passwort
  angehaengt), eigene Benutzerverwaltung (Passwort-Hash, TOTP, statische IPs,
  Aktiv/Inaktiv, Loeschen), Brute-Force-Sperre/Protokoll, `.ovpn`-Download.
- **OpenVPN Site-to-Site**: Server mit automatisch erzeugten Peer-Zertifikaten
  und Peer-`.ovpn`-Downloads, ausgehende Clients mit Cert/Key/CA/tls-crypt,
  Dual-Stack-Routen/`iroute`, eigene Systemd-Client-Units.
- **Integration**: statische Firewallregeln inkl. IPv6-NAT, Dashboard-Karte,
  Diagnose-Journal-Units, Backup/Restore, Installer-Paket/Units/Pruefungen;
  Management-Sockets nur fuer root.
- **DNS-Filter**: Quellen-Update als abgekoppelter Hintergrund-Job mit
  Fortschritt/Status, automatischem Retry bei 429/5xx, Merge/Apply/Rollback,
  Dateibereinigung und UI-Polling; funktioniert ohne geoeffnete WebGUI.
- **IPsec-UI**: echte Aktions-Icons (Bearbeiten/Hoch/Runter/Entfernen/Drag)
  und korrektes Vorauswaehlen von ESP bzw. IKE beim Hinzufuegen.
- **Version**: 0.8.62. **Tests**: `tests/phase72_unit.py`, VM-Live- und
  Browser-Pruefung.

## Phase 71 - IPsec-Baukasten, TOTP-Auto-Pflicht und grosse DNS-Listen (umgesetzt)

- **IPsec**: getrennte IKE-/ESP-Proposal-Listen, Baukasten mit geordneter
  Kombinationsliste, Labels Auto/Always-On/Receiver und MOBIKE/Mobility.
- **OpenConnect**: TOTP-Secret erzwingt 2FA automatisch je Benutzer.
- **DNS-Filter**: sehr grosse Quellen werden gestreamt und dateibasiert
  gespeichert/gerendert; getestet mit 10,8 Mio. Domains.
- **Version**: 0.8.62. **Tests**: `tests/phase71_unit.py`.

## Phase 70 - Passwort-Hashes fuer lokale OpenConnect-Benutzer (umgesetzt)

- **Hash-Import**: Beim Anlegen/Bearbeiten lokaler Benutzer kann statt eines
  Passworts ein vorhandener Hash (`pbkdf2`, `nt-encrypted`, `encrypted`)
  hinterlegt werden; Verifikation im PAM-Helfer, Hash nie in UI/Audit/Log,
  getrennte root-only Speicherung inkl. Backup, Synchronisation bei
  Passwortwechsel/Umbenennen/Loeschen.
- **Version**: 0.8.62. **Tests**: `tests/phase70_unit.py`, VM-/Browser-Pruefung.

## Phase 69 - Ubuntu-Systemupdates unter System -> Update (umgesetzt)

- **Ubuntu-Updates**: Update-Tab zeigt Systemversion, verfügbare Paket- und
  Sicherheitsupdates, letzten Prüfzeitpunkt, `unattended-upgrades`-Status und
  Neustart-Hinweis; Suche (`apt-get update`, `apt list --upgradable`) und
  Installation (`apt-get dist-upgrade` im Hintergrund mit Log, Status,
  Auto-Refresh, Konflikt-Schutz) direkt aus der WebGUI.
- **Version**: 0.8.62. **Tests**: `tests/phase69_unit.py`, VM-/Browser-Pruefung.

## Phase 68 - TOTP-QR-Code im Dialog (umgesetzt)

- **TOTP**: Button **QR-Code** je Eintrag öffnet einen Dialog mit großem
  QR-Code, Benutzername/Beschreibung und otpauth-URI; Tabelle bleibt kompakt,
  Schließen per Button, X, Escape oder Klick außerhalb.
- **Version**: 0.8.62. **Tests**: `tests/phase68_unit.py`, Browser-/VM-Pruefung.

## Phase 67 - OpenConnect-Schutz/Protokoll, Trennen-Button und mobiles Menue (umgesetzt)

- **OpenConnect**: Konfigurierbarer Brute-Force-Schutz je Quell-IP (Anzahl
  Fehlversuche und Sperrdauer, Standard 5/15 min, abschaltbar), Aufheben von
  Sperren im Protokoll; fehlgeschlagene Anmeldeversuche mit versuchtem
  Benutzernamen, Quell-IP, Grund und Sperrzeit im Verbindungsprotokoll;
  anonyme `(none)`-Sitzungen ausgeblendet; Button **Trennen** für aktive
  Sitzungen.
- **WebGUI mobil**: Aufklappmenü als Drawer mit Kopfleiste und Menü-Button
  unter 900 px; Desktop-Sidebar unverändert.
- **Version**: 0.8.62. **Tests**: `tests/phase67_unit.py`, bestehende
  Phase-Tests, Browser-/VM-Pruefungen.

## Phase 66 - Dashboard, VPN-Protokolle, Interfaces, Firewall-Tabs, DNS-Filter, QoS und Remote-Syslog (umgesetzt)

- **Dashboard**: doppelte VPN-Dienste-Karte konsolidiert, WireGuard-Peers und
  OpenConnect-Clients getrennt, „Letzte VPN-Verbindungen“; Interface-Status
  erkennt `vpns0`/`wg0`/`vxlan100` als `up`.
- **Interfaces**: bereinigte Bearbeiten-Hilfe (Verweise auf DHCP- und
  DNS-Tabs), Zonen-Tabelle, tab-synchrone Kopf-Aktionen ohne Reload.
- **Firewall**: Filterregel-Dialoge mit Tabs Basis / Quelle & Ziel /
  Protokoll & Ports / Erweitert.
- **Routing**: Statische Kernel-Routen als erster und Standard-Tab.
- **DNS-Filter**: Größen-/Domainlimits aufgehoben, dnsmasq-Listen unterstützt,
  HaGeZi Multi PRO (~240k Domains) auf der VM erfolgreich verarbeitet.
- **QoS**: klare Apply-Fehler und Flower-Filter für Protokoll/Quell-/Zielport.
- **VPN**: WireGuard-Tabs Interfaces/Peers/Verbindungsprotokoll; OpenConnect
  Verbindungsprotokoll; 15-s-Timer + `vpn-sessions.json` mit An-/Abmeldungen,
  IPs, Gruppen und Dauer.
- **IPsec**: Proposal-Dropdowns (Presets/eigene), Profil-Reset und
  Proposal-Vorlagen.
- **Diagnose**: Conntrack zeigt `vpns*` (Live-Adressen/Routen und
  `in=`/`out=`).
- **System**: Remote-Syslog mit mehreren Zielen und Quellenauswahl je Ziel
  (Alles/Audit/Auth/Firewall/IDS/Skripte-Monitoring), rsyslog-Drop-in mit
  `imfile`, UI-Tabelle + Dialog/Drawer.
- **Skripte & Cron**: Tabs Skripte, Cron-Jobs, Ausführungsprotokoll.
- **Version**: 0.8.62. **Tests**: `tests/phase66_unit.py`, aktualisierte
  Phase-Tests, Browser-/VM-Live und `verify.sh`.

## Phase 65 - Konsolidiertes Designsystem und vollständig migrierte WebGUI (umgesetzt)

- **Ein Stylesheet** (`webgui/app/static/style.css`, `design-system.css`
  entfernt): semantische Light/Dark-Tokens, flache Flächen/Trennlinien, kompakte
  Typografie, Statusfarben, Komponenten für Buttons/Status/Formulare/Tabellen/
  Tabs/native Dialoge/Side Drawer/Feedback/Banner/Toasts; Inline-SVG-Icons in
  `_ui.html`; keine CDN-/SPA-/Framework-Abhängigkeiten.
- **Shell und konsolidierte Seiten**: flacher Firewall-Einstieg mit In-Page-
  Familienumschaltung; gemeinsamer Seitenkopf; **Firewall**, **OpenConnect**,
  **Dashboard**, **Interfaces**, **IDS/IPS**, **Logs**, **Blocklisten**,
  **Geo-IP**, **Multi-WAN**, **QoS**, **Konto**, **WireGuard**, **IPsec**,
  **DHCP**, **DNS**, **Skripte & Cron**, **Diagnose**, **System** und
  **Routing** nutzen native Dialoge/Side Drawer (mit `?dialog=…`-Fallback),
  Link-Tabs, Filterleisten/Tabellen und eingeklappte Hilfe. Sämtliche
  `<details class="add-rule">`-Add-Panels wurden entfernt; Zuordnungen und
  Filterregeln unter OpenConnect sowie Interface-/VRRP-/Zonen-Formulare sind
  einbezogen. Tabellen sind für mobile Darstellung in `.ds-table-wrap`
  gekapselt.
- **Interaktionen** (`ui.js`): Dirty-Dialog-Schutz, mobile Vollbild-Dialoge/
  Drawer, Feld-/Zusammenfassungsvalidierung, Entwurfswiederherstellung,
  Doppel-Submit-Schutz, Bestätigungsdialoge mit Objektnamen (nicht in Dialogen/
  Drawern verschachtelt), Toasts, Pending-/Rollback-Banner mit Countdown.
- **Offene Punkte**: keine aus der Designsystem-Migration; alle Seiten sind
  migriert.
- **Version**: 0.8.62. **Tests**: `tests/phase65_unit.py`,
  `tests/phase65_consolidation_unit.py`; lokal 59 Tests bestanden (5 optionale
  Abhängigkeiten übersprungen), VM 64 Tests bestanden; Browser-Checks (Headless
  Chrome, 66 Routen/Tabs, Desktop/Mobil, Light/Dark, DE/EN) ohne Überlauf oder
  Konsolenfehler; VM-Live/verify.sh 0 Fehler/0 Warnungen und
  `install.sh --update`.

## Phase 64 - Firewall-Regeln strikt nach IPv4/IPv6, OpenConnect-Tabs und optionale Gruppenauswahl (umgesetzt)

- **Familien** (`rules.py`, `templates/firewall.html`, `main.py`):
  `normalize_filter_rule()` verlangt genau eine Familie (`ipv4` oder `ipv6`)
  und lehnt widersprüchliche Adressen, Listen, Protokolle, ICMP-Typen und
  Hop-Limits ab. Jede gerenderte Filterregel enthält `meta nfproto ipv4|ipv6`.
  Die IPv4-/IPv6-Ansichten zeigen ausschließlich Regeln ihrer Familie (keine
  Familien-Spalte, keine gemeinsamen Regeln mehr); familienfremde Update- und
  Delete-Aufrufe werden abgelehnt. Standardregeln werden in 25 Einzelregeln
  aufgeteilt (IPv4-Original + `-v6`-Kopie, WAN-Drop je WAN IPv4+IPv6).
  Migration Schema 27 teilt `filter-rules.json` in Einzelfamilien-Regeln auf
  und ist idempotent.
- **OpenConnect-Tabs und Gruppenregeln** (`openconnect.html`, `main.py`,
  `static/app.js`): **Lokale Benutzer** und **Aktive Sitzungen** sind eigene
  Tabs/Panels statt Teil des Server-Tabs; Benutzer-Links und Redirects bleiben
  im Tab `users`. Die Filterregeln einer Gruppe sind editierbar
  (`/openconnect/groups/filter/update`, `edit_rule`) und per Drag-Griff bzw.
  `▲`/`▼` verschiebbar (`/openconnect/groups/filter/reorder`, CSRF-geschützt,
  `ocserv-apply`). `openconnect.py` normalisiert die bearbeiteten Regeln
  unverändert; die Reihenfolge bleibt in `openconnect-groups.json` erhalten
  und steuert die Gruppenregel-Auswertung.
- **Optionale Client-Gruppenauswahl** (`openconnect.py`, `openconnect.html`,
  `roothelper.py`, `scutarius-vpn-auth`): Checkbox `group_select` (Standard
  aus) erzeugt pro Gruppe `select-group = vpn-<id>[<Label>]` in `ocserv.conf`
  und `group_select` in `auth.json`. Der PAM-Helfer trägt bei aktivierter
  Auswahl alle wählbaren Gruppen als Zusatzmitgliedschaften in
  `/var/lib/extrausers/group` ein (Entfernung bei deaktivierter Auswahl) und
  erzwingt TOTP für alle Logins, sobald eine wählbare Gruppe TOTP verlangt.
- **Version**: 0.8.24. **Tests**: `tests/phase64_unit.py`; VM-Live-Prüfung.

## Phase 63 - Firewall-Menü IPv4/IPv6 und aktuelle Kernel-Routen

- **Firewall-Menü** (`base.html`, `style.css`): Seit Phase 65 ein flacher
  Firewall-Einstieg in der Sidebar; IPv4/IPv6 werden als Segmented Control und
  Filter/NAT/Adresslisten als Link-Tabs auf der Firewall-Seite umgeschaltet
  (Deep Links mit `family=`/`tab=` bleiben gültig; die frühere dreistufige
  Untergruppe wurde entfernt).
- **Firewall-Seite** (`main.py`, `templates/firewall.html`, `rules.py`):
  `family=ipv4|ipv6` filtert Filterregeln und Adresslisten nach passender
  Familie; gemeinsame Regeln ohne Familienbezug erscheinen in beiden Ansichten
  (Spalte **Familie**). Formulare tragen die Familie als Hidden-Feld und
  leiten nach Speichern/Löschen zurück in die richtige Ansicht; Filter- und
  NAT-Reihenfolge kann auch in gefilterten Ansichten geändert werden, ohne
  Regeln der anderen Familie zu verschieben (`reorder_selected_items`).
  IPv6-NAT zeigt einen Hinweis (kein NAT66; IPv6 wird geroutet); NAT-Formulare
  lehnen IPv6 ab. Adresslisten-Formulare sind auf die gewählte Familie
  festgelegt.
- **Routing / Kernel-Routen** (`kernelroutes.py`, `roothelper.py`,
  `templates/routing.html`): Der Tab **Kernel-Routen** zeigt zusätzlich die
  aktuelle `main`-Tabelle aus `ip -j -4/-6 route show table main` als
  schreibgeschützte Tabelle – inklusive dynamischer Routen (DHCP, RA,
  BGP/OSPF/FRR), Connected-Routen, Multipath-Nexthops, Protokoll, Metrik,
  Scope/Pref und Flags. Verwaltete Routen werden als **verwaltet** markiert,
  alle anderen als **System** bzw. **dynamisch**; keine Bearbeitungsaktionen
  und keine Änderungen am Kernel.
- **Version**: 0.8.23. **Tests**: `tests/phase63_unit.py`; VM-Live: getrennte
  IPv4/IPv6-Ansichten, Filter-/Listenfilterung, Live-Kernel-Routen mit
  dynamischer Default-Route, `verify.sh`.

## Phase 62 - Eigene Beschreibungen der Standardregeln (umgesetzt)

- Die eingebauten Default-Regeln haben eigene Beschreibungen ohne
  `defconf:`-Präfix und ohne MikroTik-Formulierungen; stabile IDs bleiben für
  Kompatibilität/Restore erhalten.
- Migration Schema 26 aktualisiert bestehende Default-Beschreibungen, eigene
  Texte und Benutzerregeln bleiben unverändert.
- **Version**: 0.8.22. **Tests**: `tests/phase62_unit.py`.

## Phase 61 - Optionaler NDP-Proxy für Shared-/64 (umgesetzt)

- **IPv6-Server**: Option **NDP-Proxy** pro Interface mit WAN-Upstream-Auswahl
  (oder automatisch). Erlaubt LAN-Clients im selben `/64` wie das WAN
  (Provider-Router teilt das Präfix on-link aus), inkl. Validierung, Netplan-
  `/128`-Adressen und expliziten Link-Scope-Routen.
- **ndppd**: Managed Service `scutarius-ndppd.service`, `/etc/ndppd.conf`,
  Konfigtest, Backup/Restore/Rollback, Dienststatus im DHCP-Tab; Paket in
  Installer.
- **Version**: 0.8.21. **Tests**: `tests/phase61_unit.py`.

## Phase 60 - UI-/Diagnose-Verbesserungen (umgesetzt)

- **Theme**: Sonne/Mond-Symbole ohne Text; **DHCPv4**: DNS/NTP/Gateway/Domain/MTU
  pro Interface; **Logs**: Audit-Tab unter Logs, Dienst/Journal/Syslog,
  Regex-Filter, Follow-Mode, Ladeanzeige, Suricata-Blocks im Block-Log;
  **Torch**: eigener JS-Helper (behebt leere Tabelle), Interface-/IP-/Port-/
  Proto-/Limit-Filter; **IP-Scan**: Discovery-Tabelle antwortender IPs inkl.
  NetBIOS-Name/MAC/Hersteller.
- **Version**: 0.8.20. **Tests**: `tests/phase60_unit.py`.

## Phase 59 - Audit-Log als eigener Tab (umgesetzt)

- **System → Audit-Log**: eigener Tab mit aufbereiteter Tabelle (Zeit,
  Benutzer, Bereich-Badge, Aktion mit Label, IP, Details), Suche und
  Zeilenauswahl; Rohtext-Pre aus „Steuerung“ entfernt.
- **Version**: 0.8.19. **Tests**: `tests/phase59_unit.py`.

## Phase 58 - Benutzer-Add-Panel an der Tabelle (umgesetzt)

- **GUI**: **+ Hinzufügen** bei **System → Benutzer & Rollen** liegt direkt an
  der GUI-Benutzer-Tabelle; Klick öffnet das Eingabeformular darüber, keine
  separate Button-Karte mehr.
- **Version**: 0.8.18. **Tests**: `tests/phase58_unit.py`.

## Phase 57 - Torch/Conntrack: Accounting und Top-Verbindungen (umgesetzt)

- **Conntrack-Accounting** wird persistent und zur Laufzeit aktiviert, sodass
  Paket-/Byte-Zähler in den Top-Verbindungen erscheinen; `torch-data` hat
  längeren Timeout und `/proc/net/nf_conntrack`-Fallback bei fehlendem/fehlerhaftem
  `conntrack`-Kommando.
- **Version**: 0.8.17. **Tests**: `tests/phase57_unit.py`.

## Phase 56 - GUI-Update (umgesetzt)

- **System → Update**: Versionsprüfung gegen GitHub `Inboxes-CIG/Scutarius`
  `main`; Installationsbutton bei neuerer Version; Hintergrundinstallation als
  transiente systemd-Unit mit Statusdatei/Log und automatischer Seiten-
  aktualisierung; archivierte Quellprüfung, Pre-Installationsbackup durch
  `install.sh --update`, Konfigurationserhalt.
- **Version**: 0.8.16. **Tests**: `tests/phase56_unit.py`.

## Phase 55 - Geo-IP nur für eingehende Verbindungen (umgesetzt)

- **Richtung**: Geo-IP (Blocklist/Allowlist) prüft nur noch eingehende neue
  Verbindungen anhand der Quell-IP (`ct state new`) in `input`/`forward`;
  Ziel-Prüfungen und `output`-Regeln entfallen. Ausgehende Verbindungen und
  Antwortpakete bestehender Verbindungen bleiben unberührt, Whitelist und
  lokale Allowlist-Ausnahmen bleiben wirksam.
- **Version**: 0.8.15. **Tests**: `tests/phase55_unit.py`.

## Phase 54 - Geo-IP-Whitelist (umgesetzt)

- **Whitelist**: Einzelne IPs/CIDRs (IPv4/IPv6, kein `/0`, max. 256) werden im
  Geo-IP-Filter immer erlaubt – unabhängig davon, ob Blocklist oder Allowlist
  aktiv ist, als eingehende Quelle (seit Phase 55 nur eingehende neue Verbindungen). Private/LAN-/VPN-Netze bleiben zusätzlich
  ausgenommen; die Whitelist gilt nur für Geo-IP.
- **GUI**: Textfeld und Status im Tab **Geo-IP**, Persistenz in `geoip.json`,
  Firewall-Apply und Audit.
- **Version**: 0.8.14. **Tests**: `tests/phase54_unit.py`.

## Phase 53 - Externer GUI-Zugriff und Block-Log (umgesetzt)

- **Externer GUI-Zugriff**: System-Tab **GUI-Zugriff** mit Quell-IP/CIDR-Liste
  (IPv4/IPv6, kein `/0`), WAN-Firewall-Accepts je Quelle, Listener bindet nur
  bei aktivem Zugriff auf `0.0.0.0`/`::`, Moduswechsel mit kurzem WebGUI-
  Neustart, `verify.sh`-Prüfung.
- **Block-Log**: `/logs?tab=blocks` zeigt nftables-Drops/Regelereignisse aus dem
  Kernel-Journal mit Grund (Blockliste, Geo-IP, Gruppen, Standardregeln,
  Policies, Filterregel-Label), Quelle/Ziel/Ports/Interface, Suche und
  Ratenbegrenzung (60/min Burst 120 pro Regel).
- **Version**: 0.8.13. **Tests**: `tests/phase53_unit.py`.

## Phase 52 - Geo-IP-Allowlist (umgesetzt)

- **Filtermodus**: Blocklist (ausgewählte Länder blockieren) oder Allowlist
  (nur ausgewählte Länder zulassen); private/LAN-/VPN-/Link-Local-Netze bleiben
  ausgenommen. Allowlist greift je IP-Familie erst mit geladenen Feeds
  (Fail-open, kein Lockout) und warnt in der GUI.
- **Version**: 0.8.12. **Tests**: `tests/phase52_unit.py`.

## Phase 51 - FQDN statt fw01 und eigener TOTP-Tab (umgesetzt)

- **FQDN-Standardwerte**: TOTP-Issuer (`<FQDN> VPN`), RADIUS-NAS-ID,
  Site-to-Site-Lokale-ID und PKI-CA-Prefill verwenden die konfigurierte FQDN
  statt `fw01`; bestehende explizite Werte bleiben unverändert.
- **TOTP-Tab**: OpenConnect hat getrennte Tabs RADIUS und TOTP; alte
  `?tab=auth`-URLs funktionieren weiter.
- **Version**: 0.8.11. **Tests**: `tests/phase51_unit.py`.

## Phase 50 - Suricata-Start auf langsamen CPUs (umgesetzt)

- **Timeout-Fix**: Suricata-Startwartezeit von 50 s auf 300 s erhöht (Env
  `SCUTARIUS_SURICATA_READY_TIMEOUT`), Log-Tail per Seek, längere Timeouts für
  `suricata -T`, `suricata-update`, Reload, Web-Apply (900 s) und Regelupdate
  (1560 s). 100 % CPU während des Regel-Ladens ist normal und führt nicht mehr
  fälschlich zu Rollback/„Suricata nicht bereit“.
- **Version**: 0.8.10. **Tests**: `tests/phase50_unit.py`; VM-Live.

## Phase 49 - OpenConnect-Gruppenfilter im Input und VPN-DNS (umgesetzt)

- **Gruppenfilter** wirken jetzt auch in der Input-Chain: explizite Regeln wie
  UDP/TCP 53 auf eine Firewall-IP öffnen den Dienst für die Gruppe, auch bei
  Default-Deny; Built-in SSH bleibt erhalten.
- **dnsmasq** lauscht bei aktivem OpenConnect zusätzlich auf `vpns*`
  (`interface=vpns*`, `bind-dynamic`) und wird bei jedem OpenConnect-Apply
  aktualisiert.
- **Version**: 0.8.9. **Tests**: `tests/phase49_unit.py`; VM-Live mit
  Dummy-`vpns0`/Netns.

## Phase 48 - Aufbereitete Suricata-EVE-Ansicht (umgesetzt)

- **EVE-Log-Tab** auf `/ids`: 300 neueste Events aus `eve.json` (ohne stats,
  stats gezielt max. 50) mit typspezifischen Zusammenfassungen, Filtern nach
  Event-Typ/Quelle/Ziel/Volltext und aufklappbarem pretty Roh-JSON.
- **Tail-Reader**: rückwärts, skip stats vor JSON-Parsing, 64-MB-Limit; auch
  Alerts nutzen ihn.
- **Version**: 0.8.8. **Tests**: `tests/phase48_unit.py`; VM-Live mit realem
  eve.json.

## Phase 47 - systemd-resolved deaktivieren und /etc/resolv.conf (umgesetzt)

- **Resolver**: `systemd-resolved.service/.socket` werden gestoppt,
  deaktiviert und maskiert; `/etc/tmpfiles.d/systemd-resolve.conf` verhindert
  das Wiederanlegen des Stub-Symlinks; `/etc/resolv.conf` wird statisch aus WAN-
  DNS bzw. den konfigurierten DNS-Upstreams geschrieben (max. 3 Nameserver).
- **Installer/Apply/Verify**: `resolver-apply` in `install.sh` (auch
  `--update`), automatisch bei jedem Netzwerk-Apply, Prüfungen in `verify.sh`.
- **Version**: 0.8.7. **Tests**: `tests/phase47_unit.py`; VM-Live
  (`resolv.conf` statisch, tmpfiles-Test, Auflösung).

## Phase 46 - ACME mit aktivem Port-80-DNAT (umgesetzt)

- **Automatischer Port-80-Bypass**: Vor certbot HTTP-01 werden passende
  TCP/80-DNAT-Regeln (User-dstnat + Legacy-Portforwards) live pausiert und
  eine temporäre Input-Accept-Regel gesetzt; nach Ausstellung/Erneuerung stellt
  `apply_firewall()` den unveränderten State exakt wieder her (inkl.
  Fehler-Fallback).
- **GUI**: Erfolgsmeldungen nennen pausierte/wiederhergestellte NAT-Regeln;
  PKI-Seite erklärt die Automatik.
- **Version**: 0.8.6. **Tests**: `tests/phase46_unit.py`; VM-Live Roundtrip mit
  Port-80-DNAT-Regel.

## Phase 45 - Geo-IP-Ländersuche und Suricata-Systemd-Warnung (umgesetzt)

- **Geo-IP-Ländersuche**: Suchfeld filtert live nach deutschem/englischem
  Ländernamen und ISO-Code (lokalisierte Anzeige, Leerhinweis, robustes
  Ausblenden); statische Assets mit Versions-Query gegen Browser-Cache.
- **Suricata**: Lokale Unit `/etc/systemd/system/suricata.service` ohne
  PIDFile ersetzt die Paket-Unit als wirksamen Schutz vor der wiederholten
  systemd-Warnung zu `/var/run`; Installer, Root-Helfer und Backups pflegen sie.
- **Version**: 0.8.5. **Tests**: `tests/phase45_unit.py`; VM-Live
  (`daemon-reload` ohne Warnung, Geo-IP-Suche).

## Phase 44 - Standardregeln einzeln in der GUI und Geo-IP-Komfortfunktion (umgesetzt)

- **Default-Regeln in der GUI**: Die eingebauten Standardregeln stehen als
  einzelne Zeilen mit Badge **Standard** in der Filter-Tabelle und sind
  bearbeitbar, deaktivierbar und entfernbar; **Standardregeln wiederherstellen**
  ergänzt fehlende Defaults. Neue Filterfelder: `icmp_types`, `hoplimit`,
  `proto=hip`, `@bad_ipv6`. Migration Schema 25.
- **Geo-IP**: Speichern mit aktiviertem Filter lädt fehlende Länder-Feeds
  automatisch und wendet die Firewall an; klare Warnhinweise bei deaktiviertem
  Filter, fehlenden Ländern oder fehlenden Netzen.
- **Version**: 0.8.4. **Tests**: `tests/phase44_unit.py`; VM-Live (GUI-Bearbeitung,
  Geo-IP-Autosave DE, nft -c, Drop-Test, Schema 25).

## Phase 43 - Geo-IP, mehrere WAN-IPs, OpenConnect-Bind-IP und Installer (umgesetzt)

- **Geo-IP**: Seite `/geoip` mit Länderauswahl (ISO-3166-1, Suche),
  Aktivierung und **Geo-IP aktualisieren**; ipdeny.com-Feeds (IPv4/IPv6),
  nftables-Sets `geo_ipv4`/`geo_ipv6` mit automatischen Drops, täglicher Timer
  `scutarius-geoip.timer`, State `geoip.json` (Schema 24), Backup/Restore.
- **Mehrere WAN-IPs**: mehrere IPv4-/IPv6-Adressen pro Interface (auch zusätzlich
  zu DHCP); Auswahl `name: IP` in Firewall-/NAT-Feldern und als `ext_ip` für
  DNAT; Anzeigename wird respektiert.
- **OpenConnect**: optional `bind_ip` (`listen-host`); Firewall-Freigabe nur
  für diese Ziel-IP, sodass Port 443 auf anderen WAN-IPs frei bleibt.
- **Installer**: alle Erststart-Felder plus DHCPv4-Bereich/Lease und DNS-
  Upstreams; schreibt übernommenen `interfaces.json` und wendet Netplan,
  Firewall und dnsmasq an; GUI-Ersteinrichtungsassistent entfernt (`/installer`
  leitet auf `/interfaces`).
- **Default-Firewall**: Eigene Basisregeln (`bad_ipv6`, invalid,
  established/related, UDP-Traceroute, DHCPv6-Client, ICMPv6, HIP,
  Hop-Limit-1-Drop, bad-IPv6-Forward-Drops, WAN-Drop ohne DSTNAT).
- **Version**: 0.8.3. **Tests**: `tests/phase43_unit.py`, aktualisierte
  Phase-23/25/32/33/41/42-Tests; VM-Live (Update, Geo-IP-Roundtrip DE, nft -c,
  HTTP DE/EN, State-Erhalt).

## Phase 42 - Virtuelle NICs / virtio bei der Ersteinrichtung (umgesetzt)

- **Virtio-Autoneg**: `ethtool_autoneg_supported()` im generierten L2-Helfer
  prüft die Unterstützung vor `ethtool -s ... autoneg on`; virtuelle NICs
  (Proxmox/KVM `ens18`) überspringen den Aufruf, statt die Ersteinrichtung
  abzubrechen. Manuelles Speed/Duplex bleibt bei Nichtunterstützung ein
  klarer Fehler. Produktversion 0.8.2.
- **Tests**: `tests/phase42_unit.py`.

## Phase 41 - Deutsch/Englisch, Umlaut-Fix und Standard-Blocklisten (umgesetzt)

- **Installer-Sprache**: Standard **Englisch**, `--de` für Deutsch (Hilfe,
  Assistent, Validierung, Zusammenfassung, Abschlussprüfung), `--en` wieder
  Englisch; identische Funktionen und Sicherheitsprüfungen in beiden Sprachen.
- **WebGUI-Sprache**: **DE/EN**-Umschalter auf allen Seiten inkl. Login;
  Cookie `scutarius_lang`, Standard Deutsch, vollständige englische
  Template-/Laufzeitübersetzungen (`i18n.py`, `i18n_catalog.py`), sprachabhängige
  JavaScript-Meldungen.
- **Umlaute**: `?`-Ersatzzeichen in der IDS-Kategorienansicht behoben;
  UTF-8-Prüfung für alle Templates.
- **Blocklisten**: Übliche Listen (FireHOL Level 1, Spamhaus DROP/DROPv6,
  abuse.ch Feodo Tracker) sind **deaktiviert vorkonfiguriert**; Migration
  Schema 23 ergänzt sie bei leerem State, ohne bestehende Listen zu ändern.
- **Suricata-Fix**: `categories_still_alert()` ignoriert `noalert`-Regeln
  (`flowbits:noalert`/`noalert`), die `suricata-update --drop-conf` absichtlich
  als `alert` belässt; Drop-Kategorien wie `ET EXPLOIT`, `ET EXPLOIT_KIT` und
  `ET MALWARE` lassen sich damit zuverlässig umstellen.
- **Versionierung**: Produktversion **0.8.1**, künftig nur Patch-Stelle erhöhen.
- **Tests**: `tests/phase41_unit.py`; Installer-Hilfe Englisch/Deutsch,
  i18n-Transformation, Standard-Blocklisten und Migration v23.

## Phase 40 - IP-Blocklisten und Regel-Kategorieverwaltung (umgesetzt)

- **IP-Blocklisten**: neue Seite `/blocklists` mit HTTP/HTTPS-Quellen
  (IPv4/IPv6), Vorlagen (FireHOL Level 1, Spamhaus DROP/DROPv6, abuse.ch
  Feodo Tracker), Toggle/Löschen/Anlegen und **Quellen aktualisieren**.
  `blocklists.py` validiert URLs/Familien, parst IP-/CIDR-/Hosts-Listen und
  ignoriert private/reservierte/loopback/link-local/multicast-Netze;
  `roothelper.blocklist_update()` lädt aktive Feeds, persistiert
  `blocklists.json` (0600 scutarius) und wendet die Firewall mit Rollback an.
  `rules.render_firewall()` erzeugt `bl_ipv4`/`bl_ipv6`-Sets und automatische
  Drop-Regeln in `input`/`forward`/`output`. Timer
  `scutarius-blocklists.timer` aktualisiert täglich.
- **Regelkategorie-Drop-Overrides**: `/ids`-Tab **Regelkategorien** zeigt
  aktive Basiskategorien (ET/GPL/SURICATA) mit Anzahl/Empfehlung; Auswahl
  landet in `suricata.json` v3 `drop_categories`, wird als
  `/etc/suricata/drop.conf` gerendert und im Offline-Basissatz sowie beim
  Regelupdate über `suricata-update --drop-conf` angewendet. Migration
  Schema 22; `verify.sh` prüft State/Drop-conf/Timer/Blocklisten.
- **Tests**: `tests/phase40_unit.py`; Live-Prüfung auf VM (Kategorie `ET CNC`
  Drop-Roundtrip, lokale Test-Blockliste inkl. nftables-Sets/Regeln,
  Deaktivieren/Löschen, State-Restore).
