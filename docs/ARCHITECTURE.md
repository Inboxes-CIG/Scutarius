# Architektur

## Komponenten

| Komponente | Rolle | Ports |
|---|---|---|
| nftables | Zonen-Firewall (IPv4/IPv6), Filter-Chains, NAT (IPv4) | – |
| Suricata | IDS/IPS umschaltbar (Inline NFQUEUE 0 oder AF_PACKET alert-only), Custom-Regeln, ET-Open-Basissatz | - |
| WireGuard | Roadwarrior-VPN | UDP 51820 |
| strongSwan (charon) | IKEv1/IKEv2 LAN-to-LAN Site-to-Site (VTI route-based oder Policy-based; kein Roadwarrior) | UDP 500/4500, ESP, AH |
| OpenConnect (ocserv) | AnyConnect-kompatibler SSL-VPN-Server (standardmäßig deaktiviert), Gruppen-Policies, lokale/LDAP-/RADIUS-Auth und TOTP über PAM-Helfer, TUN `vpns*` | TCP/UDP 443 (WAN, nur wenn aktiviert) |
| OpenVPN | User-VPN (IPv4/IPv6, ohne Client-Zertifikate, Benutzername/Passwort + optionales TOTP) und Site-to-Site (Server mit Peer-Zertifikaten, ausgehende Clients mit Zertifikaten), Systemd-Dienste `scutarius-openvpn-*` | UDP/TCP 1194 (User), UDP/TCP 1195 (S2S) |
| dnsmasq | DHCP-Server + DNS für LAN/DMZ/IoT | UDP 67, UDP/TCP 53 |
| scutarius | WebGUI (FastAPI/uvicorn), lauscht auf Management-IP; Rollen/Audit/Dashboard/System | TCP 8443 |
| chrony | NTP-Client/-Server (System-Tab) | UDP 123 (nur für Allow-Netze) |
| keepalived | VRRP-Instanzen aus `interfaces.json` (`vrrp`) | IP-Protokoll 112 |
| mstpd / bridge-stp | RSTP-User-Space-STP für `stp_mode=rstp` | – |
| scutarius-l2-apply | L2-Runtime (ethtool, ARP, Bridge-VLANs, RSTP, Bond-LACP, VXLAN-DF) | – |
| fail2ban | SSH/GUI-Bruteforce-Schutz | – |

## Zonenmodell

`/etc/scutarius/interfaces.json` ist die Quelle der Wahrheit:

- feste Zonen `wan`, `lan`, `dmz`, `mgmt`
- Custom-Zonen (z. B. `iot`) mit Label, Farbe, Outbound-/Management-Schalter
- Interfaces: Ethernet (physisch, MAC-Match + optionaler MAC-Override), VLAN
  (`<parent>.<id>`), Bridge (Ports, STP/RSTP, Bridge-VLAN-Filtering), Bond
  (physische Slaves, LACP/Monitoring), VXLAN (IPv4/IPv6, DF, optional Bridge-
  Port/PVID)
- pro Interface: eine IPv4- und/oder IPv6-Adresse, DHCPv4/DHCPv6/SLAAC,
  MTU, ARP-Modus, optional DHCPv4-Server/DNS; Bridge-Ports/Bond-Slaves sind
  eigene Interface-Einträge ohne L3-Konfiguration
- Top-Level `vrrp`: VRRP-Instanzen (Interface, VRID, VIPs, Priorität,
  Intervall, Preempt, Version/Familie, Auth)
- Top-Level `dhcp_static` / `dns_static`: statische DHCP-Leases (Interface,
  MAC, IPv4, Hostname) und DNS-Einträge (Name, A/AAAA/CNAME, Wert)
- genau ein WAN-Interface; mindestens ein Management-Interface mit statischer
  IPv4-Adresse (GUI-Bindung)

Die Firewall wird daraus generiert:

- Management: SSH/GUI auf Zonen mit `management = true` (ohne Bridge-Ports/
  Bond-Slaves)
- Outbound: L3-Interfaces mit `zone.outbound = true` dürfen nach `wan0` + NAT
- DMZ/IoT → LAN ist standardmäßig blockiert; WAN → DMZ nur über spätere Ports
- DHCP/DNS-Ports werden pro aktiviertem Interface freigegeben
- VRRP: `iifname <if> ip protocol vrrp accept` bzw. `ip6 nexthdr vrrp`
  pro verwendetem Interface/Familie

## Paketfluss

```
WAN-Paket
  ├─ nftables chain "ips" (priority -10) → `queue flags bypass to 0` (Suricata)
  └─ nftables chain "forward" (priority 0, policy drop)
       ├─ ct state invalid        → drop
       ├─ ct established/related  → accept
       ├─ OpenConnect-Gruppenfilter: vpns* + ip saddr <Gruppen-Pool>
       │    ├─ Regel accept/drop/reject (Ziel/Proto/Port)
       │    └─ bei Standardaktion deny: Rest des Pools → drop
       ├─ <outbound-zone> → wan0  → accept + masquerade
       ├─ wg0 → wan0/lan0         → accept
       ├─ vpns* → wan0/LAN, LAN → vpns* → accept (OpenConnect)
       ├─ vti-* ↔ LAN (IPsec VTI), WAN ipsec in (Policy) → accept
       └─ Portfreigaben (DNAT)    → accept
```

Ein `accept` in der IPS-Chain beendet die Filter-Chain nicht: Suricata kann
Pakete inline verwerfen, die Policy wird trotzdem durchgesetzt.

Suricata hängt an **allen** weitergeleiteten Paketen. Die `bypass`-Option
sorgt dafür, dass der Verkehr weiterläuft, wenn der IPS-Prozess nicht
antwortet (fail-open). Regeln mit `drop` blockieren inline.

## Netzwerk-Engine

- **Adoption**: Der GUI-Wizard liest die bestehende Netplan-Konfiguration,
  schreibt `/etc/netplan/60-scutarius.yaml`, verschiebt die alten Dateien in ein
  Backup und wendet das Ergebnis mit Rollback-Timer an.
- **Apply**: Backup → Netplan schreiben → `netplan generate` → Rollback-Timer
  (120 s) → `keepalived -t`/`bash -n` Vorprüfung → Keepalived-/bridge-stp-/
  L2-Dateien + `scutarius-l2.service` schreiben → `netplan apply` → verwaiste
  VLAN/Bridge/Bond/VXLAN-Devices löschen → `scutarius-l2.service` ausführen →
  Firewall → Keepalived (Start bei VRRP, sonst Stop) → dnsmasq →
  Management-IP prüfen → Pending-Token.
- **Bestätigung**: GUI-Button oder `sudo scutarius-ctl net confirm <TOKEN>`.
- **Rollback**: stellt Netplan, `interfaces.applied.json`, `config.json`,
  dnsmasq, Firewall, Keepalived-Konfiguration, `bridge-stp.conf`,
  `scutarius-l2-apply`/Unit wieder her, löscht neu angelegte virtuelle Devices,
  wendet Netplan/L2/Firewall/Keepalived/dnsmasq erneut an und startet scutarius
  neu.
- **Management-IP**: Der Launcher `/usr/local/sbin/scutarius-serve` liest
  `management_ip` aus `config.json`; bei Änderung wird scutarius neu gestartet.

## Firewall-Modell

- `/etc/scutarius/filter-chains.json`: Namen eigener Chains (reguläre Chains)
- `/etc/scutarius/filter-rules.json`: Regeln mit Chain, Aktion
  (`accept/drop/reject/jump`), Proto, IPv4-/IPv6-CIDR oder Adressliste,
  Port, Ein-/Ausgangsinterface, Connection-State-Liste, Log-Flag, Kommentar
- `/etc/scutarius/nat-rules.json`: `srcnat` und `dstnat` (IPv4) mit optionalen
  IPv4-Adresslisten (`source_list`/`dest_list`), Quellfilter bei dstnat
- `/etc/scutarius/address-lists.json`: benannte Adresslisten (`lists`: Name,
  `ipv4`/`ipv6`, zusammengefasste Einträge, Beschreibung)
- `rules.py` rendert daraus:
  - nft-Sets `al_<name>` in `table inet fw` (und IPv4-Listen in `table ip nat`)
  - `input` (Policy DROP) mit Benutzerregeln **vor** den eingebauten Diensten
  - `forward` (Policy DROP) mit Benutzerregeln nach invalid-drop und vor
    established-accept/Zonen-/VPN-Regeln
  - `output` (Policy ACCEPT) mit Benutzerregeln
  - Custom-Chains als reguläre Chains, erreichbar per `jump`
  - `table ip nat`: System-Masquerade + benutzerdefinierte srcnat/dstnat;
    dstnat erzeugt automatisch Forward-Accept-Regeln (inkl. Quellfilter)
- Validierung: Chain-/Jump-Zyklen, Ports nur TCP/UDP, Adressfamilien,
  Listenzuordnung (Listen existieren, Familien passen, NAT nur IPv4),
  `nft -c` vor dem Anwenden; bei Fehlern stellt die GUI die vorherige
  State-Datei wieder her.

## OpenConnect (ocserv)

- `/etc/scutarius/openconnect.json`: globale Einstellungen (enabled, Port,
  IPv4-Fallbacknetz, optionales IPv6-ULA-Netz `ipv6_network`, DNS für IPv4/IPv6,
  Full-Tunnel-Fallback, Client-Limits)
- `/etc/scutarius/openconnect-groups.json`: VPN-Gruppen mit eigenem IPv4-Pool,
  optionalem IPv6-Pool (`ipv6_network`), Full/Split Tunnel
  (`routes`/`no_routes` für IPv4/IPv6), optionalem DNS, Standardaktion +
  Filterregeln (IPv4/IPv6, `icmpv6`), LDAP-Gruppen-Mapping sowie (Phase 5)
  RADIUS-`Filter-Id`/`Class`-Werten und `totp_required`
- `/etc/scutarius/openconnect-ldap.json`: LDAP/AD-Einstellungen und explizite
  Benutzerzuordnungen
- `/etc/scutarius/openconnect-radius.json` (Phase 5): RADIUS-Client-Einstellungen,
  Secret und explizite Benutzerzuordnungen
- `/etc/scutarius/openconnect-totp.json` (Phase 5): TOTP-Secrets pro Benutzer
- `openconnect.py` validiert alles und rendert:
  - `/etc/ocserv/ocserv.conf` (`auth = "pam"`, `device = vpns`, TLS/DTLS-Port,
    `config-per-group = /etc/ocserv/config-per-group/`,
    `default-group-config = .../vpn-default`, globale Fallback-Routen/DNS;
    optional `ipv6-network = <global>` + `ipv6-subnet-prefix = 128`)
  - `/etc/ocserv/config-per-group/vpn-<gruppe>` (IPv4-Pool/-Netmask, optional
    IPv6-Pool + `ipv6-subnet-prefix = 128`, Routen, no-route, DNS)
  - `/etc/ocserv/auth.json` (Gruppen/GIDs inkl. TOTP-/RADIUS-Profil, LDAP-,
    RADIUS-Konfiguration inkl. Secrets und Benutzerzuordnungen, TOTP-Secrets,
    `local_passwd_file`; root 0600)
  - `/etc/pam.d/ocserv` (`pam_exec.so expose_authtok seteuid` →
    `/usr/local/sbin/scutarius-vpn-auth`, `pam_permit.so` für account)
- PAM-Helfer `scutarius-vpn-auth` (root, `/usr/bin/python3` + `python3-ldap3`,
  TOTP/RADIUS in stdlib): prüft lokale Benutzer gegen `/etc/ocserv/ocpasswd`
  (libcrypt), authentifiziert RADIUS (RFC 2865 Access-Request/User-Password,
  Response-Authenticator, Filter-Id/Class- und explizite Gruppenauflösung)
  und LDAP/AD (Service-Bind → Benutzer-Suche → Benutzer-Bind → Gruppensuche
  `member`/`uniqueMember`/`memberUid`), löst die VPN-Gruppe auf (explizite
  Zuordnung → Gruppen-Mapping in Gruppenreihenfolge → Standardgruppe),
  verifiziert TOTP bei `totp_required` (Passwort+Code) und pflegt einen
  NSS-`extrausers`-Stub (`/var/lib/extrausers/passwd|group`, primäre Gruppe
  `vpn-<gruppe>`) für `getpwnam()`/`getgrouplist()` in ocserv. Dynamische
  Benutzer erhalten UIDs ab 60000; lokale/explizite Benutzer 50000+;
  Gruppen-GIDs 40000+.
- Root-Helper: `ocserv-apply` (Zertifikat/ocpasswd/Extrausers/PAM/Auth-JSON/
  Config-per-Group schreiben, `ocpasswd`-Migration `*` → `vpn-default`,
  `ocserv -t`, Drop-in `10-scutarius-startlimit.conf`, Dienst starten/stoppen,
  Firewall neu laden, vollständiger Datei-Rollback bei Fehler),
  `ocserv-status` (Dienst, Zertifikat, lokale Benutzer mit Gruppe,
  `occtl`-Sitzungen inkl. Gruppe), `ocserv-user-set` (Passwort per stdin +
  Gruppe per `ocpasswd -g`; leer = nur Gruppe ändern), `ocserv-user-delete`
  (inkl. Trennen aktiver Sitzungen), `ocserv-ldap-test` (ruft
  `scutarius-vpn-auth --test`), `ocserv-radius-test` (ruft
  `scutarius-vpn-auth --test-radius`)
- `rules.py`: bei aktiviertem OpenConnect WAN TCP/UDP-Port, SSH auf `vpns*`,
  Gruppen-Filterregeln (`vpns*` + IPv4-/IPv6-Gruppen-Pool; `ip6 nexthdr
  ipv6-icmp` für `icmpv6`; Default-Deny für beide Pools) vor den allgemeinen
  Regeln, Forward `vpns*` → WAN/LAN und LAN → `vpns*` (inet, IPv4/IPv6);
  Legacy-NAT schließt das OpenConnect-Netz ein. Bei aktivem IPv6 entsteht
  `table ip6 nat` mit Masquerade des globalen OpenConnect-IPv6-Netzes pro WAN.
- Self-signed Zertifikat unter `/etc/ocserv/ssl/` (`server.crt`, `server.key`
  0640 `root:ocserv`); lokale Benutzer in `/etc/ocserv/ocpasswd` (0640
  `root:ocserv`)
- ocserv vergibt pro Client TUN-Geräte `vpns0`, `vpns1`, … → Firewall nutzt
  die Wildcard `vpns*`

## GUI-Fundament (Phase 1)

- **Rollen/Auth**: `security.py` verwaltet `users.json` (scrypt-Hash, `role`,
  `created`); Rollen `admin`/`operator`/`readonly`. Middleware löst die Rolle
  pro Request aus `users.json` auf, blockiert `/system*` für Nicht-Admins und
  alle POSTs (außer `/logout`) für Read-only. Session-Token bleibt signiert;
  Rolle wird nicht in den Token geschrieben.
- **Audit**: `security.audit_log()` schreibt JSON-freie Textzeilen nach
  `/var/log/scutarius/audit.log` (Login, generischer POST-Audit in Middleware,
  explizite Benutzer-/NTP-/Zertifikats-/Power-Events).
- **Dashboard**: `main.py` `/api/dashboard` ruft Root-Helfer `dashboard-data`
  (CPU `/proc/stat`, Meminfo, Diskstat, `/sys/class/net/*/statistics`,
  Prozesse `/proc/<pid>/{stat,status,cmdline}`) und berechnet Raten/CPU-%
  per Delta im Web-Prozess (Lock, 1 s Cache). Template/JS zeichnen Sparklines
  auf Canvas, aktualisieren alle 2 s.
- **NTP**: `systemconf.py` validiert `ntp.json` und rendert
  `/etc/chrony/sources.d/scutarius.sources` + `/etc/chrony/conf.d/scutarius.conf`;
  Root-Helfer `ntp-apply` verschiebt die Ubuntu-Standardquelle, prüft mit
  `chronyd -p`, startet chrony neu, lädt die Firewall neu und rollt bei
  Fehler Dateien+chrony zurück. `rules.py` öffnet UDP 123 in `input` für
  Allow-Netze (`ip`/`ip6 saddr <CIDR> udp dport 123 accept`).
- **Zertifikatsspeicher**: `/etc/scutarius/certificates/<id>/` (root 0700/0600)
  mit `cert.pem`, `key.pem`, `meta.json`; Root-Helfer `cert-list/-generate/
  -import/-delete` nutzt OpenSSL (Passungsprüfung Zertifikat↔Key).
- **Konto**: `/account` (GET für alle Rollen) und `/account/password` (POST,
  auch für Read-only erlaubt, CSRF + aktuelles Passwort) für das eigene
  Passwort; `/system/users/*` bleibt Admin-only.
- **Power**: Root-Helfer `system-power` (Whitelist reboot/poweroff) plant
  `sleep 2; systemctl <action>` als transiente systemd-Unit.
- **Migrationen**: `migrations.py` (`schema.json`, aktuell Version 3;
  Backups in `migration-backups/`), läuft beim App-Import und im
  Provisioning; Version 1 ergänzt Rollen/`created` in `users.json` und legt
  `ntp.json` an; Version 2 hebt `interfaces.json` auf Version 3 (L2-Felder,
  `vrrp`-Liste); Version 3 hebt auf Version 4 (`dhcp_static`, `dns_static`)
  und sichert die Datei jeweils mit.
- **Theme**: `static/theme.js` setzt `data-theme` (hell/dunkel) vor dem ersten
  Rendern aus `localStorage` bzw. `prefers-color-scheme`; `style.css` enthält
  beide Paletten über CSS-Variablen. Dashboard-Sparklines lesen ihre Farben
  aus den CSS-Variablen und zeichnen bei Theme-Wechsel neu.

## Interfaces/L2 und VRRP (Phase 2)

- `interfaces.py` normalisiert `interfaces.json` v4 inkl. Ethernet-, VLAN-,
  Bridge-, Bond-, VXLAN- und VRRP-Feldern, prüft Mitgliedschaften/MTU-Grenzen/
  Zyklen/Adressfamilien und rendert Netplan, dnsmasq, Keepalived, L2-Skript
  und `bridge-stp.conf`.
- **Netplan** deckt Ethernet/VLAN/Bond/Bridge/VXLAN-Grundkonfiguration ab
  (MTU, MAC, Bond-Parameter, Bridge-STP/Priorität). Nicht von Netplan
  unterstützte Optionen setzt der L2-Helfer:
  - ethtool `-s` (Speed/Duplex/Autoneg) und `-A` (Pause) pro physischer NIC
  - ARP-Modi über `/proc/sys/net/ipv4/conf/<if>/*` und `ip link set arp off/on`
  - Bridge-VLAN-Filtering über `bridge vlan add/del` (PVID/untagged/tagged,
    Ethertype 802.1Q/802.1ad; beim Abschalten Reset auf VID 1)
  - Loop-Protect als `bridge link set guard on` + `mstpctl setbpduguard`
  - RSTP über `bridge-stp.conf` (`MSTP_BRIDGES` = RSTP-Bridges,
    `MANAGE_MSTPD='y'`), `stp_state=2`, `mstpctl setforcevers rstp`,
    Priorität/4096; Kernel-STP bleibt für `stp_mode=stp`
  - Bond-LACP `lacp_active`/`ad_user_port_key` via `ip link set type bond`
  - VXLAN `df set|unset` via `ip link set type vxlan`
- **Keepalived**: `render_keepalived()` erzeugt `vrrp_instance`-Blöcke;
  VRRPv2 IPv4 (none/PASS/AH), VRRPv3 IPv4/IPv6 ohne Auth (`native_ipv6` für
  IPv6); Validierung mit `keepalived -t`; nur bei Instanzen aktiviert.
- **Orphan-Cleanup**: Root-Helper vergleicht alte/neue virtuelle Interface-
  Namen und löscht entfernte Devices per `ip link del`, weil networkd
  obsolete `.netdev`-Dateien entfernt, vorhandene Devices aber nicht immer.
- **dnsmasq**: `render_dnsmasq()` validiert/rendert statische DHCP-Leases
  (`dhcp-host`) und DNS-Einträge (`host-record` für A/AAAA, `cname` für
  Aliase) zusätzlich zu Interfaces, Ranges und Upstreams; bei statischen
  DNS-Einträgen ohne aktives DNS/DHCP-Interface wird dnsmasq ebenfalls
  konfiguriert/gestartet. Firewall öffnet DNS weiterhin nur auf Interfaces mit
  `dns.enabled`, DHCP nur auf Interfaces mit aktivem DHCP-Server.
- **Theme/UI**: Hinzufügen-Dialog zeigt dank globalem `[hidden]`-CSS-Schutz
  ausschließlich das gewählte Typ-Formular; Hell-/Dunkel-Theme ist auf allen
  Seiten inkl. Login umschaltbar (`theme.js`, Topbar-Button).
- **RSTP-Paket**: `mstpd` 0.2.0 liegt als gepinntes `.deb` unter
  `provision/vendor/` (nicht im Resolute-Index) und wird im Provisioning
  installiert.

## Firewall/NAT und Adresslisten (Phase 3)

- **Adresslisten**: `rules.normalize_address_lists()` validiert Name/Familie/
  Einträge, fasst Netze mit `ipaddress.collapse_addresses` zusammen und
  begrenzt auf 256 Einträge. Sets werden als `al_<name>` mit `flags interval`
  gerendert; IPv4-Listen zusätzlich in `table ip nat`, damit NAT-Regeln sie
  referenzieren können.
- **Filterregeln**: `normalize_filter_rule()` prüft Chain (`input`, `forward`,
  `output`, Custom), Aktion/Jump, Proto, Quelle/Ziel (CIDR oder Liste),
  Interface-Muster, CT-State und Ports. `forward`-Benutzerregeln werden im
  Template zwischen `ct state invalid drop` und `ct state established,related
  accept` eingefügt. Logging nutzt `log prefix "scutarius: <desc> "`; die
  Custom-Chain-Jump-Zyklusprüfung bleibt erhalten.
- **NAT**: `normalize_srcnat()`/`normalize_dstnat()` unterstützen IPv4-
  Adresslisten und Quellfilter; IPv6-Listen werden abgelehnt. DNAT erzeugt
  die Forward-Accept-Regel mit demselben Quellfilter.
- **Apply/Rollback**: GUI-Routen validieren zuerst, speichern die State-Datei
  und rufen `firewall-apply` (Root-Helfer). Der Root-Helfer lädt
  `address-lists.json` bei jedem Firewall-Render (auch Interface-/NTP-Apply),
  prüft mit `nft -c` und wendet atomar an; bei Fehler wird die vorherige
  State-Datei wiederhergestellt. GUI: Tabs Filter/NAT/Adresslisten mit
  Regel-Edit und Listen-Edit.
- **NAT-Edit/Reihenfolge**: `srcnat_from_form()`/`dstnat_from_form()` und die
  Update-Routen ersetzen Regeln per ID; `/firewall/reorder` akzeptiert eine
  vollständige ID-Liste für `filter`, `srcnat` oder `dstnat`, prüft
  CSRF/Session und Mengengleichheit, speichert die neue Reihenfolge und ruft
  `firewall-apply` (Rollback der State-Datei bei Fehler). Die GUI-Tabellen
  (`data-sortable`) nutzen Griff-Drag-and-Drop und ▲/▼-Buttons; die
  Filter-Reihenfolge wirkt je Chain, die NAT-Arrays direkt auf die
  nft-Reihenfolge in Prerouting/Postrouting.

## Routing (FRR) und QoS (tc) (Phase 4)

- **Routing-State/Renderer** (`routing.py`): normalisiert statische Routen,
  Prefix-/Community-Listen, Route-Maps, BGP, OSPFv2 und OSPFv3 inklusive
  Familienprüfung, Eindeutigkeit, Bereichsgrenzen und Referenzprüfung
  (verwendete Listen/Route-Maps, Route-Map-Sequenzen, BGP-Prefix-Listen und
  OSPF-/OSPFv3-Area-Filter inkl. Familien-/Eindeutigkeitsprüfung).
  `render_frr()` erzeugt die vollständige integrierte FRR-Konfiguration
  (`frr version 10.5`, Prefix-/Community-Listen, Route-Maps, Static-Routen,
  BGP-Adressfamilien inkl. `neighbor ... prefix-list ... in|out`, OSPF/OSPFv3
  inkl. `area ... filter-list prefix ... in|out`, Top-Level-`interface`-Blöcke
  für OSPFv3, `line vty`). BGP-Passwörter werden nie in
  Formulare zurückgerendert; die GUI-Update-Route behält das Passwort bei
  leerem Feld und löscht es nur über `clear_password`.
- **FRR-Apply** (`roothelper.py` `routing-apply`): schreibt Kandidat
  `/etc/frr/scutarius-candidate.conf` (`frr:frr` 0640), prüft mit
  `vtysh -C -f`, sichert `/etc/frr/frr.conf` + `daemons` nach
  `/etc/scutarius/backups/routing-*`, aktiviert `bgpd/ospfd/ospf6d/staticd` in
  `/etc/frr/daemons`, schreibt `frr.conf` (`frr:frr` 0640), startet `frr`
  neu, wartet auf `active` und prüft `show running-config`. Bei Fehler
  Rollback + Neustart. Drop-in `10-scutarius-startlimit.conf` setzt
  `StartLimitIntervalSec=0` für `frr.service`, damit schnelle
  GUI-Änderungen nicht ins Start-Limit laufen. `routing-status` liefert
  BGP-/OSPF-/OSPFv3-Summaries und Kernel-Routen für die GUI.
- **QoS-State/Renderer** (`qos.py`): normalisiert Interface-Raten und Klassen
  (Priorität 0–7, Rate/Ceil, Summe ≤ Egress, genau eine Standardklasse,
  CIDR-Match gleicher IP-Familie, max. 32 Klassen) und rendert ein
  idempotentes Bash-Skript: Qdisc-Reset auf allen bekannten Interfaces +
  `wg0`, HTB-Root `1:` mit Default-Klasse, Root-Klasse `1:1`, Kindklassen
  `1:10, 1:20, ...`, `fq_codel`-Leaves, Flower-Filter für Quell-/Zielnetze,
  Ingress-Qdisc `ffff:` mit `u32`/Police-Drop. `qos-apply` prüft mit
  `bash -n`, schreibt `/usr/local/sbin/scutarius-qos-apply` (0755) und
  `scutarius-qos.service` (oneshot, `StartLimitIntervalSec=0`, wanted by
  multi-user), aktiviert und startet den Dienst; bei Fehler Rollback.
- **GUI** (`main.py` + `routing.html`/`qos.html`): Tabs bzw. Formulare für
  alle CRUD-Operationen, CSRF-geschützt, normalisieren vor dem Speichern und
  rufen bei jeder Mutation den Root-Helfer auf; bei Fehler wird der vorherige
  State wiederhergestellt und die Fehlermeldung angezeigt. Lesende Ansichten
  (FRR-Status, tc-Laufzeit) kommen über `routing-status`/`qos-runtime`.
- **Tests**: `tests/phase4_unit.py` prüft Normalisierung, Fehlerfälle und
  Renderer; `tests/phase4_live.py` testet die komplette GUI/FRR/tc-Kette
  inklusive Kernel-Routen, Klasse/Filter/Police und Cleanup.

## OpenConnect Auth – RADIUS/TOTP (Phase 5)

- **State/Renderer** (`openconnect.py`): `normalize_radius_settings()` prüft
  Server (Hostname/IPv4/IPv6), Port, Secret (druckbares ASCII, 1–128),
  Timeout 1–15 s, Versuche 1–5, NAS-Identifier, Default-/Benutzergruppen und
  explizite Zuordnungen (max. 2000, casefold-eindeutig). TOTP-Funktionen
  normalisieren Base32-Secrets (≥ 10 Byte, kanonisch), generieren 160-Bit-
  Secrets, berechnen/verifizieren RFC 6238 (SHA1/6/30 s, ±1 Schritt) und
  bauen `otpauth://`-URIs; `normalize_totp_state()` validiert Benutzer,
  Secrets und Eindeutigkeit. `render_auth_config(groups, ldap, radius, totp)`
  ergänzt Gruppen um `radius_groups`/`totp_required`, bildet RADIUS-Benutzer-
  und Standardgruppen auf `vpn-<id>` ab und schreibt TOTP-Secrets als
  casefold-Map (`totp.secrets`) in `auth.json`.
- **PAM-Helfer** (`provision/helper/scutarius-vpn-auth`, eigener Code ohne
  App-Import): liest `auth.json`, trennt bei vorhandenem TOTP-Secret und
  gültigem 6-stelligem Suffix den Code vom Passwort (`split_totp_password`),
  prüft lokale Benutzer (libcrypt), sonst RADIUS (`radius_exchange`:
  RFC-2865-Paketbau, User-Password-Verschlüsselung, UDP-Timeout/Retries,
  Response-Authenticator-Prüfung, Filter-Id/Class/Default-Zuordnung) und
  danach optional LDAP; `finish_login` erzwingt `totp_required` vor
  `ensure_extrauser`. RADIUS-Passwort ist das Basis-Passwort (ohne TOTP).
  `--test-radius` prüft Server/Secret über einen Test-Access-Request.
- **Root-Helfer** (`roothelper.py`): lädt RADIUS/TOTP-State, prüft
  Systembenutzer-Kollisionen, synchronisiert `extrausers` inkl. expliziter
  RADIUS-Benutzer, rendert `auth.json` (root 0600) und legt das
  `ocserv.service`-Drop-in `10-scutarius-startlimit.conf` an
  (`StartLimitIntervalSec=0`, `reset-failed` vor Restart).
  `ocserv-apply`-Rollback umfasst weiterhin alle Dateien/Dienste.
- **GUI** (`main.py` + `openconnect.html`): neuer Tab **RADIUS & TOTP** mit
  RADIUS-Formular (Secret write-only, Testbutton), Benutzerzuordnungen,
  TOTP-Tabelle inkl. Secret/`otpauth`-URI/QR (QR über `qrcode` wie WireGuard)
  und Anlegen/Neu-Erzeugen/Löschen; Gruppenformular um `radius_groups` und
  `totp_required` erweitert; Grupplöschung prüft RADIUS-Referenzen. Routen:
  `/openconnect/radius`, `/openconnect/radius/test`,
  `/openconnect/radius/users/{add,delete}`, `/openconnect/totp/{add,regenerate,delete}`;
  alle mit CSRF und State-Rollback über `_apply_ocserv_file`.
- **Migration**: `CURRENT_SCHEMA = 5`; `_migrate_v5` legt
  `openconnect-radius.json`/`openconnect-totp.json` an und normalisiert
  bestehende Gruppen (fügt `radius_groups=[]`, `totp_required=false` hinzu),
  Backup unter `migration-backups/schema-before-5-*`.
- **Tests**: `tests/phase5_unit.py` (68 Checks inkl. RFC-6238-Vektoren,
  unabhängiger RADIUS-User-Password-Dekodierung, Response-Authenticator,
  Gruppenauflösung, Migration v5) und `tests/phase5_live.py` (86 Checks mit
  unabhängigem Fake-RADIUS-Server über UDP, echtem PAM-Helfer, GUI-CRUD,
  RADIUS+TOTP und vollständigem Cleanup).

## Suricata IDS/IPS und Regelverwaltung (Phase 6)

- **State** (`suricata.py`): `/etc/scutarius/suricata.json` Version 3 mit `mode`
  (`ips`/`ids`), `ids_interface` (validiert gegen Netzwerk-Interfaces, nicht
  `lo`), `rules` (max. 500), `disabled_sids` (max. 5000, je `sid`, `note`
  max. 160, `created_at`; sortiert, eindeutig, kein Konflikt mit
  Custom-Regel-SIDs) und `drop_categories` (max. 200 Kategorie-Präfixe). `normalize_state()` prüft Modus, Interface, eindeutige
  Regel-IDs/SIDs und Disable-Einträge; `normalize_rule()` validiert Aktion
  (`alert`/`drop`/`reject`/`pass`), Protokoll, Quelle/Ziel (`any`, CIDR,
  `$HOME_NET`/`$EXTERNAL_NET`), Ports/Ranges, Richtung, Meldung (keine
  `"`/`\`/`;`/Steuerzeichen), Optionen (kein `sid`/`rev`/`msg`, max. 1000) und
  SID `1000000–1999999`. `render_rule_line()` erzeugt die Suricata-Syntax,
  `render_custom_rules()` die Datei `/etc/suricata/rules/scutarius-custom.rules`
  (nur aktive Regeln), `ensure_custom_rule_file()` trägt sie idempotent unter
  `rule-files` in `/etc/suricata/suricata.yaml` ein, `base_sid_collisions()`
  findet Überschneidungen mit dem Basissatz. `collect_home_networks()` leitet
  `HOME_NET` aus den nicht-WAN-L3-Interfaces sowie aktivierten VPN-Pools und
  IPsec-`local_ts` (ohne Remote-Netze/Wildcards) ab; `update_home_net()` schreibt
  die aktive Zeile idempotent, `parse_home_net()` liest sie zurueck.
  `suggest_sid()` liefert die
  nächste freie SID. Für die SID-Deaktivierung erzeugen
  `render_disable_conf()`/`parse_disable_sids()` `/etc/suricata/disable.conf`
  bzw. lesen den SID-Satz; `active_rule_sids()`, `lookup_base_rules()` und
  `search_base_rules()` parsen den Basissatz (nur aktive Zeilen bzw. Lookup/
  Suche inkl. auskommentierter Regeln). `render_systemd_override()` erzeugt
  den Drop-in `suricata.service.d/override.conf` (`-q 0` für IPS,
  `--af-packet=<iface>` für IDS).
- **Firewall-Modus** (`rules.py`/`roothelper.py`): `render_firewall(...,
  suricata_ips=)` fügt im IPS-Modus die Chains `ips` (`hook forward priority
  -10`), `ips_input` (`hook input priority -10`) und `ips_output` (`hook
  output priority -10`) mit `queue flags bypass to 0` ein; lokaler
  Input-/Output-Traffic außer Loopback wird ebenfalls gequeued. Im IDS-Modus
  werden alle drei Chains weggelassen. `apply_firewall(state, suricata_mode=...)` und
  `_render_firewall_for(state, suricata_mode=...)` nutzen den State
  (`suricata.json`) oder einen expliziten Modus für Rollbacks; alle
  bestehenden Firewall-/Interface-/VPN-Apply-Pfade bleiben kompatibel.
- **Apply** (`suricata-apply`): aktualisiert `HOME_NET` aus den Interfaces und
  VPN-States und validiert die Kandidaten-YAML mit den Kandidatenregeln ueber
  `suricata -T -c <Kandidaten-YAML> -S /etc/suricata/rules/scutarius-candidate.rules`
  (ohne den 45-MB-Basissatz zu laden), prüft SID-Kollisionen, sichert Dateien nach
  `/etc/scutarius/backups/suricata-*`. Für SID-Disables vergleicht er den alten/
  neuen Satz und prüft, ob deaktivierte SIDs noch aktiv im Basissatz stehen;
  bei Bedarf erzeugt `_generate_suricata_base()` mit `suricata-update
  --offline --disable-conf <Kandidat> --no-test --no-reload -o <tmp>` aus dem
  ET-Open-Cache (~3–4 s) einen neuen Basissatz, prüft `active_rule_sids()`
  gegen die Disable-Liste und ersetzt `/var/lib/suricata/rules/suricata.rules`
  atomar (temporäre Rollback-Kopie). Danach werden Custom-Datei,
  `disable.conf`, `drop.conf`, YAML (bei Bedarf) und Override geschrieben,
  `daemon-reload`, `suricata` enable/restart und über MainPID +
  `/var/log/suricata/suricata.log` auf `Engine started.` gewartet
  (Regel-Ladezeit ~12 s). Reihenfolge: IPS → Restart/Listener zuerst, dann
  Firewall-Queue; IDS → Firewall ohne Queue zuerst, dann AF_PACKET-Restart.
  Rollback bei Fehler: Dateien inkl. Basissatz/Kopie wiederherstellen,
  Firewall im alten Modus anwenden, Dienst im alten Modus neu starten.
- **Status/GUI** (`main.py`, `ids.html`): `/ids` zeigt seit Phase 39 die
  Tabs **Status & Modus**, **Custom-Regeln**, **SID-Deaktivierung** und
  **Alerts** (`data-ids-tabs` in `app.js`). Custom-Regeln, Modusformular und
  SID-Deaktivierung (inkl. Basissatz-Suche) sind unverändert; der Alerts-Tab
  lädt bis zu 500 EVE-Alerts und filtert serverseitig nach Aktion, Quelle
  (IP/CIDR/Text) und Ziel. Die Tabelle zeigt SID/rev, Aktion, getrennte
  IP/Ports und Interface; fehlt `in_iface` (typisch bei NFQUEUE/IPS), wird es
  aus dem Quell- (dann Ziel-) Interface-Subnetz abgeleitet und mit `*`
  markiert. `suricata.py` stellt dafür `parse_eve_alerts()`,
  `resolve_alert_interfaces()` und `filter_alerts()` bereit; Root-Helfer
  `suricata-alerts` nutzt sie. Routen `/ids/mode`,
  `/ids/rules/{add,update,delete,toggle}`, `/ids/sids/{disable,enable}`,
  `/ids/categories` nutzen CSRF, `normalize_state` und State-Rollback bei
  Helper-Fehlern; Suche/Lookup laufen über Root-Helfer
  (`suricata-base-search`, `suricata-base-lookup`, `suricata-categories`).
  `suricata-update` nutzt `/etc/suricata/disable.conf` und
  `/etc/suricata/drop.conf` (Kategorie-Drop-Overrides).
- **Migration/Provisioning**: `CURRENT_SCHEMA = 7`; `_migrate_v6` legt
  `suricata.json` an, `_migrate_v7` hebt Version-1-States auf Version 2
  (`disabled_sids`) (Backup `schema-before-7-*`); `install.sh` seedet den
  State, ergänzt Custom-Datei/YAML-Einbindung, rendert `disable.conf` aus dem
  State vor `suricata-update` und ruft nach dem Suricata-Setup
  `suricata-apply` auf (erhält Modus und Disable-Liste bei Re-Provisioning).
  `verify.sh` prüft State v2, YAML-Einbindung, Synchronität von
  `disable.conf`, dass deaktivierte SIDs im Basissatz nicht aktiv sind,
  modusabhängig NFQUEUE-Chain bzw. deren Abwesenheit, Prozessargumente und
  Engine-Start.
- **Tests**: `tests/phase6_unit.py` (86 Checks), `tests/phase6_live.py`
  (51 Checks mit Test-Namespace-Traffic, echtem AF_PACKET-Alert und
  IPS-Drop/Rückwechsel, Cleanup) und `tests/phase6_sid_live.py` (26 Checks:
  Suche, echte SID deaktivieren/aktivieren, `disable.conf`, auskommentierte
  Regel, aktive Anzahl, Fehlerfälle, Cleanup).

## Diagnose und Automatisierung (Phase 7)

- **Diagnose-Modul** (`diagnostics.py`): vollständig parametervalidierender
  argv-Builder ohne Shell. Allowlist `TERMINAL_COMMANDS` (ping, trace/mtr,
  dns/dig, routes, interfaces, neighbors, sockets, nft, wg, conntrack,
  journal); `clean_host()` akzeptiert nur IP oder Hostname, `clean_interface()`
  nur bekannte Interfaces, `_int()` erzwingt Grenzen, `build_scan()` begrenzt
  CIDR auf 256 Adressen (IPv4 ≥ /24, IPv6 ≥ /120) und Ports auf 128,
  `build_capture()` baut tcpdump-Filter aus Einzelfeldern (Proto/Host-IP/Port).
  `clip_output()` kürzt auf 64 KB, `parse_conntrack()` sortiert Flows nach
  Bytes, `probe_netwatch()` testet TCP-Connect oder ICMP-Ping.
- **Automatisierungs-Modul** (`automation.py`): State-Normalisierung für
  `scripts.json`/`netwatch.json`, Skript-ID/Name/Timeout/Inhalt,
  Cron-Feld-/Makro-Validierung, Skript-/Job-/Monitor-Referenzprüfung,
  Renderer `render_script_file()` (Shebang + Header + Body) und
  `render_cron_file()` (`/etc/cron.d/scutarius-scripts`). Max. 100 Skripte,
  100 Jobs, 50 Monitore; Skriptinhalt max. 16 KB; Timeout 1–300 s; Intervall
  5–3600 s; Netwatch-Timeout 100–5000 ms.
- **Root-Helfer** (`roothelper.py`): `terminal-run`, `scan-run`, `capture-run`
  (Ausgabe gekürzt, Zeitlimit via `timeout -s INT`, Interface-Allowlist inkl.
  `/sys/class/net` und `lo`), `torch-data` (Interface-Statistiken +
  `conntrack -L -o extended`), `scripts-apply` (Syntaxprüfung aller Skripte
  mit `bash -n`, Backup `/etc/scutarius/backups/scripts-*`, atomares Schreiben von
  `/usr/local/sbin/scutarius-script-*` 0700 root und `/etc/cron.d/scutarius-scripts`
  0644 root, Entfernen verwaister Skripte, `cron` aktivieren, Rollback),
  `script-run` (`flock`, Timeout, Ausgabe-Clipping, Runtime/Log),
  `scripts-runtime`, `netwatch-apply` (Referenzprüfung, Runtime-Bereinigung,
  Timer aktivieren), `netwatch-run`/`netwatch-check` (fällige bzw. erzwungene
  Proben, Statuswechsel-Trigger), `netwatch-status`.
- **Netwatch-Ausführung**: systemd-Timer `scutarius-netwatch.timer` (10 s,
  `OnBootSec=20s`) startet `scutarius-netwatch.service` (`Type=oneshot`,
  `ExecStart=/usr/local/sbin/scutarius-root netwatch-run`, Timeout 900 s). Der
  erste Status setzt nur `status`/`last_check`; erst Wechsel `up ↔ down`
  schreiben `last_trigger` und starten das konfigurierte Up-/Down-Skript
  (Ergebnis in Runtime + `/var/log/scutarius/netwatch.log`).
- **GUI** (`main.py`, `diagnose.html`, `scripts.html`, `app.js`): `/diagnose`
  mit Tab-Umschaltung (Terminal, IP-Scan & Capture, Torch, Netwatch),
  `/scripts` (Skripte/Cron/Runtime-Log), `/api/torch` (JSON für 2-s-Polling im
  CSP-konformen `app.js`). Middleware: `/scripts*` und `/diagnose/netwatch*`
  sind Admin-only (Audit `access.denied`), Read-only-POSTs global blockiert;
  Terminal/Scan/Capture dürfen Operator/Admin. Audit-Events `diagnose.*` und
  `scripts.*`; Netwatch-Ansicht bleibt für alle Rollen sichtbar (Formulare
  ausgeblendet).
- **Migration/Provisioning**: `CURRENT_SCHEMA = 8`; `_migrate_v8` legt
  `scripts.json`/`netwatch.json` an (Backup `schema-before-8-*`).
  `install.sh` installiert `bind9-dnsutils`, `nmap`, `conntrack`, `tcpdump`,
  `mtr-tiny`, `iputils-ping`, seedet die States, installiert die
  Netwatch-Units und ruft `scripts-apply`/`netwatch-apply` auf.
  `verify.sh` prüft Schema ≥ 8, Tools, States, Skriptdateien (`bash -n`,
  ausführbar), Cron-Sync, Units/Timer, Torch-Daten und Allowlist-Ablehnung.
- **Tests**: `tests/phase7_unit.py` (160 Checks) und `tests/phase7_live.py`
  (119 Checks inkl. Rollen, Audit, Netwatch-Transitions-Triggern, Cleanup).

## DNS-Filter (Phase 8)

- **State** (`dnsfilter.py`): Schema-Version 9; `/etc/scutarius/dns-filter.json`
  Version 1 mit `enabled`, `mode` (`nullip`/`nxdomain`), `custom_block`,
  `custom_allow` (je max. 5000, sortiert/dedupliziert) und `sources` (max. 20;
  `id`, `name`, `description`, `url`, `enabled`, `updated_at`, `error`,
  `domains` max. 25 000/Quelle, 50 000 gesamt; scutarius 0600). `_migrate_v9`
  legt fehlende Datei an (Backup `schema-before-9-*`).
- **Normalisierung/Parser**: `normalize_domain()` prüft Labels/Länge, wandelt
  IDN zu Punycode und entfernt `*.`/`||domain^`; `parse_domain_input()` für
  Formulare (Zeilen/Komma/Semikolon, max. 2000); `normalize_source_url()`
  erlaubt nur http/https ohne Zugangsdaten (max. 500 Zeichen); 
  `parse_blocklist()` verarbeitet Hosts-Format (IPv4/IPv6-Präfix), einfache
  Listen und Adblock-Zeilen (`||domain^`), ignoriert Kommentare `#`/`!`,
  überspringt Ungültiges und liefert `truncated`/`skipped`. `effective_rules()`
  setzt Allow-Vorrang um (Allow gleich/über Block entfernt Block; Allow-
  Unterdomains geblockter Parents bleiben als `server=/domain/#`),
  `render_filter_conf()` erzeugt disabled-Header bzw. `address=/d/0.0.0.0` +
  `address=/d/::` (nullip) oder `local=/d/` (nxdomain) und `summary()` zählt.
- **Root-Helfer**: `dns-filter-fetch` lädt Quellen via urllib (nur http/https,
  max. 3 Redirects, Timeout 15 s, max. 2 MB) und liefert pro Quelle Domains
  oder Fehler; `dns-filter-apply` validiert State, rendert Drop-in, prüft mit
  `dnsmasq --test -C <Kandidat>`, sichert `/etc/scutarius/backups/dnsfilter-*`,
  schreibt `/etc/dnsmasq.d/scutarius-filter.conf` (0644 root), startet dnsmasq
  bei `active` oder `is-enabled` neu (`reset-failed` + `restart`, `_wait_unit`)
  und rollt Datei + Dienst bei Fehler zurück; unveränderte Dateien lösen
  keinen Neustart aus. `dns-filter-status` liefert Summary/dnsmasq/Datei.
  Drop-in `/etc/systemd/system/dnsmasq.service.d/10-scutarius-startlimit.conf`
  setzt `StartLimitIntervalSec=0` (schnelle Änderungen).
- **GUI** (`main.py`, `dns.html`, `dnsfilter_panel.html`, `base.html`): Tab **DNS-Filter**
  (`/dns?tab=filter`) im gemeinsamen Menüpunkt **DNS**, Alt-URL `/dnsfilter`
  leitet um; Status, Einstellungen, Custom-Block/Allow-Formulare + Listen,
  Quellen-Tabelle/Anlegen/Aktualisieren/Toggle/Löschen. Mutationen für
  Operator/Admin (Read-only-POSTs global blockiert), Audit `dnsfilter.*`.
  `store.save` vor Helper-Aufruf, Rollback des States bei Helper-Fehler.
- **Provisioning/Verify**: `install.sh` seedet `dns-filter.json`, installiert
  den dnsmasq-Startlimit-Drop-in und ruft `dns-filter-apply` auf (idempotent
  bei Re-Provisioning). `verify.sh` prüft Schema ≥ 9, State-Struktur,
  Drop-in-Rechte 0644 root, `dnsmasq --test`, Renderer-Synchronität per
  `/opt/scutarius/venv/bin/python`, Root-Helfer-Status und Startlimit-Drop-in.
- **Tests**: `tests/phase8_unit.py` (76 Checks) und `tests/phase8_live.py`
  (97 Checks inkl. lokalem HTTP-Blocklistenserver, echten DNS-Abfragen für
  Block/Allow/NXDOMAIN, Rollen/Audit, Cleanup).

## Überwachung und Alarme (Phase 9)

- **State** (`monitoring.py`): Schema-Version 10; `/etc/scutarius/monitoring.json`
  Version 1 mit `snmp` (`enabled`, `community`, `allowed_networks` max. 16,
  `contact`, `location`), `syslog` (`enabled`, `host`, `port`, `proto`) und
  `webhook` (`enabled`, `url`, `secret`, `events` mit `netwatch`/`scripts`);
  scutarius 0600. `_migrate_v10` legt fehlende Datei an (Backup
  `schema-before-10-*`). Validierung: Community `[A-Za-z0-9._-]{1,64}`,
  CIDR-Netze ohne `/0`, sichere Kontakt-/Standorttexte, Hostname/IP für
  Syslog, http/https-Webhook-URL ohne Zugangsdaten, Secret ohne
  Steuerzeichen, aktiv nur mit Netz/Events.
- **Renderer**: `render_snmpd_conf()` (deaktiviert Header; aktiv
  `agentAddress udp:161,udp6:161`, `sysLocation`/`sysContact`/`sysName`/
  `sysServices`, `rocommunity`/`rocommunity6` je Netz),
  `render_syslog_conf()` (`*.* action(type="omfwd" ...)`),
  `summary()`/`firewall_signature()`.
- **Firewall** (`rules.py`): `render_firewall(..., monitoring=)` und
  `_snmp_lines()` fügen im Input `ip/ip6 saddr <netz> udp dport 161 accept
  comment "snmp"` je erlaubtem Netz ein (deaktiviert `# SNMP disabled`);
  `apply_firewall`/`_render_firewall_for` laden den Monitoring-State und
  reichen ihn durch.
- **Root-Helfer**: `monitoring-apply` (Payload mit `previous` für Rollback)
  rendert `/etc/snmp/snmpd.conf` (0640 root:Debian-snmp) und
  `/etc/rsyslog.d/60-scutarius-remote.conf` (0644 root, nur wenn aktiv),
  validiert rsyslog (`rsyslogd -N1`), startet/stoppt snmpd bzw. startet
  rsyslog neu, wendet die Firewall mit dem neuen State an, sichert Dateien
  nach `/etc/scutarius/backups/monitoring-*` und rollt Dateien, Dienste und
  Firewall bei Fehler mit dem vorherigen State zurück. `monitoring-status`
  liefert Summary/Dienste/Dateien; `webhook-test` sendet einen Test-POST.
  `_deliver_webhook()` (POST JSON, Timeout 5 s, keine Redirects, optional
  `X-Scutarius-Secret`) und `_send_webhook()` (Event-Filter, Log
  `/var/log/scutarius/monitoring.log` root:scutarius 0640) werden aus
  `script_execute` (Fehlschlag/Timeout) und `netwatch_run` (Statuswechsel
  up↔down, nicht Initialstatus) aufgerufen.
- **GUI** (`main.py`, `system.html`): Admin-Tab `/system?tab=monitoring` mit
  SNMP-, Syslog-, Webhook-Karten inkl. Secret-Handling, Event-Auswahl,
  Test-Button und Dienststatus; Routen `/system/monitoring/{snmp,syslog,
  webhook,webhook/test}` mit CSRF, State-Rollback und Audit
  `system.monitoring.*`.
- **Provisioning/Verify**: `install.sh` installiert `snmpd`/`snmp`, seedet
  `monitoring.json` und ruft `monitoring-apply` (Default deaktiviert) auf;
  `verify.sh` prüft Schema ≥ 10, State, Renderer-Synchronität für
  `snmpd.conf`/Syslog-Drop-in, Rechte, rsyslog, Helper-Status, snmpd-Status
  und nft-Freigaben passend zu `enabled`.
- **Tests**: `tests/phase9_unit.py` (78 Checks: Normalisierung, Renderer,
  Firewall-Regeln v4/v6, Migration v10) und `tests/phase9_live.py`
  (78 Checks inkl. Webhook-Test/Fehlerfall, echtem UDP/TCP-Syslog-Versand,
  snmpget/snmpwalk/falscher Community, Webhook-Events aus Skript-Fehler und
  Netwatch-Transitions, Rollen/Audit, Cleanup).

## Konfigurations-Backups (Phase 10)

- **State/Migration**: Schema-Version 11; `_migrate_v11` stellt nur sicher,
  dass `/etc/scutarius/backups` existiert (0700 root; Backups der Migration
  `schema-before-11-*`). Backups sind `.tar.gz`-Archive
  `scutarius-config-<YYYYMMDD-HHMMSS>-<token>.tar.gz` (0600 root) mit
  `manifest.json`.
- **Modul `configbackup.py`**: Allowlist (`STATE_FILES`, `SYSTEM_FILES` mit
  Modi/Eigentümern/Secret-Kennzeichnung, TLS, Zertifikatsspeicher
  `certificates/<[a-f0-9]{8,32}>/{cert,key}.pem|req.csr|chain.pem|meta.json`, generierte
  Skripte), `classify_sensitive()` (u. a. `secret.key`, `users.json`,
  RADIUS/TOTP/IPsec/Monitoring-State, WG-/ocserv-/TLS-/Cert-Keys,
  `snmpd.conf`), `validate_tar_bytes()` (12 MB/25 MB/10 MB/500-Dateien-
  Limits, nur reguläre Dateien, Traversal-/Link-Schutz, Manifest-/Schema-/
  SHA-256-/Größenprüfung, keine Extradateien, JSON-Syntaxprüfung),
  `summarize_manifest()`, `select_prune()` und `is_backup_id()`.
- **Root-Helfer** (`config-backup-*`): Erstellen (Optionen System/Geheimnisse,
  Manifest mit Zeit/Host/Schema, atomares Schreiben), Liste (nur Manifest
  lesen), Read (vollständig validiert, Base64), Delete, Prune (neueste N),
  Inspect (nur Validierung) und Restore (Bestätigung + optionale Geheimnisse:
  Pre-Backup, Snapshot aller Ziel-Dateien, Schreiben, Schema-Migration mit
  `migrations.ensure_current` + `chown`, `daemon-reload`, Apply-Kette
  Skripte/DNS-Filter/Monitoring/NTP/Routing/QoS/WireGuard/IPsec/OpenConnect/
  Suricata/Firewall, Rollback mit erneuter Kette bei Fehler). Netplan,
  generierte Skripte und `state/schema.json` werden übersprungen/deferred.
- **GUI** (`main.py`, `system.html`): Admin-Tab `/system?tab=backup` mit
  Erstellen (System/Geheimnisse), Liste (gültig/fehlerhaft, Geheimnis-
  Kennzeichnung), Download, Löschen, Aufräumen, Multipart-Prüfung und
  Restore mit Bestätigungs-Checkbox; Audit `system.backup.*`; Operator/
  Read-only werden durch die `/system`-Middleware blockiert.
- **Provisioning/Verify**: `install.sh` migriert auf Schema 11; `verify.sh`
  prüft Schema ≥ 11, `/etc/scutarius/backups` (0700 root), Liste über den
  Helper, Lesbarkeit des neuesten Archivs (falls vorhanden) sowie Ablehnung
  leerer Archive und Traversal-IDs.
- **Tests**: `tests/phase10_unit.py` (69 Checks) und `tests/phase10_live.py`
  (61 Checks inkl. GUI-Erstellung/Download, Backup ohne Geheimnisse,
  GUI-Prüfung, manipulierte Archive, Restore ohne/mit Geheimnissen,
  Rollback bei ungültigem State, Rollen/Audit, Prune/Löschen, Cleanup).

## Multi-WAN, IPv6-Server, PKI &amp; Site-to-Site (Phasen 11–13)

- **Multi-WAN** (`multiwan.py`): State `/etc/scutarius/multiwan.json` v1
  (Modus failover/balance, Provider mit Priorität/Gewicht/Gateway/Probe/
  Routing-Tabelle). `render_apply_script()` erzeugt
  `/usr/local/sbin/scutarius-multiwan-apply` (Provider-Tabellen, `ip rule`
  für Quell-IP/fwmark, nft-Connmark: Failover fixer Mark, Balance
  `meta random <= Schwelle`, Masquerade je Ausgang ohne NAT-Ausnahmen, Cleanup
  der Tabellen 100–107). Root-Helfer: `multiwan-apply` (Sofortprobe +
  Skript/Unit/Timer + Ausführung mit Rollback), `multiwan-run`/
  `multiwan-check` (Timer/Force, nur bei Signaturwechsel neu anwenden),
  `multiwan-status`. `rules.py` erzeugt Ausgangs-/Masquerade- und
  VPN-Freigaben für **alle** Zone-WAN-Interfaces; strikte
  Interfaces-Validierung erlaubt ≥ 1 WAN.
- **IPv6-Server** (`interfaces.py`): Interfaces-State v5 mit
  `ipv6_server` (Modi slaac/dhcpv6-stateless/dhcpv6-stateful/slaac-dhcpv6,
  DNS, Lease/RA/Lifetime, Pool mit Auto-Ableitung). `render_radvd()` und
  `render_kea_dhcp6()` erzeugen `/etc/radvd.conf` bzw.
  `/etc/kea/kea-dhcp6.conf` (Memfile-Leases); `_apply_network` validiert
  (`radvd -c`, `kea-dhcp6 -t` als `_kea`), schreibt/entfernt beide Dateien,
  steuert `radvd`/`kea-dhcp6-server` und nimmt sie in Backup/Rollback auf.
  Firewall: UDP 547 je Server-Interface. GUI: DHCP-Menü, Tab **IPv6-Server**
  (`POST /dhcp/ipv6-server`; Alias `/interfaces/ipv6-server`) über den
  Apply-Bestätigungsfluss.
- **PKI** (`pki.py`): State `/etc/scutarius/pki.json` v1; CA unter
  `/etc/scutarius/pki/ca` (OpenSSL-CA-Index/Serial, `render_ca_config()`),
  Zertifikate unter `/etc/scutarius/pki/issued/<id>/`. Root-Helfer:
  `pki-ca-create`, `pki-issue` (direct/csr-create/csr-sign, jeweils
  `openssl ca` + Verify), `pki-revoke` (+ CRL), `pki-read`,
  `pki-assign` (GUI-TLS mit scutarius-Neustart, ocserv mit `ocserv_apply`),
  `pki-status`. GUI: System-Tab **PKI (CA)**, Admin-only.
- **Site-to-Site** (`s2s.py`): `ipsec.json` v2 (globaler PSK +
  `connections`); `render_connections()`/`render_secrets()` für
  `/etc/swanctl/conf.d/30-scutarius-s2s.conf` und `50-…-secrets.conf`;
  `ipsec-s2s-apply` kopiert PKI-Zertifikate nach
  `/etc/swanctl/x509|private`, validiert mit `swanctl --load-all` und rollt
  zurück. GUI auf der IPsec-Seite.
- **Migration/Provisioning**: Schema v12 (multiwan), v13 (interfaces v5),
  v14 (pki + ipsec v2). `install.sh` installiert `radvd`,
  `kea-dhcp6-server`, `isc-dhcp-client`, seedet States, installiert die
  Multi-WAN-Units und ruft `multiwan-apply`/`ipsec-s2s-apply` auf;
  `verify.sh` prüft Schema ≥ 14, Multi-WAN-State/Timer/Skript, radvd/Kea
  (nur wenn konfiguriert) und PKI-/S2S-Synchronität.

## Let’s Encrypt und Policy-Routing (Phasen 14–15)

- **ACME** (`acme.py`): State `/etc/scutarius/acme.json` v1 (E-Mail, Domains,
  Schlüsseltyp, Server production/staging, Ziele GUI/ocserv, AGB,
  `last_run`/`last_error` gekürzt/`last_deploy`). Root-Helfer:
  `acme-apply` (Renewal-Units + Timer), `acme-status`, `acme-issue`/
  `acme-renew` (Certbot-Standalone HTTP-01 mit temporärer
  `acme-http01`-nft-Regel – Handle wird aus der Chain-Liste gelesen und
  gelöscht –, Fehler gekürzt im State) und `acme-deploy` (Fingerabdruck-
  Vergleich, Kopie nach GUI-TLS mit verzögertem Neustart und/oder ocserv mit
  Apply). GUI im PKI-Tab; Audit `system.acme.*`.
- **Policy-Routing** (`pbr.py`): State `/etc/scutarius/pbr.json` v1
  (Regeln mit Match Quelle/Ziel/Interface/Proto-Port und Ziel Provider-
  Tabelle oder Gateway-Tabelle). `render_apply_script()` erzeugt
  Cleanup der Prioritäten 5000–5099/Tabellen 200–249, direkte
  `ip rule`-Selektoren bzw. fwmark+nft-Markierung (`inet fw_pbr`,
  First-Match-Guard) und Gateway-Default-Routen. Root-Helfer:
  `pbr-apply` (Multi-WAN-Vorbereitung, Skript + `scutarius-pbr.service`,
  Rollback aus Snapshot) und `pbr-status`. GUI: Routing-Tab
  „Policy-Routing“ (`/routing?tab=policy`, Audit `routing.policy.*`).
  Backup-Restore führt `pbr-apply` nach Multi-WAN aus; Backup-Allowlist
  enthält `pbr.json`, `acme.json` und `acme/live/<domain>/*` sowie die
  PBR-/ACME-Renewal-Units.
- **Migration/Provisioning**: Schema v15 (acme), v16 (pbr).
  `install.sh` installiert `certbot`, seedet beide States, installiert die
  Renewal-/PBR-Units und ruft `acme-apply`/`pbr-apply`;
  `verify.sh` prüft Schema ≥ 16, beide States, certbot, Units/Timer,
  Helper-Status und PBR-Skript (`bash -n`).
- **Tests**: `tests/phase14_unit.py` (40 Checks) + `tests/phase14_live.py`
  (37 Checks: Validierung, Staging-Fehlerpfad ohne Restregel, Deploy-
  Fixture auf GUI/ocserv, Renewal-Fehlerpfad, Rollen) und
  `tests/phase15_unit.py` (36 Checks) + `tests/phase15_live.py`
  (37 Checks: Gateway-/Provider-/Port-Regeln mit echten
  `ip rule`/Tabellen/nft-Marks, Toggle, Validierung, Rollen).

## System-/Zertifikats-UI (Phase 16)

- `system.html`: sieben `data-sys-panel`-Panels in Tab-Reihenfolge und sauber
  geschlossen; ACME/Let’s-Encrypt-Abschnitt liegt ausschließlich im
  PKI-Panel.
- Zertifikate-Panel: Liste plus zwei Dialog-Buttons (`data-cert-open`),
  Formulare in `#add-cert-dialog` (`data-cert-form`), Steuerung in `app.js`.
  Eigenes Zertifikat: `cert_import` prüft Cert/Key, CSR/Key, CSR-Signatur
  und Kette (`openssl verify -partial_chain -CAfile chain.pem cert.pem`) und
  speichert `req.csr`/`chain.pem`; `configbackup.CERT_FILES` enthält beide
  Dateien.
- Tests: `tests/phase16_unit.py` (Panel-/Dialogstruktur, Backup-Allowlist)
  und `tests/phase16_live.py` (System-Tabs, ACME-Standort, Import/Fehlerfälle,
  Selbstsigniert, Rechte, Cleanup).

## IPsec Proposals & Profile (Phase 17)

- **Modul `ipsecprofiles.py`**: State `/etc/scutarius/ipsec-profiles.json` v1
  (`proposals`: IKE/ESP-Strings; `profiles`: IKE-/ESP-Referenz, Version,
  DPD, Start, MOBIKE). `normalize_state()`, `profile_settings()` und
  `resolve_connections()`; `s2s.py` führt `profile_id` in Verbindungen.
- **Main/GUI**: IPsec-Tabs `Site-to-Site` und `Proposals & Profile`
  (`/ipsec?tab=profiles`), CRUD-Routen
  `/ipsec/proposals/{add,update,delete}` und
  `/ipsec/profiles/{add,update,delete}` (Audit `ipsec.proposal.*`/
  `ipsec.profile.*`), Abhängigkeitsschutz, Profilübernahme in
  `_s2s_from_form`/`_s2s_commit`; Profil-/Proposal-Änderungen synchronisieren
  bestehende S2S-Verbindungen und rufen `ipsec-s2s-apply` auf (Rollback bei
  Fehler). Sidebar ohne separaten LDAP/AD-Eintrag (OpenConnect-Tab bleibt).
- **Migration/Provisioning**: Schema v17 (`_migrate_v17`),
  `configbackup.STATE_FILES` enthält `ipsec-profiles.json`; `install.sh`
  seedet den State und prüft ihn; `verify.sh` validiert den State per Modul.
- **Tests**: `tests/phase17_unit.py` (56 Checks inkl. Presets) und
  `tests/phase17_live.py` (53 Checks).

## Dynamic DNS (Phase 18)

- **Modul `ddns.py`**: State `/etc/scutarius/ddns.json` v1 (max. 20 Einträge:
  Provider duckdns/dyndns2/custom, Host/Domain, Zugangsdaten, Update-URL,
  Interface bzw. IP-URL); `build_update_request()` für Provider-Requests,
  `redact()` für Fehlermeldungen.
- **Root-Helfer**: `ddns-apply` (Units `scutarius-ddns.service`/`.timer`),
  `ddns-run` (IP per `ip addr` oder curl auf IP-URL; Provider-Update via
  curl; Skip bei unveränderter IP; Runtime `/run/scutarius-ddns-state.json`),
  `ddns-status`.
- **Main/GUI**: Tab **Dynamic DNS** auf `/dns?tab=ddns` (gemeinsamer Menüpunkt **DNS**, Partial `ddns_panel.html`; Alt-URL `/ddns` leitet um) mit
  Eintragsliste, maskierten Secrets, Runtime-Status, Anlegen/Bearbeiten/Löschen/
  Toggle und Einzel-/Gesamt-Update; Routen `/ddns/{add,update,delete,toggle,run}`,
  Audit `ddns.*`.
- **Migration/Provisioning**: Schema v18 (`_migrate_v18`), `configbackup`
  führt `ipsec-profiles.json`/`ddns.json` in State-/Sensitive-Listen;
  `install.sh` seedet `ddns.json` und ruft `ddns-apply`; `verify.sh` prüft
  State, Units, Timer und `ddns-status`.
- **Tests**: `tests/phase18_unit.py` (66 Checks) und
  `tests/phase18_live.py` (53 Checks).

## IPv64.net, IPsec-Presets und Kernel-Routen (Phasen 19–20)

- **IPv64.net** (`ddns.py`): Provider `ipv64` mit Domain + Update-Token,
  optionalem Endpunkt (`IPV64_UPDATE_URL`), Request `key/domain/ip|ip6` und
  JSON-Auswertung im Root-Helfer (`ddns-run`).
- **IPsec-Presets** (`ipsecprofiles.py`): `default_state()`/`preset_state()`
  liefern 3 IKE- + 3 ESP-Proposals und 3 Profile (IKEv2 Modern AES-GCM, IKEv2
  Standard AES-CBC, IKEv1 Kompatibel); `_migrate_v19` befüllt nur leere
  bestehende States.
- **Kernel-Routen** (`kernelroutes.py`): State `/etc/scutarius/kernel-routes.json`
  v1; `ip route replace/del` in `main` inkl. Default, Onlink und Metrik.
  Root-Helfer `kernel-routes-apply|run|status`, Unit
  `scutarius-kernel-routes.service`, Runtime `/run/scutarius-kernel-routes-state.json`
  mit Applied-Liste für Cleanup/Rollback; Migration v20.
- **Tests**: `tests/phase20_unit.py` (52 Checks) und `tests/phase20_live.py`
  (32 Checks).

## WireGuard Multi-Interface (Phase 21)

- **Modul `wireguard.py`**: State `/etc/scutarius/wireguard.json` v2
  (`interfaces`: Name `wg0`…`wg999`, Port, IPv4-Netz, Endpoint, optional MTU 576-65535, Enabled;
  `peers`: Interface, Adresse, Schlüssel, `full_tunnel`, `allowed_ips`, `dns`).
  Normalisierung/Legacy-Upgrade, Adressvergabe, Vorschlag neuer Interfaces,
  `render_interface_conf()` und `client_config()` (Split-Netze + DNS).
- **Root-Helfer**: `apply_wireguard()` schreibt je Interface `<name>.conf` +
  Fast-Conf, verwaltet `/etc/wireguard/<name>.key` (root 0600),
  `/etc/scutarius/wg-<name>.pub` (bzw. `server.key`/`wg-server.pub` für wg0),
  startet `wg-quick@<name>` oder `wg syncconf`, entfernt gelöschte Interfaces
  und rollt bei Fehler die Dateien zurück; `wg-show` akzeptiert Interface-Namen.
  `config()` liefert `wg_interfaces` an Firewall/Rules; Firewall/NAT umfassen
  alle WG-Interfaces/Ports/Netze. Backup-Allowlist/Restore unterstützt
  `wireguard/wgN.{conf,key,pub}` dynamisch.
- **Main/GUI**: `/wireguard` mit Interface-CRUD (`/wireguard/interface/*`),
  Peer-Auswahl nach Interface, Split-Feldern `allowed_ips`/`dns` und
  JS-Umschaltung; GUI-Apply ruft `wg-apply` + `firewall-apply`;
  `/wireguard/peer/<id>` zeigt Interface/AllowedIPs/DNS. Migration v21.
- **Tests**: `tests/phase21_unit.py` (68 Checks) und
  `tests/phase21_live.py` (44 Checks).

## Gemeinsamer DNS-Menüpunkt (Phase 22)

- **Navigation**: Ein Sidebar-Punkt **DNS** (`/dns`) bündelt die Tabs
  **DNS-Server**, **DNS-Filter** und **Dynamic DNS** (`templates/dns.html` mit
  Partials `dns_server_panel.html`, `dnsfilter_panel.html`, `ddns_panel.html`);
  `app.js` schaltet die Panels clientseitig, `?tab=...` wählt den Start-Tab.
- **Routen/Kompatibilität**: `GET /dns` rendert die Seite, `GET /dnsfilter` und
  `GET /ddns` leiten mit 303 auf `/dns?tab=filter` bzw. `/dns?tab=ddns` (inkl.
  Query) um. POST-Endpunkte `/dnsfilter/*`, `/ddns/*` sowie
  `/interfaces/dns` und `/interfaces/dns-static/*` bleiben unverändert; Erfolgs-
  und Fehler-Redirects führen auf den jeweiligen DNS-Tab.
- **Abgrenzung**: Globale Upstreams und statische DNS-Einträge lagen im
  DNS-Server-Tab; `/interfaces?tab=dns` enthielt Per-Interface-DHCP/DNS,
  statische DHCP-Leases und IPv6-Server. Seit Phase 38 sind DHCP (eigene
  Seite `/dhcp`) und DNS pro Interface (`/dns?tab=server`) getrennt. Kein
  State-/Schema-Bump (v21).
- **Tests**: `tests/phase22_unit.py` (18 Checks) und `tests/phase22_live.py`
  (31 Checks).

## Scutarius 0.0.1_dev Branding & Listen-Add-Panels (Phase 23)

- **Produktkonstanten**: `config.py` definiert `PRODUCT_NAME="Scutarius"`,
  `PRODUCT_VENDOR="Inboxes"` und `PRODUCT_VERSION="0.0.1_dev"`; `main.py`
  injiziert sie als Jinja-Globals. Sidebar/Login halten Logo + Hostname oben und
  zeigen darunter Produktzeile und Version; der Footer nennt Produkt/Version statt
  der früheren Phasenangabe.
- **Namensraum**: technische Namen laufen durchgängig unter `scutarius` (Benutzer,
  Dienst, `/opt/scutarius`, `/etc/scutarius`, `/var/log/scutarius`, Root-Helfer,
  System-/Timer-Units, generierte Konfigurationen, Backup-Präfix). `install.sh`
  enthält eine einmalige, idempotente Migration alter Installationen inklusive
  Benutzer-/Gruppenumbenennung mit erhaltenen UID/GID und Bereinigung alter Pfade;
  `interfaces-l2-regenerate` schreibt L2-Helfer und -Unit aus dem State neu.
- **Add-Panels**: `templates/*.html` kapseln alle Anlegeformulare in geschlossenen
  `details.add-rule` mit `summary.btn.primary` **+ Hinzufügen**; die Panels für
  Interface-Typauswahl (`#add-iface-panel`) und Zertifikatstypauswahl
  (`#add-cert-panel`) werden von `app.js` über `toggle`/`data-*`-Attribute gesteuert.
- **Tests**: `tests/phase23_unit.py` (25 Checks) und `tests/phase23_live.py` (41 Checks).

## WireGuard-Key-/Peer-Bearbeitung und OpenConnect-Benutzer (Phase 24)

- **WireGuard-State**: Interfaces koennen optional `private_key`/`public_key` tragen;
  `wireguard.normalize_state()` prueft Format und gemeinsames Vorhandensein. `main.py`
  validiert Paare mit `wg pubkey`, leitet bei nur gegebenem Private Key den Public Key ab
  und erzeugt beim Anlegen ohne Key-Angaben automatisch ein Paar. `roothelper.py` nutzt
  `_wg_interface_keypair(name, item)`, schreibt Key/Pub-Dateien und wendet sie an;
  `wg-interface-keys` ist die lesende Helper-Aktion fuer das Edit-Formular.
- **Peer-Edit**: `/wireguard/peer/update` aktualisiert Name, Interface, Adresse,
  Full/Split-Tunnel, AllowedIPs/DNS, Public/Private/Preshared Key; `main.py` prueft
  Key-Konsistenz und Split-Regeln, `apply_wireguard()` rendert/synct die Konfiguration.
- **OpenConnect-User-Edit**: `/openconnect` ermittelt `edit_user` aus `ocserv-status`;
  `/openconnect/users/update` prueft CSRF/Existenz/Passwortregeln und ruft
  `ocserv-user-set` (ocpasswd + extrausers sync) auf; Audit `openconnect.user.update`.
- **Redirects**: `back()` trennt Fragmente vor dem Anhaengen von `ok`/`err`.
- **Tests**: `tests/phase24_unit.py` (24 Checks) und `tests/phase24_live.py` (42 Checks).

## Ersteinrichtungs-Assistent (Phase 25, historisch - GUI in Phase 43 entfernt)

Seit Phase 43 erfolgt die Ersteinrichtung vollstaendig im Konsolen-Installer
(`install.sh`/`console_wizard.sh` -> `installer.build_state()` ->
`interfaces-apply-initial`). Die GUI-Routen `/installer/preview` und
`/installer/apply`, das Template `installer.html` und die Sidebar-Link
wurden entfernt; `/installer` leitet auf `/interfaces` um.

- **Modul**: `webgui/app/installer.py` validiert Hostname/FQDN, WAN-Optionen,
  Management-/LAN-Topologie, optional dediziertes Management-Interface,
  optionale Bridge (manuelle Mitglieder oder aktive Link-Erkennung) sowie
  IPv4-/IPv6-Adressen und baut daraus einen normalisierten Interface-State.
  `normalize_state()` bevorzugt nun die Zone `mgmt` gegenueber `lan`, wenn
  beide Management-Zonen mit IPv4 existieren; im Assistenten wird `lan` bei
  dediziertem MGMT aus der Management-Freigabe genommen.
- **WebGUI**: `/installer` zeigt einen 4-stufigen Assistenten
  (`templates/installer.html`, Steuerung in `app.js`/`style.css`) mit
  Schrittnavigation, Link-Erkennung, dynamischem Hinzufuegen weiterer
  Bridge-Mitglieder und Vorschau. `/` und `/interfaces` leiten vor der
  Adoption auf `/installer` um; die Sidebar zeigt **Einrichtung** nur solange
  das Netzwerk nicht uebernommen ist. Nach der Uebernahme leitet `/installer`
  auf `/interfaces` um (bestehender Pending-/Rollback-Flow).
- **Root-Helfer**: `installer-plan` (lesende Validierung/Vorschau) und
  `installer-apply` (nur solange nicht adopted; `_apply_network` mit
  `cfg_updates`). Die Uebernahme aktualisiert `config.json`, setzt Systemhostname
  und `/etc/hosts`-Eintrag (mit Backup/Rollback in `_backup_network`/
  `_restore_files`) und verwendet den bestehenden 120-s-Bestaetigungsflow.
- **Defaults**: `config.py` und `provision/install.sh` fuehren `hostname` und
  `fqdn`; das Dashboard zeigt zusaetzlich den FQDN.
- **Tests**: `tests/phase25_unit.py` und `tests/phase25_live.py`.

## WireGuard-Interface-MTU (Phase 26)

- **State**: `wireguard.normalize_state()` speichert `mtu` optional pro Interface
  (`576-65535`, leer/None entfernt das Feld); Legacy-Interfaces bleiben ohne
  `mtu`-Schlüssel. `render_interface_conf()` ergänzt `MTU = <Wert>` nur in der
  wg-quick-Konfiguration, nicht in der Fast-Config für `wg syncconf`;
  `parse_conf_mtu()` liest die alte MTU aus `<name>.conf`.
- **Apply**: `apply_wireguard()` setzt die MTU live per
  `ip link set dev <name> mtu <Wert>` und erzwingt beim Entfernen einer zuvor
  gesetzten MTU einen `wg-quick@<name>`-Neustart für den automatischen
  Standard-MTU. Fehler lösen weiterhin Datei-Rollback und Re-Apply des alten
  States aus.
- **GUI/Tests**: MTU-Feld in beiden WireGuard-Interface-Formularen, Anzeige in der
  Liste, Audit-Detail; `tests/phase26_unit.py` und `tests/phase26_live.py`.

## OpenConnect-Feinschliff (Phase 27)

- **Zuordnungen**: `/openconnect/ldap/users/update` und
  `/openconnect/radius/users/update` bearbeiten Benutzername und Gruppe einer
  expliziten Zuordnung (case-insensitive Duplikatprüfung, Audit
  `openconnect.ldap.user.update` bzw. `openconnect.radius.user.update`).
  `openconnect.html` zeigt dafür `#edit-ldap-user`/`#edit-radius-user` und
  Bearbeiten-Links in den Tabellen.
- **TOTP**: `/openconnect/totp/update` ändert Benutzername, Beschreibung und
  optional das Secret (`#edit-totp`); leeres Secret behält den Wert, ein neues
  Secret setzt `created_at` neu. Audit `openconnect.totp.update`.
- **Lokale Benutzer umbenennen**: Optionales `new_username` im Edit-Formular;
  `ocserv-user-rename` schreibt `ocpasswd`, `extrausers` und ggf. den
  TOTP-Eintrag um, ruft `ocserv_apply()` (Rollback der Dateien bei Fehler) und
  trennt alte Sitzungen. `openconnect_user_update` rollt die Umbenennung bei
  einem anschließenden Fehler von `ocserv-user-set` zurück.
- **Tests**: `tests/phase27_unit.py` und `tests/phase27_live.py`.

## WireGuard-Feinschliff (Phase 28)

- **Schlüsselrotation**: `wireguard_interface_rotate_key` und
  `wireguard_peer_rotate_key` erzeugen per `wg_keypair()` ein neues Paar,
  aktualisieren den normalisierten State und rufen `_wg_apply_commit()` auf
  (State-Save, `wg-apply`, `firewall-apply`, Rollback bei Fehler). Die
  Root-Helfer-Logik `apply_wireguard()` schreibt konfigurierte Keys in
  `/etc/wireguard/*.key` und synct die Fast-Config per `wg syncconf`.
- **Import/Export**: `wireguard.build_export()`/`parse_export()` (Format
  `scutarius-wireguard-export` Version 1, max. 2 MB) in `wireguard.py`;
  `/wireguard/export` liefert JSON als Attachment, `/wireguard/import` validiert
  per `parse_export()` + `normalize_state()` und übernimmt mit Rollback. Audit
  `wireguard.export`/`wireguard.import`.
- **Read-only-Rollen**: `wireguard()`/`wireguard_peer()` setzen `can_manage`
  (Rolle != `readonly`), liefern für Read-only keine Key-Felder im Kontext und
  rendern keine Edit-/Rotate-/Import-/Export- oder Konfigurationsbereiche;
  `wireguard_peer_config` und `wireguard_export` lehnen Read-only ab (403 bzw.
  Redirect mit Fehler).
- **Tests**: `tests/phase28_unit.py` und `tests/phase28_live.py`.

## Backup-Zeitplan und Retention-Policy (Phase 29)

- **Modul**: `configbackup.normalize_schedule()` validiert
  `backup-schedule.json` (Version 1, `enabled`, `interval_hours` 1–168,
  `retention_keep` 1–1000, `include_system`, `include_secrets`, Statusfelder);
  `render_schedule_units()` erzeugt die Systemd-Unit-Texte mit
  `OnActiveSec`/`OnUnitActiveSec=<N>h`. `backup-schedule.json` ist in
  `STATE_FILES` aufgenommen.
- **Root-Helfer**: `config-backup-status`, `config-backup-apply` (merged
  Änderungen, schreibt State + Units nach `/etc/systemd/system`, `daemon-reload`,
  Timer enable/restart bzw. disable/--now, Snapshot-Rollback) und
  `config-backup-run` (prüft `enabled`, erstellt Backup via
  `config_backup_create`, räumt mit `select_prune()` auf `retention_keep` auf,
  schreibt Status). `_bak_list_items()` sortiert nach `st_mtime_ns` für
  deterministische Retention.
- **WebGUI**: `_backup_schedule_context()` lädt den Status über den Helfer;
  `/system/backup/schedule` und `/system/backup/schedule/run` nutzen
  `json_call`; `system.html` zeigt Karte `#backup-schedule` mit Formular,
  Timer-Status und Retention-Vorbelegung fürs manuelle Aufräumen. Der
  Restore-Warnhinweis für wiederhergestellte Zeitpläne kommt aus
  `config_backup_restore()`.
- **Provisionierung**: `install.sh` legt `backup-schedule.json` an (nur wenn
  fehlend) und ruft nach der Helfer-Installation `config-backup-apply` auf.
- **Tests**: `tests/phase29_unit.py` und `tests/phase29_live.py`.

## IPsec LAN-to-LAN: VTI/Policy pro Verbindung (Phase 30)

- **Modul `s2s.py`**: Verbindung speichert `mode` (`vti`/`policy`), `vti_if`
  (`^vti-[a-z0-9][a-z0-9_-]{0,10}$`, max. 15 Zeichen) und `mark`
  (`50000-59999`). `normalize_state()` ergänzt fehlende VTI-Namen/Marks
  deterministisch nur für VTI-Verbindungen, prüft Eindeutigkeit und akzeptiert
  `mark = 0` als Auto/Leerwert für Policy-Verbindungen. `render_connections()`
  schreibt `mark_in`/`mark_out` nur im VTI-Modus.
- **Root-Helfer `ipsec-s2s-apply`**: `_resolve_ipsec_remote()` (IPv4/DNS-A),
  `_ipsec_underlay_local()` (`ip -4 route get`/WAN-Fallback),
  `_ipsec_reconcile_vti()` (entfernt verwaltete `vti-*`, legt aktive VTI-
  Interfaces an, `disable_policy=1`, Routen via `ip route replace`, nur
  `remote_ts` IPv4), `swanctl --load-all`, `apply_firewall()` und Multi-WAN-
  NAT-Refresh. Rollback entfernt partielle VTI-Objekte, stellt Config/Certs
  wieder her und lädt die alte Konfiguration; Main stellt den alten State
  wieder her und wendet ihn erneut an. `ipsec-status` zeigt zusätzlich
  `ip -o link show type vti`.
- **Firewall (`rules.py`)**: `ipsec_policy_nets` ergänzt NAT-Ausnahmen
  (`ip daddr != { ... }`) und – seit Phase 82 – ergänzt
  `ipsec_policy_conns` die WAN-Forward-Regeln als
  `iifname "<wan>" ipsec in ip saddr <remote_ts> ip daddr <local_ts> accept`
  (IPv6 analog mit `ip6`), also nur für echte IPsec-Pakete und je Verbindung
  auf `local_ts` begrenzt. VTI-Traffic wird zwischen LAN und `vti-*` erlaubt.
  `_render_firewall_for()` und `apply_firewall()` laden Policy-Netze und
  Verbindungspaare aus dem IPsec-State; `multiwan.render_apply_script(...,
  extra_exempt_nets=...)` nimmt die IPv4-Remote-Netze in die
  Multi-WAN-Masquerade-Ausnahmen auf.
- **GUI/Template**: `s2s_form.html` hat `mode`-Auswahl (vti/policy),
  `vti_if`/`mark`-Felder; `ipsec.html` zeigt Modus-Badges, VTI/Policy-Karte und
  keine RW-/Vorlagen-Texte. `_s2s_from_form()` übernimmt Modus/VTI-Felder.
- **Provisioning**: `provision/strongswan/20-connections.conf` entfernt;
  `scutarius.conf` Drop-in; `install.sh` löscht Altbestand und prüft
  `ipsec-s2s-apply` inkl. VTI. `configbackup.py` erlaubt `strongswan/scutarius.conf`
  und überspringt beim Restore `strongswan/20-connections.conf`.
- **Tests**: `tests/phase30_unit.py` und `tests/phase30_live.py`.

## OpenConnect ohne Standard-Benutzer (Phase 31)

- **Provisioning**: `install.sh` enthält keine `OC_USER`/`OC_PASS`-Logik und
  keinen `ocpasswd -c`-Aufruf; `/etc/ocserv/ocpasswd` wird nur bei fehlender
  Datei leer erzeugt (`0640 root:ocserv`), bestehende Benutzer bleiben erhalten.
  `verify.sh` akzeptiert leere ocpasswd ohne `vpnuser`-Pflicht.
- **GUI/Helfer**: `openconnect.html` und `_ensure_ocserv_passwd()` legen keinen
  Benutzer an; lokale Benutzer entstehen nur durch explizite GUI-/Helper-Aktionen.
- **Tests**: `tests/phase31_unit.py` und `tests/phase31_live.py`.

## Interaktiver Installer und Pre-Installations-Backup (Phase 32)

- **Konsolen-Assistent `provision/console_wizard.sh`**: wird von `install.sh`
  gesourct. `wizard_run()` fragt Hostname/FQDN, erkannte Interfaces
  (`wiz_list_ifaces`, Default-Route, Nummer/Name), LAN-IP/-Netz, optional
  Bootstrap-Netplan (nur wenn LAN-IP nicht aktiv), GUI-Port und Admin
  (optionales Passwort) ab; **WireGuard und IPsec werden nicht abgefragt**
  (Standard deaktiviert, Konfiguration in der GUI); Validierungen nutzen
  Bash/Python3 (`ipaddress`).
  `wizard_apply_bootstrap_netplan()` sichert `/etc/netplan/*.yaml` nach
  `/var/backups/scutarius/netplan-*`, schreibt `60-scutarius-bootstrap.yaml`
  (WAN DHCP/statisch, LAN statisch), prüft `netplan generate`/`apply` und
  stellt die alten Dateien bei Fehlern wieder her.
- **Kommandozeile**: `usage()`/Argumente `--interactive`, `--non-interactive`,
  `--dry-run`, `--backup-only`, `--update`, `--help`;
  `SCUTARIUS_INTERACTIVE=auto|1|0`; Auto-Erkennung über `[[ -t 0 && -t 1 ]]`.
  Nicht-interaktiv validiert `wiz_validate_all()` Umgebung/Defaults vor jeder
  Änderung; interaktiv zeigt `wiz_print_summary()`, prüft SSH-Keys
  (`wiz_check_ssh_key`) und bestätigt vor Start. `--dry-run` beendet nach
  Validierung/Zusammenfassung ohne Backup oder Installation. `--update`
  erkennt `/etc/scutarius/config.json` + `users.json`, lädt mit
  `load_existing_config()` die gespeicherten Werte (überschreibt Env),
  erzwingt den Update-Modus ohne Assistent/Bootstrap, zeigt
  `wiz_print_update_summary()`, aktualisiert Pakete/Code/Helfer/Units und
  wendet die Dienste neu an; die bestehende venv bleibt erhalten.
  `wait_apt_lock()` wartet bis 180 s auf unattended-upgrades/apt.
- **Pre-Installations-Backup**: `create_preinstall_backup()` erstellt vor
  jeder Installation ein `0600 root:root`-`.tar.gz` in
  `/var/backups/scutarius/preinstall-<ts>.tar.gz` mit State, PKI/TLS,
  Netzwerk-/VPN-/Systemkonfiguration, extrausers und Helfern; Symlink
  `preinstall-latest.tar.gz`. `--backup-only` ruft nur diese Funktion auf.
- **Konfigurationsdefaults**: `SITE_HOSTNAME`/`SITE_FQDN` (aus
  `SCUTARIUS_HOSTNAME`/`SCUTARIUS_FQDN`), `GUI_PORT` werden an das initiale
  State-Python und das Initial-TLS-Zertifikat übergeben; bestehende
  State-Dateien bleiben durch `write_if_missing` unangetastet.
- **Tests**: `tests/phase32_unit.py` und `tests/phase32_live.py`.

## Standardmäßig deaktivierte VPNs (Phase 33)

- **WireGuard**: `install.sh` schreibt bei fehlender `wireguard.json` den
  Default-State mit `wg0.enabled = false`; `apply_wireguard()` startet/deaktiviert
  den Dienst entsprechend und erzeugt Schlüssel erst bei Aktivierung.
  `roothelper.config()` liefert `enabled` pro Interface; `rules.wg_interfaces()`
  filtert deaktivierte Interfaces aus Port-/Forward-/Management-Regeln.
- **IPsec**: kein automatisch erzeugter PSK; `roothelper.config()` liefert
  `ipsec_configured` (nichtleerer PSK oder vorhandene Verbindungen).
  `apply_psk()`/`ipsec_reload()`/`ipsec_s2s_apply()` stoppen strongSwan und
  entfernen `10-psk.conf`/VTI-Objekte im inaktiven Zustand; bei Konfiguration
  starten sie den Dienst und laden `swanctl`. `rules.render_firewall()` öffnet
  IPsec-Ports und VTI/Policy-Regeln nur bei `ipsec_configured`; Multi-WAN-
  NAT-Ausnahmen werden weiter aus dem State abgeleitet. `POST /ipsec/psk` ruft
  nach `ipsec-psk-apply` zusätzlich `ipsec-s2s-apply` auf (Rollback inklusive).
- **Provisioning/Verify**: keine WG/IPsec-Abfragen im Wizard; `install.sh`
  erzeugt keinen IPsec-PSK mehr, prüft aktive bzw. deaktivierte Dienste je
  State; `verify.sh` akzeptiert deaktivierte VPNs.

## OpenConnect mit IPv6 (Phase 34)

- **Validierung/Auto-Pools**: `openconnect.py` validiert globale IPv6-Netze
  (`fc00::/7`, `/48`–`/64`) und Gruppenpools (`/48`–`/112`).
  `normalize_groups_state(raw, ipv6_global)` vergibt für Gruppen ohne eigenen
  Pool deterministisch das nächste freie `/64` aus dem globalen Netz, prüft
  Subnetz-Zugehörigkeit und Überschneidungen. `routes`/`no_routes`/`dns`
  akzeptieren IPv4 und IPv6; Filterregeln erlauben IPv6-Ziele und `icmpv6`.
- **Rendering**: `render_config()` schreibt `ipv6-network` +
  `ipv6-subnet-prefix = 128`; `render_group_config(..., ipv6_enabled)` schreibt
  IPv6-Pool, -Routen, -Ausnahmen und -DNS nur bei aktivem globalem IPv6.
- **Root-Helper**: `_load_groups_state()` übergibt das globale IPv6-Netz an die
  Normalisierung; `_validate_ocserv_pool()`/`_validate_group_networks()` prüfen
  IPv6-Pools gegen interne IPv6-Netze; `_internal_networks(cfg, version)`
  liefert Split-Tunnel-Auto-Routen für IPv4 und IPv6; `_group_routes()` filtert
  IPv6-Routen bei deaktiviertem IPv6; `_write_config_per_group()` übergibt
  `ipv6_enabled`.
- **Firewall**: `_ocserv_group_lines(groups, ipv6_enabled)` erzeugt IPv6-
  Filterregeln (`ip6 saddr/daddr`) und Default-Deny je Pool; `_ocserv_params()`
  liefert `ipv6_network`; `_render_legacy()`/`_render_zones()` erzeugen
  NAT66-Zeilen (`table ip6 nat`, `masquerade`) für das globale IPv6-Netz.
- **GUI**: `POST /openconnect/settings` validiert Gruppen gegen das neue globale
  IPv6-Netz vor dem Speichern; Gruppen-Add/Update schlagen fehlende Pools vor
  bzw. lehnen IPv6-Pools ohne globales IPv6-Netz ab; `suggested_ipv6_network`
  und neue Formularfelder in `openconnect.html`.
- **Tests**: `tests/phase34_unit.py`, `tests/phase34_live.py`.

## BGP-/OSPF-Prefixlisten-Filter (Phase 35)

- **BGP**: `bgp.neighbors[]` enthält `prefix_list_in`/`prefix_list_out`
  (Referenzen auf `prefix_lists`, Familie passend zur Neighbor-Adresse).
  `render_frr()` schreibt sie in der jeweiligen Address-Family als
  `neighbor <addr> prefix-list <name> in|out`; Route-Map-Filter bleiben
  kombinierbar. `main.py` speichert die Felder in Neighbor-Add/Update, das
  Template zeigt Selects und Filter-Badges.
- **OSPF/OSPFv3**: `ospf.area_filters` und `ospf6.area_filters` sind Listen aus
  `{id, area, direction (in|out), prefix_list, desc, enabled}`.
  `_normalize_area_filters()` prüft Prefix-List-Existenz, Familie (`ipv4` für
  OSPFv2, `ipv6` für OSPFv3) und Eindeutigkeit pro `(area, direction)`.
  `render_frr()` schreibt `area <area> filter-list prefix <name> in|out` unter
  `router ospf` bzw. `router ospf6`. GUI-Endpunkte
  `/routing/ospf/area-filter/{add,delete}` und
  `/routing/ospf6/area-filter/{add,delete}` mit Karten im OSPF-Tab.
- **Semantik**: `out` filtert Type-3-Summary-LSAs aus der angegebenen Area
  heraus, `in` filtert in die Area hinein (ABR-Funktion). Externe
  Redistributionen werden weiterhin über Route-Maps gefiltert.
- **Tests**: `tests/phase35_unit.py`, `tests/phase35_live.py`.

## Fresh-Install Suricata-Interface (Phase 36)

- `suricata.default_state(ids_interface="wan0")` erlaubt das Setzen des
  tatsächlichen WAN-Interfaces; `install.sh` nutzt
  `existing/cfg["wan_if"]` beim Seed und repariert vorhandene IPS-Zustände
  per `normalize_state(raw, known_interfaces)`.
- `normalize_state()` validiert `ids_interface` im IDS-Modus weiterhin streng;
  im IPS-Modus (Interface inaktiv) fällt ein nicht konfigurierter/alter Wert
  auf ein bekanntes Interface zurück.
- `roothelper._known_network_interfaces()` priorisiert `wan_if`/`lan_if` aus
  `config.json`, ergänzt `interfaces.json` bzw. `interfaces.inventory()` und
  `wg0`, damit Firewall-/Routing-Apply bereits vor der ersten Netzwerk-
  Übernahme funktioniert.
- **Tests**: `tests/phase36_unit.py`.

## DHCP-Menü, aktuelle Leases und DNS pro Interface (Phase 38)

- **Navigation/Templates**: eigener Sidebar-Punkt **DHCP** (`/dhcp`,
  `dhcp_page`) mit den Tabs `v4`, `ipv6`, `static`, `leases` (`dhcp.html` und
  Partials `dhcp_v4_panel.html`, `dhcp_ipv6_panel.html`,
  `dhcp_static_panel.html`, `dhcp_leases_panel.html`); `app.js` schaltet die
  Panels clientseitig. **DNS-Server pro Interface** liegt im DNS-Server-Tab
  (`dns_server_panel.html`, `POST /dns/interface`).
- **Interface-Editor**: `interface_common_from_form()` überträgt kein
  `dhcp_server`/`dns` mehr; `interface_service_defaults()` setzt Defaults nur
  beim Anlegen, `interfaces_update` bewahrt bestehende Werte. `/interfaces?tab=dns`
  leitet mit 303 auf `/dhcp`, Lease-/DNS-Edit-Links auf die jeweilige Seite um.
- **Routen**: `POST /dhcp/interface`, `POST /dhcp/ipv6-server` (Alias
  `/interfaces/ipv6-server`), `/dhcp/static/{add,update,delete}` (Aliase
  `/interfaces/dhcp-static/*`), `POST /dns/interface`; alle Mutationen nutzen
  CSRF-, Pending- und Read-only-Schutz. Kein State-/Schema-Bump (interfaces v5).
- **Leases**: `leases.py` parst dnsmasq-Leasezeilen (`expiry mac ip hostname
  clientid`, 0 = unbegrenzt, abgelaufene werden ignoriert) und Kea-CSV
  (`state 0` = aktiv, `expire`-Prüfung, DUID/IAID/HWAddr/Hostname/Prefix).
  `attach_interfaces()` ordnet Einträge über Interface-Subnetze zu.
  `roothelper.dhcp_leases()` ruft `collect_leases()` auf, ergänzt Dienststatus
  (`dnsmasq`, `kea-dhcp6-server`) und ist als `dhcp-leases` freigeschaltet.
  Fehlende Lease-Dateien sind kein Fehler (leere Liste + `exists=false`).
- **Tests**: `tests/phase38_unit.py`, aktualisierte `tests/phase22_unit.py`,
  `tests/phase23_unit.py`, `tests/phase33_unit.py`, `tests/app_smoke.py`.

## IDS-Alerts, Interface-Anzeigenamen und Installer-Update (Phase 39)

- **EVE-Alerts** (`suricata.py`, `roothelper.py`): `parse_eve_alerts()` liest
  Alert-Zeilen (neueste zuerst, max. 500) inkl. `sid`/`rev`/`gid`, Aktion,
  getrennten IPs/Ports und `in_iface`. `resolve_alert_interfaces()` erhält
  vorhandenes `in_iface` oder matcht Quell-, dann Ziel-IP gegen die
  Interface-Subnetze aus `interfaces.json` (`iface_source` = `event`,
  `subnet-src`, `subnet-dst`). `filter_alerts()` filtert Aktion, Quelle und
  Ziel (IP, CIDR, Substring). `main.ids()` lädt 500 Alerts, wendet Filter an,
  liefert `alert_actions`/Interface-Labels und `ids.html` zeigt die vier Tabs
  sowie die Filter-/SID-Tabelle.
- **Interface-Anzeigenamen** (`interfaces.py`, `main.py`, Templates):
  `_valid_iface_label()` validiert optionales `label` (max. 32 Zeichen) pro
  Interface ohne State-Bump. `interface_choice()`/`interface_choices()` bauen
  Auswahltexte aus Alias, tatsächlichem Namen, Zone und Typ (`Ethernet`,
  `VLAN`, `Bridge`, `Bond`, `VXLAN`; `wg*`/`vpns*` als VPN). Firewall-
  Dropdowns nutzen `interface_options`; Listen/Dashboard/DHCP/DNS/IDS zeigen
  den Alias (mit tatsächlichem Namen als Zusatz/Tooltip).
- **Installer-Update** (`install.sh`, `console_wizard.sh`):
  `--update` setzt `UPDATE_MODE=1`, prüft `config.json`/`users.json`,
  `load_existing_config()` setzt WAN/LAN/Adresse/Hostname/Ports aus der
  gespeicherten Konfiguration, `INTERACTIVE_MODE=0`; `wiz_validate_all()` +
  `wiz_print_update_summary()`. Kein Bootstrap-Netzplan, kein LAN-IP-Abbruch
  (nur Warnung), `wait_apt_lock()` vor APT, bestehende venv wird
  wiederverwendet (`pip install -r`), Code/Helper/Units/Dienste werden
  aktualisiert; bestehende States/Benutzer/Zertifikate bleiben unverändert.
- **Tests**: `tests/phase39_unit.py`, aktualisierte Phase-32/38-Tests; VM-Live:
  vollständiger `--update`-Lauf, State-Hashes unverändert, Dienste aktiv.

## Phase 101: rsyslog/Custos unter Suricata-IPS (symmetrische Ausnahme)

- **Regeln**: `rules.py` definiert `RSYSLOG_CONNMARK = "0x40000000"`. In
  `ips_output` setzt `meta skuid "syslog" ct mark set 0x40000000` den
  Conntrack-Mark und nimmt den Traffic per `return` aus der NFQUEUE; in
  `ips_input` nimmt `ct mark 0x40000000 return` die Rueckpakete derselben
  Verbindung aus der NFQUEUE. Die `output`-Chain behaelt
  `meta skuid "syslog" return` fuer den Log-Schleifenschutz.
- **Grund**: Zuvor umging nur der ausgehende rsyslog-SYN die NFQUEUE; die
  eingehende SYN-ACK wurde von Suricata im IPS-Modus als Midstream-Flow
  verworfen (`tcp.midstream drop_flow`), wodurch neue rsyslog-Verbindungen in
  `SYN_RECV` haengen blieben.
- **Verify/Version**: `verify.sh` prueft beide Regeln im IPS-Modus;
  Version 0.8.63. **Tests**: `tests/phase101_unit.py`.

## Phase 100: DHCP-Option Default-Route (an/aus) pro Interface

- **Modell**: `interface.dhcp_use_routes` (Boolean, Standard `true`) wird in
  `normalize_interface` normalisiert, in `state_from_netplan` aus
  `dhcp4-overrides`/`dhcp6-overrides` (`use-routes`) gelesen und in
  `interface_common_from_form` aus dem Formular uebernommen.
- **Netplan**: Bei `dhcp_use_routes: false` rendert `_apply_l3` fuer aktive
  DHCP-Clients `dhcp4-overrides: {use-routes: false}` bzw.
  `dhcp6-overrides: {use-routes: false}`; Adresse und DNS bleiben per DHCP,
  DHCP-Routen werden verworfen.
- **UI**: Formularfeld **Default-Route (DHCP)** mit **An/Aus** in Bearbeiten-
  und Anlegen-Formularen, per JS nur bei aktivem DHCPv4-/DHCPv6-Client
  sichtbar; i18n DE/EN.
- **Version**: 0.8.63. **Tests**: `tests/phase100_unit.py`.

## Phase 99: Hot-Add-NICs bleiben unmanaged

- **systemd-networkd**: `provision/systemd/99-scutarius-unmanaged.network`
  (`[Match] Kind=!* Type=!loopback`, `[Link] Unmanaged=yes`) wird von
  `install.sh` nach `/etc/systemd/network/` installiert und von
  `roothelper._apply_network` bei jedem Netzwerk-Apply geschrieben. Die
  Datei sortiert nach netplan `10-netplan-*.network` und vor dracut
  `zzzz-dracut-default.network` (`DHCP=yes`); unkonfigurierte bzw. hot-added
  NICs erhalten dadurch weder DHCP-Adresse noch Default-Route.
- **Add Interfaces**: `interfaces.unused_physical` filtert physische NICs
  nicht mehr anhand vorhandener Adressen (auch Link-Local) aus; neue NICs
  werden nach Seiten-Reload/Aktualisieren angeboten. Refresh-Button und
  Hinweis bei leerer Liste ergaenzt.
- **Reload**: Installer ruft nach der Installation `networkctl reload` auf;
  dadurch werden auch bereits vorhandene unkonfigurierte NICs sofort
  unmanaged (DHCP-Lease/Adresse/Route entfernt), ohne Neustart.
- **Version**: 0.8.63. **Tests**: `tests/phase99_unit.py`, Hot-Add-Test auf VM.

## Phase 98: Installer beruecksichtigt Cluster-Rolle

- **Installer/Update**: `install.sh` ermittelt ueber
  `scutarius-root cluster-role`, ob die Node ein Cluster-Standby ist, und
  startet `dnsmasq` dort nicht (stattdessen `disable --now`). Nach dem Update
  ruft der Installer `scutarius-root cluster-vrrp-notify` auf, um
  DNS/DHCP/RA/Kea/ndppd und conntrackd mit der VRRP-Rolle abzugleichen.
- **Rollierendes Update**: Der alte Master bleibt nach dem Update als Standby
  frei von Master-only-Diensten.
- **Version**: 0.8.63. **Tests**: `tests/phase98_unit.py`, Zwei-Node-VM-Test,
  rollierendes Update `0.8.58 -> 0.8.63`.

## Phase 97: Installer-Backup-Fix fuer rollierendes Update

- **Pre-Installations-Backup**: `create_preinstall_backup` in
  `console_wizard.sh` schliesst die volatilen Cluster-Runtime-Dateien
  `etc/scutarius/cluster-runtime.json` und `etc/scutarius/pending.json` vom
  tar aus und wiederholt den Lauf bei Exit 1 (Datei waehrend des Lesens
  geaendert) bis zu fuenfmal. Damit blockieren die 15-s-Cluster-Timer das
  `install.sh --update` auf Cluster-Nodes nicht mehr.
- **Rollierendes Update**: `cluster-rolling-update` kann den Standby
  aktualisieren, den Master wechseln und den alten Master aktualisieren.
- **Version**: 0.8.63. **Tests**: `tests/phase97_unit.py`, Zwei-Node-VM-Test,
  rollierendes Update `0.8.56 -> 0.8.63`.

## Phase 96: Cluster-Nachbesserungen und Zwei-Node-Anleitung

- **Dienst-Sync**: `cluster_apply` und `_cluster_apply_archive` rufen
  `_cluster_services_sync` auf; der Standby haelt `dnsmasq`/RA/Kea/ndppd aus,
  der Master startet sie.
- **Host-Pinning**: `render_known_hosts` schreibt das Host-Feld auf
  `effective_peer_ip(state)`, damit der Scan ueber `peer_host` auch bei
  getrenntem Sync-Netz passt.
- **conntrackd**: `_cluster_conntrackd_transition` fuehrt beim Master-Wechsel
  `-c -f -R -B` und beim Backup `-t -n` aus.
- **VRRP-Notify**: Neuer Helper `scutarius-vrrp-notify-stop` fuer
  `notify_stop`/`notify_fault`; er erzwingt den Backup-Zustand und startet die
  Aufraeumaktion per `systemd-run` entkoppelt vom Keepalived-Stop-Job.
- **Manueller Wechsel**: `cluster_switch` setzt Force-Flags nur bei lokaler
  Prioritaet >= Peer-Prioritaet; Master-Transitionen loeschen Force-Flags.
  `cluster_status` warnt bei inaktivem Keepalived trotz VRRP-Konfiguration.
- **UI/Verify**: `ui.js` markiert nur vom Submit-Guard deaktivierte Buttons;
  `verify.sh` beruecksichtigt die Cluster-Standby-Rolle und prueft den neuen
  Helper.
- **Anleitung/Tests**: `docs/CLUSTER-SETUP.md`, `tests/phase96_unit.py`.
- **Version**: 0.8.63.

## Phase 95: 2-Node-Cluster (VRRP, Sync, Leases, Fail2ban, conntrackd)

- **Cluster-Modul** (`cluster.py`): `cluster.json` (node-lokal) mit
  `node_id`, `role` (`primary`/`secondary`), Peer-Host/Port,
  Sync-Interface/-IPs, Peer-Public-Key, Peer-Host-Key, Sync-Intervall,
  Historie, Lease-/Fail2ban-/conntrackd-Schaltern. Preflight prueft
  Peer/Keys/Host-Pinning/Track-Interfaces; Runtime in
  `cluster-runtime.json` (letzte Syncs, Fail2ban-Snapshot/Tombstones).
- **VRRP** (`interfaces.py`): zusaetzliche Felder `unicast`,
  `unicast_src`/`unicast_peer`, `track_interfaces`, `health_check`
  (Ping/TCP, Ziel, Port, Intervall, Timeout, Fehlversuche, Gewicht).
  `render_keepalived(state, router_id)` erzeugt `vrrp_script`-Bloecke
  (Health-Check ueber `/usr/local/sbin/scutarius-vrrp-check`, manueller
  Force-Backup-Flag), `enable_script_security`/`script_user root`,
  `unicast_src_ip`/`unicast_peer`, `track_interface`, Notify-Hooks
  (`scutarius-vrrp-notify`) und `router_id` aus dem Hostnamen.
- **Shared Config Sync**: `cluster.py` definiert ein eigenes tar.gz-Archiv
  (Manifest, SHA-256, Schema-/Produktversion, `config_hash`) mit gemeinsamen
  States (ohne `config.json`, `interfaces.json`, `interfaces.applied.json`,
  `schema.json`, `cluster*.json`), `secret.key`, TLS/PKI/Zertifikaten/ACME
  sowie Overlays `shared/config.json` (geteilte Config-Keys) und
  `shared/interfaces.json` (Zonen, `dhcp_static`, `dns_static`, DNS-Upstream,
  Interface-Einstellungen `zone`, `dhcp_server`, `dns`, `ipv6_server`).
  `roothelper.cluster_sync` pusht ueber SSH mit eigenem Key, Host-Pinning und
  erzwungenem `scutarius-root cluster-receive` (Sudoers-Eintrag);
  `_cluster_apply_archive` merged Overlays in node-lokale Dateien, wendet nur
  geaenderte Module an (`_cluster_apply_changed`), sichert Historie und rollt
  bei Fehlern zurueck. `cluster-receive` ist ein JSON-Envelope-Dispatcher
  (`status`, `config-sync`, `lease-sync`, `fail2ban-sync`, `manual-release`).
- **DHCP-Leases**: `cluster-lease-sync` liest
  `/var/lib/misc/dnsmasq.leases` und `/var/lib/kea/kea-leases6.csv`, sendet
  Base64-kodiert an den Standby (`lease-sync`), der atomar schreibt;
  systemd-Timer (15 s) plus Path-Units auf beide Dateien; manueller Wechsel
  macht vorher einen finalen Abgleich. `dhcp-leases` liefert Cluster-Herkunft
  fuer die Anzeige im Standby.
- **Fail2ban**: `cluster-fail2ban-sync` liest aktive Bans aller Jails ueber
  `fail2ban-client`, fuehrt Snapshots/Tombstones in der Runtime, merged
  bidirektional (`merge_ban_state`: Unban gewinnt bei gleichem Zeitstempel,
  Tombstone-TTL 24 h), wendet Diffs per `banip`/`unbanip` an (persistiert in
  der Fail2ban-DB); Timer (15 s) plus Path-Unit auf `/var/log/fail2ban.log`.
- **conntrackd**: `render_conntrackd_conf` (General mit `Systemd on`, Sync
  FTFW/UDP mit IPv4/IPv6-Adressen, Port, Interface, Checksum), Validierung
  ueber Dienststart, Firewall-Freigabe fuer Peer-SSH und conntrackd-UDP auf
  dem Sync-Interface (`rules._cluster_lines`).
- **Firewall/GUI**: WAN-SNAT nutzt die WAN-VRRP-VIP (`_wan_vrrp_vip`), sonst
  Masquerade; `scutarius-serve` bindet Management-IP plus VRRP-VIPs des
  Management-Interfaces mit `IP_FREEBIND`; Standby-Middleware blockt POSTs
  fuer gemeinsame Konfiguration (ausser Account/Interfaces-lokal/Cluster/
  Power/Update). Notify-Hook startet/stoppt DNS/DHCP/RA/Kea/ndppd nur auf dem
  Master; `_apply_network` beruecksichtigt den Cluster-Modus.
- **Rollierendes Update**: `cluster-rolling-update` (Master) prueft die
  neueste Version, startet ueber `cluster-receive` `update-install` auf dem
  Standby, verfolgt dessen Update-Status bis zur Zielversion, fuehrt den
  manuellen Master-Wechsel aus und startet danach das Update des alten
  Masters; UI-Button unter **System → Cluster**.
- **UI/Installer/Verify**: System-Tab **Cluster** (Status, Formular,
  Host-Key-Scan, Sync, Master-Wechsel, Rollierendes Update, Historie/Rollback), VRRP-Formularfelder,
  i18n DE/EN; Installer installiert `conntrackd`, VRRP-Helfer und
  Cluster-Sudoers-Eintrag; `verify.sh` prueft Cluster-Konfiguration, Keys,
  Authorized-Key, conntrackd, Timer/Path-Units.
- **Nachbesserungen aus dem Zwei-Node-Test**: `_cluster_services_sync` wird
  beim Cluster-Apply und nach jedem empfangenen Sync aufgerufen (Standby haelt
  DNS/DHCP/RA/Kea/ndppd aus); `render_known_hosts` schreibt das Host-Feld auf
  die effektive Sync-Peer-IP; der VRRP-Notify-Hook committet/resynct
  conntrackd-Caches beim Master-/Backup-Uebergang; `scutarius-vrrp-notify-stop`
  erzwingt Backup fuer `notify_stop`/`notify_fault` und entkoppelt die
  Aufraeumaktion per `systemd-run`; `cluster-switch` setzt Force-Flags nur bei
  lokaler Prioritaet >= Peer-Prioritaet und Master-Transitionen loeschen sie;
  `ui.js` reaktiviert nur vom Submit-Guard deaktivierte Buttons;
  `verify.sh` beruecksichtigt die Cluster-Standby-Rolle.
- **Version**: 0.8.63. **Tests**: `tests/phase95_unit.py`, bestehende
  Phase-Tests, VM-/Browser-Pruefung.

## Phase 94: Scutarius Custos Sender als rsyslog-Option

- **State/Normalisierung**: `monitoring.py` ergaenzt `SYSLOG_KINDS`
  (`syslog`/`custos`), `CUSTOS_SOURCES` und `CUSTOS_SOURCE_ORDER`
  (`suricata`, `audit`, `auth`, `firewall`). Jedes Ziel traegt `kind`
  (Default `syslog`); Custos-Ziele erzwingen TCP, validieren ihre Quellen
  gegen `CUSTOS_SOURCES` und behalten die Reihenfolge. Bestehende Ziele und
  Legacy-Einzelziele werden als `kind: "syslog"` migriert.
- **Renderer**: `render_syslog_conf()` erzeugt fuer Custos-Ziele die
  `imfile`-Eingaben (Suricata `eve.json`/`suricata-eve`/local0,
  `audit.log`/`auditd`/local1, `auth.log`/`custos-auth`/local2,
  `kern.log`/`custos-kern`/local3) mit `freshStartTail="on"` (keine
  Alt-Log-Wiederholung beim Aktivieren) einmalig je benoetigter Quelle und je
  Ziel/Quelle eine TCP-`omfwd`-Action mit `RSYSLOG_ForwardFormat`,
  eigenem Disk-Queue (`queue.type="Disk"`, 512m/256m,
  `queue.saveonshutdown="on"`, `action.resumeRetryCount="-1"`,
  `action.resumeInterval="5"`). Die
  Firewall-Action filtert `SCT_`, `scutarius:` und `SRC=`. Generische und
  Custos-Ziele koennen parallel betrieben werden; `module(load="imfile"
  mode="inotify")` wird einmal ausgegeben.
- **WebGUI**: `main.py` (`_syslog_target_from_form`, Systemseite) und
  `system.html` bieten den Zieltyp im Anlegen-/Bearbeiten-Dialog, getrennte
  Quellen-Fieldsets und die Zieltyp-Badges; `app.js` synchronisiert Typ,
  Protokoll (bei Custos TCP) und Quellenfelder. i18n DE/EN ergaenzt.
- **Log-Schleife/Sync**: `syslog_target_ports()`/`syslog_bpf_filter()` und
  `monitoring_apply` gelten unveraendert fuer Custos-Ziele; `verify.sh`
  vergleicht weiterhin `render_syslog_conf()` mit der Drop-in-Datei.
- **Version**: 0.8.63. **Tests**: `tests/phase94_unit.py`, bestehende
  Phase-Tests, VM- und Browser-Pruefung.

## Phase 93: WebGUI-Texte bereinigt und rsyslog-Traffic aus Logs ausgenommen

- **WebGUI-Texte**: Footer und Login-Hinweis behaupten nicht mehr, die WebGUI
  sei im LAN/VPN erreichbar; das Dashboard zeigt fuer die WAN-Freigabe
  `nur LAN/Management`. Die zugehoerigen i18n-Eintraege wurden bereinigt.
- **Firewall**: `rules.py` nimmt ausgehenden rsyslog-Traffic (`meta skuid
  "syslog"`) in der `output`-Chain vor Filter-/Logging-Regeln und in
  `ips_output` vor der NFQUEUE aus (Log-Schleifenschutz); `RSYSLOG_UID`.
- **Suricata IDS**: `monitoring.syslog_bpf_filter()` erzeugt aus den aktiven
  Remote-Syslog-Zielports einen AF_PACKET-BPF-Filter (`not (dst port ...)`);
  `suricata.update_af_packet()` schreibt `bpf-filter` je Interface und
  `parse_af_packet_bpf_filter()` liest ihn. Root-Helfer, Installer,
  `monitoring-apply` und `verify.sh` halten den Filter synchron.
- **Version**: 0.8.63. **Tests**: `tests/phase93_unit.py`, bestehende
  Phase-Tests, VM-/Browser-Pruefung.

## Phase 92: Firewall-Defaults mit WAN-Zone, HIP entfernt, Listen ohne Zusatz-Scroll

- **Default-Regeln** (`rules.py`): `default_filter_rules()` liefert 19 Regeln.
  `defconf-forward-invalid`, `defconf-forward-established` und der WAN-Drop
  (`defconf-forward-wan-drop` / `-v6`) nutzen `source_zone: "wan"` statt fester
  Interface-Listen; der WAN-Drop ist ein IPv4-/IPv6-Paar fuer alle
  WAN-Interfaces. Die Standard-HIP-Regeln (`defconf-forward-hip`, `-v6`) und
  ihre Beschreibung entfallen; `hip` bleibt als Protokoll fuer eigene Regeln
  waehlbar. `render_firewall()` loest die WAN-Zone dynamisch in `iifname`
  (Interface-Set bei mehreren WANs) auf und nutzt im Legacy-Modus einen
  `wan_if`/`lan_if`-Fallback.
- **Migration Schema 29** (`migrations.py`, `rules.migrate_default_filter_rules_v29`):
  entfernt Standard-HIP-Regeln, setzt bei unveraenderten Forward-invalid-/
  established-Defaults `source_zone: "wan"` und wandelt alte WAN-Drop-Defaults
  je WAN-Interface in ein Zone-Paar um; Benutzerregeln und eigene Anpassungen
  bleiben erhalten. Idempotent mit Backup; `install.sh`/`verify.sh` pruefen
  Schema >= 29.
- **Block-Log**: `blocklog.reason_label()` erkennt die neue ID
  `forward-wan-drop` und weiterhin alte `forward-wan-drop-<interface>`-IDs.
- **WebGUI**: Die Tabellen unter **Filter** sowie **srcnat**/**dstnat** nutzen
  `.ds-table-wrap--grow` (`max-height: none`), sodass sie mit dem Inhalt
  wachsen und keinen zusaetzlichen vertikalen Scrollblock erzeugen; horizontales
  Scrollen auf kleinen Displays bleibt erhalten.
- **Version**: 0.8.63. **Tests**: `tests/phase92_unit.py`, bestehende
  Phase-Tests, VM- und Browser-Pruefung.

## Phase 91: OpenConnect standardmaessig deaktiviert

- **Default/Provisioning**: `openconnect.default_settings()` und der
  Installer-Seed (`openconnect.json`) setzen `enabled: false`; ohne Aktivierung
  startet kein ocserv-Dienst, die Firewall oeffnet keinen OpenConnect-Port und
  dnsmasq bindet nicht an `vpns*`. Bestehende `openconnect.json`-Zustaende
  bleiben bei `--update` erhalten.
- **Installer/Verify**: `install.sh`, `console_wizard.sh` und `verify.sh`
  melden OpenConnect als standardmaessig deaktiviert, pruefen bei
  deaktiviertem Zustand den gestoppten Dienst und behalten den Hinweis auf
  fehlende Standardbenutzer. MOTD/Summary nennen OpenConnect bei den
  Standard-aus-Diensten.
- **WebGUI/Texte**: OpenConnect-Seite zeigt den deaktivierten Standard und
  die Aktivierungsfolge; Hilfe- und Bestaetigungstexte beschreiben Dienst und
  Firewall-Freigabe nur fuer den aktivierten Zustand. README, Wiki
  (Installation, Home, Funktionen/Features, OpenConnect, Betrieb/Operations)
  und i18n DE/EN angepasst.
- **Version**: 0.8.63. **Tests**: `tests/phase91_unit.py`, bestehende
  Phase-Tests, VM- und Browser-Pruefung.

## Phase 90: Wiki-, Installer- und WebGUI-Texte aktualisiert

- **Wiki/README**: Funktionsuebersichten, Installation, Home, IPsec, Backup,
  Routing sowie Betrieb/Operations an den Stand 0.8.63 angepasst (BGP-Filter
  ueber Route-Maps inkl. next-hop-self, fuenf Themes mit Hell/Dunkel, Firewall-
  Protokolle/TCP-Flags/Rate-Limits, kein pauschales `untracked`-Accept, kein
  Legacy-`ipsec_pool`, OpenConnect-Defaults, OpenVPN-Standard aus, aktualisierter
  Installer-Ablauf). Veraltete Kennzahlenleisten-/Stat-Strip-Texte entfernt.
- **Installer/Verify**: `install.sh`, `console_wizard.sh` und `verify.sh`
  sprechen nicht mehr von Entwicklungs-Phasen; NAT-Text nennt VPN-Clients und
  ausgenommene IPsec-Policy-Netze, Wizard/Summary nennen OpenVPN und
  OpenConnect (TCP/UDP 443, kein Standardbenutzer); Schema-Pruefung auf >= 28
  aktualisiert.
- **WebGUI**: NAT-Systemzeile beschreibt LAN/WG/VPN-Clients mit ausgenommenen
  IPsec-Policy-Netzen; Routing-Hinweise beschreiben Route-Maps als BGP-Filter
  inkl. Inline-Prefix/ge/le und next-hop-self; WireGuard-Standardwerte heissen
  nicht mehr "Legacy/Default"; i18n-Katalog entsprechend aktualisiert.
- **Version**: 0.8.63. **Tests**: `tests/phase90_unit.py`, bestehende
  Phase-Tests, VM- und Browser-Pruefung.

## Phase 89: BGP-Filter (Route-Maps) und next-hop-self

- **Route-Maps als BGP-Filterketten** (`routing.py`): Sequenzen unterstuetzen
  neben `match_prefix_list` und `match_community_list` jetzt `match_prefix`
  (CIDR) mit optional `match_ge`/`match_le`; Inline-Prefixe werden als
  deterministische interne Prefix-Listen (`scutrm_<hash>_<seq>`) gerendert und
  in der Route-Map via `match ip|ipv6 address prefix-list` referenziert.
  Match-Kriterien einer Sequenz wirken als AND, mehrere Permit-Sequenzen als
  OR; nicht passende Routen verwirft FRR am Ende der Route-Map implizit.
- **Familienpruefung**: Route-Maps leiten ihre Familie aus Prefix-Liste oder
  Inline-Prefix ab (`ipv4`/`ipv6`/beliebig ohne Prefix-Match); gemischte
  Familien in einer Route-Map werden abgelehnt. Referenzen bei BGP-Neighbors,
  BGP-Networks/-Redistribution sowie OSPFv2-/OSPFv3-Redistribution pruefen
  die Familienpassung.
- **GUI** (`main.py`, `routing.html`): Route-Map-Sequenzen lassen sich
  bearbeiten (`/routing/route-map/seq/update`) und per Hoch/Runter verschieben
  (`/routing/route-map/seq/move`); Formular und Tabelle zeigen Match-Prefix,
  ge/le, Familie und Hinweise zu implizitem Deny/OR. Neighbor-Formulare
  beschriften Route-Maps als BGP-Filter und bieten `next_hop_self`
  (FRR `neighbor <addr> next-hop-self` in der Address-Family).
- **Version**: 0.8.63. **Tests**: `tests/phase89_unit.py`, bestehende
  Phase-Tests, VM-`vtysh -C`-/Browser-Pruefung.

## Phase 88: Default-Regeln fuer ungetrackten Traffic entfernt

- **Problem**: `default_filter_rules()` enthielt je Adressfamilie die
  Standardregeln `defconf-input-untracked` und `defconf-forward-untracked`
  (`ct state { untracked } accept`, proto any, ohne Interface-/Quell-
  beschraenkung). Sie stammten aus dem urspruenglichen Baseline-Default
  (MikroTik-artiges `accept established,related,untracked`) und wurden in
  Phase 44 als einzelne editierbare Regeln uebernommen. Die Appliance nutzt
  jedoch kein `notrack`/Raw-Bypass; untracked-Pakete sind im Normalfall nicht
  vorhanden, und im Forward haette die Accept-Regel vor dem WAN-Drop auch
  ungetrackten WAN-Traffic durchgelassen.
- **Fix** (`rules.py`): Die beiden Default-Regeln und ihre Beschreibungen
  wurden entfernt (`default_filter_rules()` liefert 21 Einzelregeln).
  `ct_state = untracked` bleibt in `CT_STATES` und im Regel-Dialog waehlbar,
  sodass benutzerdefinierte Regeln ungetrackten Traffic weiterhin explizit
  erlauben koennen. Ungetrackte Pakete fallen ohne explizite Regel durch die
  bestehenden Pruefungen bis zur Policy bzw. zum WAN-Drop.
- **Migration** (`migrations.py`): Schema 28 entfernt unveraenderte
  Default-Regeln mit den alten IDs (`defconf-input-untracked`,
  `defconf-forward-untracked`, jeweils auch `-v6`) und der Form `accept` /
  `proto any` / `ct_state untracked` ohne weitere Match-Einschraenkungen.
  Benutzerdefinierte Regeln (`default = false`) und individuell angepasste
  Default-Regeln bleiben erhalten; die Migration ist idempotent.
- **Version**: 0.8.63. **Tests**: `tests/phase88_unit.py`, bestehende
  Phase-Tests, VM-`nft -c`- und Browser-Pruefung.
- **Doku**: Standardregel-Listen in Architektur, Faehigkeiten, Betrieb und
  Wiki nennen `untracked` nicht mehr als eingebaute Accept-Regel.

## Phase 87: Legacy-IPsec-Pool entfernt

- **Ursache**: `ipsec_pool` (Default `10.20.0.0/24`) war ein Ueberbleibsel der
  frueheren IPsec-Roadwarrior-Konfiguration. Seit Phase 30/82 gibt es keinen
  Roadwarrior mehr; der Wert wurde jedoch weiter in `DEFAULT_CONFIG`,
  Installer/Wizard, NAT-Ausnahmen (`_nat_exempt_expr`), NAT-Quellmengen,
  Multi-WAN, Suricata-`HOME_NET`, WireGuard- und Interface-Reservierungen
  sowie der Firewall-Systemzeile mitgefuehrt.
- **Firewall/NAT** (`rules.py`, `roothelper.py`): `_nat_exempt_expr` nimmt
  nur noch IPv4-`remote_ts`-Netze aktivierter policy-basierter IPsec-
  Verbindungen entgegen (`ipsec_policy_nets_from_state()`). Ohne Policy-Netze
  wird schlicht `oifname "<wan>" masquerade` erzeugt (bzw. im Legacy-Pfad
  `ip saddr { ... } masquerade`); die Firewall-Systemzeile zeigt die
  tatsaechlichen NAT-Ausnahmen oder `any`.
- **Weitere Pfade**: `multiwan.render_apply_script()` nimmt nur noch
  `extra_exempt_nets` (Policy-Remote-Netze); `suricata.collect_home_networks()`,
  WireGuard-Overlap/Netzvorschlag, `_reserved_networks()` und
  `provision/install.sh`/`console_wizard.sh` verwenden den Legacy-Pool nicht
  mehr. Alte `ipsec_pool`-Schluessel in bestehenden `config.json` werden
  ignoriert.
- **Version**: 0.8.63. **Tests**: `tests/phase87_unit.py`, bestehende
  Phase-Tests, VM-`nft -c`- und Browser-Pruefung.

## Phase 86: Firewall-Regeln - erweiterte Protokolle, TCP-Flags und Rate-Limits

- **Protokolle** (`rules.py`, `main.py`, `templates/firewall.html`):
  `normalize_filter_rule()` akzeptiert neben any/tcp/udp/icmp/icmpv6/ospf/hip
  jetzt auch sctp (132), gre (47), esp (50), ah (51), igmp (2, nur IPv4),
  pim (103), vrrp (112) und `other` mit `ip_proto` 0-255. Das Rendering
  erzeugt `meta l4proto <nummer>`; IGMP wird wie ICMP der Familie IPv4
  zugeordnet und mit IPv6-Adressen/Familie abgelehnt.
- **TCP-Flags**: `tcp_flags` (gesetzt) und `tcp_flags_clear` (nicht gesetzt)
  werden als geordnete Listen der Flags syn, ack, fin, rst, psh, urg, ecn,
  cwr gespeichert (nur bei Protokoll tcp; ueberschneidungsfrei) und als
  `tcp flags & (<maske>) == <wert>` bzw. `== 0` gerendert.
- **Rate-Limit**: `rate_limit` (1..1000000), `rate_unit`
  (second/minute/hour/day) und optional `rate_burst` (1..1000000) erzeugen
  `limit rate N/<einheit> [burst M packets]` vor Log/Aktion. Die Regel greift
  nur bis zur angegebenen Rate; Ueberschuss wird von den Folgeregeln geprueft.
  Der automatische Block-Log der Standardregeln bleibt davon unberuehrt.
- **GUI**: Anlegen-/Bearbeiten-Dialoge erhalten Protokollauswahl inkl.
  Sonstiges/IP-Protokollnummer, TCP-Flag-Checkboxen (gesetzt/nicht gesetzt)
  und Rate-Limit-Felder (Erweitert-Tab); die Filtertabelle zeigt
  Protokollnummer, Flag- und Rate-Badges. Alle Labels sind DE/EN uebersetzt.
- **Version**: 0.8.63. **Tests**: `tests/phase86_unit.py`, bestehende
  Phase-Tests, VM-`nft -c`- und Browser-Pruefung.

## Phase 85: Theme-System mit fuenf Designs und Hell/Dunkel-Varianten

- **Designs** (`webgui/app/static/style.css`): Zusaetzlich zum Standard
  `ops` (Refined Flat Ops) definieren `nightwatch`, `daylight`, `ironclad`
  und `terra` eigene Token-Saetze fuer Dunkel und Hell (`data-design` +
  `data-theme`). Jedes Design bringt eigene Farben, Radius-, Schatten-,
  Fokus- und teils Schriftwerte mit; Nightwatch/Daylight nutzen Fira Sans,
  Ironclad durchgehend Fira Code, Terra Serif-Titel (Georgia) plus Fira Sans.
  Bestehende `:root`-/`html[data-theme]`-Tokens und Flat-Design-Regeln
  (keine Gradienten/Glows/Blur/Keyframes) bleiben unveraendert.
- **Komponenten**: Design-spezifische Overrides fuer Sidebar, Karten,
  Buttons mit `--ds-accent-ink`, Status/Badges, Tabellen sowie Tabs
  (unterstrichen in Daylight/Terra, kantig in Ironclad); Token
  `--ds-accent-ink` steuert die Textfarbe auf gefuellten Akzentflaechen.
- **Auswahl** (`theme.js`, `_top_actions.html`, `system.html`): Der
  Kopfbereich erhaelt ein Theme-Select (`data-design-select`), der
  Sonne/Mond-Schalter wechselt weiter den Modus. Unter **System ->
  Darstellung** (`data-sys-tab="design"`, `active_tab="design"` in
  `main.py`) zeigen fuenf Theme-Karten beide Vorschau-Paletten und Buttons
  fuer Dunkel/Hell (`data-theme-pick`). Die Auswahl wird browser-lokal in
  `localStorage` (`scutarius-design`, `scutarius-theme`) gespeichert und vor
  dem ersten Paint angewendet; `themechange` wird weiter dispatcht.
- **Version**: 0.8.63. **Tests**: `tests/phase85_unit.py`, bestehende
  Phase-Tests, Browser-Pruefung aller zehn Varianten.

## Phase 84: UI-Feinschliff - Kennzahlenleisten entfernt, Tabs oben

- **Stat-Strips entfernt**: Die Kennzahlenleisten (`.ds-stat-strip`) wurden
  aus allen Fachseiten entfernt; die zugehoerigen CSS-Regeln und nur dafuer
  berechneten Template-Variablen (z. B. `counts`, `qos_counts`,
  `mw_timer_state`, `frr_state`) wurden bereinigt.
- **Tabs wieder oben**: Die Tab-Leisten (Firewall Filter/NAT/Adresslisten,
  Interfaces, IDS/IPS, Routing, System, Diagnose, OpenConnect, OpenVPN,
  WireGuard, IPsec, DHCP, DNS, Skripte, Logs) stehen wieder direkt unter dem
  Seitenkopf bzw. Feedback-Meldungen und vor den Inhalten.
- **Version**: 0.8.63. **Tests**: `tests/phase84_unit.py`.

## Phase 83: Refined Flat Ops UI und lokale Fira-Schriften

- **Designsystem** (`webgui/app/static/style.css`): Die bestehende flache
  Linie bleibt erhalten und wird als „Refined Flat Ops" mit Slate-/Graphit-
  Flaechen und elektroblauem Akzent praezisiert. Fira Sans (UI) und Fira Code
  (Daten/Monospace) liegen als lokale WOFF2-Dateien unter
  `webgui/app/static/fonts/` inklusive SIL-OFL-Lizenzen; es gibt keine
  externen Schrift- oder CDN-Anfragen. Weiterhin genau ein Stylesheet,
  Dark-/Light-Tokens, keine Gradienten, Glows, Backdrop-Blur oder Keyframes.
- **Shell und Komponenten**: Sidebar mit scrollbarer Navigation, festem
  Benutzer-Footer und mobilem Drawer; Seitenkopf mit Icon-Kachel, Breadcrumb,
  Titel, Beschreibung, Status-Meta und Aktionen; neue Kennzahlenleisten
  (`.ds-stat-strip`), Terminal-Panels (`.ds-terminal`), Tab-Counts,
  Formularspalten (`.ds-form-columns`), klarere Tabellen, Formulare, Tabs,
  Status/Badges, Banner, Dialoge/Drawer und Toasts. Fokusringe, reduzierte
  Bewegung und groessere Touch-Ziele auf groben Zeigern bleiben erhalten.
- **Seiten**: Login als reduzierte Karte (Marke, Anmeldung, ein kurzer
  Hinweis) ohne Marketingtexte; Dashboard mit operativen Statuskarten,
  Interface-Traffic, VPN-Uebersicht und Systemressourcen; alle Fachseiten
  (Firewall, Interfaces, IDS/IPS, Routing, System, Diagnose, OpenConnect,
  OpenVPN, WireGuard, IPsec, DHCP, DNS, QoS, Skripte, Logs, Blocklisten,
  Geo-IP, Multi-WAN, Konto) mit konsistenten Kennzahlenleisten, Tab-Icons,
  eingeklappten Hilfen und Terminal-Ausgaben. Doppelte Kopf-Badges und
  redundante Untertitel wurden entfernt.
- **Verifikation**: Phase-65-Designregeln bleiben aktiv;
  `tests/phase83_unit.py` prueft gebuendelte Schriften, Tokens, Komponenten,
  Template-Balance, i18n und die `verify.sh`-Pruefung; Browser-Checks in
  Dark/Light, 375/1440 px, Deutsch/Englisch, Dialog/Drawer und ohne
  horizontalen Ueberlauf.
- **Version**: 0.8.63. **Tests**: `tests/phase83_unit.py`.

## Phase 82: IPsec-Policy-Spoofing-Schutz und FRR nur bei Bedarf

- **IPsec Policy-Regeln** (`rules.py`, `roothelper.py`): Connection-Paare aus
  `remote_ts`/`local_ts` werden als `ipsec in`-Regeln mit Quell- und
  Zielbeschraenkung gerendert (IPv4 `ip`, IPv6 `ip6`, nftables-Sets bei
  mehreren Netzen). `ipsec_policy_nets` bleibt als IPv4-Remote-Liste fuer
  NAT-Ausnahmen erhalten; `_ipsec_policy_conns_from_state()` liefert die Paare
  an `apply_firewall()`/`_render_firewall_for()`. Klartext-Spoofing mit einer
  Quell-IP aus `remote_ts` wird damit abgewiesen; `/0` als Remote-Netz wird
  nicht freigegeben, leere/`/0`-`local_ts` heben nur die Zielbeschraenkung auf.
- **FRR-Bedarf** (`routing.py`, `roothelper.py`): `frr_needed()`,
  `frr_daemon_flags()`, `frr_required_daemons()` und `render_frr_daemons()`
  steuern `/etc/frr/daemons` und `frr.service`. Nur aktive statische Routen
  oder aktiviertes BGP/OSPF/OSPFv3 benoetigen FRR; `bgpd`/`ospfd`/`ospf6d`
  werden einzeln aktiviert. `zebra`/`mgmtd`/`staticd` startet das FRR-Init-
  Skript immer mit, sobald der Dienst laeuft; stale `staticd=`-Zeilen werden
  entfernt. `routing_apply()` startet/aktiviert FRR bei Bedarf und
  stoppt/deaktiviert es sonst mit Rollback des vorherigen Dienstzustands;
  `routing_status()` liefert `needed`/`daemons` und ueberspringt `vtysh` bei
  inaktivem Dienst. Installer, `verify.sh` und die Routing-Statuskarte bilden
  Leerlauf und Bedarf ab.
- **Version**: 0.8.63. **Tests**: `tests/phase82_unit.py`.

## Phase 81: Suricata lokaler Traffic und IDS auf allen Interfaces

- `rules.render_firewall(..., suricata_ips=True)` erzeugt `ips`, `ips_input`
  und `ips_output` (Prioritaet -10, `queue flags bypass to 0`); Loopback ist
  ausgenommen. Damit sieht Suricata auch lokale Firewall-Pakete (Input/Output)
  und blockiert sie im IPS-Modus inline; die Firewall-Policy bleibt aktiv.
- `suricata.ALL_INTERFACES = "all"` wird im State akzeptiert; `ids.html`
  bietet **Alle Interfaces (ausser Loopback)**, Systemd-Override/Unit nutzen
  `--af-packet` ohne Device. `update_af_packet()`/`parse_af_packet_interfaces()`
  pflegen die `af-packet`-Liste in `suricata.yaml` aus
  `live_capture_interfaces()` (ohne `lo`, Bridge-Ports/Bond-Slaves, eindeutige
  `cluster-id`); Einzel-Interface-Auswahl bleibt `--af-packet=<iface>`.
- `roothelper._sync_suricata_home_net()` und `suricata_apply()` aktualisieren
  HOME_NET und AF_PACKET-Liste; `install.sh`/`verify.sh` pruefen beide.
- **Version**: 0.8.63. **Tests**: `tests/phase81_unit.py`.

## Phase 80: Dynamisches Suricata HOME_NET

- `suricata.collect_home_networks()` leitet die internen Netze aus
  `interfaces.json` (alle nicht-WAN-L3-Interfaces, IPv4/IPv6, ohne
  Bridge-/Bond-Slaves), aktivierten WireGuard-/OpenConnect-/OpenVPN-Pools,
  lokalen OpenVPN-S2S-Netzen und IPsec-`local_ts` ab;
  Remote-Partner-Netze, Wildcards und Link-Local-/Loopback-Bereiche bleiben
  aussen vor. `normalize_home_networks()` dedupliziert und entfernt enthaltene
  Subnetze; `update_home_net()`/`parse_home_net()` pflegen und lesen die
  `HOME_NET`-Zeile in `suricata.yaml`.
- `roothelper._sync_suricata_home_net()` aktualisiert `HOME_NET` nach jedem
  Interface-Apply und in den VPN-Apply-Pfaden, validiert die Kandidaten-YAML
  mit `suricata -T`, startet Suricata neu und setzt bei Fehlern oder
  Netzwerk-Rollback das alte `HOME_NET` zurueck. `suricata_apply()` bezieht
  `HOME_NET` ein und validiert die Kandidaten-YAML mit Kandidatenregeln.
  `install.sh` setzt keinen statischen Wert mehr; `verify.sh` prueft die
  Synchronitaet.
- **Version**: 0.8.63. **Tests**: `tests/phase80_unit.py`.

## Phase 79: IPsec-Partner ohne feste IP (dynamisch / %any)

- `s2s.normalize_connection()` kennt `dynamic_remote` (auch `remote_host=%any`)
  und erzwingt IKEv2, Policy-Modus, `start_action=none`, MOBIKE, Remote-ID
  sowie explizite Traffic-Selector-Netze ohne Wildcards.
- `render_connections()` setzt `remote_addrs = %any`; Secrets binden `id1` und
  `id2` an die Remote-ID. `ipsecprofiles.resolve_connection()` setzt bei
  dynamischen Peers IKEv2/Receiver/MOBIKE auch bei abweichenden Profilen.
- `main.py` uebernimmt `dynamic_remote` aus dem Formular; `s2s_form.html` und
  `app.js` steuern die Felder; `ipsec.html` zeigt `dynamisch / %any` und die
  Remote-ID; aktive SAs zeigen die tatsaechliche Partner-IP.
- **Version**: 0.8.63. **Tests**: `tests/phase79_unit.py`.

## Phase 78: Vereinfachter Installationsweg (get.sh)

- `get.sh` (Repo-Wurzel) ist ein reiner Bash-Bootstrap: `curl` laedt das
  GitHub-Quellarchiv (`SCUTARIUS_REPO`/`SCUTARIUS_BRANCH` oder
  `SCUTARIUS_GET_ARCHIVE_URL`), `tar` entpackt in ein temporaeres Directory
  mit EXIT-Trap, danach wird `provision/install.sh` mit den uebergebenen
  Argumenten ausgefuehrt.
- Bei vorhandener Installation (`/etc/scutarius/config.json` + `users.json`)
  und fehlendem Modus-Flag wird `--update` vorangestellt; Root-/sudo-Start,
  amd64-Pruefung und DE/EN-Meldungen sind eingebaut.
- **Version**: 0.8.63. **Tests**: `tests/phase78_unit.py`.

## Phase 77: Firewall-Filterregeln mit Quell- und Ziel-Zone

- `rules.zone_interface_map(state)` ermittelt pro Zone die L3-Interfaces
  (ohne Bridge-Member/Bond-Slaves); `normalize_filter_rule(..., zone_ifaces=)`
  validiert `source_zone`/`dest_zone` und Konflikte mit `iif`/`oif`.
- `_filter_conditions()` rendert Zonen als `iifname`/`oifname`-Sets;
  `render_firewall()` reicht die Zonenkarte dynamisch an Default- und
  Benutzerregeln weiter und lehnt leere/fehlende Zonen ab.
- `main.py` baut `firewall_zone_ifaces()`/`firewall_zone_options()` aus
  `interfaces.json` und uebergibt sie an `firewall.html`; `app.js` haelt
  Zone und Interface pro Seite konsistent.
- **Version**: 0.8.63. **Tests**: `tests/phase77_unit.py`.

## Phase 76: Konfigurierbare SSH-Anmeldung

- `sshconfig.py` definiert `ssh.json` (`password_auth`), normalisiert die
  Eingabe und rendert `/etc/ssh/sshd_config.d/00-fw01.conf`.
- `roothelper.ssh_apply()`/`ssh_status()` (Actions `ssh-apply`/`ssh-status`)
  schreiben das Drop-in, validieren mit `sshd -t`, laden den aktiven
  SSH-Dienst neu bzw. ueberlassen `ssh.socket` die Anwendung beim naechsten
  Login und rollen bei Fehlern zurueck.
- `main.py` speichert `/system/ssh` in `ssh.json`, ruft den Helfer mit
  Rollback auf und auditiert `system.ssh.apply`; `system.html` ergaenzt den
  Tab **SSH**. Der Installer seedet `ssh.json` nur bei Bedarf und wendet die
  gespeicherte Richtlinie an; `verify.sh` prueft die effektive `sshd -T`-
  Einstellung gegen `ssh.json`.
- **Version**: 0.8.63. **Tests**: `tests/phase76_unit.py`.

## Phase 75: IPsec-Aktivtab und einheitliches VPN-Log

- `s2s.parse_swanctl_sas()` parst `swanctl --list-sas` (IKE- und Child-SAs);
  `roothelper.ipsec_active()`/Action `ipsec-active` liefert die Daten an
  `/ipsec?tab=active` (Tab **Aktive Verbindungen & SAs**).
- `vpnlog.py` fuehrt `vpn-sessions.json` (Version 2) mit Abschnitten fuer
  `wireguard`, `openconnect`, `openvpn_user`, `openvpn_s2s`,
  `openvpn_client` und `ipsec`; `record_service_snapshot()` protokolliert
  connect/disconnect inkl. Grund und Dauer, `recent_events()`/`search_events()`
  speisen Dashboard und `/logs?tab=vpn`.
- Der Root-Helfer (`_vpn_log_collect_all`, `_persist_vpn_log`,
  `_append_vpn_log_text`, Lock `/run/scutarius-vpnlog.lock`) schreibt neue
  Ereignisse zusaetzlich als Textzeilen nach `/var/log/scutarius/vpn.log`.
- `openvpn.py` ergaenzt ausgehende S2S-Clients um einen root-only
  Management-Socket (`/run/scutarius-openvpn-client-<id>.sock`) und parst
  `state`-Antworten (`parse_management_state`).
- `monitoring.py` ergaenzt die Syslog-Quelle `vpn` mit `imfile`-Eingabe
  (`Tag="scutarius-vpn"`) und Prädikat `$syslogtag startswith 'scutarius-vpn'`.
  Der Installer setzt `/var/log/scutarius` auf `0751` und die Logdateien auf
  Gruppe `adm`, damit der als `syslog` (Gruppe `adm`) laufende rsyslog die
  Datei lesen kann.
- **Version**: 0.8.63. **Tests**: `tests/phase75_unit.py`.

## Phase 74: Optionale CPU-Temperatur im Dashboard

- `sysinfo.py` liest CPU-Temperatur aus hwmon/thermal-Sysfs (coretemp,
  k10temp, cpu_thermal, x86_pkg_temp; Plausibilitätsprüfung -40..150 °C).
- `roothelper.dashboard_data()` -> `main._dashboard_snapshot()` ->
  `/api/dashboard`/`dashboard.html` als optionales Feld `cpu_temp`
  (`{celsius, label}` oder `null`); UI-Zeile nur bei Sensorwert sichtbar,
  Live-Update alle 2 s in `app.js`.
- **Version**: 0.8.63. **Tests**: `tests/phase74_unit.py`.

## Phase 73: PSK-Spezifitaet und OpenVPN-Default

- **IPsec-PSK**: `s2s.render_secrets` bindet PSK-Secrets an `id1`/`id2`
  (lokale und Remote-ID), damit strongSwan das verbindungsspezifische Secret
  gegenueber dem globalen Wildcard-PSK bevorzugt; `s2s.merge_psk` und
  `psk_clear` im Formular verhindern unbeabsichtigtes Loeschen beim Bearbeiten.
- **OpenVPN**: Default `user_vpn.enabled=false`, `s2s.enabled=false`;
  Update-Migration in `provision/install.sh` fuer unberuehrte 0.8.33-Defaults;
  Installer-/Updater-Abschlussstatus und `verify.sh` beruecksichtigen OpenVPN.
- **Version**: 0.8.63. **Tests**: `tests/phase73_unit.py`, VM-Live-Test.

## Phase 72: OpenVPN, Hintergrund-DNS-Job und IPsec-UI-Fixes

- **OpenVPN** (`webgui/app/openvpn.py`, `roothelper.py`, `main.py`,
  `openvpn.html`, Auth-Helfer `provision/helper/scutarius-openvpn-auth`,
  Systemd-Units `scutarius-openvpn-*`): getrennte Dienste fuer User-VPN
  (`ovpns0`, Port 1194) und Site-to-Site-Server (`ovpns1`, Port 1195) sowie
  ausgehende Site-to-Site-Clients (`scutarius-openvpn-client@<id>`).
  User-VPN ohne Client-Zertifikate: Benutzername/Passwort + optionales TOTP
  ueber `scutarius-openvpn-auth` (`via-file`, PBKDF2-Hashes, Lockout,
  Event-State). State-Dateien `openvpn.json`, `openvpn-users.json`,
  `openvpn-s2s.json`, `openvpn-auth-state.json`; PKI/CCD/Clients unter
  `/etc/openvpn/scutarius/`. Firewallregeln werden statisch aus
  `rules.render_firewall(..., openvpn=...)` erzeugt.
- **DNS-Hintergrund-Update** (`roothelper.py` `dns_filter_update_start/run/status`,
  `main.py` Routen `/dnsfilter/update` + `/dnsfilter/update/status`,
  `dnsfilter_panel.html`, `app.js`): abgekoppelter Worker mit eigenem Lock,
  Statusdatei unter `/run`, Fortschritt/Retry, Merge in `dns-filter.json`,
  Apply/Rollback und Quellenbereinigung; UI pollt und zeigt Status auch nach
  erneutem Login/Neuladen.
- **IPsec-UI**: `ui.js` ergaenzt die fehlenden Builder-Icons; `ipsec.html`
  markiert die IKE-/ESP-Hinzufuegen-Links mit `data-proposal-kind`, `app.js`
  setzt Typ/Formular/Liste beim Oeffnen des Dialogs zurueck.
- **Version**: 0.8.63. **Tests**: `tests/phase72_unit.py`, VM-Live- und
  Browser-Tests.

## Phase 71: IPsec-Baukasten, TOTP-Auto-Pflicht und grosse DNS-Quellen

- **IPsec**: getrennte Proposal-Listen, Baukasten-Optionen in
  `ipsecprofiles.py`, JS-Builder in `app.js`, Anzeige-Labels fuer
  Start-Aktion/MOBIKE.
- **TOTP**: automatische Pflicht bei vorhandenem Secret im PAM-Helfer;
  Badge/Hinweise in `openconnect.html`.
- **DNS**: `dnsfilter.py` (`INLINE_DOMAIN_LIMIT`, `domains_file`,
  `domain_count`, `iter_filter_lines`, `parse_blocklist_line`),
  `roothelper.py` (Streaming-Fetch, dateibasiertes Apply mit laengeren
  Timeouts und Quellenbereinigung), `main.py` (1800-s-Timeouts, Merge).
- **Version**: 0.8.63. **Tests**: `tests/phase71_unit.py`, VM-Live-Test.

## Phase 70: Passwort-Hashes fuer lokale OpenConnect-Benutzer

- **Hash-Modul** (`openconnect_hashes.py`): gemeinsame Validierung,
  Normalisierung, Speicherung und Verifikation der Typen `pbkdf2`,
  `nt-encrypted` und `encrypted`; keine externen Abhaengigkeiten.
- **Datenfluss**: WebGUI validiert mit `ochash.normalize_hash_record()` und
  sendet den Hash per stdin an den Root-Helfer (`ocserv-user-set-hash`);
  Root-Helfer schreibt `ocpasswd`-Platzhalter + Hash-Datei atomar mit
  Snapshot/Rollback. PAM-Helfer liest die Hash-Datei und prueft den Eintrag
  vor `verify_crypt`.
- **Lebenszyklus**: Passwort setzen entfernt Hash, Umbenennen verschiebt
  Hash-Eintrag, Loeschen entfernt ihn; `encrypted` behaelt den urspruenglichen
  Bindungsbenutzernamen. Backups enthalten die Datei nur als sensiblen State.
- **Version**: 0.8.63. **Tests**: `tests/phase70_unit.py`.

## Phase 69: Ubuntu-Systemupdates unter System -> Update

- **Modul** (`osupdate.py`): Konstanten `CHECK_FILE`, `STATUS_FILE`,
  `LOG_FILE`, `AUTO_UPGRADES_FILE`, `OS_RELEASE_FILE`, `REBOOT_REQUIRED_FILE`;
  `parse_upgradable()` fuer `apt list --upgradable`, `summarize()`/
  `build_check()`, `parse_auto_upgrades()`/`auto_upgrades_enabled()`,
  `parse_os_release()`/`os_pretty_name()`, `reboot_required()`.
- **Root-Helfer**: `os_update_status()`, `os_update_check()`,
  `os_update_install()`, `os_update_run()`; Helper `_update_job_active()`
  prueft Statusdatei + Transient-Unit; Actions `os-update-*`; gemeinsame
  Log-/JSON-Helfer `_write_update_json`/`_update_unit_active`.
  `update_install()` blockiert bei laufendem Ubuntu-Update.
- **Hintergrundjob**: systemd-Transient-Unit `scutarius-osupdate-<token>`
  (`TimeoutStartSec=infinity`), fuehrt apt-get update + dist-upgrade aus,
  schreibt Log/Status und aktualisiert die Paketliste nach Abschluss.
- **Web**: Routen `/system/os-update/check` und `/system/os-update/install`
  in `main.py`; `system_page()` liefert `os_update_info`/`os_update_error`;
  Template `system.html` Update-Panel mit vier Karten; `app.js` Auto-Refresh
  fuer beide Update-Jobs.
- **Version**: 0.8.63. **Tests**: `tests/phase69_unit.py`.

## Phase 68: TOTP-QR-Code im Dialog

- **Template** (`openconnect.html`): TOTP-Zeile nutzt
  `button[data-dialog-open="totp-qr-N"]`; nach der Tabelle werden pro Eintrag
  Dialoge über das gemeinsame `ui.dialog`-Makro gerendert (ID `totp-qr-N`,
  Titel `TOTP-QR-Code|tr`, Größe `sm`). Inhalt: QR-Bild, Benutzer,
  Beschreibung, otpauth-URI, Schließen-Button.
- **JavaScript**: Keine neue Logik nötig; `ui.js initDialogs()` öffnet
  `dialog.ds-dialog` per `showModal()` und schließt per
  `[data-dialog-close]`/Escape/Backdrop.
- **CSS**: `.totp-qr-view`, `.totp-qr-user`, `.totp-qr-uri`; QR 240 px mit
  responsivem `max-width`; alte `.totp-enroll`-Regel entfernt.
- **i18n**: Laufzeit-/Template-Kataloge ergänzt; keine fehlenden Schlüssel.
- **Version**: 0.8.63. **Tests**: `tests/phase68_unit.py`.

## Phase 67: OpenConnect-Schutz/Protokoll, Trennen-Button und mobiles Menue

- **PAM-Helfer** (`provision/helper/scutarius-vpn-auth`): `auth_policy()`
  liest `lockout` aus `/etc/ocserv/auth.json`; `normalize_client_ip()` wertet
  `PAM_RHOST`/`PAM_RADDR`/`REMOTE_ADDR` aus; `auth_record_failure()`,
  `auth_lock_for()`, `auth_record_blocked()` und `auth_clear_ip()` pflegen
  `/etc/scutarius/vpn-auth-state.json` unter `/run/scutarius-vpn-auth.lock`.
  `authenticate()` prüft die Sperre vor der Authentifizierung, protokolliert
  Fehler (`auth_fail` mit Benutzername, Quell-IP, Grund, Zähler) und Sperren
  sowie blockierte Versuche (`auth_blocked`).
- **Konfiguration** (`openconnect.py`, `main.py`): `default_settings()` und
  `normalize_settings()` um `lockout_enabled/lockout_attempts/lockout_minutes`
  erweitert; `render_auth_config()` schreibt `lockout`; das Server-Formular
  speichert die Felder.
- **Root-Helfer/Status** (`roothelper.py`): `_vpn_auth_state_view()` liefert
  aktive Sperren und Auth-Ereignisse an `ocserv_status()`; `vpn_auth_unban()`
  entfernt Sperre/Fehlerzähler, schreibt ein `unblock`-Ereignis und ruft
  `occtl unban ip`; `ocserv_disconnect()` trennt per Session-ID oder Benutzer.
  Actions `ocserv-disconnect` und `vpn-auth-unban`.
- **Web-Routen** (`main.py`): `POST /openconnect/sessions/disconnect` und
  `POST /openconnect/lockout/clear`; `openconnect_page()` kombiniert
  `vpnlog.openconnect_events()` mit den Auth-Ereignissen und übergibt
  `oc_events`/`auth_lockouts`.
- **Protokoll** (`vpnlog.py`): `_valid_oc_user()` filtert anonyme
  Platzhalter (`(none)`, leer, `-`) aus aktiven Sitzungen, Events und
  normalisiertem Zustand.
- **Mobiles Menue** (`base.html`, `style.css`, `ui.js`): `mobile-topbar`,
  `data-nav-toggle`, `#app-sidebar`, Scrim und `initMobileNav()`; unter 900 px
  Sidebar als Drawer, Desktop unverändert.
- **Version**: 0.8.63. **Tests**: `tests/phase67_unit.py`.

## Phase 66: Dashboard, VPN-Protokolle, Interfaces, Firewall-Tabs, DNS-Filter, QoS und Syslog

- **VPN-Session-Log** (`vpnlog.py`, `/etc/scutarius/vpn-sessions.json`):
  `record_wireguard_snapshot()` wertet `wg show <iface> dump` aus (aktiv bei
  Handshake <= 180 s, Abmeldezeit = letzter Handshake + 180 s);
  `record_openconnect_snapshot()` nutzt `occtl show users` (Anmeldezeit aus
  `raw_connected_at`, Abmeldezeit beim nächsten Sample). Root-Helfer-Action
  `vpn-log-collect`, `scutarius-vpnlog.timer` alle 15 s; Dashboard,
  WireGuard- und OpenConnect-Seite lesen das Log. Dashboard: eine
  VPN-Dienste-Karte (+ OpenConnect-Clients aus `status()`), Karte Letzte
  VPN-Verbindungen.
- **Link-Status**: `interfaces.link_state()` behandelt `operstate=UNKNOWN`
  mit `IFF_UP`/Carrier/`LOWER_UP` als `up`; von `interfaces_status()` und
  Root-Helfer-`status()` genutzt.
- **Conntrack/Torch**: `roothelper._eve_interfaces()` kombiniert
  `interfaces.json`, `ifaces.inventory()` und `ip -j route show` (Netze für
  `vpns0`/`wg0`); `diagnostics.parse_conntrack()` liest `in=`/`out=`.
- **Tab-Aktionen**: `_ui`-Tabs mit `data-tab-action` im Seitenkopf werden in
  `ui.js initTabs()` beim Wechsel ein-/ausgeblendet; `initLegacyTabs()`
  unterstützt mehrere Roots und `scope` (für Dialog-Tabs in Formularen).
- **Firewall-Dialoge**: `filter-add`/`edit-rule` mit `data-rule-tabs`
  (Basis, Quelle & Ziel, Protokoll & Ports, Erweitert) und je
  `data-rule-panel`; `app.js` registriert `data-rule-tabs` mit `scope: form`.
- **DNS-Filter** (`dnsfilter.py`, Root-Helfer `dns_filter_fetch`): keine
  Byte-/Domain-Obergrenzen für Quellen; `_dnsmasq_domain_candidates()` für
  `local=/d/`, `address=/d/…`, `server=/d/…`; `summary()`/`render_filter_conf()`
  unverändert (nullip/nxdomain).
- **QoS** (`qos.py`, Root-Helfer): Klassenfelder `match_proto`, `match_sport`,
  `match_dport` (Flower `ip_proto`, `src_port`, `dst_port`); `qos_apply()`
  prüft Interface-Existenz und filtert Journal-Fehler.
- **Syslog-Multi-Target** (`monitoring.py`): `syslog.targets` mit
  `id`, `name`, `enabled`, `host`, `port`, `proto`, `sources`; Altformat wird
  in ein all-Ziel migriert. `render_syslog_conf()` erzeugt `imfile`-Inputs
  (audit/auth/ids/scripts/monitoring/net, `freshStartTail`) und pro Ziel
  `*.*` oder RainerScript-Bedingungen. Routen
  `/system/monitoring/syslog/{add,update,delete,toggle}` plus Legacy-Route;
  UI-Tabelle, Dialog `syslog-add`, Drawer `syslog-edit`.
- **Seiten/Tabs**: Routing „Statische Kernel-Routen“ zuerst (Default
  `tab=kernel`); Skripte/Cron mit Tabs Skripte/Jobs/Log; WireGuard-Tabs
  Interfaces/Peers/Log; OpenConnect-Tab Log; Interfaces-Zonen als Tabelle;
  IPsec-S2S-Dropdowns mit Profil-Reset und Proposal-Vorlage.
- **Version**: 0.8.63. **Tests**: `tests/phase66_unit.py` und angepasste
  Phase-Tests; Browser-/VM-Live-Prüfungen.

## Konsolidiertes Designsystem und vollständig migrierte WebGUI (Phase 65)

- **Stylesheet** (`static/style.css`, einzige Quelle; frühere
  `design-system.css` entfernt): semantische Tokens (`--ds-*`) für Dark/Light,
  Typografie, Abstände, Radien, Fokus und Statusfarben; flache Flächen,
  1px-Trennlinien, keine Verläufe/Glows/Animationen; Komponenten für Buttons,
  Status, Formulare, Tabellen, Tabs, `<dialog class="ds-dialog">`,
  `<dialog class="ds-drawer">`, Feedback, Pending-Banner und Toasts.
  `templates/_ui.html` liefert Inline-SVG-Icons, Status-/Feedback-Makros
  sowie Dialog-/Drawer-Makros; `_top_actions.html`, `_confirm_dialog.html`
  und `_pending_banner.html` sind gemeinsame Partials.
- **Shell/Seitenkopf** (`base.html`): ein flacher Firewall-Eintrag;
  Familienumschaltung IPv4/IPv6 und Filter/NAT/Adresslisten auf der
  Firewall-Seite; gemeinsamer `page_header`-Block mit Beschreibung, Aktionen
  und optionalem Status.
- **JS-Komponenten** (`static/ui.js`, vor `app.js`): nativer Dialog-Controller
  (`showModal`, Clean-URL, Esc, Fokus-Rückgabe, Dirty-Discard-Hinweis),
  Bestätigungsdialog für `data-confirm`, Toasts, Tabellencontroller
  (Suche/Filter/Sortierung/No-Match), Pending-Countdown, Feld-/Summary-
  Validierung, Entwurfswiederherstellung, Doppel-Submit-Schutz und
  `initLegacyTabs` in `app.js` für alle Tab-Gruppen.
- **Migrierte Seiten**: `firewall.html`, `openconnect.html` (inkl. LDAP/RADIUS/
  TOTP-Dialoge und Gruppenregeln), `dashboard.html`, `interfaces.html` (inkl.
  `add-iface-panel`, `vrrp-add`, `zone-add`), `ids.html`, `logs.html`,
  `blocklists.html`, `geoip.html`, `multiwan.html`, `qos.html`, `account.html`,
  `wireguard.html`/`wireguard_peer.html`, `ipsec.html` mit S2S-/Proposal-/
  Profilformularen, `dhcp.html` mit `dhcp_v4_panel.html`,
  `dhcp_ipv6_panel.html`, `dhcp_static_panel.html`, `dhcp_leases_panel.html`,
  `dns.html` mit `dns_server_panel.html`, `dnsfilter_panel.html`,
  `ddns_panel.html`/`ddns_form.html`, `scripts.html`, `diagnose.html`,
  `system.html` und `routing.html`. Alle Anlege-/Bearbeiterformulare liegen in
  nativen Dialogen/Drawern; `<details class="add-rule">` kommt nicht mehr vor.
- **Route-Fallbacks**: `main.py` liefert `open_dialog` und erzwingt den
  passenden Tab für Firewall, OpenConnect, Interfaces, WireGuard, IPsec, DHCP,
  DNS, Skripte, Diagnose, System, Routing, IDS, Blocklisten, Multi-WAN und QoS;
  Fehler-Redirects öffnen die jeweiligen Dialoge/Drawer bzw. Tabs erneut.
  `?dialog=…`-URLs rendern das Formular serverseitig geöffnet (Fallback ohne
  JavaScript); `app.js` setzt die Typauswahl für Interface-/Zertifikats-Drawer
  auch nach dem Schließen zurück.
- **Tabellen/Layout**: `ds-table`-Tabellen sind in `.ds-table-wrap` gekapselt
  (horizontales Scrollen auf kleinen Displays); Routing-Hinweis liegt unter den
  Link-Tabs; in Dialogen/Drawern keine `data-confirm`-Verschachtelung.
- **Version**: `config.PRODUCT_VERSION = "0.8.63"`.
- **Tests**: `tests/phase65_unit.py`, `tests/phase65_consolidation_unit.py`
  sowie Phase-16/23/24/27/28/58/64/65-Anpassungen; lokal 59 bestanden/5
  optionale Abhängigkeiten übersprungen, VM 64 bestanden; Browser-Prüfung
  66 Routen/Tabs (Desktop/Mobil, Light/Dark, DE/EN) und `verify.sh` 0/0.

## Firewall-Regeln nach Familien und optionale OpenConnect-Gruppenauswahl (Phase 64)

- **Firewall** (`rules.py`): Jede Filterregel hat genau eine `family`
  (`ipv4`/`ipv6`); `normalize_filter_rule()` erzwingt Familienkonsistenz,
  `_filter_conditions()` setzt immer `meta nfproto ipv4|ipv6`.
  `default_filter_rules()` liefert 21 Einzelregeln (gemischte Regeln als
  IPv4-Original + `-v6`-Kopie, WAN-Drop je WAN IPv4+IPv6).
  `split_filter_rules_to_families()` und Migration Schema 27 teilen
  bestehende Regeln auf und sind idempotent.
- **Firewall-GUI**: nur Regeln der aktiven Familie (keine Familien-Spalte);
  Update/Delete/Listenaktionen prüfen die Familienzugehörigkeit.
- **OpenConnect**: Tabs **Lokale Benutzer** und **Aktive Sitzungen** sind
  eigenständig; die Filterregeln einer Gruppe werden im Gruppen-Tab bearbeitet
  (`/openconnect/groups/filter/update`) und verschoben
  (`/openconnect/groups/filter/reorder`, Drag-Griff und `▲`/`▼`). Das generische
  Reorder-JS nutzt `data-reorder-url`/`data-reorder-group`, sodass dieselbe
  Mechanik Firewall-, NAT- und OpenConnect-Gruppenregeln bedient.
  `openconnect.json` speichert `group_select` (Standard aus).
  `render_config()` erzeugt bei Aktivierung `select-group = vpn-<id>[<Label>]`
  je Gruppe, `auth.json` enthält das Flag. Der PAM-Helfer pflegt bei
  Aktivierung Zusatzmitgliedschaften in allen wählbaren
  `extrausers`-Gruppen und erzwingt TOTP für alle Logins, sobald eine
  wählbare Gruppe TOTP verlangt; `roothelper._build_extrausers()` bleibt
  kompatibel.
- **Version**: `config.PRODUCT_VERSION = "0.8.24"`.
- **Tests**: `tests/phase64_unit.py`.

## Firewall IPv4/IPv6-Menü und Live-Kernel-Routen (Phase 63)

- **Sidebar** (`base.html`, `style.css`): verschachtelte `<details>`-Gruppen
  `Firewall` → `IPv4`/`IPv6` → `Filter`/`NAT`/`Adresslisten`; aktive Familie
  und Tab kommen aus `fw_family`/`fw_tab` (in `main.page()` aus der Query).
- **Firewall-Backend** (`main.py`): `family` wird validiert und filtert
  `filter_rules` per `rules.filter_rule_families()` sowie `address_lists` per
  Familie; NAT wird nur für IPv4 geladen, IPv6 erhält eine Hinweiskarte.
  `rules.reorder_selected_items()` ordnet nur ausgewählte IDs und bewahrt die
  Plätze anderer Familienregeln; alle POST-Formulare tragen `family` und
  leiten per `_firewall_url(family, tab)` zurück.
- **Live-Kernel-Routen** (`kernelroutes.parse_live_routes()`,
  `live_route_is_managed()`): parst `ip -j -4/-6 route show table main`
  (inkl. Multipath-Nexthops, dynamischer Protokolle, Flags, Pref).
  `roothelper._kernel_routes_live()` ergänzt `managed`-Flags aus State und
  Runtime und liefert `current` in `kernel-routes-status`; Template rendert
  eine reine Lesetabelle mit Badges **verwaltet/System/dynamisch**.
- **Version**: `config.PRODUCT_VERSION = "0.8.23"`.
- **Tests**: `tests/phase63_unit.py`.

## Eigene Standardregel-Beschreibungen (Phase 62)

- **`rules.py`**: `DEFAULT_RULE_DESCRIPTIONS`/`DEFAULT_WAN_DROP_DESC` halten die
  eigenen Beschreibungen; `default_filter_rules()` nutzt sie. Stabile IDs
  (`defconf-*`) bleiben intern erhalten, damit Restore/Merge und bestehende
  `filter-rules.json`-Einträge kompatibel bleiben. `default_rule_description()`
  und `refresh_default_rule_descriptions()` aktualisieren nur alte
  `default`-Regeln mit `defconf:`-Präfix und lassen benutzerdefinierte Texte
  sowie Benutzerregeln unangetastet.
- **Migration Schema 26** (`migrations._migrate_v26`): aktualisiert bestehende
  Default-Beschreibungen in `filter-rules.json`; Backup wird wie bei anderen
  Migrationen erstellt.
- **Version**: `config.PRODUCT_VERSION = "0.8.22"`.
- **Tests**: `tests/phase62_unit.py`.

## Optionaler NDP-Proxy für Shared-/64 (Phase 61)

- **State** (`interfaces.py`): `ipv6_server.ndp_proxy` (bool) und
  `ipv6_server.ndp_upstream` (WAN-Name oder leer = automatisch);
  `ndp_proxy_rules()` löst LAN→WAN-Paare samt gemeinsamen `/64` auf.
- **Validierung**: `normalize_state()` ruft `ndp_proxy_rules()` auf; die
  strikte Subnetz-Überlappungsprüfung erlaubt ein gemeinsames `/64` nur für
  das aufgelöste Proxy-Paar. `default_ipv6_server()` enthält beide Felder
  mit Defaults `false`/`""`.
- **Netplan**: `_apply_l3()` wandelt betroffene IPv6-Adressen in `/128` und
  ergänzt Link-Scope-Routen (LAN-`/64` Metrik 100, WAN-Gateway `/128`
  Metrik 50); `render_ndppd()` erzeugt `/etc/ndppd.conf`.
- **Root-Helfer**: `NDPPD_CONF`, `NDPPD_UNIT`/`NDPPD_UNIT_TEXT`
  (`/etc/systemd/system/scutarius-ndppd.service`), `_check_ndppd_requirements()`,
  `_ndppd_test()`, Backup/Restore, Apply/Disable, `dhcp-leases.services.ndppd`.
- **GUI**: `dhcp_ipv6_panel.html` mit Checkbox und WAN-Select; `main.py`
  übergibt `wan_interfaces` und speichert `ndp_proxy`/`ndp_upstream` inkl.
  Audit-Feld. Paket `ndppd` in `provision/install.sh`.
- **Version**: `config.PRODUCT_VERSION = "0.8.21"`.
- **Tests**: `tests/phase61_unit.py`; Phase-12-Defaults erweitert.

## Theme, DHCP-Optionen, Logs, Torch-Filter und IP-Scan (Phase 60)

- **Theme**: `theme.js` setzt nur Icons (☀/🌙), `base.html` ohne sichtbaren Text.
- **DHCP**: `interfaces._valid_ip_list()`, erweiterte `dhcp_server`-Felder
  (`dns_servers`, `ntp_servers`, `domain`, `gateway`, `mtu`), Validierung und
  dnsmasq-Optionen; `main.dhcp_from_form()` übernimmt die Formularfelder.
- **Logs**: `roothelper.logs(unit, lines, query, source)` (unit/journal/syslog,
  Regex-Filter, Follow-API), `main._logs_params`/`/api/logs`,
  `/logs?tab=audit` (Redirect von `/system?tab=audit`), Loading-/Follow-JS in
  `app.js`; `blocklog.suricata_block_entry()` und `roothelper.block_log()`
  mergen Suricata-Block-Events aus EVE mit nftables-Einträgen.
- **Torch**: eigener `tr()`-Helper im Torch-IIFE (behebt ReferenceError),
  `roothelper.torch_data(iface, ip, port, proto, limit)` mit
  `diagnostics.resolve_flow_interfaces()`, Portfilter, Fallbacks
  (`conntrack -L`, `/proc/net/nf_conntrack`, `modprobe nf_conntrack`);
  `/api/torch` reicht Filter durch; UI-Filter und Interface-Spalte.
- **IP-Scan**: `diagnostics.parse_nmap_xml_hosts()`,
  `nbstat_query_packet()`/`parse_nbstat_names()`/`query_netbios_name()`;
  `build_scan()` Discovery mit `-oX -`; `scan_run()` parallele NetBIOS-Abfrage
  und Host-Tabelle.
- **Version**: `config.PRODUCT_VERSION = "0.8.20"`.
- **Tests**: `tests/phase60_unit.py`.

## Audit-Log-Tab und Parser (Phase 59)

- **Parser** (`security.py`): `parse_audit_line()`, `audit_entry_matches()`,
  `read_audit_entries(limit, query)`; Kategorien/Badges und
  `_AUDIT_ACTION_LABELS`; `read_audit()` bleibt für bestehende Aufrufer.
- **GUI** (`system.html`, `main.system_page`): eigener Tab/Panel `audit` mit
  Suchformular (`q`, `lines`), Tabelle (Zeit, Benutzer, Bereich, Aktion, IP,
  Details); `Steuerung` ohne Audit-Pre; `_system_render` liefert leere
  Audit-Defaults.
- **Version**: `config.PRODUCT_VERSION = "0.8.19"`.
- **Tests**: `tests/phase59_unit.py`.

## Benutzer-Add-Panel an der Tabelle (Phase 58)

- `system.html` Panel `users`: `<details class="add-rule">` mit
  `/system/users/add` liegt nun innerhalb der Tabellenkarte vor
  `<table class="table">` (Formular `form-grid`), nicht mehr in eigener Karte;
  Passwort-zurücksetzen bleibt eigene Karte.
- **Version**: `config.PRODUCT_VERSION = "0.8.18"`.
- **Tests**: `tests/phase58_unit.py`.

## Torch/Conntrack-Zähler und Fallback (Phase 57)

- **Accounting**: `provision/install.sh` persistiert
  `net.netfilter.nf_conntrack_acct = 1` in `/etc/sysctl.d/99-fw01.conf`;
  `roothelper._enable_conntrack_acct()` setzt es zusätzlich zur Laufzeit.
- **Sammlung**: `torch_data()` nutzt `conntrack -L -o extended` (Timeout 20 s)
  und fällt bei Fehler/Timeout auf `/proc/net/nf_conntrack` zurück;
  `diagnostics.parse_conntrack()` parst `packets=`/`bytes=` und sortiert nach
  Bytes; Antwort enthält `accounting`.
- **Version**: `config.PRODUCT_VERSION = "0.8.17"`.
- **Tests**: `tests/phase57_unit.py`; VM-Live `torch-data`.

## GUI-Update (Phase 56)

- **Modul** (`updater.py`): `parse_version()`, `extract_version_from_config()`,
  `is_newer()`, `fetch_latest()` (raw config main), `check_for_update()`,
  `download_and_extract()` (limitiert 50 MB/5000 Einträge, lehnt Symlinks/
  Path-Traversal ab, prüft Quellbaum und Version). Dateien:
  `/var/lib/scutarius/update-check.json`, `update-status.json`,
  `update-src/`, `/var/log/scutarius/update.log`.
- **Root-Helfer**: `update-check`, `update-status`, `update-install`
  (lädt/entpackt, prüft neuere Version + erwartete Version, startet
  `systemd-run --unit=scutarius-update-<id> ... scutarius-root update-run <token>`),
  `update-run` (führt `bash provision/install.sh --update` mit Log-Redirect aus,
  prüft installierte Version, schreibt Status, räumt Quelle auf).
- **GUI** (`system.html`, `main.py`, `app.js`): System-Tab **Update** mit
  Prüf-/Installations-Buttons, Status/Log, Auto-Reload via
  `data-update-running`; Routen `POST /system/update/check` und
  `/system/update/install` (Admin/CSRF).
- **Version**: `config.PRODUCT_VERSION = "0.8.16"`.
- **Tests**: `tests/phase56_unit.py`; VM-Live Update-Check/Status.

## Geo-IP nur für eingehende Verbindungen (Phase 55)

- **Regeln** (`rules._geoip_fragments()`): alle Geo-IP-Drop- und Log-Regeln
  nutzen `ct state new` und prüfen ausschließlich die Quell-IP
  (`input`/`forward`); `geoip_output_lines` ist leer, es gibt keine
  `ip daddr`/`ip6 daddr`-Geo-IP-Regeln mehr. Damit bleiben ausgehende
  Verbindungen der Firewall/LAN/VPN sowie Replies bestehender Verbindungen
  (established accept) unberührt; Allowlist-Lokalausnahmen und Whitelist
  bleiben erhalten.
- **GUI** (`geoip.html`, i18n): Hinweise auf eingehende neue Verbindungen und
  unberührte ausgehende Verbindungen aktualisiert.
- **Version**: `config.PRODUCT_VERSION = "0.8.15"`.
- **Tests**: `tests/phase55_unit.py` (phase43/52/53/54 angepasst).

## Geo-IP-Whitelist (Phase 54)

- **State/Logik** (`geoip.py`): `MAX_WHITELIST_IPS = 256`,
  `normalize_whitelist_entry()`, `parse_whitelist()`, `effective_whitelist()`
  (collabiert je IP-Familie) und `whitelist` in State/Summary; `/0`-Netze
  werden abgelehnt.
- **Firewall** (`rules._geoip_fragments()`): `geo_whitelist_ipv4`/
  `geo_whitelist_ipv6`-Sets und `!= @geo_whitelist_*`-Ausnahmen in allen
  eingehenden Blocklist-/Allowlist-Drop- und Log-Bedingungen (Quelle).
- **GUI** (`geoip.html`, `main.geoip_settings`): Whitelist-Textfeld,
  Status-Anzeige, Validierung beim Speichern, Audit mit Whitelist-Anzahl.
- **Version**: `config.PRODUCT_VERSION = "0.8.14"`.
- **Tests**: `tests/phase54_unit.py`; VM-Live Whitelist-Drop-Test.

## Externer GUI-Zugriff und Block-Log (Phase 53)

- **GUI-Zugriff** (`guiaccess.py`): Settings `gui_access_enabled` /
  `gui_access_ips`; `parse_ips()`/`normalize_settings()` validieren IPv4/IPv6-
  CIDRs (kein `/0`, max. 64, enabled benötigt Einträge). `rules._gui_access_lines()`
  ergänzt die Management-Zeilen um WAN-Input-Accepts pro erlaubter Quelle in
  Legacy- und Zonen-Modus. `scutarius-serve` bindet per uvicorn-Server mit
  mehreren Sockets: Management-IP oder `0.0.0.0` + `::`. `main.system_gui_access`
  speichert `config.json`, wendet die Firewall an und plant bei Moduswechsel
  `gui-restart` (`_restart_scutarius_detached`). `verify.sh` berücksichtigt den
  Wildcard-Listener.
- **Block-Log** (`blocklog.py`, `rules.py`, `roothelper.block_log()`):
  - `rules._block_log_rule()` erzeugt `limit ... log prefix "scutarius:BLOCK:<token> "`
    vor automatischen Drops (Blocklist, Geo-IP, Gruppen, Default-Drops) sowie
    Policy-Logs vor `unmatched input/forward`.
  - `_filter_line()` nutzt `scutarius:RULE:<action>:<label> ` für explizite
    Logging-Regeln.
  - `blocklog.parse_journal()` parst Kernel-Journal-Zeilen zu Einträgen mit
    Grund-Label und Paketfeldern; `matches_query()` filtert die GUI-Suche;
    `main.logs` (`/logs?tab=blocks`) ruft `block-log` auf.
- **Version**: `config.PRODUCT_VERSION = "0.8.13"`.
- **Tests**: `tests/phase53_unit.py`; VM-Live-Erzeugung echter nft-Logs.

## Geo-IP-Allowlist (Phase 52)

- **State** (`geoip.py`): `mode` (`block` Default / `allow`), `MODES`,
  `normalize_mode()`, Default- und Summary-Feld; alte `geoip.json` ohne `mode`
  wird als `block` normalisiert. Private/reservierte Ausnahmen:
  `LOCAL_IPV4_NETWORKS` / `LOCAL_IPV6_NETWORKS`.
- **Firewall** (`rules._geoip_fragments()`): Blocklist unverändert; Allowlist
  erzeugt zusätzlich `geo_local_ipv4`/`geo_local_ipv6` und Drop-Regeln
  `ip saddr != @geo_ipv4 ip saddr != @geo_local_ipv4` (input), Quell-/Ziel-
  Prüfung (forward) sowie Ziel-Prüfung (output). Regeln je IP-Familie nur,
  wenn `effective_entries()` für diese Familie Netze enthält (Fail-open ohne
  Feed).
- **GUI** (`geoip.html`, `main.geoip_settings`): Modus-Auswahl, Statusanzeige,
  Warnungen bei fehlender Familie; Allowlist benötigt mindestens ein Land;
  Audit enthält `mode=`.
- **Version**: `config.PRODUCT_VERSION = "0.8.12"`.
- **Tests**: `tests/phase52_unit.py`; VM-Live `nft -c`/Drop-Test.

## FQDN-Standardwerte und getrennte RADIUS/TOTP-Tabs (Phase 51)

- **Identität** (`config.effective_fqdn(cfg)`): konfigurierte FQDN mit
  Fallback `<hostname>.lan` / `fw01.lan`. Verwendet von
  `openconnect.default_totp_issuer()` (`<FQDN> VPN`), `build_otpauth_uri()`,
  `default_radius_settings()["nas_id"]`, `s2s.default_connection()` /
  `normalize_connection()` / `render_*` sowie den Prefills in
  `s2s_form.html` (`default_local_id`) und `system.html` (`<FQDN> CA`).
- **Tabs** (`openconnect.html`, `main.openconnect_page`): eigene Panels/Tabs
  `radius` und `totp`; `?tab=auth` bleibt als Kompatibilitäts-Alias erhalten
  (`edit_totp` -> `totp`, sonst `radius`). TOTP-Routen leiten auf `tab=totp`,
  RADIUS-Routen auf `tab=radius`.
- **Version**: `config.PRODUCT_VERSION = "0.8.11"`.
- **Tests**: `tests/phase51_unit.py`.

## Suricata-Ready-Timeout für langsame CPUs (Phase 50)

- **Root-Helfer**: `_suricata_ready_timeout()` (Default 300 s, Env
  `SCUTARIUS_SURICATA_READY_TIMEOUT` 30–1800 s),
  `_suricata_log_tail()` liest nur die letzten 400 kB per Seek;
  `_restart_suricata_ready()`/`_wait_suricata_ready()` verwenden den Wert und
  melden `Suricata nicht bereit nach <n>s`. Timeouts für `suricata -T` (120 s),
  `suricata-update --offline` (300 s), `suricata-update` (1200 s),
  `suricatasc reload-rules` (300 s) und `systemctl restart` (120 s) erhöht.
- **WebGUI/Installer**: `_suricata_commit` `max(900, ready + 300)` s und reicht
  `SCUTARIUS_SURICATA_READY_TIMEOUT` als Helfer-Argument weiter, `/ids/update` 1560 s,
  `install.sh` `suricata -T` 900 s.
- **Version**: `config.PRODUCT_VERSION = "0.8.10"`.
- **Tests**: `tests/phase50_unit.py`; VM-Live `suricata-apply`.

## OpenConnect-Gruppenfilter im Input und VPN-DNS (Phase 49)

- **Firewall** (`rules.py`): `_render()` rendert `group_filter_lines` sowohl in
  der Forward- als auch in der Input-Chain (Input nach Management/VPN-Basis,
  vor managed Input). Explizite Gruppen-Accepts (z. B. UDP/TCP 53 auf eine
  Firewall-IP) wirken damit auch für Dienste der Firewall selbst; Default-Deny
  bleibt gruppenbezogen.
- **dnsmasq** (`interfaces.render_dnsmasq(state, include_vpn=False)`): bei
  aktivem OpenConnect `interface=vpns*`; `roothelper._dnsmasq_include_vpn()`
  steuert Apply-/Plan-Pfade; `ocserv_apply()` validiert und schreibt die
  dnsmasq-Konfiguration bei jedem OpenConnect-Apply und startet/stoppt dnsmasq
  passend.
- **Version**: `config.PRODUCT_VERSION = "0.8.9"`.
- **Tests**: `tests/phase49_unit.py`; VM-Live Netns/`vpns0`-DNS-Query.

## Aufbereitete EVE-Ansicht (Phase 48)

- **Parser** (`suricata.py`): `EVE_EVENT_TYPES`; `eve_alert_record()` wird
  von Alerts und EVE genutzt; `eve_event_summary()` erzeugt typspezifische
  Zusammenfassungen; `format_eve_event()` liefert Endpunkte, Proto/App,
  Interface, Summary und pretty `raw_json` (Limit 16 KB);
  `parse_eve_events()`/`filter_eve_events()` für Typ, Quelle/Ziel und
  Volltext.
- **Root-Helfer**: `_eve_tail_events()` liest eve.json rückwärts in Chunks,
  überspringt Stats-Zeilen vor dem JSON-Parsing und begrenzt auf 64 MB;
  `suricata_alerts()` und `suricata_eve()` nutzen ihn; Aktion
  `suricata-eve <limit> <event_type>`.
- **GUI**: `/ids?tab=eve` (Link-Tab, damit die 300 Events nicht bei jedem
  IDS-Aufruf geladen werden), Filter `eve_type`, `eve_src`, `eve_dst`,
  `eve_q`; Tabelle mit aufklappbarem Roh-JSON und Interface-Fallback.
- **Version**: `config.PRODUCT_VERSION = "0.8.8"`.
- **Tests**: `tests/phase48_unit.py`, aktualisierte Phase-39-Tabs.

## Resolver-Verwaltung (Phase 47)

- **Modul** `resolver.py`: `state_nameservers(state)` (WAN-DNS zuerst, dann
  `dns.upstream`, max. 3, Fallback 1.1.1.1/9.9.9.9),
  `render_resolv_conf(state)` (statische Datei mit `options timeout:2
  attempts:2`), `render_tmpfiles_override()` (überschreibt systemd-resolved-
  Symlink-Regel).
- **Root-Helfer**: `_apply_resolver_state()` schreibt den tmpfiles-Override,
  stoppt/deaktiviert/maskiert `systemd-resolved.service` und `.socket`,
  entfernt den Symlink `/etc/resolv.conf` und schreibt die statische Datei.
  Aufruf in `_apply_network()` und als Aktion `resolver-apply`.
- **Installer/Verify**: `install.sh` ruft `resolver-apply` (frisch und
  `--update`) auf; `verify.sh` prüft Datei, Units, Maskierung und Override.
- **Version**: `config.PRODUCT_VERSION = "0.8.7"`.
- **Tests**: `tests/phase47_unit.py`.

## ACME Port-80-DNAT-Bypass (Phase 46)

- **Parser** (`acme.py`): `dnat_rule_matches_port()` prüft TCP-DNAT-Regeln auf
  Port 80 (auch Bereiche/Sets); `parse_dnat_rules_for_port()` extrahiert
  Handle und Regeltext aus `nft -a list chain ip nat prerouting`.
- **Root-Helfer**: `_acme_port80_rule()` entfernt passende DNAT-Handles live,
  fügt `tcp dport 80 accept comment "acme-http01"` per `nft insert rule` am
  Anfang von `inet fw input` ein und stellt im `finally` mit `apply_firewall()`
  den unveränderten State wieder her (Fallback: temporäre Input-Regel löschen,
  gespeicherte DNAT-Regeln wieder einfügen). `_acme_run_certbot()` liefert
  `port80_suspended`/`port80_restored`; `acme_issue`/`acme_renew` geben sie
  weiter, `main.py` zeigt den Hinweis in der Erfolgsmeldung, `system.html`
  dokumentiert die Automatik.
- **Version**: `config.PRODUCT_VERSION = "0.8.6"`.
- **Tests**: `tests/phase46_unit.py`; VM-Live Context-Roundtrip.

## Geo-IP-Ländersuche und lokale Suricata-Unit (Phase 45)

- **Geo-IP-Suche** (`geoip.country_choices(lang)`): Lokalisierte Anzeigenamen
  (gettext `iso_3166-1` mit deutschem Fallback, Englisch bei EN-UI) und
  `search`-Feld mit englischem + deutschem Namen + ISO-Code. `main.geoip_page`
  übergibt `i18n.get_request_language(request)` und `search` an das Template;
  `app.js` filtert mit `input`/`search`/`keyup`, setzt `hidden` und
  `style.display` und blendet den Leerhinweis ein. Statische Assets werden mit
  `?v={{ product_version }}` versioniert.
- **Suricata-Unit** (`suricata.render_systemd_unit()`): vollständige lokale
  Unit `/etc/systemd/system/suricata.service` (Type=simple, ExecStart je
  IPS/IDS, ExecReload, kein PIDFile) überschreibt die Paket-Unit, deren
  `/var/run`-PIDFile bei jedem `daemon-reload` eine systemd-Warnung erzeugte.
  `roothelper.suricata_apply()` schreibt und sichert die Unit (Snapshot/
  Rollback), `install.sh` installiert
  `provision/systemd/suricata.service`, `configbackup.py` und
  `console_wizard.sh` berücksichtigen sie. Das alte Drop-in bleibt erhalten.
- **Version**: `config.PRODUCT_VERSION = "0.8.5"`.
- **Tests**: `tests/phase45_unit.py`.

## Standardregeln in der GUI und Geo-IP-Autosave (Phase 44)

- **Filterregelmodell** (`rules.py`): `normalize_filter_rule()` unterstützt
  zusätzlich `proto=hip` (`meta l4proto 139`), `icmp_types` (validierte
  ICMP-/ICMPv6-Typen), `hoplimit` (0-255, `ip6 hoplimit`) und das interne Set
  `@bad_ipv6` in Quelle/Ziel. Default-Regeln tragen `default`, `hook` und
  `stage`; `default_filter_rules(wan_ifaces)` erzeugt 16 Basisregeln (plus
  WAN-Drop je WAN), `merge_default_filter_rules()` ergänzt fehlende IDs.
- **Renderer**: `_default_rule_blocks()` teilt Default-Regeln auf die Hooks
  `input_pre`, `input_post`, `forward_pre`, `forward_auth` und
  `forward_wan_drop`; User-Regeln laufen weiterhin über
  `render_filter_rules()` dazwischen. `_render()` setzt die Hook-Blöcke an den
  bisherigen Positionen ein und behält die User-/Zonen-/VPN-Reihenfolge bei.
- **GUI**: Filter-Tabelle zeigt Default-Regeln mit Badge **Standard**, erlaubt
  Bearbeiten/Deaktivieren/Entfernen; neue Felder `icmp_types`/`hoplimit`,
  Protokoll `hip`, Quelle/Ziel `@bad_ipv6`. `POST /firewall/filter/defaults`
  stellt fehlende Standardregeln wieder her. Migration **25** seedet Defaults
  aus `interfaces.json`/`config.json` (WAN-Interface) und erhält bestehende
  Regeln.
- **Geo-IP**: `POST /geoip/settings` lädt bei aktivem Filter fehlende Feeds
  automatisch über `geoip-update` (`mode=missing`), zeigt Warnhinweise für
  deaktiviert/leer/ungeladen und speichert danach mit aktivem Drop-Regelsatz.
- **Version**: `config.PRODUCT_VERSION = "0.8.4"`; Schema `CURRENT_SCHEMA = 25`.
- **Tests**: `tests/phase44_unit.py`, aktualisierte Phase-3/41/43-Tests.

## Geo-IP, mehrere WAN-IPs, OpenConnect-Bind-IP und Installer (Phase 43)

- **Geo-IP** (`geoip.py`): State `/etc/scutarius/geoip.json` Version 1
  (`enabled`, `countries` ISO alpha-2, `feeds` je Land mit IPv4-/IPv6-Netzen,
  `updated_at`). `parse_country_feed()` liest ipdeny-Zonenlisten, verwirft
  nicht-globale Netze und kollabiert Netze; `effective_entries()` vereinigt
  die gewaehlten Laender. Root-Helfer `geoip-update` laedt
  `https://www.ipdeny.com/.../{cc}-aggregated.zone`, persistiert atomar mit
  Rollback und wendet die Firewall an. `rules._geoip_fragments()` rendert
  `geo_ipv4`/`geo_ipv6`-Sets und Drop-Regeln in `input`/`forward`/`output`.
  GUI `/geoip` (`geoip.html`, `/geoip/settings`, `/geoip/update`), Timer
  `scutarius-geoip.timer`/Service taeglich, Schema 24, Backup/Restore.
- **Mehrfach-Adressen**: `interfaces.normalize_interface()` akzeptiert
  mehrere IPv4-/IPv6-Adressen pro Interface (inkl. DHCPv4/6 kombiniert mit
  zusaetzlichen statischen Adressen; Gateway weiterhin nicht mit DHCP).
  `address_entries()`/`wan_address_entries()` liefern Auswahlobjekte mit
  `name`/`label`, `ip`, `display` (`label: IP`). Editor-Felder
  `address4_extra`/`address6_extra`; Datalist in Firewall-Feldern.
- **NAT/OpenConnect**: `dstnat`-State erweitert um optionales `ext_ip`
  (`ip daddr` im DNAT-Match). `openconnect.normalize_settings()` speichert
  `bind_ip`, `render_config()` schreibt `listen-host`, `rules._ocserv_accept_lines()`
  beschraenkt die Firewall-Freigabe auf `ip daddr <bind_ip>`. Root-Helfer
  `ocserv_apply()` prueft die Bind-IP gegen konfigurierte WAN-Adressen.
- **Installer**: `console_wizard.sh` fragt Hostname/FQDN, WAN (DHCPv4/statisch
  inkl. IPv6/Gateways), Management, Bridge, LAN inkl. IPv6, DHCPv4-Bereich/Lease
  und DNS-Upstreams ab; `install_form_json()`/`installer.build_state()` bauen
  `interfaces.json`; `install.sh` wendet es nach Helper-Installation per
  `interfaces-apply-initial` (`_apply_network(..., initial=True)`, ohne
  Rollback-Timer) an. GUI-Wizard entfernt.
- **Default-Firewall**: `rules._render()` erzeugt `set bad_ipv6`, eigene
  Standardregeln (invalid/established/related, UDP-Traceroute, DHCPv6-Client,
  ICMPv6, HIP, bad-IPv6-Forward-Drops, ICMPv6-Hop-Limit-1) und einen WAN-Drop
  am Ende der Forward-Chain.
- **Version**: `config.PRODUCT_VERSION = "0.8.3"`; Schema `CURRENT_SCHEMA = 24`.
- **Tests**: `tests/phase43_unit.py`; VM-Live: Update, nft -c, Geo-IP-Roundtrip,
  HTTP DE/EN und State-Erhalt.

## Virtio-NICs und Autonegotiation (Phase 42)

- **L2-Helfer** (`interfaces.render_l2_script()`): erzeugt die Shell-Funktion
  `ethtool_autoneg_supported()` (`LC_ALL=C ethtool <dev>` mit Prüfung auf
  `Supports auto-negotiation: Yes`). Bei `autoneg: true` wird `ethtool -s
  <dev> autoneg on` nur ausgeführt, wenn die Funktion wahr ist; bei
  `virtio_net`/virtuellen NICs ohne Autonegotiation wird der Aufruf mit
  Journal-Hinweis übersprungen. Bei `autoneg: false` bleibt manuelles
  Speed/Duplex aktiv, mit klarer Fehlermeldung bei nicht unterstützender NIC.
- **Version**: `config.PRODUCT_VERSION = "0.8.2"`.
- **Tests**: `tests/phase42_unit.py` (Renderer + Helfer mit simuliertem
  `ethtool`).

## Sprachumschaltung, Umlaute und Standard-Blocklisten (Phase 41)

- **WebGUI-i18n** (`i18n.py`, `i18n_catalog.py`): `templates` (Deutsch) und
  `templates_en` (Jinja-Environment mit `TranslatedLoader`) werden getrennt
  gehalten. Der Loader übersetzt beim Laden literale Textknoten und
  Attribute (`placeholder`, `title`, `aria-label`, `data-confirm`, `alt`);
  Jinja-Ausdrücke und Control-Blöcke bleiben unverändert. Platzhalter in
  Katalogschlüsseln (`§0§`, `§1§`) werden in Werte (`{0}`, `{1}`) umgesetzt.
  `main.templates_for(request)` wählt das Environment anhand des Cookies
  `scutarius_lang` (`de`/`en`, Standard `de`). `GET /language/{code}` setzt
  das Cookie (One-Jahr-Laufzeit, SameSite=Lax) und leitet über `safe_next`
  zurück; die Route ist öffentlich, damit auch die Login-Seite umschaltbar ist.
  `translate_runtime()` übersetzt Titel, Flash-Meldungen (`ok`/`err`),
  Modul-Fehlertexte (exakte Karte + Phrasenersetzung) und dynamische Labels;
  `translate_rendered_html()` übersetzt nach dem Rendern verbliebene exakte
  dynamische Labels (`aktiv`, `aus`, `Deaktivieren`, …) in HTML-Antworten.
  JavaScript nutzt `tr(de, en)` anhand `<html lang>`.
- **Umlaute**: `ids.html` enthält wieder korrekte UTF-8-Texte; Tests prüfen
  UTF-8/Mojibake in allen Templates.
- **Blocklisten-Standard**: `blocklists.default_state()` erzeugt die vier
  Vorlagen aus `PRESETS` mit `enabled: false` und `entries: []` (inkl.
  `description_en`). `_migrate_v23()` ergänzt diese Vorlagen bei leerem
  `blocklists.json`; bestehende Konfigurationen bleiben unverändert.
  `CURRENT_SCHEMA` ist **23**. `verify.sh` prüft den Blocklisten-State weiterhin
  über Version 1 und die Liste; `install.sh` prüft Schema >= 23.
- **Suricata-Drop-Prüfung**: `suricata._rule_has_noalert()` erkennt
  `noalert`/`flowbits:noalert`; `categories_still_alert()` überspringt solche
  Regeln, weil `suricata-update --drop-conf` sie trotz Drop-Override als
  `alert` belässt, sie aber nie auslösen.
- **Version**: `config.PRODUCT_VERSION = "0.8.1"`; Regel: nur die letzte Stelle
  erhöhen, bis etwas anderes festgelegt wird.
- **Tests**: `tests/phase41_unit.py` (Umlaute, i18n, Installer-Sprachwahl,
  Standard-Blocklisten, Migration v23, Version).

## IP-Blocklisten und Regelkategorien (Phase 40)

- **Blocklisten** (`blocklists.py`, `/blocklists`): State
  `/etc/scutarius/blocklists.json` Version 1 mit max. 20 Quellen (`id`, `name`,
  `description`, `url` nur http/https ohne Zugangsdaten, `family` ipv4/ipv6,
  `enabled`, `updated_at`, `error`, `skipped`, `truncated`, `entries`).
  `parse_blocklist()` liest IP-/CIDR-/Hosts-Zeilen inkl. `#`/`;`-Kommentaren,
  verwirft nicht-globale/private/reservierte Netze, kollabiert Netze
  (`collapse_addresses`) und begrenzt auf 20.000 Einträge/Liste (50.000
  gesamt). Root-Helfer `blocklist-update` lädt aktive Quellen per HTTP/HTTPS
  (4 MB, 15 s, max. 3 Redirects), behält bei Fehlern die alten Einträge,
  schreibt den State atomar (0600 `scutarius`) und wendet die Firewall neu an
  (Rollback bei Apply-Fehler). Timer `scutarius-blocklists.timer` läuft
  täglich randomisiert; GUI-Routen `/blocklists/{add,toggle,delete,update}`
  speichern/aktualisieren mit CSRF/Audit.
- **Firewall** (`rules.py`): `render_firewall(..., blocklists=...)` erzeugt
  die Sets `bl_ipv4`/`bl_ipv6` (`flags interval`) und automatische
  Drop-Regeln in `input` (`saddr`), `forward` (`saddr`/`daddr`) und `output`
  (`daddr`). Root-Helfer `apply_firewall()` und `_render_firewall_for()`
  übergeben den Blocklisten-State an alle Firewall-Apply-Pfade.
- **Regelkategorien** (`suricata.py`, `roothelper.py`): `category_from_message()`
  bildet Kategorien aus dem `msg`-Präfix (`ET <KAT>`, `GPL <KAT>`,
  `SURICATA <KAT>`); `list_base_categories()` zählt Regeln/Drops;
  `render_drop_conf()` erzeugt `/etc/suricata/drop.conf` mit
  `re:msg:"<Kategorie>(?:\s|")`; `parse_drop_conf_categories()` und
  `categories_still_alert()` erkennen Änderungen/verbliebene Alert-Regeln.
  `_generate_suricata_base()` ruft `suricata-update --offline --disable-conf
  <disable> --drop-conf <drop>` und prüft beide Overrides; `suricata-apply`
  schreibt `disable.conf`/`drop.conf` und nimmt sie in Backup/Rollback auf.
  Migration Schema 22 legt `blocklists.json` an und hebt `suricata.json` auf
  Version 3; `verify.sh` prüft State/Drop-conf/Timer/Sets.
- **Tests**: `tests/phase40_unit.py`; Live-Prüfung auf VM inkl.
  Kategorie-Drop-Roundtrip, Test-Blockliste, nftables-Sets/Drop-Regeln.

## Dateien

| Pfad | Inhalt |
|---|---|
| `/etc/scutarius/interfaces.json` | gewünschter Netzwerk-/Zonen-Zustand |
| `/etc/scutarius/interfaces.applied.json` | zuletzt bestätigter Zustand |
| `/etc/scutarius/pending.json` | offene Bestätigung (Token, Ablauf, Backup) |
| `/etc/scutarius/backups/net-*` | Netplan-/dnsmasq-/State-Backups |
| `/etc/scutarius/filter-chains.json` | eigene Filter-Chains |
| `/etc/scutarius/filter-rules.json` | Filterregeln (IPv4/IPv6/Chains/Adresslisten) |
| `/etc/scutarius/nat-rules.json` | srcnat/dstnat-Regeln (IPv4, Adresslisten) |
| `/etc/scutarius/address-lists.json` | benannte IPv4-/IPv6-Adresslisten (nft-Sets) |
| `/etc/scutarius/routing.json` | Routing-State (FRR: Static, Policies, BGP inkl. Prefix-List-Filter, OSPF/OSPFv3 inkl. Area-Filter) |
| `/etc/scutarius/qos.json` | QoS-State (tc: Interfaces, Raten, Klassen) |
| `/etc/scutarius/suricata.json` | Suricata-State Version 3 (Modus ips/ids, IDS-Interface, Custom-Regeln, `disabled_sids`, `drop_categories`; scutarius 0600) |
| `/etc/suricata/rules/scutarius-custom.rules` | generierte Custom-Regeln (nur aktive Regeln, root 0644) |
| `/etc/suricata/disable.conf` | generierte SID-Disable-Liste für `suricata-update` (root 0644) |
| `/etc/suricata/drop.conf` | generierte Kategorie-Drop-Overrides für `suricata-update` (root 0644) |
| `/etc/scutarius/blocklists.json` | IP-Blocklisten-State Version 1 inkl. geladener Netze (scutarius 0600) |
| `/etc/systemd/system/scutarius-blocklists.service`, `.timer` | täglicher Blocklisten-Abgleich (`blocklist-update`) |
| `/etc/scutarius/geoip.json` | Geo-IP-State Version 1 inkl. geladener Länder-Netze (scutarius 0600) |
| `/etc/systemd/system/scutarius-geoip.service`, `.timer` | täglicher Geo-IP-Abgleich (`geoip-update`) |
| `/etc/systemd/system/suricata.service.d/override.conf` | generierter Modus-Override (`-q 0` bzw. `--af-packet=<iface>`) |
| `/etc/scutarius/backups/suricata-*` | Datei-Backups der Suricata-Apply-Vorgänge |
| `/etc/scutarius/scripts.json` | Skript-/Cron-State Version 1 (`scripts`, `jobs`; scutarius 0600) |
| `/etc/scutarius/netwatch.json` | Netwatch-State Version 1 (`monitors`; scutarius 0600) |
| `/usr/local/sbin/scutarius-script-<id>` | generierte verwaltete Bash-Skripte (0700 root) |
| `/etc/cron.d/scutarius-scripts` | generierte Cron-Jobs (0644 root) |
| `/etc/systemd/system/scutarius-netwatch.service`, `.timer` | Netwatch-Probe-Unit + 10-s-Timer |
| `/etc/scutarius/backups/scripts-*` | Datei-Backups der Skript-/Cron-Applies |
| `/run/scutarius-script-runtime.json` | letzte Skript-Ausführungen (0600 root) |
| `/run/scutarius-netwatch-state.json` | Netwatch-Status/Trigger-Runtime (0600 root) |
| `/var/log/scutarius/scripts.log`, `/var/log/scutarius/netwatch.log` | Skript-/Netwatch-Protokoll (root:scutarius 0640) |
| `/etc/scutarius/dns-filter.json` | DNS-Filter-State Version 1 (Listen/Quellen, scutarius 0600) |
| `/etc/dnsmasq.d/scutarius-filter.conf` | generierter DNS-Filter-Drop-in (root 0644) |
| `/etc/systemd/system/dnsmasq.service.d/10-scutarius-startlimit.conf` | deaktiviert dnsmasq-Start-Limit für schnelle Änderungen |
| `/etc/scutarius/backups/dnsfilter-*` | Datei-Backups der DNS-Filter-Applies |
| `/etc/scutarius/monitoring.json` | Monitoring-State Version 1 (SNMP/Syslog/Webhook, scutarius 0600) |
| `/etc/snmp/snmpd.conf` | generierte SNMP-Konfiguration (0640 root:Debian-snmp) |
| `/etc/rsyslog.d/60-scutarius-remote.conf` | generierte Remote-Syslog-Action (0644 root, nur wenn aktiv) |
| `/etc/scutarius/backups/monitoring-*` | Datei-Backups der Monitoring-Applies |
| `/var/log/scutarius/monitoring.log` | Webhook-/Test-Protokoll (root:scutarius 0640) |
| `/etc/scutarius/kernel-routes.json` | Kernel-Routen-State Version 1 (main inkl. Default, scutarius 0600) |
| `/run/scutarius-kernel-routes-state.json` | Kernel-Routen-Runtime (angewendete Routen, 0600 root) |
| `/etc/systemd/system/scutarius-kernel-routes.service` | Boot-Apply der Kernel-Routen |
| `/etc/scutarius/wireguard.json` | WireGuard-State Version 2 (Interfaces + Peers) |
| `/etc/scutarius/backup-schedule.json` | Backup-Zeitplan/Aufbewahrung Version 1 inkl. letztem Lauf (scutarius 0600) |
| `/etc/systemd/system/scutarius-config-backup.service`, `.timer` | generierte Backup-Apply-Unit + Intervall-Timer |
| `/var/backups/scutarius/preinstall-*.tar.gz` | Pre-Installations-Backups der bestehenden Konfiguration (0600 root, `preinstall-latest.tar.gz` Symlink) |
| `/etc/wireguard/<name>.conf`, `<name>.key` | generierte Interface-Konfigs/Keys (root 0600; wg0 nutzt `server.key`) |
| `/etc/scutarius/wg-<name>.pub` | öffentliche Interface-Schlüssel (scutarius 0644) |
| `/etc/scutarius/backups/scutarius-config-*.tar.gz` | Konfigurations-Backup-Archive (0600 root) |
| `/etc/scutarius/ipsec.json` | IPsec-S2S-State Version 2 (PSK + Verbindungen inkl. `profile_id`, scutarius 0600) |
| `/etc/scutarius/ipsec-profiles.json` | IPsec-Proposals/Profile Version 1 (scutarius 0600) |
| `/etc/scutarius/ddns.json` | Dynamic-DNS-State Version 1 inkl. Secrets (scutarius 0600) |
| `/run/scutarius-ddns-state.json` | Dynamic-DNS-Runtime (0600 root) |
| `/etc/systemd/system/scutarius-ddns.service`, `.timer` | DDNS-Update alle 300 s |
| `/etc/scutarius/multiwan.json` | Multi-WAN-State Version 1 (scutarius 0600) |
| `/usr/local/sbin/scutarius-multiwan-apply` | generiertes Policy-Routing-Skript (0755 root) |
| `/etc/systemd/system/scutarius-multiwan.service`, `.timer` | Multi-WAN-Probe (10 s) |
| `/run/scutarius-multiwan-state.json` | Multi-WAN-Health-Runtime (0600 root) |
| `/var/log/scutarius/multiwan.log` | Multi-WAN-Protokoll (root:scutarius 0640) |
| `/etc/radvd.conf` | generierte RA-Konfiguration (0644 root, nur wenn IPv6-Server aktiv) |
| `/etc/kea/kea-dhcp6.conf` | generierte Kea-DHCPv6-Konfiguration (0644 root, nur stateful) |
| `/var/lib/kea/kea-leases6.csv` | Kea-DHCPv6-Leases (Memfile, `_kea`; gelesen von `dhcp-leases`) |
| `/var/lib/misc/dnsmasq.leases` | dnsmasq-DHCPv4-Leases (gelesen von `dhcp-leases`) |
| `/etc/scutarius/pki.json` | PKI-State Version 1 (CA-Metadaten + Zertifikatsliste, scutarius 0600) |
| `/etc/scutarius/pki/ca/{ca.crt,ca.key,ca.crl,index.txt,serial,ca.cnf}` | interne CA (Schlüssel 0600 root, Verzeichnis 0700 root) |
| `/etc/scutarius/pki/issued/<id>/{cert.pem,key.pem,req.csr}` | ausgestellte Zertifikate (0600 root) |
| `/etc/swanctl/conf.d/30-scutarius-s2s.conf`, `50-scutarius-s2s-secrets.conf` | generierte S2S-Verbindungen/Secrets (0644/0600 root) |
| `/etc/swanctl/x509/scutarius-<id>.crt`, `/etc/swanctl/private/scutarius-<id>.key` | kopierte PKI-Zertifikate/-Schlüssel für S2S (0644/0600 root) |
| `/etc/scutarius/acme.json` | ACME-State Version 1 (scutarius 0600; E-Mail/Domains/Ziele/Fehler) |
| `/etc/letsencrypt/live/<domain>/{fullchain,privkey,cert,chain}.pem` | Certbot-Zertifikate (Schlüssel 0600 root) |
| `/etc/systemd/system/scutarius-acme-renew.service`, `.timer` | ACME-Erneuerung (täglich, randomisiert) |
| `/etc/scutarius/pbr.json` | Policy-Routing-State Version 1 (scutarius 0600) |
| `/usr/local/sbin/scutarius-pbr-apply` | generiertes PBR-Skript (0755 root) |
| `/etc/systemd/system/scutarius-pbr.service` | Boot-Unit für Policy-Routing (nach Multi-WAN) |
| `/run/scutarius-pbr-state.json` | PBR-Runtime (0600 root) |
| `/etc/frr/frr.conf`, `/etc/frr/daemons` | generierte FRR-Konfiguration + Daemons (`frr:frr` 0640 / root 0644) |
| `/etc/systemd/system/frr.service.d/10-scutarius-startlimit.conf` | deaktiviert FRR-Start-Limit für schnelle GUI-Änderungen |
| `/usr/local/sbin/scutarius-qos-apply` | generiertes tc-Skript (QoS-Shaping/Filter/Police) |
| `/etc/systemd/system/scutarius-qos.service` | Boot-/Apply-Unit für QoS |
| `/etc/scutarius/openconnect.json` | globale OpenConnect-Einstellungen inkl. optionalem IPv6-Netz (GUI) |
| `/etc/scutarius/openconnect-groups.json` | VPN-Gruppen (IPv4-/IPv6-Pools, Tunnel, Filter, LDAP-Mapping) |
| `/etc/scutarius/openconnect-ldap.json` | LDAP/AD-Einstellungen + Benutzerzuordnungen |
| `/etc/scutarius/openconnect-radius.json` | RADIUS-Client-Einstellungen, Secret, Benutzerzuordnungen |
| `/etc/scutarius/openconnect-totp.json` | TOTP-Secrets pro VPN-Benutzer (scutarius 0600) |
| `/etc/systemd/system/ocserv.service.d/10-scutarius-startlimit.conf` | deaktiviert ocserv-Start-Limit für schnelle GUI-Änderungen |
| `/etc/scutarius/ntp.json` | NTP-Client/-Server-Einstellungen (Phase 1) |
| `/etc/scutarius/schema.json`, `/etc/scutarius/migration-backups/` | State-Schema-Version und Migrationsbackups |
| `/etc/scutarius/certificates/<id>/` | Zertifikatsspeicher (`cert.pem`, `key.pem`, optional `req.csr`, `chain.pem`, `meta.json`; root 0700/0600) |
| `/var/log/scutarius/audit.log` | Audit-Log (Login, POSTs, Benutzer-/Systemänderungen) |
| `/etc/ocserv/ocserv.conf` | generierte ocserv-Konfiguration (`auth = "pam"`) |
| `/etc/ocserv/config-per-group/vpn-<id>` | generierte Gruppen-Konfiguration (Dateiname = Gruppenname) |
| `/etc/ocserv/auth.json` | Auth-/Gruppen-/LDAP-/RADIUS-/TOTP-Konfiguration für PAM-Helfer (`root` 0600) |
| `/etc/ocserv/ocpasswd` | lokale OpenConnect-Benutzer (`benutzer:vpn-<gruppe>:hash`, `root:ocserv` 0640) |
| `/etc/pam.d/ocserv` | generierter PAM-Stack (`pam_exec` → `scutarius-vpn-auth`) |
| `/usr/local/sbin/scutarius-vpn-auth` | PAM-Helfer für lokale/LDAP/RADIUS-Auth, TOTP und extrausers-Gruppenbindung |
| `/var/lib/extrausers/passwd`, `/var/lib/extrausers/group` | NSS-Extrausers-Stubs (VPN-Benutzer/-Gruppen, `root` 0644) |
| `/etc/ocserv/ssl/` | self-signed Serverzertifikat + Key (`root:ocserv`) |
| `/etc/netplan/60-scutarius.yaml` | generierte Netplan-Konfiguration |
| `/usr/local/sbin/scutarius-l2-apply` | generierter L2-Runtime-Helfer (Phase 2) |
| `/etc/systemd/system/scutarius-l2.service` | Boot-/Apply-Unit für L2-Helfer |
| `/etc/keepalived/keepalived.conf` | generierte VRRP-Konfiguration (root 0600) |
| `/etc/bridge-stp.conf` | RSTP-Bridge-Liste für bridge-stp/mstpd |
| `/etc/dnsmasq.d/scutarius.conf` | generierte DHCP/DNS-Konfiguration |
| `/etc/nftables.conf` | generiertes Ruleset (Quelle: `webgui/app/rules.py`) |
| `/etc/scutarius/*.json` | GUI-Zustand (Regeln, Peers, PSK, Config) |
| `/etc/scutarius/tls/` | self-signed Zertifikat |
| `/etc/wireguard/wg0.conf` | generiert aus `wireguard.json` (weitere `<name>.conf` dynamisch) |
| `/etc/strongswan.d/scutarius.conf` | strongSwan-Defaults für VTI (`install_routes = no`, connmark deaktiviert) |
| `/etc/swanctl/conf.d/20-connections.conf` | Legacy-Vorlage (wird entfernt, nie wiederhergestellt) |
| `/etc/swanctl/conf.d/10-psk.conf` | PSK (0600, vom Helper geschrieben) |
| `/var/log/suricata/eve.json` | IDS-Alerts |
| `/var/log/scutarius/auth.log` | GUI-Loginversuche (fail2ban) |
| `/var/log/scutarius/net.log` | Netzwerk-Apply/Rollback-Protokoll |
| `/opt/scutarius/app` | WebGUI-Code inkl. `interfaces.py` |
| `/usr/local/sbin/scutarius-root` | Root-Helper (sudo-Allowlist) |
| `/usr/local/sbin/scutarius-serve` | launcher für die Management-Bindung |
| `/usr/local/sbin/scutarius-netrollback` | Rollback-Timer (systemd transient) |
| `/usr/local/sbin/scutarius-ctl` | Konsolen-CLI für Bestätigung/Rollback |

## Rechte

- `scutarius` (Systembenutzer, nologin) besitzt `/etc/scutarius` und `/var/log/scutarius`.
- Schreibende Systemaktionen laufen ausschließlich über `scutarius-root`
  (`/etc/sudoers.d/80-scutarius`, NOPASSWD nur für dieses Skript).
- Der Helper validiert Aktion und Argumente, erzeugt Regeln, prüft sie mit
  `nft -c`/`netplan generate`/`dnsmasq --test`/`ocserv -t` und wendet sie erst dann an.
- OpenConnect-Passwörter werden nie als Argument übergeben, sondern per stdin
  an `ocpasswd` bzw. den PAM-Helfer gereicht; `ocserv.conf`, Zertifikat/Key,
  `auth.json`, `scutarius-vpn-auth` und `ocpasswd` gehören `root` (Zertifikat/Key
  und `ocpasswd` zusätzlich Gruppe `ocserv`, Modus 0640; `auth.json` 0600) und
  sind für `scutarius` nicht lesbar. `scutarius`-Root-Aktionen schreiben die Dateien
  über den Helper; `/etc/ocserv/auth.json` enthält das LDAP-Bind-Passwort sowie
  RADIUS-Secret und TOTP-Secrets (root 0600).
- NSS `extrausers` ist in `/etc/nsswitch.conf` hinter `files` eingetragen
  (`passwd: files extrausers ...`, `group: files extrausers ...`); dadurch
  bleiben Systemkonten unberührt und `getpwnam()` liefert die VPN-Gruppe.
- Die scutarius-Unit läuft mit `PrivateTmp=yes`; CA-Zertifikate für LDAP müssen
  daher außerhalb von `/tmp` liegen (z. B. `/etc/ssl/certs/...`). Ebenso sehen
  über die GUI/`script-run` gestartete Skripte ein isoliertes `/tmp`; für
  gemeinsame Dateien mit Cron/Netwatch-Timer `/run` oder `/var/log/scutarius`
  nutzen. Skripte/Cron und Netwatch-Trigger sind Admin-only; erzeugte Skripte
  und `/etc/cron.d/scutarius-scripts` gehören `root` (0700/0644), States gehören
  `scutarius` (0600).
- Der DNS-Filter-Drop-in `/etc/dnsmasq.d/scutarius-filter.conf` gehört `root`
  (0644); der State `dns-filter.json` `scutarius` (0600). Quellen-Downloads und
  Apply laufen als root über `scutarius-root` (URL-Validierung, http/https,
  2-MB-Limit, nur Domains); `dnsmasq` liest `/etc/dnsmasq.d` per `CONFIG_DIR`
  aus `/etc/default/dnsmasq`.
- `/etc/snmp/snmpd.conf` gehört `root:Debian-snmp` (0640, vom Dienst
  `snmpd` unter Benutzer/Gruppe `Debian-snmp` lesbar), das Syslog-Drop-in
  `root` (0644); `monitoring.json` gehört `scutarius` (0600, enthält SNMP-
  Community und Webhook-Secret). SNMP-Freigaben werden ausschließlich über
  die generierte Firewall (erlaubte Netze) und `rocommunity`/`rocommunity6`
  begrenzt.
- Konfigurations-Backup-Archive unter `/etc/scutarius/backups/` gehören `root`
  (Dateien 0600, Verzeichnis 0700). Archive mit Geheimnissen enthalten
  Passwort-Hashes und private Schlüssel und sind nur über den Admin-only-
  System-Tab herunterladbar; Restore/Prüfung laufen ausschließlich über
  `scutarius-root` mit Allowlist- und SHA-256-Validierung.
- PKI-Dateien (`/etc/scutarius/pki/ca`, `.../issued/...`) gehören `root`
  (Verzeichnisse 0700, Dateien 0600); der CA-Schlüssel ist nur über die
  CLI auf der VM bzw. den auditierten Download (Admin) lesbar. Der PKI-
  State `pki.json` gehört `scutarius` (0600, nur Metadaten, keine Schlüssel).
  S2S-Secrets (`50-scutarius-s2s-secrets.conf`, private Schlüssel in
  `/etc/swanctl/private`) sind 0600 root.
- Let’s-Encrypt-Schlüssel unter `/etc/letsencrypt/live/<domain>/privkey.pem`
  sind 0600 root (Certbot), der State `acme.json` gehört `scutarius` (0600).
  Die temporäre ACME-Port-80-Regel wird vom Root-Helfer per Handle aus der
  Chain-Liste gelöscht und ist nicht persistent. PBR-Regeln liegen in
  `pbr.json` (scutarius 0600); das generierte Skript ist 0755 root.
- Der Rollback-Timer läuft als transiente systemd-Unit außerhalb des
  scutarius-Cgroups und kann die GUI gefahrlos neu starten.
- `fwadmin` (Linux/SSH) hat Passwort-freies sudo (Lab-Komfort). Für Produktion
  entfernen: `sudo rm /etc/sudoers.d/90-fwadmin`. Der GUI-Benutzer `admin` ist
  davon unabhängig (nur WebGUI, kein Linux-Login).

## Boot-Reihenfolge

1. netplan setzt alle Interfaces aus `60-scutarius.yaml` (wan0 DHCP, lan0 statisch,
   VLANs/Bridges/Bonds/VXLAN, IPv6)
2. `scutarius-l2.service` setzt ethtool/ARP/Bridge-VLANs/RSTP/Bond-LACP/VXLAN-DF
3. `nftables.service` lädt `/etc/nftables.conf` (im IPS-Modus mit
   NFQUEUE-Chain `ips` samt Bypass, im IDS-Modus ohne Queue)
4. `suricata.service` startet gemäß Override: IPS inline an NFQUEUE 0 oder
   IDS/alert-only per AF_PACKET auf dem konfigurierten Interface
5. `keepalived` startet, falls VRRP-Instanzen konfiguriert sind
6. `wg-quick@wg0`, `strongswan`, `ocserv` starten
7. `frr.service` startet zebra/bgpd/ospfd/ospf6d/staticd und lädt
   `/etc/frr/frr.conf` (statische Routen im Kernel)
8. `dnsmasq` startet, falls DHCP/DNS konfiguriert ist
9. `scutarius-qos.service` setzt Qdiscs zurück und wendet HTB/Klassen/Filter/
   Ingress-Police an
10. `scutarius-serve` bindet an die Management-IP
11. `fail2ban` ergänzt eigene nftables-Regeln
12. `cron` startet und liest `/etc/cron.d/scutarius-scripts` (verwaltete Jobs);
    `scutarius-netwatch.timer` startet nach 20 s und danach alle 10 s
    `scutarius-netwatch.service` (`scutarius-root netwatch-run`) für fällige
    Netwatch-Monitore inkl. Up-/Down-Skript-Triggern
13. `dnsmasq` lädt `/etc/dnsmasq.d/scutarius.conf` (DHCP/DNS) und
    `/etc/dnsmasq.d/scutarius-filter.conf` (DNS-Filter, sofern aktiviert) aus
    `/etc/dnsmasq.d`
14. `rsyslog` startet (lädt `60-scutarius-remote.conf`, falls aktiviert);
    `snmpd` startet nur bei `snmp.enabled=true` in `monitoring.json`
    (deaktiviert bleibt der Dienst gestoppt, Firewall ohne UDP-161-Regeln)
15. Konfigurations-Backups werden nicht beim Boot angewendet; sie liegen
    unter `/etc/scutarius/backups/` und wirken erst nach Download/Restore über
    den System-Tab (mit Pre-Backup und Rollback)
16. `scutarius-multiwan.timer` prüft alle 10 s fällige Provider und wendet bei
    Statuswechseln das Policy-Routing neu an (`multiwan-run`)
17. `radvd`/`kea-dhcp6-server` starten nur bei aktivierten IPv6-Servern
    (bzw. stateful DHCPv6); `strongSwan` lädt zusätzlich die generierten
    S2S-Verbindungen aus `30-scutarius-s2s.conf`
18. `scutarius-pbr.service` führt nach dem Multi-WAN-Skript das
    Policy-Routing an (`ip rule`/fwmark + Routing-Tabellen);
    `scutarius-acme-renew.timer` prüft täglich die Erneuerung der
    Let’s-Encrypt-Zertifikate (Deploy nur bei neuem Zertifikat)
