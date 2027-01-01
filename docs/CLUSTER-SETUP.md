# Scutarius 2-Node-Cluster: Einrichtung, Test und Fehlerbehebung

Stand: 2027-01-01, Produktversion 0.8.63 (Phase 101). Diese Anleitung beschreibt
den Aufbau eines Active/Passive-Clusters aus zwei Scutarius-Nodes, die
durchgefuehrten Zwei-Node-Tests und die dabei gefundenen und behobenen Fehler.

## 1. Architektur und Adressplan (Testaufbau)

| | `fw01` | `fw02` |
|---|---|---|
| Cluster-Node-ID | `fw01` | `fw02` |
| Rolle | `primary` (bevorzugt Master) | `secondary` (Standby) |
| LAN (`lan0`) | `192.168.56.10/24` | `192.168.56.12/24` |
| Sync (`sync0`, dediziert) | `10.99.0.10/24` | `10.99.0.11/24` |
| WAN (`wan0`, VirtualBox NAT) | DHCP `10.0.2.15/24` | DHCP `10.0.2.15/24` |
| DMZ-Bridge (`br0`) | `192.168.88.1/24`, `fd00:88::1/64` | `192.168.88.2/24`, `fd00:88::2/64` |
| VLAN `lan0.20` | `192.168.20.1/24` | `192.168.20.2/24` |
| VXLAN `vxlan100` | lokal `.10`, remote `.11`, `10.100.0.1/24` | lokal `.11`, remote `.10`, `10.100.0.2/24` |
| VRRP `VI_LAN` | VRID 51, Prioritaet 150 | VRID 51, Prioritaet 100 |
| VRRP-VIP | `192.168.56.50/24` | `192.168.56.50/24` |
| Health-Check | Ping `10.0.2.2`, Intervall 5 s, Timeout 2 s, Fall 3, Gewicht 60 | dito |
| Track-Interface | `wan0` | `wan0` |
| `peer_host` | `192.168.56.12` | `192.168.56.10` |
| `sync_peer_ip` | `10.99.0.11` | `10.99.0.10` |
| WebGUI | `https://192.168.56.10:8443`, `https://192.168.56.50:8443` | `https://192.168.56.12:8443`, `https://192.168.56.50:8443` |

Hinweise zum Adressplan:

- Die VIP `192.168.56.50` liegt ausserhalb des VirtualBox-Host-Only-DHCP-Bereichs
  (`192.168.56.101-254`); `192.168.56.100` ist der DHCP-Server von VirtualBox und
  darf nicht als VIP verwendet werden.
- `sync0` ist eine vierte Virtuelle NIC im VirtualBox-Internal-Network
  `cluster-sync`. Darueber laufen Cluster-SSH (mit `-b sync_local_ip`),
  Lease-/Fail2ban-Sync und conntrackd (UDP 3780). Die Firewall erlaubt auf
  `sync0` nur den Peer (SSH + conntrackd-Port).
- `peer_host` ist die Management-Adresse fuer Anzeige und Host-Key-Scan; die
  tatsaechliche Cluster-SSH-Verbindung nutzt `sync_peer_ip` (effektive
  Peer-Adresse). `known_hosts` wird auf diese effektive Adresse geschrieben.
- Die VRRP-Konfiguration ist node-lokal (nicht Teil des Shared-Syncs), damit
  jede Node ihre eigene Prioritaet behaelt.

## 2. Zweite VM erstellen (`fw02`)

### 2.1 Klonen

1. `fw01` sauber herunterfahren (`sudo systemctl poweroff`).
2. `fw02` aus dem sauberen Snapshot `phase95-v0.8.56` klonen. Zunaechst mit
   gleichen MAC-Adressen, damit das geklonte Netplan beim ersten alleinigen
   Start greift:

```powershell
VBoxManage clonevm fw01 --snapshot "phase95-v0.8.56" --name fw02 `
  --basefolder "C:\Users\cig\Documents\coding\firewall\vm\cache\fw02" `
  --options keepallmacs --register
```

3. `fw02` **allein** starten (`fw01` bleibt aus, sonst MAC-/IP-Konflikt).

### 2.2 Node-lokale Identitaet und Netzwerk auf `fw02` aendern

Auf `fw02` (noch unter `192.168.56.10` erreichbar):

- Hostname auf `fw02`, `/etc/hosts` (`127.0.1.1 fw02`), Cloud-Init
  `preserve_hostname: true` setzen (`cloud-init.disabled` bleibt bestehen).
- Machine-ID neu erzeugen (`truncate -s 0 /etc/machine-id;
  systemd-machine-id-setup`) und SSH-Host-Keys neu erzeugen
  (`rm -f /etc/ssh/ssh_host_*; ssh-keygen -A`). Beide Nodes brauchen
  unterschiedliche Host-Keys fuer das Host-Pinning.
- `/etc/scutarius/config.json`: node-lokale Felder setzen:
  `site_name`, `hostname` = `fw02`, `fqdn` = `fw02.lan`, `lan_ip`,
  `management_ip`, `wg_endpoint` = `192.168.56.12`.
- `/etc/scutarius/interfaces.json` anpassen (normalisiert mit
  `interfaces.normalize_state`):
  - neue MACs fuer `wan0` (`08:00:27:bb:00:01`), `lan0` (`...:bb:00:02`),
    `dmz0` (`...:bb:00:03`) und `sync0` (`...:bb:00:04`);
  - `lan0` = `192.168.56.12/24`, `br0` = `192.168.88.2/24` +
    `fd00:88::2/64`, `lan0.20` = `192.168.20.2/24`,
    `vxlan100` lokal `.11` / remote `.10` und `10.100.0.2/24` +
    `fd00:100::2/64`;
  - Zone `sync` (`label` SYNC, `outbound: false`, `management: false`) und
    Interface `sync0` (physisch, Zone `sync`, `10.99.0.11/24`, keine DHCP);
  - VRRP-Instanz `VI_LAN` mit VRID 51, Prioritaet 100, VIP
    `192.168.56.50/24`, Unicast-Peer `192.168.56.10`, Track `wan0`,
    Health-Check Ping `10.0.2.2` (5/2/3, Gewicht 60).
- Netplan mit `interfaces.render_netplan(state)` erzeugen und nach
  `/etc/netplan/60-scutarius.yaml` schreiben; Keepalived-Konfiguration mit
  `interfaces.render_keepalived(state, "fw02")` erzeugen.

**Wichtig:** Kein `chown -R scutarius:scutarius /etc/scutarius` auf einer
bestehenden Node ausfuehren. Das verdirbt die Root-only-Rechte von
`/etc/scutarius/pki`, `/etc/scutarius/certificates`,
`/etc/scutarius/backups` und `/etc/scutarius/cluster` (verify.sh meldet das).
Falls passiert:

```bash
sudo chown -R root:root /etc/scutarius/pki /etc/scutarius/certificates /etc/scutarius/backups /etc/scutarius/cluster
sudo chmod 0700 /etc/scutarius/pki /etc/scutarius/certificates /etc/scutarius/backups /etc/scutarius/cluster
sudo find /etc/scutarius/pki -type d -exec chmod 0700 {} +
sudo find /etc/scutarius/pki -type f -exec chmod 0600 {} +
sudo chmod 0644 /etc/scutarius/pki/ca/ca.crt /etc/scutarius/pki/ca/ca.cnf /etc/scutarius/pki/ca/ca.crl 2>/dev/null || true
```

### 2.3 VirtualBox-MACs und Sync-NIC setzen

`fw02` herunterfahren. Dann:

```powershell
VBoxManage modifyvm fw02 --macaddress1 080027BB0001 --macaddress2 080027BB0002 `
  --macaddress3 080027BB0003 --nic4 intnet --intnet4 cluster-sync `
  --nic-type4 82540EM --macaddress4 080027BB0004
VBoxManage modifyvm fw01 --nic4 intnet --intnet4 cluster-sync `
  --nic-type4 82540EM --macaddress4 080027AA0004
```

Danach beide VMs starten. Auf dem Host ggf. veraltete ARP-/known_hosts-
Eintraege entfernen (`arp -d 192.168.56.12` als Admin bzw.
`ssh-keygen -R 192.168.56.12 -f <known_hosts>`). Die LAN-Adresse von `fw02`
muss frei sein: Im Testaufbau belegte eine andere Test-VM `192.168.56.11`,
daher wurde `192.168.56.12` gewaehlt. Belegt eine fremde VM die Adresse, landet
der Host-Traffic bei der falschen VM, waehrend die Nodes untereinander ueber
ihre eigene ARP-Tabelle korrekt kommunizieren.

### 2.4 `sync0` und VRRP auf beiden Nodes anwenden

Auf `fw01` die Zone `sync`, `sync0` (`10.99.0.10/24`, MAC `08:00:27:aa:00:04`)
und `VI_LAN` (Prioritaet 150, Unicast-Peer `192.168.56.12`) ergaenzen, dann auf
beiden Nodes `interfaces-apply` ausfuehren und die Aenderung bestaetigen:

```bash
sudo env SCUTARIUS_NET_TIMEOUT=300 /usr/local/sbin/scutarius-root interfaces-apply
# Antwort enthaelt pending.token; danach sofort:
sudo /usr/local/sbin/scutarius-root interfaces-confirm <TOKEN>
```

Der Standard-Rollback-Timer betraegt 120 s; ohne Bestaetigung wird die
Netzwerk-Aenderung automatisch zurueckgerollt. Nach dem Apply:

- `keepalived` laeuft auf beiden Nodes, `fw01` ist Master mit VIP
  `192.168.56.50`, `fw02` ist Backup ohne VIP;
- `sync0` hat `10.99.0.10` bzw. `10.99.0.11`, Ping zwischen beiden
  Sync-IPs funktioniert;
- Firewall akzeptiert VRRP-Protokoll 112 auf `lan0`.

## 3. Cluster konfigurieren

### 3.1 Schluessel erzeugen und austauschen

1. Auf beiden Nodes **System -> Cluster** oeffnen, Node-ID, Rolle, Peer-Daten,
   Sync-Interface `sync0`, lokale/Peer-Sync-IP und Schalter setzen, aber
   **Cluster aktiv** zunaechst deaktiviert lassen und speichern. Dabei wird
   `/etc/scutarius/cluster/id_ed25519(.pub)` erzeugt (Verzeichnis 0700 root,
   privater Schluessel 0600 root).
2. Den angezeigten oeffentlichen Cluster-Schluessel der Gegenseite in
   **Peer-Public-Key** eintragen.
3. **Host-Key scannen** klicken (scannt `peer_host`, z. B. `192.168.56.12`).
   Der Eintrag wird in `known_hosts` auf die effektive Peer-Adresse
   (`sync_peer_ip`, hier `10.99.0.11`) umgeschrieben.
4. **Cluster aktiv** einschalten und auf beiden Nodes speichern/anwenden.
   Alternativ per CLI:

```bash
sudo sh -c 'cat /etc/scutarius/cluster.json | /usr/local/sbin/scutarius-root cluster-apply'
```

Beim Aktivieren werden Firewall-Regeln fuer Peer-SSH und conntrackd auf
`sync0`, der eingeschraenkte `authorized_keys`-Eintrag (`from="<sync_peer_ip>"`,
`command="sudo -n /usr/local/sbin/scutarius-root cluster-receive"`, `restrict`),
die Sync-Timer/-Path-Units und conntrackd eingerichtet; die WebGUI wird neu
gestartet und bindet zusaetzlich die VRRP-VIP (`IP_FREEBIND`).

### 3.2 Konfigurationswerte (Testaufbau)

| Feld | `fw01` | `fw02` |
|---|---|---|
| `enabled` | `true` | `true` |
| `node_id` | `fw01` | `fw02` |
| `role` | `primary` | `secondary` |
| `peer_host` | `192.168.56.12` | `192.168.56.10` |
| `peer_port` | `22` | `22` |
| `sync_interface` | `sync0` | `sync0` |
| `sync_local_ip` | `10.99.0.10` | `10.99.0.11` |
| `sync_peer_ip` | `10.99.0.11` | `10.99.0.10` |
| `sync_on_apply` | `true` | `true` |
| `sync_interval_seconds` | `30` | `30` |
| `history_keep` | `5` | `5` |
| `lease_sync` | `true` | `true` |
| `fail2ban_sync` | `true` | `true` |
| `conntrackd` | `true` | `true` |
| `conntrackd_port` | `3780` | `3780` |

### 3.3 Erwarteter Zustand

```bash
sudo /usr/local/sbin/scutarius-root cluster-status
```

- `fw01`: `master: true`, Peer `fw02` erreichbar, keine Warnungen, `keepalived`
  und `conntrackd` aktiv, `dnsmasq` aktiv.
- `fw02`: `master: false`, Peer `fw01` erreichbar, keine Warnungen,
  `keepalived`/`conntrackd` aktiv, `dnsmasq` **inaktiv** (Master-only-Dienst),
  Sync-Historie vorhanden.
- GUI erreichbar unter Node-IPs und VIP `https://192.168.56.50:8443`.
- Auf dem Standby sind die Aktionen **Jetzt synchronisieren**,
  **Master an Peer uebergeben** und **Rollierendes Update starten** deaktiviert;
  POSTs fuer gemeinsame Konfiguration werden mit Hinweis abgelehnt
  (node-lokale Interfaces/VRRP, Account, Cluster, Power, Update bleiben
  erlaubt).

## 4. Funktionstests

### 4.1 Konfigurations-Sync und Rollback

- Auf dem Master eine gemeinsame Einstellung aendern (z. B. Skript unter
  **Skripte & Cron** anlegen oder eine Firewall-Regel speichern). Der
  Post-Apply-Trigger pusht das Archiv sofort; zusaetzlich laeuft der Timer.
- Auf dem Standby pruefen: `scripts.json`/Regel vorhanden, Modul angewendet,
  neuer Eintrag in der Sync-Historie, Runtime `last_sync_received.ok = true`.
- Rollback: In der Historie des Standbys einen frueheren Stand
  wiederherstellen (`cluster-rollback`), Modul wird erneut angewendet; danach
  den aktuellen Stand wiederherstellen oder vom Master synchronisieren.

### 4.2 DHCP-Leases

- Auf dem Master `/var/lib/misc/dnsmasq.leases` (bzw. Kea-CSV) aendern oder
  echten DHCP-Client bedienen. Nach Datei-Watcher/Timer (15 s) liegt die Datei
  auf dem Standby; `scutarius-root dhcp-leases` zeigt die Lease mit
  Cluster-Herkunft (`cluster.last_received`).
- Vor einem manuellen Wechsel erfolgt ein finaler Lease-Abgleich
  (`cluster-switch`).
- Bei Peer-Ausfall bleibt der letzte Stand auf dem Standby erhalten; der
  Master protokolliert den Fehler und versucht es beim naechsten Timer erneut.

### 4.3 Fail2ban

- Auf dem Master: `fail2ban-client set sshd banip 192.0.2.99`; nach wenigen
  Sekunden ist die IP auf dem Standby gebannt.
- Auf dem Standby: `fail2ban-client set sshd unbanip 192.0.2.99`; der Unban
  gewinnt und wird zurueck auf den Master synchronisiert. Tombstones verhindern
  ein Wiederauferstehen alter Bans (TTL 24 h); Bans sind in der Fail2ban-DB
  persistiert.

### 4.4 Failover-Tests

1. **Manueller Wechsel**: Auf dem Master
   `sudo /usr/local/sbin/scutarius-root cluster-switch` (oder GUI). VIP,
   `dnsmasq` und Master-Rolle wechseln; der alte Master erhaelt ein
   Force-Backup-Flag, damit er nicht sofort zurueckpreempt. Zurueckwechseln
   mit `cluster-switch` auf der neuen Master-Node.
2. **Automatischer Failover**: Auf dem Master `systemctl stop keepalived`.
   Der Standby uebernimmt nach wenigen Sekunden VIP und Master-Dienste; der
   alte Master stoppt `dnsmasq` und meldet die Warnung
   `keepalived ist nicht aktiv`. Nach `systemctl start keepalived` uebernimmt
   die primaere Node per Preemption wieder.
3. **Health-Check-Failover**: Auf dem Master die Ping-Pruefung zum Ziel
   blockieren (Test: `nft insert rule inet fw output ip daddr 10.0.2.2 icmp
   type echo-request drop`). Nach 3 Fehlversuchen sinkt die Prioritaet
   150 -> 90, der Standby (100) uebernimmt. Regel entfernen; nach erfolgreichem
   Health-Check steigt die Prioritaet wieder auf 150 und die primaere Node
   preemptet zurueck.
4. **conntrackd**: Bei laufender Verbindung auf dem Master
   `conntrackd -e` auf dem Standby pruefen (External Cache enthaelt den
   Eintrag). Nach dem Wechsel muss `conntrack -L` auf dem neuen Master den
   Eintrag zeigen (Commit beim Master-Uebergang). `conntrackd -s` zeigt
   gesendete/empfangene UDP-Pakete ohne Fehler/Malformed/Lost.

### 4.5 Peer-Ausfall

SSH auf dem Standby kurz stoppen (oder Netz trennen): Auf dem Master meldet
`cluster-status` `Peer nicht erreichbar`, Lease-Sync schlaegt fehl und wird im
Runtime-State vermerkt; die letzte Lease-Datei bleibt auf dem Standby. Nach
Wiederherstellung verschwindet die Warnung, der naechste Sync/Lease-Lauf
erfolgt automatisch.

### 4.6 Verify

```bash
sudo bash provision/verify.sh
```

Auf beiden Nodes im Clusterbetrieb: `Fehler: 0` (die Warnung zu
Multi-WAN-Policy-Routing ist unabhaengig vom Cluster). `verify.sh` prueft
Cluster-Preflight, Schluesselrechte, Host-Pinning/Authorized-Key, conntrackd,
Timer/Path-Units und akzeptiert `dnsmasq` auf dem Standby als deaktiviert.

## 5. Gefundene und behobene Fehler aus dem Zwei-Node-Test

1. **Standby fuehrte `dnsmasq` weiter**: Beim Aktivieren des Clusters bzw. bei
   einem Sync ohne Aenderung an `shared/interfaces.json` wurde
   `_cluster_services_sync` nicht aufgerufen. Fix: `cluster_apply` und
   `_cluster_apply_archive` rufen die Dienst-Synchronisation immer auf; der
   Standby stoppt DNS/DHCP/RA/Kea/ndppd, der Master startet sie.
2. **Host-Key-Pinning bei getrenntem Sync-Netz**: `cluster-scan-hostkey` scannt
   `peer_host` (Management-IP), SSH verbindet aber zu `sync_peer_ip`. Fix:
   `render_known_hosts` schreibt das Host-Feld auf `effective_peer_ip(state)`
   um.
3. **conntrackd-Eintraege nach Failover nicht im Kernel**: Synchronisierte
   Eintraege lagen nur im External Cache. Fix: VRRP-Notify-Hook fuehrt beim
   Master-Uebergang `conntrackd -c`, `-f`, `-R`, `-B` aus (Backup: `-t`, `-n`).
4. **`notify_stop` mit Argument ungueltig**: Keepalived deutet ein zusaetzliches
   Token als Benutzernamen (`Script user 'stop' does not exist`). Fix: eigener
   Helper `/usr/local/sbin/scutarius-vrrp-notify-stop` fuer `notify_stop` und
   `notify_fault`; er erzwingt den Backup-Zustand und startet die Aufraeumaktion
   per `systemd-run` entkoppelt vom Keepalived-Stop-Job (sonst Deadlock beim
   Stoppen von `dnsmasq`).
5. **Force-Backup-Flag behinderte Health-Check-Failover**: Nach manuellem
   Hin- und Zurueckwechseln hatte der Standby `weight -100` (effektive
   Prioritaet 1), sodass eine Health-Check-Senkung des Masters (90) nicht zum
   Wechsel fuehrte. Fix: `cluster-switch` setzt das Flag nur, wenn die lokale
   Prioritaet >= Peer-Prioritaet ist; eine Node loescht Force-Flags, sobald sie
   Master wird.
6. **Deaktivierte Buttons im Browser wieder aktiv**: `ui.js` reaktivierte bei
   `pageshow` alle `button:disabled[type=submit]`. Fix: Nur vom Submit-Guard
   selbst deaktivierte Buttons werden markiert und reaktiviert.
7. **`verify.sh` auf Standby**: `dnsmasq` wurde dort faelschlich als aktiver
   Pflichtdienst erwartet. Fix: Cluster-Rolle wird beruecksichtigt; auf dem
   Standby gilt `dnsmasq` inaktiv als korrekt.
8. **Falsche `peer_node_id` im Sync-Status**: Die Empfaenger-ID fehlte in der
   Antwort; Fix: `receiver_node_id` wird mitgegeben.
9. **Pre-Installations-Backup scheiterte auf Cluster-Nodes**: Die Sync-Timer
   aktualisieren `cluster-runtime.json` waehrend des tar-Laufs; tar brach mit
   Exit 1 ab und `install.sh --update` meldete `Pre-install backup failed`.
   Fix (0.8.58): volatile Runtime-Dateien (`cluster-runtime.json`,
   `pending.json`) werden ausgeschlossen und der tar-Lauf wird bei Bedarf bis
   zu fuenfmal wiederholt.
10. **Installer startete `dnsmasq` auf dem Standby**: Nach einem Update lief
    `dnsmasq` auch auf der Standby-Node. Fix (0.8.59): `install.sh --update`
    prueft die Cluster-Rolle und deaktiviert `dnsmasq` auf dem Standby;
    anschliessend gleicht `cluster-vrrp-notify` die Master-only-Dienste und
    conntrackd mit der VRRP-Rolle ab.

- **Hot-Add von NICs**: Eine zur Laufzeit hinzugefuegte, noch nicht in
  Scutarius konfigurierte NIC bleibt durch
  `/etc/systemd/network/99-scutarius-unmanaged.network` (`Unmanaged=yes`)
  unmanaged und erhaelt kein DHCP/keine Default-Route. Nach dem Hinzufuegen im
  WebGUI **Interfaces -> Aktualisieren** (oder Seite neu laden) erscheint sie
  unter **Interface hinzufuegen**; ein Dienstneustart ist nicht noetig.
  `networkctl reload` uebernimmt die Catch-all-Datei auch fuer bereits
  vorhandene unkonfigurierte NICs und entfernt deren DHCP-Adresse/Route sofort.

Weitere Setup-Stolpersteine:

- Beim Klonen entstehen zunaechst identische MACs/IPs/Host-Keys; `fw02` muss
  allein gestartet und umkonfiguriert werden, bevor beide Nodes im selben L2
  laufen.
- Der WebGUI-Skript-Runner laeuft im `scutarius.service`-Mount-Namespace mit
  `ProtectHome`; `/home` und `/root` erscheinen dort als leere, nicht
  beschreibbare Verzeichnisse. Das ist kein Dateisystemschaden.
- `scutarius-serve` bindet VRRP-VIPs nur beim Start; nach Aenderungen an
  VRRP/Cluster ggf. `systemctl restart scutarius.service` (bei
  `cluster-apply` mit Statuswechsel wird der Neustart automatisch geplant).
- `conntrackd` benoetigt `sync_local_ip` und `sync_peer_ip`; ohne diese Werte
  schlaegt der Start fehl.

## 6. Grenzen des Testaufbaus

- Kein Fencing: Split-Brain wird erkannt und gewarnt (VRRP-Standard).
- VPN-Sitzungen werden nicht migriert (WireGuard auf beiden Nodes mit
  identischen Schluesseln, andere VPNs reconnecten); Konfiguration/Schluessel
  werden repliziert.
- WAN-VRRP mit WAN-SNAT auf die WAN-VIP ist unit-getestet, im VirtualBox-
  Testaufbau aber nicht moeglich, weil beide VMs getrennte NAT-Netze nutzen.
- IPv6-VRRPv3 ist unit-getestet; im VM-Test lief VRRPv2 IPv4 auf `lan0`.
- Das rollierende Update wurde auf dem Zwei-Node-Cluster live getestet
  (`0.8.56 -> 0.8.58` und `0.8.58 -> 0.8.59`): Standby-Update ueber den
  Cluster-Kanal, Master-Wechsel mit finalem Lease-Abgleich, Update des alten
  Masters; danach bleibt der Standby frei von `dnsmasq`.
- Der Cluster ist auf zwei Nodes ausgelegt.
