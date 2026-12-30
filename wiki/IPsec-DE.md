# IPsec (Deutsch)

[English](IPsec-EN.md) · [Installation](Installation-DE.md) · [Zum Wiki-Start](Home.md)

![IPsec-Seite](assets/ipsec.png)

## Standardzustand

**IPsec ist nach einer Neuinstallation deaktiviert.** Es gibt keine
Roadwarrior-Konfiguration, keine vorgefertigten Verbindungen und keinen
automatisch erzeugten PSK. Ohne globalen PSK und ohne Site-to-Site-Verbindung
bleibt strongSwan gestoppt/deaktiviert; die Firewall öffnet keine Ports
500/4500, ESP oder AH und legt keine VTI-/Policy-Regeln an. Bestehende
Konfigurationen bleiben beim Re-Provisioning aktiv. Einen Legacy-`ipsec_pool`
(früher `10.20.0.0/24`) gibt es nicht mehr; die Masquerade nimmt nur noch
`remote_ts`-Netze aktivierter Policy-Verbindungen aus.

## Ausschließlich Site-to-Site / LAN-to-LAN

In der GUI unter **IPsec** wird pro Verbindung der Modus gewählt:

### VTI (route-based)

- Eigenes VTI-Interface pro aktiver Verbindung (Standard `vti-<Name>`,
  max. 15 Zeichen, optional manuell gesetzt).
- Eindeutige Mark/Key im Bereich 50000–59999; in strongSwan als
  `mark_in`/`mark_out`.
- Remote-Netze (`remote_ts`) werden automatisch als Routen über das
  VTI-Interface eingetragen (`ip route replace`).
- `disable_policy=1` wird gesetzt; die Firewall gibt LAN ↔ `vti-*` frei.
- Remote-Host muss per IPv4 oder DNS mit IPv4-Auflösung erreichbar sein.
- Deaktivieren/Löschen entfernt Interface und Routen.

### Policy-based

- Kein VTI-Interface und keine Mark-Zeilen; strongSwan nutzt die
  Traffic-Selector-Policies (`local_ts`/`remote_ts`).
- Die Firewall gibt eingehenden Traffic auf dem WAN-Interface nur frei, wenn
  er tatsächlich per IPsec entschlüsselt wurde (`ipsec in`) und die
  Traffic-Selector-Paare passen: Quelle in `remote_ts`, Ziel in `local_ts`
  (IPv4 und IPv6). Gespoofte Klartext-Pakete mit einer Quell-IP aus
  `remote_ts` werden abgewiesen. Remote-Netze (IPv4) bleiben von der
  Masquerade ausgenommen (auch im Multi-WAN-Skript).
- Passt, wenn die Gegenseite ebenfalls policy-basiert arbeitet.

## Konfiguration

1. In der GUI **IPsec** öffnen.
2. Optional globalen PSK speichern (aktiviert IPsec und Firewall-Regeln).
3. **Site-to-Site → + Hinzufügen**: Name, **Modus (VTI/Policy-based)**,
   optional VTI-Interface/Mark, Remote-Host/-ID, lokale ID, IKEv1/v2,
   Authentifizierung (PSK pro Verbindung/global oder Zertifikate aus der PKI),
   Proposals, Traffic-Selector-Netze, DPD und MOBIKE.
4. Anwenden generiert `/etc/swanctl/conf.d/30-scutarius-s2s.conf` + Secrets,
   gleicht VTI-Interfaces/Routen ab, lädt strongSwan und wendet die Firewall
   an. Fehler rollen Konfiguration und Dateien zurück.

Wiederverwendbare IKE-/ESP-Proposals und Profile stehen im Tab
**Proposals & Profile**.

## Aktive Verbindungen und SAs

Der Tab **Aktive Verbindungen & SAs** auf `/ipsec` zeigt die aktuell
aufgebauten IKE-SAs (Verbindung, Status, Version, lokale/Remote-Identität und
Adresse, Aufbauzeit, Rekey, Proposal, Modus/VTI) sowie die aktiven Child-SAs
(Status, Modus/Proposal, Traffic-Selektoren, Installationszeit, Rekey/Ablauf,
Byte-/Paketzähler). Die Anzeige wird beim Öffnen bzw. Neuladen der Seite aus
`swanctl --list-sas` gelesen. Aufbau und Ende von IPsec-Verbindungen stehen im
gemeinsamen **VPN-Log** (`/logs?tab=vpn`, Datei `/var/log/scutarius/vpn.log`).

## Partner ohne feste IP (dynamisch / %any)

Im Formular der Site-to-Site-Verbindung kann **Keine feste Remote-IP – Partner
baut Verbindung auf (dynamisch / %any)** gewählt werden. Dann entfällt der
Remote-Host; die Appliance arbeitet als Responder und akzeptiert IKEv2-
Verbindungen des Partners (`remote_addrs = %any`).

Voraussetzungen und Regeln:

- **IKEv2**, **Policy-based** (VTI benötigt eine feste Remote-IP),
  Start-Aktion **Receiver** und MOBIKE werden automatisch erzwungen.
- **Remote-ID** ist Pflicht und muss zur Authentifizierung des Partners passen
  (bei PSK wird das Secret an lokale ID und Remote-ID gebunden).
- **Lokale und Remote-Netze** müssen explizit angegeben werden; `0.0.0.0/0`
  und `::/0` sind nicht erlaubt.
- Die WAN-Adresse der Appliance (feste IP oder DNS-Name) muss für den Partner
  erreichbar sein. Die Firewall öffnet UDP 500/4500 sowie ESP/AH; die
  Remote-Netze werden nur für per IPsec entschlüsselte Pakete und innerhalb
  der Traffic-Selektoren (`remote_ts` → `local_ts`, IPv4/IPv6) freigegeben und
  nicht maskiert.
- **Sicherheit**: `%any` akzeptiert IKE von beliebigen WAN-Quell-IPs – einen
  starken, verbindungsspezifischen PSK oder Zertifikate aus der PKI verwenden.

## Prüfen

```bash
sudo jq '.connections[] | {name, mode, vti_if, mark, remote_host, enabled}' /etc/scutarius/ipsec.json
sudo cat /etc/swanctl/conf.d/30-scutarius-s2s.conf
sudo swanctl --list-conns
sudo swanctl --list-sas
sudo ip -d link show type vti
ip route show | grep vti
sudo /usr/local/sbin/scutarius-root ipsec-status
systemctl is-active strongswan
```
