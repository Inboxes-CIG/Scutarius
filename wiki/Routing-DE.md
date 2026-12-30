# Routing: Prefix-Listen, BGP- und OSPF-Filter (Deutsch)

[English](Routing-EN.md) · [Installation](Installation-DE.md) · [Funktionen](Funktionen-DE.md) · [Zum Wiki-Start](Home.md)

## Prefix-Listen anlegen

**Routing → Listen & Route-Maps → Prefix-Listen → + Hinzufügen**:

- Name, Familie `ipv4`/`ipv6`
- Einträge zeilenweise `seq action prefix [ge N] [le N]`
- Nicht passende Prefixe werden verworfen (am Ende ggf. `deny 0.0.0.0/0 le 32` bzw. `deny ::/0 le 128` setzen).

Beispiel "nur ein öffentliches Netz erlauben":

```text
10 permit 212.82.32.0/21 le 21
20 deny 0.0.0.0/0 le 32
```

## BGP: eingehend/ausgehend

**Routing → BGP → BGP-Neighbors → + Hinzufügen** (oder **Bearbeiten**):

- **Prefix-Liste eingehend** filtert die vom Peer empfangenen Routen
  (`neighbor <peer> prefix-list <liste> in`).
- **Prefix-Liste ausgehend** filtert die an den Peer annoncierten Routen
  (`neighbor <peer> prefix-list <liste> out`).
- Die Prefix-Liste muss zur Adressfamilie des Neighbors passen (IPv4-Neighbor =
  IPv4-Liste, IPv6-Neighbor = IPv6-Liste).
- Route-Maps bleiben kombinierbar, wenn zusätzlich Attribute wie
  local-preference, MED/Metric, Community oder Next-Hop gesetzt werden sollen.

## BGP-Filter mit Route-Maps (Phase 89)

**Routing → Listen & Route-Maps → Route-Maps**:

- Sequenzen werden aufsteigend ausgewertet; nicht passende Routen werden am
  Ende implizit verworfen.
- **Match**: Prefix-Liste oder Inline-Prefix (CIDR, optional `ge`/`le`);
  Prefix-Laenge z. B. `0.0.0.0/0` mit `le 24` (IPv6 `::/0` mit `le 64`).
  Community-Liste ist kombinierbar (AND in einer Sequenz); ODER ueber mehrere
  Permit-Sequenzen (z. B. mehrere Prefixe oder Prefix + Community).
- Sequenzen lassen sich bearbeiten und per Hoch/Runter verschieben. Die
  Familie (`ipv4`/`ipv6`) wird geprueft; Route-Maps ohne Prefix-Match sind fuer
  beide Familien nutzbar.
- Anwendung am Neighbor als **BGP-Filter (Route-Map) eingehend/ausgehend**;
  **next-hop-self** annonciert die eigene Adresse als Next-Hop (typisch iBGP,
  `neighbor <peer> next-hop-self`).

## OSPF/OSPFv3: Area-Filter

Area-Filter wirken auf einem **ABR** (Router mit mehreren Areas) auf die
Type-3-Summary-LSAs.

**Beispiel: private IPv4-Netze nicht aus Area 0 in andere Areas weitergeben**

1. IPv4-Prefix-Liste `pl_area0_out` anlegen:

```text
10 deny 10.0.0.0/8 le 32
20 deny 172.16.0.0/12 le 32
30 deny 192.168.0.0/16 le 32
40 permit 0.0.0.0/0 le 32
```

2. **Routing → OSPF/OSPFv3 → OSPFv2 Area-Filter → + Hinzufügen**:
   - Area: `0.0.0.0`
   - Richtung: `out – aus dieser Area in andere Areas`
   - Prefix-Liste: `pl_area0_out`
   - aktiv

FRR rendert daraus:

```text
router ospf
 area 0.0.0.0 filter-list prefix pl_area0_out out
```

Richtungen:

- `out` filtert Netze, die **aus dieser Area** in andere Areas annonciert werden.
- `in` filtert Netze, die **von anderen Areas in diese Area** annonciert werden.

OSPFv3 funktioniert analog mit einer **IPv6-Prefix-Liste** (z. B. `fc00::/7 le 128`
ablehnen, `2000::/3 le 128` erlauben) unter **OSPFv3 Area-Filter**.

Extern in OSPF redistribuierte Routen (`connected`/`static`/`bgp`) werden nicht
vom Area-Filter erfasst: dafür eine Route-Map mit Match-Prefix-Liste anlegen und
bei der Redistribution auswählen.

## Prüfen

```bash
sudo vtysh -c 'show running-config' | grep -E 'prefix-list|filter-list'
sudo nft list ruleset | grep -E 'dport 179|meta l4proto 89'
```

Hinweis: Area-Filter steuern nur die Announcements zwischen Areas auf einem
ABR; sie ersetzen keine Firewall-Regeln.

## FRR nur bei Bedarf

FRR läuft nur, wenn mindestens eine statische Route aktiviert ist oder BGP,
OSPFv2 bzw. OSPFv3 eingeschaltet ist. Reine Prefix-/Community-Listen und
Route-Maps starten den Dienst nicht. Beim Anwenden werden die schaltbaren
Daemons in `/etc/frr/daemons` passend gesetzt (`bgpd`, `ospfd`, `ospf6d` nur
bei Bedarf; `zebra`, `mgmtd` und `staticd` startet FRR immer mit) und
`frr.service` gestartet/aktiviert. Wird die letzte aktive Routing-Konfiguration
entfernt oder deaktiviert, stoppt und deaktiviert Scutarius `frr.service`; die
Statuskarte zeigt dann **inaktiv (keine Routing-Konfiguration)**.

Prüfung:

```bash
sudo jq . /etc/scutarius/routing.json
sudo systemctl status frr
sudo grep -E '^(bgpd|ospfd|ospf6d)=' /etc/frr/daemons
```
