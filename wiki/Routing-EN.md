# Routing: Prefix-Listen, BGP- und OSPF-Filter (English)

[Deutsch](Routing-DE.md) · [Installation](Installation-EN.md) · [Funktionen](Features-EN.md) · [Zum Wiki-Start](Home.md)

## Create prefix lists

**Routing → Lists & Route-Maps → Prefix Lists → + Add**:

- Name, family `ipv4`/`ipv6`
- Entries line by line `seq action prefix [ge N] [le N]`
- Non-matching prefixes are discarded (add `deny 0.0.0.0/0 le 32` or
  `deny ::/0 le 128` at the end if needed).

Example "allow only one public prefix":

```text
10 permit 212.82.32.0/21 le 21
20 deny 0.0.0.0/0 le 32
```

## BGP: inbound/outbound

**Routing → BGP → BGP Neighbors → + Add** (or **Edit**):

- **Inbound prefix list** filters routes received from the peer
  (`neighbor <peer> prefix-list <list> in`).
- **Outbound prefix list** filters routes advertised to the peer
  (`neighbor <peer> prefix-list <list> out`).
- The prefix-list family must match the neighbor address family (IPv4 neighbor =
  IPv4 list, IPv6 neighbor = IPv6 list).
- Route maps remain combinable when attributes such as local preference,
  MED/metric, community, or next hop must also be set.

## BGP filters with route maps (Phase 89)

**Routing → Lists & Route-Maps → Route-Maps**:

- Sequences are evaluated in ascending order; unmatched routes are implicitly
  discarded at the end.
- **Match**: prefix list or inline prefix (CIDR, optional `ge`/`le`); prefix
  length e.g. `0.0.0.0/0` with `le 24` (IPv6 `::/0` with `le 64`). A community
  list can be combined (AND within one sequence); use multiple permit sequences
  for OR (e.g. several prefixes or prefix + community).
- Sequences can be edited and moved up/down. The family (`ipv4`/`ipv6`) is
  validated; route maps without a prefix match can be used for both families.
- Apply at the neighbor as **BGP filter (route map) inbound/outbound**;
  **next-hop-self** announces the local address as next hop (typical for iBGP,
  `neighbor <peer> next-hop-self`).

## OSPF/OSPFv3: area filters

Area filters apply on an **ABR** (router with multiple areas) to Type-3 summary
LSAs.

**Example: do not leak private IPv4 networks from Area 0 into other areas**

1. Create IPv4 prefix list `pl_area0_out`:

```text
10 deny 10.0.0.0/8 le 32
20 deny 172.16.0.0/12 le 32
30 deny 192.168.0.0/16 le 32
40 permit 0.0.0.0/0 le 32
```

2. **Routing → OSPF/OSPFv3 → OSPFv2 Area Filter → + Add**:
   - Area: `0.0.0.0`
   - Direction: `out – from this area into other areas`
   - Prefix list: `pl_area0_out`
   - enabled

FRR renders:

```text
router ospf
 area 0.0.0.0 filter-list prefix pl_area0_out out
```

Directions:

- `out` filters networks advertised **from this area** into other areas.
- `in` filters networks advertised **from other areas into this area**.

OSPFv3 works the same way with an **IPv6 prefix list** (e.g. deny
`fc00::/7 le 128`, allow `2000::/3 le 128`) under **OSPFv3 Area Filter**.

External routes redistributed into OSPF (`connected`/`static`/`bgp`) are not
covered by area filters: create a route map matching a prefix list and select it
in redistribution instead.

## Checks

```bash
sudo vtysh -c 'show running-config' | grep -E 'prefix-list|filter-list'
sudo nft list ruleset | grep -E 'dport 179|meta l4proto 89'
```

Note: area filters only control inter-area announcements on an ABR; they do not
replace firewall rules.

## FRR on demand

FRR only runs when at least one static route is enabled or BGP, OSPFv2, or
OSPFv3 is switched on. Prefix/community lists and route maps alone do not start
the service. On apply, the configurable daemons in `/etc/frr/daemons` are set
as needed (`bgpd`, `ospfd`, `ospf6d`; `zebra`, `mgmtd` and `staticd` are always
started by FRR) and `frr.service` is started/enabled. When the last active
routing configuration is removed or disabled, Scutarius stops and disables
`frr.service`; the status card then shows **inactive (no routing
configuration)**.

Checks:

```bash
sudo jq . /etc/scutarius/routing.json
sudo systemctl status frr
sudo grep -E '^(bgpd|ospfd|ospf6d)=' /etc/frr/daemons
```
