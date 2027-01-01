"""Phase 95 unit tests: 2-node cluster (VRRP, sync, leases, fail2ban, conntrackd)."""

from __future__ import annotations

import copy
import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import cluster as cl  # noqa: E402
import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import interfaces as ifc  # noqa: E402
import rules  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {str(detail)[:1800]}")
        FAILURES.append(name)


def expect_error(name: str, fn, exc_type=cl.ClusterError) -> None:
    try:
        fn()
    except exc_type as exc:
        check(name, True, str(exc))
    else:
        check(name, False, "kein Fehler")


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def main() -> int:
    config = load("config")
    check("product version is 0.8.63", config.PRODUCT_VERSION == "0.8.63", config.PRODUCT_VERSION)

    # ------------------------------------------------------------ cluster state
    default = cl.normalize_state({}, hostname="rigel01")
    check(
        "cluster defaults disabled with node id and sane sync values",
        default["enabled"] is False
        and default["node_id"] == "rigel01"
        and default["role"] == "primary"
        and default["peer_port"] == 22
        and default["sync_interval_seconds"] == 60
        and default["history_keep"] == 5
        and default["lease_sync"] is True
        and default["fail2ban_sync"] is True
        and default["conntrackd"] is True,
        str(default),
    )
    state = cl.normalize_state(
        {
            "enabled": True,
            "node_id": "rigel01",
            "role": "primary",
            "peer_host": "192.168.56.11",
            "peer_port": "2222",
            "sync_interface": "lan0",
            "sync_local_ip": "192.168.56.10",
            "sync_peer_ip": "192.168.56.11",
            "peer_public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey scutarius-cluster-rigel02",
            "peer_host_key": "192.168.56.11 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHostKey",
            "sync_interval_seconds": "30",
            "history_keep": "3",
        },
        hostname="rigel01",
    )
    check(
        "cluster state normalizes peer, key and sync settings",
        state["enabled"] is True
        and state["peer_port"] == 2222
        and state["sync_local_ip"] == "192.168.56.10"
        and state["peer_host_key"].startswith("192.168.56.11 ssh-ed25519 ")
        and state["sync_interval_seconds"] == 30
        and state["history_keep"] == 3,
        str(state),
    )
    check(
        "effective peer ip prefers sync_peer_ip and falls back to peer_host",
        cl.effective_peer_ip(state) == "192.168.56.11"
        and cl.effective_peer_ip({"peer_host": "192.168.56.12"}) == "192.168.56.12"
        and cl.effective_peer_ip({"peer_host": "peer.example.lan"}) == "",
    )
    expect_error("cluster invalid node id rejected", lambda: cl.normalize_state({"node_id": "bad id"}))
    expect_error("cluster invalid role rejected", lambda: cl.normalize_state({"role": "active"}))
    expect_error("cluster invalid peer port rejected", lambda: cl.normalize_state({"peer_port": "70000"}))
    expect_error(
        "cluster public key injection rejected",
        lambda: cl.normalize_state({"peer_public_key": "ssh-ed25519 AAAA\nfrom=bad"}),
    )
    expect_error(
        "cluster host key invalid rejected",
        lambda: cl.normalize_state({"peer_host_key": "bad host key line"}),
    )
    expect_error(
        "cluster ip family mismatch rejected",
        lambda: cl.normalize_state({"sync_local_ip": "192.168.56.10", "sync_peer_ip": "fd00::2"}),
    )
    errors = cl.preflight_errors(
        cl.normalize_state({"enabled": True, "node_id": "rigel01"}, hostname="rigel01")
    )
    check(
        "preflight reports missing peer, key and host pinning",
        any("Peer" in item for item in errors)
        and any("Schluessel" in item or "Schlüssel" in item for item in errors)
        and any("Host-Key" in item for item in errors),
        str(errors),
    )
    check(
        "preflight passes complete config",
        cl.preflight_errors(
            state,
            {"vrrp": [{"name": "vrrp-lan", "interface": "lan0", "track_interfaces": ["lan0"]}],
             "interfaces": [{"name": "lan0"}]},
            {"management_ip": "192.168.56.10"},
        )
        == [],
    )
    check(
        "disabled cluster has no preflight errors",
        cl.preflight_errors(cl.default_state("rigel01")) == [],
    )

    # ------------------------------------------------------- shared overlays
    local_cfg = {
        "hostname": "rigel02",
        "lan_ip": "192.168.42.3",
        "management_ip": "192.168.42.3",
        "wan_if": "wan0",
        "gui_port": 8443,
        "gui_access_enabled": False,
        "wg_port": 51820,
    }
    shared_cfg = cl.extract_shared_config(
        {
            "hostname": "rigel01",
            "lan_ip": "192.168.42.2",
            "management_ip": "192.168.42.2",
            "wan_if": "wan0",
            "gui_port": 9443,
            "gui_access_enabled": True,
            "gui_access_ips": ["198.51.100.0/24"],
            "wg_port": 51821,
        }
    )
    merged_cfg = cl.merge_shared_config(local_cfg, shared_cfg)
    check(
        "shared config merge keeps node-local identity and applies shared GUI/VPN settings",
        merged_cfg["hostname"] == "rigel02"
        and merged_cfg["lan_ip"] == "192.168.42.3"
        and merged_cfg["management_ip"] == "192.168.42.3"
        and merged_cfg["gui_port"] == 9443
        and merged_cfg["gui_access_enabled"] is True
        and merged_cfg["wg_port"] == 51821,
        str(merged_cfg),
    )
    local_if = {
        "version": 5,
        "adopted": True,
        "zones": {"lan": {"label": "LAN", "outbound": True, "management": True}},
        "interfaces": [
            {
                "name": "lan0",
                "zone": "lan",
                "addresses": ["192.168.42.3/24"],
                "dhcp_server": {"enabled": False, "start": "", "end": "", "lease": "12h"},
                "dns": {"enabled": False},
                "ipv6_server": {"enabled": False},
                "mtu": 1500,
            }
        ],
        "vrrp": [{"name": "vrrp-lan", "priority": 100}],
        "dhcp_static": [],
        "dns_static": [],
        "dns": {"upstream": ["1.1.1.1"]},
    }
    master_if = {
        "zones": {"lan": {"label": "LAN", "outbound": True, "management": True}, "iot": {"label": "IoT", "outbound": True, "management": False}},
        "interfaces": [
            {
                "name": "lan0",
                "zone": "lan",
                "addresses": ["192.168.42.2/24"],
                "dhcp_server": {"enabled": True, "start": "192.168.42.100", "end": "192.168.42.200", "lease": "12h"},
                "dns": {"enabled": True},
                "ipv6_server": {"enabled": True, "mode": "slaac"},
                "mtu": 9000,
            }
        ],
        "dhcp_static": [{"id": "lease0001", "interface": "lan0", "mac": "00:11:22:33:44:55", "ip": "192.168.42.50", "hostname": "printer"}],
        "dns_static": [{"id": "dns00001", "name": "printer", "type": "A", "value": "192.168.42.50"}],
        "dns": {"upstream": ["9.9.9.9", "149.112.112.112"]},
    }
    shared_if = cl.extract_shared_interfaces(master_if)
    merged_if = cl.merge_shared_interfaces(local_if, shared_if)
    lan0 = merged_if["interfaces"][0]
    check(
        "shared network merge keeps local IPs/VRRP and applies zones, DHCP/DNS server and static entries",
        merged_if["zones"] == master_if["zones"]
        and merged_if["dhcp_static"] == master_if["dhcp_static"]
        and merged_if["dns_static"] == master_if["dns_static"]
        and merged_if["dns"] == master_if["dns"]
        and lan0["addresses"] == ["192.168.42.3/24"]
        and lan0["mtu"] == 1500
        and lan0["dhcp_server"]["enabled"] is True
        and lan0["dns"]["enabled"] is True
        and lan0["ipv6_server"]["mode"] == "slaac"
        and merged_if["vrrp"] == local_if["vrrp"],
        str(merged_if),
    )
    expect_error(
        "shared interface merge rejects missing local interface names",
        lambda: cl.merge_shared_interfaces(
            {**local_if, "interfaces": [{**local_if["interfaces"][0], "name": "lan1"}]},
            shared_if,
        ),
    )

    # --------------------------------------------------------- sync archive
    files = {
        "state/users.json": b'{"users": []}\n',
        "state/filter-rules.json": b"[]\n",
        "state/secret.key": b"secret\n",
        "shared/config.json": b'{"gui_port": 8443}\n',
        "shared/interfaces.json": b'{"zones": {}}\n',
        "tls/cert.pem": b"cert\n",
    }
    archive = cl.build_archive(
        files,
        node_id="rigel01",
        hostname="rigel01",
        schema_version=30,
        product_version="0.8.63",
        created_at=1700000000,
    )
    validated = cl.validate_archive(archive, 30)
    check(
        "cluster archive roundtrip keeps files and config hash",
        validated["files"]["state/users.json"] == files["state/users.json"]
        and validated["manifest"]["node_id"] == "rigel01"
        and validated["manifest"]["product_version"] == "0.8.63"
        and validated["config_hash"] == cl.compute_config_hash(files),
        str(validated["manifest"])[:500],
    )
    expect_error("archive schema newer than local rejected", lambda: cl.validate_archive(archive, 29))
    expect_error(
        "archive disallowed path rejected",
        lambda: cl.build_archive({"state/cluster.json": b"{}"}, node_id="a", hostname="a", schema_version=30, product_version="x"),
    )
    import io as _io
    import tarfile as _tarfile
    buf = _io.BytesIO()
    with _tarfile.open(fileobj=_io.BytesIO(archive), mode="r:gz") as src, _tarfile.open(fileobj=buf, mode="w:gz") as dst:
        for member in src.getmembers():
            payload = src.extractfile(member).read()
            if member.name == "state/users.json":
                payload = b'{"users": ["tampered"]}\n'
            info = _tarfile.TarInfo(member.name)
            info.size = len(payload)
            info.mtime = member.mtime
            info.mode = 0o644
            dst.addfile(info, _io.BytesIO(payload))
    expect_error("tampered archive rejected", lambda: cl.validate_archive(buf.getvalue(), 30))

    # ------------------------------------------------------------ lease sync
    lease_files = {
        "dnsmasq": b"1700000000 00:11:22:33:44:55 192.168.42.50 printer *\n",
        "kea": b"address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n",
    }
    encoded = cl.encode_lease_files(lease_files)
    decoded = cl.decode_lease_files(encoded)
    check("lease payload base64 roundtrip", decoded == lease_files)
    expect_error(
        "lease payload rejects unknown source",
        lambda: cl.decode_lease_files({"evil": encoded["dnsmasq"]}),
    )
    expect_error(
        "lease payload rejects binary data",
        lambda: cl.encode_lease_files({"dnsmasq": b"\x00\x01"}),
    )
    expect_error(
        "lease payload rejects invalid base64",
        lambda: cl.decode_lease_files({"dnsmasq": "not base64!!"}),
    )

    # ----------------------------------------------------------- ban merging
    now = 1_800_000_000
    merged_bans = cl.merge_ban_state(
        {"sshd": {"192.0.2.10": now - 100}},
        {},
        {"sshd": {"192.0.2.10": now - 200, "192.0.2.11": now - 50}},
        {"scutarius": {"192.0.2.12": now - 10}},
        now,
    )
    check(
        "ban merge unions bans and tombstones",
        set(merged_bans["bans"]["sshd"]) == {"192.0.2.10", "192.0.2.11"}
        and "192.0.2.12" in merged_bans["tombstones"].get("scutarius", {}),
        str(merged_bans),
    )
    unban_wins = cl.merge_ban_state(
        {"sshd": {"192.0.2.10": now - 10}},
        {},
        {},
        {"sshd": {"192.0.2.10": now - 10}},
        now,
    )
    check("unban wins on equal timestamp", unban_wins["bans"] == {} and "192.0.2.10" in unban_wins["tombstones"]["sshd"])
    newer_ban = cl.merge_ban_state(
        {"sshd": {"192.0.2.10": now - 10}},
        {},
        {},
        {"sshd": {"192.0.2.10": now - 100}},
        now,
    )
    check("newer ban survives older tombstone", "192.0.2.10" in newer_ban["bans"].get("sshd", {}))
    expired_tomb = cl.merge_ban_state({}, {"sshd": {"192.0.2.10": now - cl.BAN_TOMBSTONE_TTL - 5}}, {}, {}, now)
    check("old tombstone is pruned", expired_tomb["tombstones"] == {})

    # ------------------------------------------------------- renderers/config
    ct = cl.render_conntrackd_conf(state)
    check(
        "conntrackd config uses FTFW unicast UDP and systemd notify",
        "Systemd on" in ct
        and "Mode FTFW {" in ct
        and "    UDP {" in ct
        and "IPv4_address 192.168.56.10" in ct
        and "IPv4_Destination_Address 192.168.56.11" in ct
        and "Port 3780" in ct
        and "Interface lan0" in ct
        and "SrcIP" not in ct
        and "Filter {" not in ct,
        ct,
    )
    ct6 = cl.render_conntrackd_conf(
        {**state, "sync_local_ip": "fd00::10", "sync_peer_ip": "fd00::11"}
    )
    check(
        "conntrackd config supports IPv6 sync addresses",
        "IPv6_address fd00::10" in ct6 and "IPv6_Destination_Address fd00::11" in ct6,
    )
    known = cl.render_known_hosts(state)
    check("known_hosts render pins peer host key", known.startswith("# GENERATED") and "192.168.56.11 ssh-ed25519" in known)
    known_split = cl.render_known_hosts(
        {
            **state,
            "peer_host": "192.168.56.11",
            "sync_peer_ip": "10.99.0.11",
            "peer_host_key": "192.168.56.11 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG2ecE+CAaPZLAdepxJu6fYHVb6ZORXtYu7Cfbsx7hXR",
        }
    )
    check(
        "known_hosts render uses effective sync peer IP for host field",
        "10.99.0.11 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5" in known_split
        and "192.168.56.11 ssh-ed25519" not in known_split,
        known_split,
    )
    auth = cl.render_authorized_key(state, "local")
    check(
        "authorized_keys entry restricts peer key to forced receive command",
        'from="192.168.56.11"' in auth
        and 'command="sudo -n /usr/local/sbin/scutarius-root cluster-receive"' in auth
        and "restrict" in auth
        and state["peer_public_key"] in auth,
        auth,
    )
    units = cl.render_sync_units(45)
    check(
        "cluster systemd units cover config, lease and fail2ban sync",
        "scutarius-cluster-config-sync.timer" in units
        and "OnUnitActiveSec=45s" in units["scutarius-cluster-config-sync.timer"]
        and "PathChanged=/var/lib/misc/dnsmasq.leases" in units["scutarius-cluster-lease-sync.path"]
        and "PathChanged=/var/lib/kea/kea-leases6.csv" in units["scutarius-cluster-lease-sync.path"]
        and "PathChanged=/var/log/fail2ban.log" in units["scutarius-cluster-fail2ban-sync.path"]
        and "cluster-lease-sync" in units["scutarius-cluster-lease-sync.service"]
        and "cluster-fail2ban-sync" in units["scutarius-cluster-fail2ban-sync.service"],
        str(list(units)),
    )

    # ---------------------------------------------------------- VRRP features
    vrrp_state = {
        "interfaces": [
            {"name": "lan0", "addresses": ["192.168.42.2/24"]},
            {"name": "wan0", "addresses": ["212.82.32.16/24"]},
            {"name": "tk0", "addresses": ["192.168.151.252/24"]},
        ],
        "vrrp": [
            {
                "name": "vrrp-lan",
                "interface": "lan0",
                "vrid": 20,
                "priority": 150,
                "advert_int": 1,
                "preempt": True,
                "version": 3,
                "family": "ipv4",
                "auth_type": "none",
                "vips": ["192.168.42.5/24"],
                "unicast": True,
                "unicast_peer": ["192.168.42.3"],
                "track_interfaces": ["wan0"],
                "health_check": {
                    "enabled": True,
                    "kind": "tcp",
                    "target": "192.168.42.1",
                    "port": 443,
                    "interval": 5,
                    "timeout": 2,
                    "failures": 3,
                    "weight": 20,
                },
            }
        ],
    }
    keep = ifc.render_keepalived(vrrp_state, router_id="rigel01")
    check(
        "keepalived render uses router id, script security and manual notify hooks",
        "router_id rigel01" in keep
        and "enable_script_security" in keep
        and "script_user root" in keep
        and "notify_master /usr/local/sbin/scutarius-vrrp-notify" in keep
        and "notify_backup /usr/local/sbin/scutarius-vrrp-notify" in keep
        and "notify_fault /usr/local/sbin/scutarius-vrrp-notify-stop" in keep
        and "notify_stop /usr/local/sbin/scutarius-vrrp-notify-stop" in keep
        and "scutarius_manual_vrrp_lan" in keep,
        keep,
    )
    check(
        "keepalived render emits unicast, tracking and health check",
        "unicast_src_ip 192.168.42.2" in keep
        and "unicast_peer {" in keep
        and "192.168.42.3" in keep
        and "track_interface {" in keep
        and "wan0" in keep
        and 'script "/usr/local/sbin/scutarius-vrrp-check tcp 192.168.42.1 443 2"' in keep
        and "weight -20" in keep,
        keep,
    )
    no_hc = ifc.render_keepalived(
        {
            "interfaces": [{"name": "lan0", "addresses": ["192.168.42.2/24"]}],
            "vrrp": [
                {
                    "name": "vrrp-lan",
                    "interface": "lan0",
                    "vrid": 20,
                    "priority": 150,
                    "advert_int": 1,
                    "preempt": True,
                    "version": 3,
                    "family": "ipv4",
                    "auth_type": "none",
                    "vips": ["192.168.42.5/24"],
                    "health_check": {"enabled": False},
                }
            ],
        }
    )
    check("keepalived omits health script when disabled", "scutarius_hc_" not in no_hc and "scutarius_manual_" in no_hc)
    # VRRP normalization validation
    inv = [
        {"name": "lan0", "kind": "physical", "mac": "02:11:22:33:44:55"},
        {"name": "wan0", "kind": "physical", "mac": "02:11:22:33:44:66"},
    ]
    base_if_state = {
        "adopted": True,
        "zones": {
            "wan": {"label": "WAN", "outbound": False, "management": False},
            "lan": {"label": "LAN", "outbound": True, "management": True},
        },
        "interfaces": [
            {"name": "lan0", "kind": "physical", "zone": "lan", "mac": "02:11:22:33:44:55", "addresses": ["192.168.42.2/24"]},
            {"name": "wan0", "kind": "physical", "zone": "wan", "mac": "02:11:22:33:44:66", "addresses": ["212.82.32.16/24"]},
        ],
        "vrrp": [
            {
                "name": "vrrp-lan",
                "interface": "lan0",
                "vrid": 20,
                "version": 3,
                "family": "ipv4",
                "vips": ["192.168.42.5/24"],
                "unicast": True,
                "unicast_peer": ["192.168.42.3"],
                "track_interfaces": ["wan0"],
                "health_check": {"enabled": True, "kind": "tcp", "target": "192.168.42.1", "port": 443},
            }
        ],
    }
    norm = ifc.normalize_state(base_if_state, inv)
    hv = norm["vrrp"][0]
    check(
        "VRRP state normalizes unicast, tracking and health check",
        hv["unicast"] is True
        and hv["unicast_peer"] == ["192.168.42.3"]
        and hv["track_interfaces"] == ["wan0"]
        and hv["health_check"]["enabled"] is True
        and hv["health_check"]["port"] == 443,
        str(hv),
    )
    expect_error(
        "unicast VRRP without peer rejected",
        lambda: ifc.normalize_state(
            {**base_if_state, "vrrp": [{**base_if_state["vrrp"][0], "unicast_peer": []}]},
            inv,
        ),
        ifc.InterfaceError,
    )
    expect_error(
        "VRRP health check invalid target rejected",
        lambda: ifc.normalize_state(
            {**base_if_state, "vrrp": [{**base_if_state["vrrp"][0], "health_check": {"enabled": True, "kind": "ping", "target": "bad target;rm"}}]},
            inv,
        ),
        ifc.InterfaceError,
    )
    expect_error(
        "VRRP health check timeout > interval rejected",
        lambda: ifc.normalize_state(
            {**base_if_state, "vrrp": [{**base_if_state["vrrp"][0], "health_check": {"enabled": True, "kind": "ping", "target": "192.168.42.1", "interval": 2, "timeout": 5}}]},
            inv,
        ),
        ifc.InterfaceError,
    )
    expect_error(
        "VRRP unknown track interface rejected",
        lambda: ifc.normalize_state(
            {**base_if_state, "vrrp": [{**base_if_state["vrrp"][0], "track_interfaces": ["eth9"]}]},
            inv,
        ),
        ifc.InterfaceError,
    )

    # ------------------------------------------------- firewall cluster rules
    cfg = {
        "wan_if": "wan0",
        "lan_if": "lan0",
        "lan_net": "192.168.42.0/24",
        "gui_port": 8443,
        "ipsec_configured": False,
    }
    fw_cluster = rules.render_firewall(cfg, [], [], cluster=state)
    check(
        "firewall opens cluster sync SSH and conntrackd only from peer on sync interface",
        'iifname "lan0" ip saddr 192.168.56.11 tcp dport 22 accept comment "cluster sync ssh"' in fw_cluster
        and 'iifname "lan0" ip saddr 192.168.56.11 udp dport 3780 accept comment "cluster conntrackd"' in fw_cluster,
        fw_cluster[:2500],
    )
    fw_cluster6 = rules.render_firewall(
        cfg, [], [], cluster={**state, "sync_peer_ip": "fd00::11"}
    )
    check(
        "firewall cluster rules support IPv6 peer sync address",
        'iifname "lan0" ip6 saddr fd00::11 tcp dport 22 accept' in fw_cluster6
        and 'iifname "lan0" ip6 saddr fd00::11 udp dport 3780 accept' in fw_cluster6,
    )
    fw_off = rules.render_firewall(cfg, [], [], cluster=cl.default_state("rigel01"))
    check(
        "firewall omits cluster sync rules when cluster disabled",
        "cluster sync ssh" not in fw_off and "# cluster disabled" in fw_off,
    )
    zone_state = {
        "adopted": True,
        "zones": {
            "wan": {"label": "WAN", "outbound": False, "management": False},
            "lan": {"label": "LAN", "outbound": True, "management": True},
        },
        "interfaces": [
            {"name": "wan0", "kind": "physical", "zone": "wan", "addresses": ["212.82.32.16/24"]},
            {"name": "lan0", "kind": "physical", "zone": "lan", "addresses": ["192.168.42.2/24"]},
        ],
        "vrrp": [
            {
                "name": "vrrp-wan",
                "interface": "wan0",
                "vrid": 10,
                "version": 3,
                "family": "ipv4",
                "vips": ["212.82.32.15/24"],
            }
        ],
    }
    fw_vip = rules.render_firewall(cfg, [], [], zone_state)
    postrouting = fw_vip.split("chain postrouting", 1)[1].split("chain", 1)[0]
    check(
        "firewall uses WAN VRRP VIP as default outbound SNAT",
        "snat to 212.82.32.15" in fw_vip
        and 'oifname "wan0" snat to 212.82.32.15 comment "cluster wan vip snat"' in fw_vip
        and 'oifname "wan0" masquerade' not in fw_vip,
        postrouting,
    )
    fw_novip = rules.render_firewall(cfg, [], [], {**zone_state, "vrrp": []})
    check("firewall keeps masquerade without WAN VRRP VIP", 'oifname "wan0" masquerade' in fw_novip)

    # ------------------------------------------------------- UI / wiring / docs
    system_html = (APP / "templates" / "system.html").read_text(encoding="utf-8")
    interfaces_html = (APP / "templates" / "interfaces.html").read_text(encoding="utf-8")
    dhcp_panel = (APP / "templates" / "dhcp_leases_panel.html").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    serve_py = (REPO / "provision" / "helper" / "scutarius-serve").read_text(encoding="utf-8")
    install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
    check(
        "system UI exposes cluster tab, status, settings, sync, switch and rollback",
        'data-sys-tab="cluster"' in system_html
        and 'data-sys-panel="cluster"' in system_html
        and 'action="/system/cluster"' in system_html
        and 'action="/system/cluster/scan-hostkey"' in system_html
        and 'action="/system/cluster/sync"' in system_html
        and 'action="/system/cluster/switch"' in system_html
        and 'action="/system/cluster/rollback"' in system_html
        and 'action="/system/cluster/rolling-update"' in system_html
        and 'data-sys-tab="cluster"' in system_html
        and '@app.post("/system/cluster")' in main_py
        and '@app.post("/system/cluster/sync")' in main_py
        and '@app.post("/system/cluster/switch")' in main_py
        and '@app.post("/system/cluster/rollback")' in main_py
        and '@app.post("/system/cluster/rolling-update")' in main_py,
    )
    check(
        "interfaces UI exposes unicast, track and health check fields",
        'name="unicast"' in interfaces_html
        and 'name="unicast_peer"' in interfaces_html
        and 'name="track_interfaces"' in interfaces_html
        and 'name="health_check_enabled"' in interfaces_html
        and 'name="health_check_kind"' in interfaces_html
        and 'name="health_check_target"' in interfaces_html
        and 'name="health_check_port"' in interfaces_html
        and '"unicast_peer": csv_list(form.get("unicast_peer"))' in main_py
        and '"health_check": {' in main_py,
    )
    check(
        "DHCP leases panel shows cluster master/standby origin",
        "Cluster-Standby" in dhcp_panel
        and "Leases vom Master synchronisiert" in dhcp_panel
        and "Cluster-Master" in dhcp_panel
        and 'data["cluster"] = {' in root_py,
    )
    check(
        "root helper wires cluster actions, shared apply, lease/fail2ban sync and conntrackd",
        'elif action == "cluster-apply":' in root_py
        and 'elif action == "cluster-receive":' in root_py
        and 'elif action == "cluster-sync":' in root_py
        and 'elif action == "cluster-lease-sync":' in root_py
        and 'elif action == "cluster-fail2ban-sync":' in root_py
        and 'elif action == "cluster-switch":' in root_py
        and 'elif action == "cluster-rollback":' in root_py
        and 'elif action == "cluster-rolling-update":' in root_py
        and "def cluster_rolling_update" in root_py
        and 'if action == "update-install":' in root_py
        and "def _cluster_apply_changed" in root_py
        and "def _cluster_conntrackd_transition" in root_py
        and '"vrrp_priorities"' in root_py
        and 'if local_priority >= peer_priority:' in root_py
        and 'vrrp-force-backup-*' in root_py
        and 'SCUTARIUS_CLUSTER_FORCE_BACKUP' in root_py
        and 'SCUTARIUS_CLUSTER_FORCE_BACKUP' in (REPO / "provision" / "helper" / "scutarius-vrrp-notify-stop").read_text(encoding="utf-8")
        and 'notify_stop /usr/local/sbin/scutarius-vrrp-notify-stop' in (REPO / "webgui" / "app" / "interfaces.py").read_text(encoding="utf-8")
        and 'data-ds-guard-disabled' in (REPO / "webgui" / "app" / "static" / "ui.js").read_text(encoding="utf-8")
        and '[["-c"], ["-f"], ["-R"], ["-B"]]' in root_py
        and 'result["conntrackd_transition"] = transition' in root_py
        and 'result["receiver_node_id"] = str(state.get("node_id") or "")' in root_py
        and 'response.get("receiver_node_id")' in root_py
        and "services = _cluster_services_sync(interfaces_state)" in root_py
        and 'applied.append("cluster-services")' in root_py
        and "def _cluster_lease_sync" in root_py
        and "def _cluster_fail2ban_receive" in root_py
        and "def _cluster_conntrackd_apply" in root_py
        and "def _cluster_services_sync" in root_py
        and "def _cluster_schedule_gui_restart" in root_py,
    )
    check(
        "standby GUI read-only middleware and GUI VIP binding are wired",
        "STANDBY_POST_ALLOWED" in main_py
        and "cluster-role" in main_py
        and "Cluster-Standby" in main_py
        and "def cluster_management_vips" in serve_py
        and "IP_FREEBIND" in serve_py
        and "cluster_management_vips(cfg)" in serve_py,
    )
    check(
        "installer installs conntrackd, VRRP helpers and cluster sudoers entry",
        "conntrackd" in install_sh
        and "scutarius-vrrp-check" in install_sh
        and "scutarius-vrrp-notify" in install_sh
        and "scutarius-vrrp-notify-stop" in install_sh
        and "81-scutarius-cluster" in install_sh
        and "cluster-receive" in install_sh,
    )
    check(
        "root helper firewall rendering passes cluster state",
        "cluster=_load_cluster_state()," in root_py
        and "rules.render_firewall(" in root_py
        and "cluster=_load_cluster_state()" in root_py,
    )
    check(
        "root helper passes router id to keepalived renderer",
        "router_id=str((cfg_updates or config()).get(\"hostname\") or \"fw01\")" in root_py,
    )
    template_keys = set()
    for page in sorted((APP / "templates").glob("*.html")):
        template_keys.update(i18n.extract_template_keys(page.read_text(encoding="utf-8")))
    check(
        "all template texts including cluster UI have English translations",
        all(key in i18n_catalog.TEXT_EN for key in template_keys)
        and i18n_catalog.TEXT_EN.get("Cluster-Status") == "Cluster status"
        and i18n_catalog.TEXT_EN.get("Health-Check aktiv") == "Health check enabled"
        and i18n_catalog.RUNTIME_EN.get("Bevorzugt Master (primär)") == "Preferred master (primary)",
        str([k for k in template_keys if k not in i18n_catalog.TEXT_EN][:5]),
    )

    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    readme_de = (REPO / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO / "README.en.md").read_text(encoding="utf-8")
    wiki_de = (REPO / "wiki" / "Betrieb-DE.md").read_text(encoding="utf-8")
    wiki_en = (REPO / "wiki" / "Operations-EN.md").read_text(encoding="utf-8")
    check(
        "changelog, READMEs, agenda, docs and wiki record Phase 95 / 0.8.63",
        "## 0.8.63" in changelog
        and "Phase 95" in changelog
        and "Cluster" in changelog
        and "`0.8.63`" in readme_de
        and "`0.8.63`" in readme_en
        and "Cluster" in readme_de
        and "Cluster" in readme_en
        and "Phase 95" in agenda
        and "0.8.63" in agenda
        and "Cluster" in agenda
        and "Cluster" in wiki_de
        and "Cluster" in wiki_en
        and all(
            "Phase 95" in (REPO / "docs" / name).read_text(encoding="utf-8")
            for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md")
        ),
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 95 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
