"""Phase 64 unit tests: strict IPv4/IPv6 firewall rules and OpenConnect tabs/group selection."""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {str(detail)[:1200]}")
        FAILURES.append(name)


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def main() -> int:
    config = load("config")
    rules = load("rules")
    migrations = load("migrations")
    oc = load("openconnect")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    defaults = rules.default_filter_rules(["wan0"])
    ids = [r["id"] for r in defaults]
    check(
        "default filter rules are fully split into IPv4 and IPv6 rules",
        len(defaults) == 19
        and len(set(ids)) == len(ids)
        and all(r.get("family") in ("ipv4", "ipv6") for r in defaults)
        and "defconf-input-invalid" in ids
        and "defconf-input-invalid-v6" in ids
        and "defconf-forward-wan-drop" in ids
        and "defconf-forward-wan-drop-v6" in ids
        and not any(r.get("family") == "both" for r in defaults),
        str(ids),
    )
    check(
        "split defaults keep hooks, descriptions and one WAN zone v4/v6 drop pair",
        len([r for r in defaults if r.get("hook") == "input_pre"]) == 2
        and len([r for r in defaults if r.get("hook") == "forward_wan_drop"]) == 2
        and all(r["family"] == ("ipv4" if not r["id"].endswith("-v6") else "ipv6") for r in defaults if r.get("hook") == "forward_wan_drop")
        and all(r.get("source_zone") == "wan" and r.get("iif") == "" for r in defaults if r.get("hook") == "forward_wan_drop")
        and all("defconf:" not in r["desc"] for r in defaults),
    )
    defaults_two = rules.default_filter_rules(["wan0", "wan1"])
    check(
        "WAN zone drop pair is independent of the configured WAN list",
        defaults_two == defaults
        and [(r["id"], r["family"], r["source_zone"]) for r in defaults_two if r.get("hook") == "forward_wan_drop"]
        == [("defconf-forward-wan-drop", "ipv4", "wan"), ("defconf-forward-wan-drop-v6", "ipv6", "wan")],
    )

    lists = [
        {"name": "lan4", "family": "ipv4", "entries": ["192.168.1.0/24"]},
        {"name": "lan6", "family": "ipv6", "entries": ["fd00:1::/64"]},
    ]
    list_index = rules.address_lists_index(lists)
    normalized_v6 = rules.normalize_filter_rule(
        {"chain": "input", "proto": "tcp", "dport": "443", "family": "ipv6"}, [], list_index
    )
    normalized_default = rules.normalize_filter_rule(
        {"chain": "input", "proto": "tcp", "dport": "443"}, [], list_index
    )
    normalized_v4_dest = rules.normalize_filter_rule(
        {"chain": "forward", "proto": "any", "dest": "10.0.0.0/8"}, [], list_index
    )
    check(
        "filter rules normalize with exactly one explicit family",
        normalized_v6["family"] == "ipv6"
        and normalized_default["family"] == "ipv4"
        and normalized_v4_dest["family"] == "ipv4"
        and rules.normalize_filter_rule(
            {"chain": "forward", "proto": "icmpv6", "dest": "fd00::/8"}, [], list_index
        )["family"] == "ipv6",
    )
    bad_cases = [
        ({"chain": "input", "proto": "tcp", "family": "ipv6", "source": "192.168.1.0/24"}, "IPv6 rule with IPv4 source"),
        ({"chain": "input", "proto": "icmp", "family": "ipv6"}, "icmp rule with family ipv6"),
        ({"chain": "input", "proto": "icmpv6", "family": "ipv4"}, "icmpv6 rule with family ipv4"),
        ({"chain": "input", "proto": "any", "family": "ipv4", "hoplimit": 1}, "hoplimit rule with family ipv4"),
        ({"chain": "input", "proto": "any", "family": "ipv4", "source_list": "lan6"}, "IPv4 rule with IPv6 list"),
        ({"chain": "input", "proto": "any", "family": "both"}, "invalid family value"),
    ]
    for rule, label in bad_cases:
        failed = False
        try:
            rules.normalize_filter_rule(rule, [], list_index)
        except rules.RuleError:
            failed = True
        check(f"filter validation rejects {label}", failed)

    cfg = {
        "wan_if": "wan0", "lan_if": "lan0", "gui_port": 8443,
        "ipsec_pool": "10.20.0.0/24", "ipsec_configured": False,
    }
    state = {
        "adopted": True,
        "zones": {
            "wan": {"outbound": False, "management": False},
            "lan": {"outbound": True, "management": True},
        },
        "interfaces": [
            {"name": "wan0", "kind": "physical", "zone": "wan", "addresses": ["203.0.113.2/24"],
             "dhcp4": False, "dhcp_server": {"enabled": False}, "dns": {"enabled": False}},
            {"name": "lan0", "kind": "physical", "zone": "lan", "addresses": ["192.168.56.1/24"],
             "dhcp4": False, "dhcp_server": {"enabled": False}, "dns": {"enabled": False}},
        ],
        "management": {"interface": "lan0", "ip": "192.168.56.1"},
    }
    text = rules.render_firewall(cfg, [], [], state=state, filter_rules=copy.deepcopy(defaults))
    check(
        "rendered nftables rules carry explicit nfproto guards for each family",
        'meta nfproto ipv4 iifname "wan0" ct state { invalid } drop' in text
        and 'meta nfproto ipv6 iifname "wan0" ct state { invalid } drop' in text
        and 'meta nfproto ipv4 iifname "wan0" ct state { established, related } accept' in text
        and 'meta nfproto ipv6 iifname "wan0" ct state { established, related } accept' in text
        and "meta nfproto ipv4 iifname \"wan0\" drop" in text
        and "meta nfproto ipv6 iifname \"wan0\" drop" in text
        and "meta nfproto ipv6 ip6 hoplimit 1" in text
        and "meta nfproto ipv4 meta l4proto 139" not in text
        and "meta nfproto ipv6 meta l4proto 139" not in text,
        text[:1500],
    )

    legacy = [
        {"id": "shared-1", "chain": "forward", "action": "accept", "proto": "tcp", "dport": "443",
         "desc": "shared legacy", "default": False, "enabled": True},
        {"id": "v4-1", "chain": "input", "action": "accept", "proto": "icmp", "desc": "v4", "enabled": True},
        {"id": "v6-1", "chain": "input", "action": "accept", "proto": "icmpv6", "desc": "v6", "enabled": True},
        {"id": "explicit-1", "chain": "input", "action": "accept", "proto": "udp", "dport": "53",
         "family": "ipv6", "desc": "already", "enabled": True},
    ]
    split, changed = rules.split_filter_rules_to_families(copy.deepcopy(legacy), list_index)
    by_id = {r["id"]: r for r in split}
    check(
        "legacy shared rules are duplicated into IPv4 and IPv6 without losing fields",
        changed == 3
        and len(split) == 5
        and by_id["shared-1"]["family"] == "ipv4"
        and by_id["shared-1-v6"]["family"] == "ipv6"
        and by_id["shared-1-v6"]["dport"] == "443"
        and by_id["shared-1-v6"]["desc"] == "shared legacy"
        and by_id["v4-1"]["family"] == "ipv4"
        and by_id["v6-1"]["family"] == "ipv6"
        and "explicit-1-v6" not in by_id
        and by_id["explicit-1"]["family"] == "ipv6",
        str(split),
    )
    split_again, changed_again = rules.split_filter_rules_to_families(split, list_index)
    check("family split is idempotent", changed_again == 0 and split_again == split)

    with tempfile.TemporaryDirectory(prefix="scutarius-p64-mig-") as tmp:
        state_dir = Path(tmp)
        (state_dir / "schema.json").write_text(json.dumps({"version": 26}), encoding="utf-8")
        (state_dir / "address-lists.json").write_text(json.dumps({"lists": lists}), encoding="utf-8")
        (state_dir / "filter-rules.json").write_text(json.dumps(legacy), encoding="utf-8")
        version = migrations.ensure_current(state_dir)
        migrated = json.loads((state_dir / "filter-rules.json").read_text(encoding="utf-8"))
        m_by_id = {r["id"]: r for r in migrated}
        backups = list((state_dir / "migration-backups").glob("schema-before-*"))
        check(
            "migration v27 splits existing rules into explicit family rules",
            version == migrations.CURRENT_SCHEMA == 29
            and m_by_id["shared-1"]["family"] == "ipv4"
            and m_by_id["shared-1-v6"]["family"] == "ipv6"
            and m_by_id["v4-1"]["family"] == "ipv4"
            and m_by_id["v6-1"]["family"] == "ipv6"
            and m_by_id["explicit-1"]["family"] == "ipv6"
            and bool(backups),
            str(migrated),
        )
        migrations.ensure_current(state_dir)
        migrated_again = json.loads((state_dir / "filter-rules.json").read_text(encoding="utf-8"))
        check("migration v27 is idempotent", migrated_again == migrated)

    # ------------------------------------------------------ OpenConnect tabs
    oc_html = (APP / "templates" / "openconnect.html").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    helper = (REPO / "provision" / "helper" / "scutarius-vpn-auth").read_text(encoding="utf-8")

    tabs = [line for line in oc_html.splitlines() if "data-oc-tab=" in line]
    panels = [line for line in oc_html.splitlines() if "data-oc-panel=" in line]
    check(
        "OpenConnect has separate tabs and panels for local users and active sessions",
        any('data-oc-tab="users"' in line and "Lokale Benutzer" in line for line in tabs)
        and any('data-oc-tab="sessions"' in line and "Aktive Sitzungen" in line for line in tabs)
        and any('data-oc-panel="users"' in line for line in panels)
        and any('data-oc-panel="sessions"' in line for line in panels)
        and 'href="/openconnect?tab=users&amp;edit_user=' in oc_html
        and 'href="/openconnect?tab=users">Abbrechen</a>' in oc_html
        and "if active_tab not in (\"server\", \"groups\", \"users\", \"sessions\", \"log\", \"ldap\", \"radius\", \"totp\")" in main_py
        and "elif edit_username:\n            active_tab = \"users\"" in main_py
        and 'return back("/openconnect?tab=users"' in main_py,
    )
    server_panel = oc_html.split('<div data-oc-panel="server"', 1)[1].split('<div data-oc-panel="users"', 1)[0]
    check(
        "Server panel no longer embeds local users or active sessions",
        "<h2>Lokale Benutzer</h2>" not in server_panel
        and "<h2>Aktive Sitzungen</h2>" not in server_panel
        and "<h2>Globale Einstellungen</h2>" in server_panel
        and "Client-Verbindung (OpenConnect/AnyConnect" in server_panel,
    )
    app_js = (APP / "static" / "app.js").read_text(encoding="utf-8")
    check(
        "OpenConnect group filter rules are editable and reorderable",
        "data-sortable=\"oc-group-filter\"" in oc_html
        and "data-reorder-url=\"/openconnect/groups/filter/reorder\"" in oc_html
        and "data-reorder-group=\"{{ edit_group.id }}\"" in oc_html
        and "edit_rule={{ r.id|urlencode }}" in oc_html
        and "action=\"/openconnect/groups/filter/update\"" in oc_html
        and "ui.dialog('edit-group-rule'" in oc_html
        and "edit_group_rule" in main_py
        and '@app.post("/openconnect/groups/filter/update")' in main_py
        and '@app.post("/openconnect/groups/filter/reorder")' in main_py
        and "fwrules.reorder_selected_items(current_rules, ids)" in main_py
        and "data-reorder-url" in app_js
        and "reorderGroup" in app_js
        and "payload.group = reorderGroup" in app_js,
    )

    # ------------------------------------------------- group selection option
    default_settings = oc.default_settings()
    enabled_settings = oc.normalize_settings({**default_settings, "group_select": True})
    groups = [
        {"id": "default", "label": "Standard"},
        {"id": "admins", "label": "Administratoren"},
    ]
    cfg_on = oc.render_config(enabled_settings, ["default"], groups)
    cfg_off = oc.render_config(default_settings, ["default"], groups)
    check(
        "OpenConnect group selection setting renders select-group entries only when enabled",
        default_settings["group_select"] is False
        and enabled_settings["group_select"] is True
        and "select-group = vpn-default[Standard]" in cfg_on
        and "select-group = vpn-admins[Administratoren]" in cfg_on
        and "select-group" not in cfg_off,
        cfg_on,
    )
    ldap = oc.default_ldap_settings()
    radius = oc.default_radius_settings()
    totp = oc.default_totp_state()
    auth_on = oc.render_auth_config({"groups": groups}, ldap, radius, totp, enabled_settings)
    auth_off = oc.render_auth_config({"groups": groups}, ldap, radius, totp, default_settings)
    check(
        "auth.json carries group_select flag for the PAM helper",
        '"group_select": true' in auth_on
        and '"group_select": false' in auth_off
        and "render_config(settings, routes, groups_state[\"groups\"])" in root_py
        and "groups_state, ldap_state, radius_state, totp_state, settings" in root_py,
    )
    check(
        "PAM helper grants selected-group membership when group selection is enabled",
        "member_groups" in helper
        and 'cfg.get("group_select")' in helper
        and "any_totp_required" in helper
        and "all_groups if group_select_enabled else None" in helper
        and ".split(\",\")" in helper
        and "extrausers" in helper,
    )

    if os.name == "posix":
        try:
            import fcntl  # noqa: F401
            import grp  # noqa: F401
            import pwd  # noqa: F401
            from importlib.machinery import SourceFileLoader
        except ImportError:
            pass
        else:
            helper_path = REPO / "provision" / "helper" / "scutarius-vpn-auth"
            loader = SourceFileLoader("scutarius_vpn_auth_unit", str(helper_path))
            spec = importlib.util.spec_from_loader(loader.name, loader)
            helper_mod = importlib.util.module_from_spec(spec)
            assert spec is not None
            loader.exec_module(helper_mod)
            with tempfile.TemporaryDirectory(prefix="scutarius-p64-extrausers-") as tmp:
                root = Path(tmp)
                extra = root / "extrausers"
                sys_passwd = root / "system-passwd"
                sys_passwd.write_text("root:x:0:0:root:/root:/bin/sh\n", encoding="utf-8")
                helper_mod.EXTRAUSERS_DIR = extra
                helper_mod.EXTRAUSERS_PASSWD = extra / "passwd"
                helper_mod.EXTRAUSERS_GROUP = extra / "group"
                helper_mod.LOCK_FILE = root / "extrausers.lock"
                helper_mod.SYSTEM_PASSWD = sys_passwd
                groups_all = [("vpn-default", 40000), ("vpn-admins", 40001)]
                ok_add = helper_mod.ensure_extrauser("alice", "vpn-default", 40000, groups_all)
                passwd_text = helper_mod.EXTRAUSERS_PASSWD.read_text(encoding="utf-8")
                group_text = helper_mod.EXTRAUSERS_GROUP.read_text(encoding="utf-8")
                ok_stub = helper_mod.ensure_extrauser("bob", "vpn-default", 40000, None)
                bob_groups = helper_mod.EXTRAUSERS_GROUP.read_text(encoding="utf-8")
                ok_clean = helper_mod.ensure_extrauser("alice", "vpn-default", 40000, None)
                clean_groups = helper_mod.EXTRAUSERS_GROUP.read_text(encoding="utf-8")
                check(
                    "PAM helper extrausers stub sets primary group and selectable memberships",
                    ok_add
                    and "alice:x:60000:40000:scutarius-vpn:/nonexistent:/usr/sbin/nologin" in passwd_text
                    and "vpn-default:x:40000:alice" in group_text
                    and "vpn-admins:x:40001:alice" in group_text
                    and ok_stub
                    and "bob:x:60001:40000:" in helper_mod.EXTRAUSERS_PASSWD.read_text(encoding="utf-8")
                    and "vpn-default:x:40000:alice" in bob_groups
                    and "vpn-admins:x:40001:alice" in bob_groups
                    and ok_clean
                    and "vpn-default:x:40000:\n" in clean_groups
                    and "vpn-admins:x:40001:\n" in clean_groups,
                    f"{passwd_text}\n{group_text}\n{clean_groups}",
                )
    check(
        "OpenConnect settings form exposes optional group selection checkbox",
        'name="group_select"' in oc_html
        and "Gruppen-Auswahl im Client anzeigen (optional)" in oc_html
        and '"group_select": form.get("group_select") == "on"' in main_py
        and i18n_catalog.TEXT_EN.get("Gruppen-Auswahl im Client anzeigen (optional)")
        == "Show group selection in client (optional)",
    )
    check(
        "Firewall template keeps strictly separate family views and forms",
        "data-fw-panel=\"nat\"" in (APP / "templates" / "firewall.html").read_text(encoding="utf-8")
        and "str(entry.get(\"family\") or \"\").strip().lower() != family" in main_py
        and "Filterregel gehoert zur anderen Adressfamilie" in main_py
        and "Adressliste gehoert zur anderen Adressfamilie" in main_py
        and "split_filter_rules_to_families" in (APP / "migrations.py").read_text(encoding="utf-8"),
    )
    check(
        "All templates have English translations",
        all(
            key in i18n_catalog.TEXT_EN
            for page in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(page.read_text(encoding="utf-8"))
        ),
    )
    check("product version is 0.8.57", config.PRODUCT_VERSION == "0.8.57", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 64 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
