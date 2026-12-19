"""Phase 17 unit tests: IPsec proposals/profiles, S2S profile binding, v17 migration."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import configbackup as cfg  # noqa: E402
import ipsecprofiles as ipm  # noqa: E402
import migrations  # noqa: E402
import s2s as s2smod  # noqa: E402

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


def expect_error(name: str, fn, exc_type=ipm.IpsecProfilesError) -> None:
    try:
        fn()
    except exc_type as exc:
        check(name, True, str(exc))
    else:
        check(name, False, f"kein {exc_type.__name__}")


IKE_ID = "111111111111"
ESP_ID = "222222222222"
PROFILE_ID = "333333333333"
raw_ike = {
    "id": IKE_ID,
    "name": "  IKE   Modern ",
    "kind": "IKE",
    "value": " aes256gcm16-prfsha384-ecp384, aes256-sha256-prfsha256-modp2048 ",
    "description": "  Standard  ",
}
raw_esp = {
    "id": ESP_ID,
    "name": "ESP Modern",
    "kind": "esp",
    "value": "aes256gcm16-ecp384, aes256-sha256-modp2048",
    "description": "",
}
raw_profile = {
    "id": PROFILE_ID,
    "name": "Site IKEv2",
    "description": "Standardprofil",
    "version": "2",
    "ike_proposal_id": IKE_ID,
    "esp_proposal_id": ESP_ID,
    "dpd_delay": "45s",
    "dpd_action": "clear",
    "start_action": "start",
    "mobike": "on",
}

# ----------------------------------------------------------------- defaults
preset = ipm.default_state()
preset_ike = [p for p in preset["proposals"] if p["kind"] == "ike"]
preset_esp = [p for p in preset["proposals"] if p["kind"] == "esp"]
check(
    "default state includes preset proposals/profiles",
    preset["version"] == 1
    and len(preset_ike) == 3
    and len(preset_esp) == 3
    and len(preset["profiles"]) == 3
    and {p["name"] for p in preset["profiles"]}
    == {"IKEv2 Modern (AES-GCM)", "IKEv2 Standard (AES-CBC)", "IKEv1 Kompatibel (Legacy)"},
    str(preset),
)
check(
    "preset profiles resolve to valid proposal values",
    all(
        bool(ipm.profile_settings(preset, profile["id"])["proposals"])
        and bool(ipm.profile_settings(preset, profile["id"])["esp_proposals"])
        for profile in preset["profiles"]
    ),
)
legacy_profile = next(p for p in preset["profiles"] if p["name"] == "IKEv1 Kompatibel (Legacy)")
check(
    "IKEv1 preset profile: version 1, MOBIKE off, legacy proposals",
    legacy_profile["version"] == 1
    and legacy_profile["mobike"] is False
    and ipm.profile_settings(preset, legacy_profile["id"])["version"] == 1
    and "aes256-sha256-modp2048" in ipm.profile_settings(preset, legacy_profile["id"])["proposals"],
)
check("normalize empty stays empty (does not reseed deleted presets)", ipm.normalize_state({}) == {"version": 1, "proposals": [], "profiles": []})

# ---------------------------------------------------------------- proposals
ike = ipm.normalize_proposal(raw_ike)
check(
    "proposal normalized",
    ike["id"] == IKE_ID
    and ike["kind"] == "ike"
    and ike["name"] == "IKE Modern"
    and ike["value"] == "aes256gcm16-prfsha384-ecp384,aes256-sha256-prfsha256-modp2048"
    and ike["description"] == "Standard",
    str(ike),
)
expect_error("proposal bad kind rejected", lambda: ipm.normalize_proposal({**raw_ike, "kind": "ah"}))
expect_error("proposal empty value rejected", lambda: ipm.normalize_proposal({**raw_ike, "value": " "}))
expect_error("proposal semicolon rejected", lambda: ipm.normalize_proposal({**raw_ike, "value": "aes;rm"}))
expect_error("proposal leading comma rejected", lambda: ipm.normalize_proposal({**raw_ike, "value": ",aes256"}))
expect_error("proposal double comma rejected", lambda: ipm.normalize_proposal({**raw_ike, "value": "aes,,sha"}))
expect_error("proposal too long rejected", lambda: ipm.normalize_proposal({**raw_ike, "value": "a" * 201}))
expect_error("proposal bad name rejected", lambda: ipm.normalize_proposal({**raw_ike, "name": "bad/name"}))
expect_error("proposal control description rejected", lambda: ipm.normalize_proposal({**raw_ike, "description": "x\x01y"}))
expect_error("proposal bad id rejected", lambda: ipm.normalize_proposal({**raw_ike, "id": "XYZ"}))

# ----------------------------------------------------------------- profiles
state = ipm.normalize_state({"proposals": [raw_esp, raw_ike], "profiles": [raw_profile]})
check(
    "state normalized and sorted (IKE before ESP)",
    state["version"] == 1
    and [p["id"] for p in state["proposals"]] == [IKE_ID, ESP_ID]
    and len(state["profiles"]) == 1,
    str(state),
)
prof = state["profiles"][0]
check(
    "profile normalized",
    prof["name"] == "Site IKEv2"
    and prof["version"] == 2
    and prof["ike_proposal_id"] == IKE_ID
    and prof["esp_proposal_id"] == ESP_ID
    and prof["dpd_delay"] == "45s"
    and prof["dpd_action"] == "clear"
    and prof["start_action"] == "start"
    and prof["mobike"] is True,
    str(prof),
)
minimal = ipm.normalize_profile(
    {"id": PROFILE_ID, "name": "Minimal", "ike_proposal_id": IKE_ID, "esp_proposal_id": ESP_ID},
    {IKE_ID: ike, ESP_ID: ipm.normalize_proposal(raw_esp)},
)
check(
    "profile defaults",
    minimal["version"] == 2
    and minimal["dpd_delay"] == "30s"
    and minimal["dpd_action"] == "restart"
    and minimal["start_action"] == "trap"
    and minimal["mobike"] is True,
    str(minimal),
)
expect_error("profile bad version rejected", lambda: ipm.normalize_state({"proposals": [raw_ike, raw_esp], "profiles": [{**raw_profile, "version": "3"}]}))
expect_error("profile missing IKE ref rejected", lambda: ipm.normalize_state({"proposals": [raw_ike, raw_esp], "profiles": [{**raw_profile, "ike_proposal_id": ""}]}))
expect_error("profile unknown IKE ref rejected", lambda: ipm.normalize_state({"proposals": [raw_ike, raw_esp], "profiles": [{**raw_profile, "ike_proposal_id": "aaaaaaaaaaaa"}]}))
expect_error("profile wrong kind ref rejected", lambda: ipm.normalize_state({"proposals": [raw_ike, raw_esp], "profiles": [{**raw_profile, "ike_proposal_id": ESP_ID}]}))
expect_error("profile bad DPD rejected", lambda: ipm.normalize_state({"proposals": [raw_ike, raw_esp], "profiles": [{**raw_profile, "dpd_delay": "bald"}]}))
expect_error("profile bad DPD action rejected", lambda: ipm.normalize_state({"proposals": [raw_ike, raw_esp], "profiles": [{**raw_profile, "dpd_action": "drop"}]}))
expect_error("profile bad start action rejected", lambda: ipm.normalize_state({"proposals": [raw_ike, raw_esp], "profiles": [{**raw_profile, "start_action": "boot"}]}))
expect_error(
    "duplicate proposal name rejected (same kind)",
    lambda: ipm.normalize_state({"proposals": [raw_ike, {**raw_ike, "id": "444444444444"}]}),
)
same_name_other_kind = ipm.normalize_state({"proposals": [raw_ike, {**raw_esp, "name": "IKE Modern"}]})
check("same proposal name allowed for ESP", len(same_name_other_kind["proposals"]) == 2)
expect_error(
    "duplicate profile name rejected",
    lambda: ipm.normalize_state({"proposals": [raw_ike, raw_esp], "profiles": [raw_profile, {**raw_profile, "id": "555555555555"}]}),
)
check("summary counts", ipm.summary(state) == {"proposals": 2, "ike_proposals": 1, "esp_proposals": 1, "profiles": 1})

# --------------------------------------------------------- profile resolving
settings = ipm.profile_settings(state, PROFILE_ID)
check(
    "profile_settings maps proposal values",
    settings
    == {
        "profile_id": PROFILE_ID,
        "version": 2,
        "proposals": "aes256gcm16-prfsha384-ecp384,aes256-sha256-prfsha256-modp2048",
        "esp_proposals": "aes256gcm16-ecp384,aes256-sha256-modp2048",
        "dpd_delay": "45s",
        "dpd_action": "clear",
        "start_action": "start",
        "mobike": True,
    },
    str(settings),
)
expect_error("unknown profile settings rejected", lambda: ipm.profile_settings(state, "aaaaaaaaaaaa"))
raw_conn = {
    "name": "p17-site",
    "profile_id": PROFILE_ID,
    "version": 1,
    "proposals": "aes128-sha1-modp1024",
    "esp_proposals": "aes128-sha1",
    "dpd_delay": "10s",
    "dpd_action": "trap",
    "start_action": "none",
    "mobike": False,
}
resolved = ipm.resolve_connection(raw_conn, state)
check(
    "resolve_connection overrides manual fields with profile",
    resolved["profile_id"] == PROFILE_ID
    and resolved["version"] == 2
    and resolved["proposals"] == settings["proposals"]
    and resolved["esp_proposals"] == settings["esp_proposals"]
    and resolved["dpd_delay"] == "45s"
    and resolved["mobike"] is True,
    str(resolved),
)
manual = ipm.resolve_connection({"name": "manual", "proposals": "aes128-sha1"}, state)
check("manual connection untouched + profile_id empty", manual["profile_id"] == "" and manual["proposals"] == "aes128-sha1")
expect_error("resolve_connections prefixes connection name", lambda: ipm.resolve_connections([{**raw_conn, "profile_id": "aaaaaaaaaaaa"}], state))

# ----------------------------------------------------------- S2S profile id
conn_raw = {
    "id": "conn00000017",
    "name": "p17-site",
    "enabled": "on",
    "profile_id": PROFILE_ID,
    "remote_host": "198.51.100.10",
    "local_id": "fw01",
    "remote_id": "fw02",
    "version": 2,
    "auth": "psk",
    "psk": "secret-123456",
    "proposals": settings["proposals"],
    "esp_proposals": settings["esp_proposals"],
    "local_ts": "192.168.56.0/24",
    "remote_ts": "192.168.77.0/24",
    "dpd_delay": "45s",
    "dpd_action": "clear",
    "start_action": "start",
    "mobike": True,
}
conn = s2smod.normalize_connection(conn_raw, set())
check("s2s connection keeps profile_id", conn["profile_id"] == PROFILE_ID and conn["version"] == 2)
expect_error(
    "s2s invalid profile_id rejected",
    lambda: s2smod.normalize_connection({**conn_raw, "profile_id": "bad-ID"}, set()),
    s2smod.S2sError,
)
conf = s2smod.render_connections({"version": 2, "psk": "", "connections": [conn]})
check(
    "s2s render uses resolved profile values",
    f"proposals = {settings['proposals']}" in conf
    and f"esp_proposals = {settings['esp_proposals']}" in conf
    and "dpd_delay = 45s" in conf
    and "dpd_action = clear" in conf
    and "start_action = start" in conf
    and "mobike = yes" in conf,
    conf,
)

# ---------------------------------------------------------------- migration
check("CURRENT_SCHEMA >= 19", migrations.CURRENT_SCHEMA >= 19)
with tempfile.TemporaryDirectory(prefix="scutarius-p17-mig-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 16}), encoding="utf-8")
    (state_dir / "ipsec.json").write_text(json.dumps({"version": 2, "psk": "keep", "connections": []}), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    mig_profiles = json.loads((state_dir / "ipsec-profiles.json").read_text(encoding="utf-8"))
    mig_ipsec = json.loads((state_dir / "ipsec.json").read_text(encoding="utf-8"))
    mig_schema = json.loads((state_dir / "schema.json").read_text(encoding="utf-8"))
    check(
        "migration v17 creates default profile state, preserves ipsec",
        version == migrations.CURRENT_SCHEMA
        and mig_schema["version"] == migrations.CURRENT_SCHEMA
        and mig_profiles == ipm.default_state()
        and mig_ipsec == {"version": 2, "psk": "keep", "connections": []},
        f"{mig_profiles} {mig_ipsec}",
    )

with tempfile.TemporaryDirectory(prefix="scutarius-p17-mig-existing-") as tmp:
    state_dir = Path(tmp)
    existing = {"version": 1, "proposals": [raw_ike, raw_esp], "profiles": [raw_profile]}
    (state_dir / "schema.json").write_text(json.dumps({"version": 16}), encoding="utf-8")
    (state_dir / "ipsec-profiles.json").write_text(json.dumps(existing), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    preserved = json.loads((state_dir / "ipsec-profiles.json").read_text(encoding="utf-8"))
    check("migration v17 preserves existing profile state", version == migrations.CURRENT_SCHEMA and preserved == existing)

with tempfile.TemporaryDirectory(prefix="scutarius-p19-mig-empty-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 18}), encoding="utf-8")
    (state_dir / "ipsec-profiles.json").write_text(json.dumps({"version": 1, "proposals": [], "profiles": []}), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    seeded = json.loads((state_dir / "ipsec-profiles.json").read_text(encoding="utf-8"))
    check(
        "migration v19 seeds presets into empty existing state",
        version == migrations.CURRENT_SCHEMA and seeded == ipm.default_state() and len(seeded["profiles"]) == 3,
    )

# ---------------------------------------------------------------- backup/list
check("backup allows profile state", cfg.is_allowed_archive_path("state/ipsec-profiles.json"))
check("restore allows profile state", cfg.is_restore_path("state/ipsec-profiles.json"))
check("profile state category state", cfg.category("state/ipsec-profiles.json") == "state")
check("profile state not secret", cfg.classify_sensitive("state/ipsec-profiles.json") is False)

# ----------------------------------------------------------------- template
base = (repo / "webgui" / "app" / "templates" / "base.html").read_text(encoding="utf-8")
check("sidebar without LDAP/AD entry", "ldap-ad" not in base and "openconnect?tab=ldap" not in base)
openconnect = (repo / "webgui" / "app" / "templates" / "openconnect.html").read_text(encoding="utf-8")
check("OpenConnect still contains LDAP tab", 'data-oc-tab="ldap"' in openconnect)
ipsec_html = (repo / "webgui" / "app" / "templates" / "ipsec.html").read_text(encoding="utf-8")
check(
    "IPsec has tabs and panels",
    "data-ipsec-tabs" in ipsec_html
    and 'data-ipsec-tab="s2s"' in ipsec_html
    and 'data-ipsec-tab="profiles"' in ipsec_html
    and 'data-ipsec-panel="s2s"' in ipsec_html
    and 'data-ipsec-panel="profiles"' in ipsec_html,
)
for endpoint in (
    'action="/ipsec/proposals/add"',
    'action="/ipsec/proposals/update"',
    'action="/ipsec/proposals/delete"',
    'action="/ipsec/profiles/add"',
    'action="/ipsec/profiles/update"',
    'action="/ipsec/profiles/delete"',
):
    check(f"IPsec template contains {endpoint}", endpoint in ipsec_html)
s2s_form = (repo / "webgui" / "app" / "templates" / "s2s_form.html").read_text(encoding="utf-8")
check(
    "S2S form selects profiles",
    'name="profile_id"' in s2s_form
    and "profiles_view" in s2s_form
    and 'data-s2s-profile' in s2s_form
    and "data-s2s-field=\"proposals\"" in s2s_form,
)
app_js = (repo / "webgui" / "app" / "static" / "app.js").read_text(encoding="utf-8")
check(
    "app.js handles IPsec tabs + profile select",
    "data-ipsec-tabs" in app_js and "data-ipsec-panel" in app_js and "data-s2s-profile" in app_js,
)
ipsec_form_balance = ipsec_html.count("<form") == ipsec_html.count("</form>") and ipsec_html.count("<div") == ipsec_html.count("</div>")
check("IPsec template tags balanced", ipsec_form_balance)

print()
if failures:
    print(f"FAILURES ({len(failures)}): " + "; ".join(failures))
    raise SystemExit(1)
print("All Phase 17 unit tests passed.")
