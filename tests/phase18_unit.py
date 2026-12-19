"""Phase 18 unit tests: Dynamic DNS state, providers, migration, backup, templates."""

from __future__ import annotations

import json
import sys
import tempfile
import urllib.parse
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import configbackup as cfg  # noqa: E402
import ddns as dd  # noqa: E402
import migrations  # noqa: E402

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


def expect_error(name: str, fn) -> None:
    try:
        fn()
    except dd.DdnsError as exc:
        check(name, True, str(exc))
    else:
        check(name, False, "kein DdnsError")


IFACES = ["wan0", "lan0", "br0", "wg0"]
raw_custom = {
    "id": "111111111111",
    "name": "  Heim   Custom ",
    "enabled": "on",
    "provider": "custom",
    "hostname": "home.example.org",
    "url": "https://dns.example/update?host={hostname}&ip={ip}",
    "interface": "",
    "ip_url": "https://api.ipify.org",
}
raw_duck = {
    "id": "222222222222",
    "name": "DuckDNS Heim",
    "provider": "duckdns",
    "domain": "meinheim.duckdns.org",
    "token": "12345678-abcd-ef01-2345-6789abcdef01",
    "enabled": "on",
}
raw_dyn = {
    "id": "333333333333",
    "name": "No-IP Heim",
    "provider": "dyndns2",
    "hostname": "heim.ddns.net",
    "username": "kunde1",
    "password": "secret-pass",
    "enabled": "on",
}
raw_ipv64 = {
    "id": "444444444444",
    "name": "IPv64 Heim",
    "provider": "ipv64",
    "domain": "MeinHeim.IPv64.NET",
    "token": "0123456789abcdef0123456789abcdef",
    "enabled": "on",
}

check("default state", dd.default_state() == {"version": 1, "entries": []})
check("normalize empty", dd.normalize_state({}) == dd.default_state())

# ------------------------------------------------------------------ entries
custom = dd.normalize_entry(raw_custom, IFACES)
check(
    "custom entry normalized",
    custom["id"] == "111111111111"
    and custom["name"] == "Heim Custom"
    and custom["provider"] == "custom"
    and custom["hostname"] == "home.example.org"
    and custom["url"] == raw_custom["url"]
    and custom["enabled"] is True
    and custom["username"] == ""
    and custom["password"] == ""
    and custom["interface"] == "",
    str(custom),
)
duck = dd.normalize_entry(raw_duck, IFACES)
check(
    "duckdns domain strips .duckdns.org, derives hostname",
    duck["domain"] == "meinheim"
    and duck["hostname"] == "meinheim.duckdns.org"
    and duck["token"] == raw_duck["token"]
    and duck["url"] == ""
    and duck["username"] == "",
    str(duck),
)
ipv64 = dd.normalize_entry(raw_ipv64, IFACES)
check(
    "ipv64 entry normalized (lowercase domain, token, hostname)",
    ipv64["provider"] == "ipv64"
    and ipv64["domain"] == "meinheim.ipv64.net"
    and ipv64["hostname"] == "meinheim.ipv64.net"
    and ipv64["token"] == raw_ipv64["token"]
    and ipv64["url"] == ""
    and ipv64["username"] == ""
    and ipv64["password"] == "",
    str(ipv64),
)
check("PROVIDERS includes ipv64", "ipv64" in dd.PROVIDERS and dd.PROVIDER_LABELS.get("ipv64") == "IPv64.net")
ipv64_override = dd.normalize_entry({**raw_ipv64, "url": "https://proxy.example/nic/update"}, IFACES)
check("ipv64 optional endpoint override kept", ipv64_override["url"] == "https://proxy.example/nic/update")
dyn = dd.normalize_entry(raw_dyn, IFACES)
check(
    "dyndns2 defaults to No-IP endpoint",
    dyn["hostname"] == "heim.ddns.net"
    and dyn["username"] == "kunde1"
    and dyn["password"] == "secret-pass"
    and dyn["url"] == dd.DEFAULT_DYNDNS2_URL,
    str(dyn),
)
check(
    "interface + ip_url normalized",
    dd.normalize_entry({**raw_custom, "interface": "wan0"}, IFACES)["interface"] == "wan0"
    and dd.normalize_entry({**raw_custom, "ip_url": ""}, IFACES)["ip_url"] == dd.DEFAULT_IP_URL,
)
expect_error("bad provider rejected", lambda: dd.normalize_entry({**raw_custom, "provider": "freedns"}, IFACES))
expect_error("short name rejected", lambda: dd.normalize_entry({**raw_custom, "name": "x"}, IFACES))
expect_error("unknown interface rejected", lambda: dd.normalize_entry({**raw_custom, "interface": "eth9"}, IFACES))
expect_error("interface format rejected", lambda: dd.normalize_entry({**raw_custom, "interface": "wan 0"}, IFACES))
expect_error("bad ip_url scheme rejected", lambda: dd.normalize_entry({**raw_custom, "ip_url": "ftp://x"}, IFACES))
expect_error("ip_url credentials rejected", lambda: dd.normalize_entry({**raw_custom, "ip_url": "https://u:p@example.org/ip"}, IFACES))
expect_error("ip_url placeholder rejected", lambda: dd.normalize_entry({**raw_custom, "ip_url": "https://x/{ip}"}, IFACES))
expect_error("duckdns bad domain rejected", lambda: dd.normalize_entry({**raw_duck, "domain": "bad_domain!"}, IFACES))
expect_error("duckdns missing token rejected", lambda: dd.normalize_entry({**raw_duck, "token": ""}, IFACES))
expect_error("duckdns short token rejected", lambda: dd.normalize_entry({**raw_duck, "token": "short"}, IFACES))
expect_error("ipv64 missing domain rejected", lambda: dd.normalize_entry({**raw_ipv64, "domain": ""}, IFACES))
expect_error("ipv64 ip-as-domain rejected", lambda: dd.normalize_entry({**raw_ipv64, "domain": "192.0.2.5"}, IFACES))
expect_error("ipv64 bad domain rejected", lambda: dd.normalize_entry({**raw_ipv64, "domain": "bad domain!"}, IFACES))
expect_error("ipv64 missing token rejected", lambda: dd.normalize_entry({**raw_ipv64, "token": ""}, IFACES))
expect_error("ipv64 short token rejected", lambda: dd.normalize_entry({**raw_ipv64, "token": "short"}, IFACES))
expect_error("ipv64 bad token rejected", lambda: dd.normalize_entry({**raw_ipv64, "token": "bad token with spaces"}, IFACES))
expect_error("ipv64 bad endpoint rejected", lambda: dd.normalize_entry({**raw_ipv64, "url": "ftp://x"}, IFACES))
expect_error("ipv64 endpoint with placeholder rejected", lambda: dd.normalize_entry({**raw_ipv64, "url": "https://x/{ip}"}, IFACES))
expect_error("dyndns2 missing user rejected", lambda: dd.normalize_entry({**raw_dyn, "username": ""}, IFACES))
expect_error("dyndns2 missing password rejected", lambda: dd.normalize_entry({**raw_dyn, "password": ""}, IFACES))
expect_error("custom missing hostname rejected", lambda: dd.normalize_entry({**raw_custom, "hostname": ""}, IFACES))
expect_error("custom url missing ip placeholder rejected", lambda: dd.normalize_entry({**raw_custom, "url": "https://x/update?host={hostname}"}, IFACES))
expect_error("custom url unknown placeholder rejected", lambda: dd.normalize_entry({**raw_custom, "url": "https://x/{ip}/{zone}"}, IFACES))
expect_error("custom url incomplete placeholder rejected", lambda: dd.normalize_entry({**raw_custom, "url": "https://x/{ip}/{zone"}, IFACES))
expect_error("custom username without password rejected", lambda: dd.normalize_entry({**raw_custom, "username": "u"}, IFACES))
expect_error("custom password without username rejected", lambda: dd.normalize_entry({**raw_custom, "password": "p"}, IFACES))
expect_error("control chars in password rejected", lambda: dd.normalize_entry({**raw_dyn, "password": "bad\npass"}, IFACES))
expect_error("bad id rejected", lambda: dd.normalize_entry({**raw_custom, "id": "XYZ"}, IFACES))

state = dd.normalize_state({"entries": [raw_duck, raw_custom, raw_dyn]}, IFACES)
check(
    "state normalizes + sorts by name",
    state["version"] == 1
    and [e["name"] for e in state["entries"]] == ["DuckDNS Heim", "Heim Custom", "No-IP Heim"],
    str(state),
)
check("summary counts", dd.summary(state) == {"entries": 3, "enabled": 3})
expect_error("duplicate name rejected", lambda: dd.normalize_state({"entries": [raw_custom, {**raw_custom, "id": "444444444444"}]}, IFACES))
expect_error("duplicate id rejected", lambda: dd.normalize_state({"entries": [raw_custom, {**raw_custom, "name": "Other"}]}, IFACES))
expect_error("too many entries rejected", lambda: dd.normalize_state({"entries": [{**raw_custom, "id": f"{i:012x}", "name": f"Entry {i}"} for i in range(21)]}, IFACES))

# ------------------------------------------------------------ update requests
duck_req = dd.build_update_request(duck, "203.0.113.18")
check(
    "DuckDNS request",
    duck_req["mode"] == "duckdns"
    and duck_req["url"].startswith("https://www.duckdns.org/update?")
    and f"domains={duck['domain']}" in duck_req["url"]
    and f"token={duck['token']}" in duck_req["url"]
    and "ip=203.0.113.18" in duck_req["url"]
    and duck_req["username"] == ""
    and duck_req["password"] == "",
    str(duck_req),
)
dyn_req = dd.build_update_request(dyn, "203.0.113.18")
check(
    "DynDNS2 default request + credentials",
    dyn_req["mode"] == "dyndns2"
    and dyn_req["url"].startswith(dd.DEFAULT_DYNDNS2_URL + "?")
    and "hostname=heim.ddns.net" in dyn_req["url"]
    and "myip=203.0.113.18" in dyn_req["url"]
    and dyn_req["username"] == "kunde1"
    and dyn_req["password"] == "secret-pass",
    str(dyn_req),
)
ipv64_req = dd.build_update_request(ipv64, "203.0.113.18")
check(
    "IPv64 request uses default endpoint + key/domain/ip",
    ipv64_req["mode"] == "ipv64"
    and ipv64_req["url"].startswith(dd.IPV64_UPDATE_URL + "?")
    and f"key={ipv64['token']}" in ipv64_req["url"]
    and "domain=meinheim.ipv64.net" in ipv64_req["url"]
    and "ip=203.0.113.18" in ipv64_req["url"]
    and ipv64_req["username"] == ""
    and ipv64_req["password"] == "",
    str(ipv64_req),
)
ipv64_v6 = dd.build_update_request(ipv64, "2001:db8::5")
check(
    "IPv64 IPv6 uses ip6 parameter",
    "ip6=2001%3Adb8%3A%3A5" in ipv64_v6["url"] and "&ip=" not in ipv64_v6["url"],
    ipv64_v6["url"],
)
ipv64_custom_endpoint = dd.build_update_request({**ipv64, "url": "https://proxy.example/nic/update?site=1"}, "203.0.113.18")
check(
    "IPv64 endpoint override keeps existing query",
    ipv64_custom_endpoint["url"].startswith("https://proxy.example/nic/update?site=1&key="),
    ipv64_custom_endpoint["url"],
)
dyn2 = {**dyn, "url": "https://updates.example/nic?token=abc"}
dyn2_req = dd.build_update_request(dyn2, "203.0.113.19")
check("DynDNS2 existing query uses &", "?token=abc&hostname=heim.ddns.net&myip=203.0.113.19" in dyn2_req["url"], dyn2_req["url"])
custom_req = dd.build_update_request(custom, "203.0.113.18")
check(
    "Custom request substitutes placeholders",
    custom_req["mode"] == "custom"
    and custom_req["url"] == "https://dns.example/update?host=home.example.org&ip=203.0.113.18"
    and custom_req["username"] == "",
    str(custom_req),
)
custom_auth = dd.normalize_entry({**raw_custom, "username": "u1", "password": "p1"}, IFACES)
check(
    "Custom request carries basic auth",
    dd.build_update_request(custom_auth, "203.0.113.18")["username"] == "u1"
    and dd.build_update_request(custom_auth, "203.0.113.18")["password"] == "p1",
)
check(
    "Custom IPv6 is URL-encoded",
    "ip=2001%3Adb8%3A%3A1" in dd.build_update_request(custom, "2001:db8::1")["url"],
    dd.build_update_request(custom, "2001:db8::1")["url"],
)
expect_error("invalid IP for update rejected", lambda: dd.build_update_request(custom, "not-an-ip"))

secret_raw = "p@ss/word"
secret_encoded = urllib.parse.quote(secret_raw, safe="")
redacted = dd.redact(f"password {secret_raw} encoded {secret_encoded} " + "x" * 600, {"password": secret_raw, "token": ""})
check(
    "secret redaction",
    secret_raw not in redacted and secret_encoded not in redacted and "***" in redacted and len(redacted) <= 400,
    redacted[:120],
)

# ---------------------------------------------------------------- migration
check("CURRENT_SCHEMA >= 18", migrations.CURRENT_SCHEMA >= 18)
with tempfile.TemporaryDirectory(prefix="scutarius-p18-mig-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 17}), encoding="utf-8")
    (state_dir / "ddns.json").parent.mkdir(parents=True, exist_ok=True)
    version = migrations.ensure_current(state_dir)
    mig = json.loads((state_dir / "ddns.json").read_text(encoding="utf-8"))
    check("migration v18 creates ddns default", version == migrations.CURRENT_SCHEMA and mig == dd.default_state(), str(mig))
with tempfile.TemporaryDirectory(prefix="scutarius-p18-mig-existing-") as tmp:
    state_dir = Path(tmp)
    existing = dd.normalize_state({"entries": [raw_duck]}, IFACES)
    (state_dir / "schema.json").write_text(json.dumps({"version": 17}), encoding="utf-8")
    (state_dir / "ddns.json").write_text(json.dumps(existing), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    preserved = json.loads((state_dir / "ddns.json").read_text(encoding="utf-8"))
    check("migration v18 preserves existing ddns state", version == migrations.CURRENT_SCHEMA and preserved == existing)

# -------------------------------------------------------------------- backup
check("backup allows ddns state", cfg.is_allowed_archive_path("state/ddns.json"))
check("restore allows ddns state", cfg.is_restore_path("state/ddns.json"))
check("ddns state category state", cfg.category("state/ddns.json") == "state")
check("ddns state classified sensitive", cfg.classify_sensitive("state/ddns.json") is True)

# ----------------------------------------------------------------- templates
base = (repo / "webgui" / "app" / "templates" / "base.html").read_text(encoding="utf-8")
check(
    "sidebar contains single DNS menu item",
    'href="/dns"' in base and ">DNS</a>" in base
    and 'href="/ddns"' not in base and 'href="/dnsfilter"' not in base,
)
dns_page_t = (repo / "webgui" / "app" / "templates" / "dns.html").read_text(encoding="utf-8")
check(
    "DNS page has tabs server/filter/ddns",
    'data-dns-tab="server"' in dns_page_t and 'data-dns-tab="filter"' in dns_page_t
    and 'data-dns-tab="ddns"' in dns_page_t
    and 'include "ddns_panel.html"' in dns_page_t,
)
template = (repo / "webgui" / "app" / "templates" / "ddns_panel.html").read_text(encoding="utf-8")
form = (repo / "webgui" / "app" / "templates" / "ddns_form.html").read_text(encoding="utf-8")
check(
    "DDNS template has CRUD + run endpoints",
    all(
        endpoint in template
        for endpoint in (
            'action="/ddns/add"',
            'action="/ddns/update"',
            'action="/ddns/delete"',
            'action="/ddns/toggle"',
            'action="/ddns/run"',
        )
    ),
)
check(
    "DDNS form has providers and fields",
    "data-ddns-provider" in form
    and 'data-ddns-for="duckdns ipv64"' in form
    and 'data-ddns-for="ipv64"' in form
    and 'data-ddns-for="ipv64 dyndns2 custom"' in form
    and 'default_ipv64_url' in form
    and 'name="interface"' in form
    and 'name="ip_url"' in form
    and 'name="token"' in form
    and 'name="password"' in form,
)
check(
    "DDNS form never echoes secrets",
    'value="{{ e.password' not in form and 'value="{{ e.token' not in form and "has_token" in form,
)
app_js = (repo / "webgui" / "app" / "static" / "app.js").read_text(encoding="utf-8")
check("app.js toggles DDNS provider fields", "data-ddns-form" in app_js and "data-ddns-provider" in app_js)
check(
    "DDNS templates balanced",
    template.count("<div") == template.count("</div>")
    and template.count("<form") == template.count("</form>")
    and form.count("<label") == form.count("</label>"),
)

print()
if failures:
    print(f"FAILURES ({len(failures)}): " + "; ".join(failures))
    raise SystemExit(1)
print("All Phase 18 unit tests passed.")
