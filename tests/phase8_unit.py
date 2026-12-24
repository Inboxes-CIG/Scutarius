"""Phase 8 unit tests: DNS filter state, blocklist parsing, rendering, migration."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import dnsfilter as dnsf  # noqa: E402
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
    except dnsf.DnsFilterError as exc:
        check(name, True, str(exc))
    else:
        check(name, False, "kein DnsFilterError")


# ---------------------------------------------------------------- defaults
check(
    "default state exact",
    dnsf.default_state()
    == {
        "version": 1,
        "enabled": False,
        "mode": "nullip",
        "custom_block": [],
        "custom_allow": [],
        "sources": [],
    },
)

# ---------------------------------------------------------------- domains
check("domain lowercased", dnsf.normalize_domain("Example.COM") == "example.com")
check("domain wildcard prefix stripped", dnsf.normalize_domain("*.ads.example.com") == "ads.example.com")
check("domain adblock syntax normalized", dnsf.normalize_domain("||Tracker.Example.ORG^") == "tracker.example.org")
check("domain trailing dot stripped", dnsf.normalize_domain("example.com.") == "example.com")
check("domain with numeric label ok", dnsf.normalize_domain("1.example.com") == "1.example.com")
check("IDN domain converted to punycode", dnsf.normalize_domain("bücher.de") == "xn--bcher-kva.de")
check("hyphenated domain ok", dnsf.normalize_domain("my-ads.example-site.com") == "my-ads.example-site.com")
for bad in ("", "localhost", "1.2.3.4", "::1", "-bad.com", "bad-.com", "bad_domain.com", "bad domain.com", "a..b.com", "foo/bar.com", "x.123"):
    expect_error(f"invalid domain rejected: {bad!r}", lambda b=bad: dnsf.normalize_domain(b))
expect_error("label > 63 rejected", lambda: dnsf.normalize_domain("a" * 64 + ".example.com"))
expect_error("domain > 253 rejected", lambda: dnsf.normalize_domain(("a" * 60 + ".") * 5 + "example.com"))

# ------------------------------------------------------------ input parser
parsed_input = dnsf.parse_domain_input("ads.example.com, tracker.example.com\nADS.example.com; *.wild.example.com")
check(
    "parse_domain_input splits lines/commas/semicolons and dedups",
    parsed_input == ["ads.example.com", "tracker.example.com", "wild.example.com"],
    str(parsed_input),
)
expect_error("parse_domain_input empty rejected", lambda: dnsf.parse_domain_input(" , \n "))
expect_error("parse_domain_input invalid token rejected", lambda: dnsf.parse_domain_input("ok.example.com bad_domain"))
expect_error(
    "parse_domain_input too many entries rejected",
    lambda: dnsf.parse_domain_input(" ".join(f"d{i}.example.com" for i in range(dnsf.MAX_INPUT_DOMAINS + 1))),
)

# ------------------------------------------------------------------- URLs
check(
    "source URL valid normalized (path default, fragment dropped)",
    dnsf.normalize_source_url("HTTP://Example.COM:8080/list.txt?x=1#frag")
    == "http://Example.COM:8080/list.txt?x=1",
)
check("source URL https ok", dnsf.normalize_source_url("https://lists.example.org/hosts") == "https://lists.example.org/hosts")
check("source URL IPv6 literal ok", dnsf.normalize_source_url("http://[::1]:8000/x") == "http://[::1]:8000/x")
for bad in ("", "ftp://example.com/list", "file:///etc/passwd", "http://user:pass@example.com/x", "http://example.com/a b", "http:///nohost", "http://example.com:99999/x", "javascript:alert(1)"):
    expect_error(f"invalid source URL rejected: {bad!r}", lambda b=bad: dnsf.normalize_source_url(b))
expect_error("source URL > 500 chars rejected", lambda: dnsf.normalize_source_url("https://example.com/" + "a" * 500))

# ---------------------------------------------------------------- blocklist
sample = """
# hosts list
! adblock comment
0.0.0.0 ads.example.com # inline comment
127.0.0.1 tracker.example.com
::1 v6host.example.com
plain.example.com
||adblock.example.com^
||adblock2.example.com^$third-party
@@||good.example.com^
0.0.0.0 localhost
0.0.0.0 0.0.0.0
1.2.3.4
bad_domain line.example.com
"""
parsed_list = dnsf.parse_blocklist(sample)
expected_domains = sorted(
    [
        "ads.example.com",
        "tracker.example.com",
        "v6host.example.com",
        "plain.example.com",
        "adblock.example.com",
        "adblock2.example.com",
        "line.example.com",
    ]
)
check("blocklist parser extracts hosts/plain/adblock domains", parsed_list["domains"] == expected_domains, str(parsed_list))
check("blocklist parser not truncated", parsed_list["truncated"] is False)
check("blocklist parser counts skipped invalid entries", parsed_list["skipped"] >= 4, str(parsed_list["skipped"]))
check("blocklist parser ignores comments and empty", dnsf.parse_blocklist("# only\n! comments\n")["domains"] == [])
truncated = dnsf.parse_blocklist("a.example.com\nb.example.com\nc.example.com\n", max_domains=2)
check("blocklist parser respects max_domains + truncated flag", truncated["domains"] == ["a.example.com", "b.example.com"] and truncated["truncated"] is True, str(truncated))
long_line = "x" * 600
check("blocklist parser skips overly long lines", dnsf.parse_blocklist(long_line + "\nok.example.com\n")["domains"] == ["ok.example.com"])

# ---------------------------------------------------------------- sources
source_raw = {
    "id": "stevenblack",
    "name": "  StevenBlack   Ads  ",
    "description": "  hosts   list ",
    "url": "https://example.org/hosts.txt",
    "enabled": "on",
    "updated_at": "123",
    "error": " old error ",
    "domains": ["b.example.com", "a.example.com", "a.example.com"],
}
source = dnsf.normalize_source(source_raw)
check(
    "normalize_source fields + domains sorted/deduped",
    source["id"] == "stevenblack"
    and source["name"] == "StevenBlack Ads"
    and source["description"] == "hosts list"
    and source["url"] == "https://example.org/hosts.txt"
    and source["enabled"] is True
    and source["updated_at"] == 123
    and source["error"] == "old error"
    and source["domains"] == ["a.example.com", "b.example.com"],
    str(source),
)
auto_source = dnsf.normalize_source({"name": "Auto", "url": "https://example.org/list"})
check("normalize_source generates id and defaults", bool(dnsf.ID_RE.fullmatch(auto_source["id"])) and auto_source["enabled"] is True and auto_source["domains"] == [] and auto_source["updated_at"] == 0)
expect_error("source invalid id rejected", lambda: dnsf.normalize_source({**source_raw, "id": "Bad ID"}))
expect_error("source name required", lambda: dnsf.normalize_source({**source_raw, "name": " "}))
expect_error("source invalid URL rejected", lambda: dnsf.normalize_source({**source_raw, "url": "ftp://x"}))
expect_error("source invalid domain rejected", lambda: dnsf.normalize_source({**source_raw, "domains": ["bad domain"]}))
expect_error("source domains not list rejected", lambda: dnsf.normalize_source({**source_raw, "domains": "a.example.com"}))
expect_error("source control char in name rejected", lambda: dnsf.normalize_source({**source_raw, "name": "a\x01b"}))
expect_error("source non-dict rejected", lambda: dnsf.normalize_source("x"))

# ------------------------------------------------------------------ state
base_state = {
    "version": 1,
    "enabled": "on",
    "mode": "NXDOMAIN",
    "custom_block": ["B.Example.com", "a.example.com", "b.example.com"],
    "custom_allow": ["ok.example.com"],
    "sources": [source],
}
state = dnsf.normalize_state(base_state)
check(
    "normalize_state fields + sorted custom lists",
    state["enabled"] is True
    and state["mode"] == "nxdomain"
    and state["custom_block"] == ["a.example.com", "b.example.com"]
    and state["custom_allow"] == ["ok.example.com"]
    and len(state["sources"]) == 1,
    str(state),
)
check("normalize_state defaults", dnsf.normalize_state({}) == dnsf.default_state())
expect_error("normalize_state invalid mode rejected", lambda: dnsf.normalize_state({"mode": "drop"}))
expect_error("normalize_state state not dict rejected", lambda: dnsf.normalize_state("x"))
expect_error("normalize_state custom_block not list rejected", lambda: dnsf.normalize_state({"custom_block": "a.example.com"}))
expect_error("normalize_state sources not list rejected", lambda: dnsf.normalize_state({"sources": "x"}))
expect_error("normalize_state duplicate source id rejected", lambda: dnsf.normalize_state({"sources": [source, {**source, "name": "Other"}]}))
expect_error("normalize_state duplicate source name rejected", lambda: dnsf.normalize_state({"sources": [source, {**source, "id": "other", "name": "stevenblack ads"}]}))
expect_error(
    "normalize_state max sources rejected",
    lambda: dnsf.normalize_state({"sources": [{**source, "id": f"src{i:03d}", "name": f"Source {i}"} for i in range(dnsf.MAX_SOURCES + 1)]}),
)
large_source = dnsf.normalize_state(
    {"sources": [{**source, "domains": [f"d{i}.example.com" for i in range(30000)]}]}
)
check(
    "normalize_state accepts large source lists without domain cap",
    len(large_source["sources"][0]["domains"]) == 30000,
)
for list_line, expected_domain in (
    ("local=/ads.example.com/", "ads.example.com"),
    ("address=/tracker.example.org/0.0.0.0", "tracker.example.org"),
    ("address=/.wild.example.net/::", "wild.example.net"),
):
    parsed_line = dnsf.parse_blocklist(list_line)
    check(
        f"parse_blocklist supports dnsmasq syntax: {list_line}",
        parsed_line["domains"] == [expected_domain],
        str(parsed_line),
    )

# ---------------------------------------------------------- effective rules
rule_state = {
    "version": 1,
    "enabled": True,
    "mode": "nullip",
    "custom_block": [
        "example.com",
        "ads.example.com",
        "www.example.com",
        "sub.allowed.com",
        "tracker.net",
    ],
    "custom_allow": ["www.example.com", "allowed.com", "except.tracker.net"],
    "sources": [
        {"id": "src1", "name": "Quelle 1", "description": "", "url": "https://e.org/l", "enabled": True, "updated_at": 0, "error": "", "domains": ["from-source.example", "tracker.net"]},
        {"id": "src2", "name": "Quelle 2", "description": "", "url": "https://e.org/l2", "enabled": False, "updated_at": 0, "error": "", "domains": ["disabled-source.example"]},
    ],
}
rule_state = dnsf.normalize_state(rule_state)
blocked, allows = dnsf.effective_rules(rule_state)
check(
    "effective_rules allow wins and disabled sources omitted",
    blocked == ["ads.example.com", "example.com", "from-source.example", "tracker.net"]
    and allows == ["allowed.com", "except.tracker.net", "www.example.com"],
    f"blocked={blocked} allows={allows}",
)

# --------------------------------------------------------------- renderer
disabled_text = dnsf.render_filter_conf(dnsf.default_state())
check(
    "render disabled header + no rules",
    "GENERATED by scutarius" in disabled_text
    and "# DNS-Filter deaktiviert (keine Sperrregeln)" in disabled_text
    and "address=/" not in disabled_text
    and "local=/" not in disabled_text
    and "server=/" not in disabled_text,
    disabled_text,
)
nullip_text = dnsf.render_filter_conf(rule_state)
check(
    "render nullip block rules + allow overrides",
    "address=/example.com/0.0.0.0" in nullip_text
    and "address=/example.com/::" in nullip_text
    and "address=/from-source.example/0.0.0.0" in nullip_text
    and "server=/www.example.com/#" in nullip_text
    and "server=/allowed.com/#" in nullip_text
    and "disabled-source.example" not in nullip_text
    and "address=/www.example.com/" not in nullip_text
    and "address=/sub.allowed.com/" not in nullip_text
    and "local=/" not in nullip_text,
    nullip_text,
)
check(
    "render nullip mode comment with counts",
    "# Modus: nullip - 4 Sperrdomains, 3 Allowlist-Eintraege" in nullip_text,
)
nx_state = dict(rule_state, mode="nxdomain")
nx_text = dnsf.render_filter_conf(nx_state)
check(
    "render nxdomain uses local= and no address=",
    "local=/example.com/" in nx_text
    and "local=/tracker.net/" in nx_text
    and "address=/" not in nx_text
    and "server=/www.example.com/#" in nx_text
    and "# Modus: nxdomain - 4 Sperrdomains" in nx_text,
    nx_text,
)
enabled_empty = dnsf.normalize_state({"enabled": True, "mode": "nullip"})
empty_text = dnsf.render_filter_conf(enabled_empty)
check(
    "render enabled without rules emits hint",
    "# Modus: nullip - 0 Sperrdomains, 0 Allowlist-Eintraege" in empty_text
    and "# Keine aktiven Filterregeln" in empty_text
    and "address=/" not in empty_text,
)
check("render deterministic", dnsf.render_filter_conf(rule_state) == nullip_text)
summ = dnsf.summary(rule_state)
check(
    "summary counts",
    summ["enabled"] is True
    and summ["mode"] == "nullip"
    and summ["custom_block"] == 5
    and summ["custom_allow"] == 3
    and summ["sources"] == 2
    and summ["sources_enabled"] == 1
    and summ["source_domains"] == 3
    and summ["effective_blocked"] == 4
    and summ["allow_entries"] == 3
    and summ["error_sources"] == 0,
    str(summ),
)

# ----------------------------------------------------------------- historia
check("MODES has nullip and nxdomain", set(dnsf.MODES) == {"nullip", "nxdomain"})
check("source size limits removed, custom/source count limits sane", dnsf.MAX_SOURCE_DOMAINS is None and dnsf.MAX_TOTAL_DOMAINS is None and dnsf.MAX_BLOCKLIST_BYTES is None and dnsf.MAX_CUSTOM == 5000 and dnsf.MAX_SOURCES == 20)

# --------------------------------------------------------------- migration
with tempfile.TemporaryDirectory(prefix="scutarius-p8-mig-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 8}), encoding="utf-8")
    (state_dir / "scripts.json").write_text(json.dumps({"version": 1, "scripts": [], "jobs": []}), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    mig_schema = json.loads((state_dir / "schema.json").read_text(encoding="utf-8"))
    mig_filter = json.loads((state_dir / "dns-filter.json").read_text(encoding="utf-8"))
    check(
        "migration v9 bumps schema and creates default dns-filter state",
        version == migrations.CURRENT_SCHEMA
        and version >= 9
        and mig_schema["version"] == migrations.CURRENT_SCHEMA
        and mig_filter == dnsf.default_state(),
        f"{mig_schema} {mig_filter}",
    )
    backups = list((state_dir / "migration-backups").glob("schema-before-*"))
    check("migration v9 creates backup dir with existing files", bool(backups) and (backups[0] / "scripts.json").exists() and (state_dir / "dns-filter.json").exists())

with tempfile.TemporaryDirectory(prefix="scutarius-p8-mig-existing-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 8}), encoding="utf-8")
    existing = {
        "version": 1,
        "enabled": True,
        "mode": "nxdomain",
        "custom_block": ["ads.example.com"],
        "custom_allow": ["ok.example.com"],
        "sources": [],
    }
    (state_dir / "dns-filter.json").write_text(json.dumps(existing), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    preserved = json.loads((state_dir / "dns-filter.json").read_text(encoding="utf-8"))
    check(
        "migration v9 preserves existing dns-filter state + backup contains it",
        version == migrations.CURRENT_SCHEMA
        and preserved == existing
        and bool(list((state_dir / "migration-backups").glob("schema-before-*"))[0].joinpath("dns-filter.json").exists()),
        str(preserved),
    )

with tempfile.TemporaryDirectory(prefix="scutarius-p8-mig0-") as tmp:
    state_dir = Path(tmp)
    version = migrations.ensure_current(state_dir)
    check(
        "migration from scratch creates schema 9 and dns-filter state",
        version == migrations.CURRENT_SCHEMA >= 9
        and json.loads((state_dir / "dns-filter.json").read_text(encoding="utf-8")) == dnsf.default_state(),
    )

print()
if failures:
    print("FAILURES:", ", ".join(failures))
    raise SystemExit(1)
print("All Phase 8 unit tests passed.")
