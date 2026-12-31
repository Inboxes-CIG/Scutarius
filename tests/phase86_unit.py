"""Phase 86 unit tests: extended firewall protocols, TCP flags and rate limits."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import rules  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {str(detail)[:1600]}")
        FAILURES.append(name)


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def expect_error(name: str, fn) -> None:
    try:
        fn()
    except rules.RuleError:
        check(name, True)
    except Exception as exc:  # noqa: BLE001
        check(name, False, f"wrong exception {type(exc).__name__}: {exc}")
    else:
        check(name, False, "no error raised")


def render_line(raw: dict, **kwargs) -> str:
    normalized = rules.normalize_filter_rule(raw, [], **kwargs)
    return rules._filter_line(normalized)


def main() -> int:
    config = load("config")
    check("product version is 0.8.55", config.PRODUCT_VERSION == "0.8.55", config.PRODUCT_VERSION)

    # ------------------------------------------------- extended IP protocols
    expected_numbers = {
        "gre": 47,
        "esp": 50,
        "ah": 51,
        "sctp": 132,
        "igmp": 2,
        "pim": 103,
        "vrrp": 112,
        "ospf": 89,
        "hip": 139,
    }
    proto_ok = True
    for proto, number in expected_numbers.items():
        line = render_line(
            {"chain": "input", "action": "accept", "proto": proto, "family": "ipv4"}
        )
        if f"meta l4proto {number} accept" not in line:
            proto_ok = False
            break
    check(
        "extended protocols render as numeric meta l4proto",
        proto_ok and rules.FILTER_PROTOS == (
            "any", "tcp", "udp", "sctp", "icmp", "icmpv6", "igmp",
            "gre", "esp", "ah", "ospf", "pim", "vrrp", "hip", "other",
        ),
    )
    check(
        "extended protocols work for IPv6 too",
        render_line(
            {"chain": "forward", "action": "accept", "proto": "gre", "family": "ipv6"}
        )
        == 'meta nfproto ipv6 meta l4proto 47 accept',
    )
    check(
        "IGMP is IPv4-only and inferred as IPv4",
        rules.filter_rule_families({"proto": "igmp"}) == ("ipv4",)
        and rules.normalize_filter_rule({"proto": "igmp"}, [])["family"] == "ipv4",
    )
    expect_error(
        "IGMP rule rejects IPv6 address family",
        lambda: rules.normalize_filter_rule(
            {"chain": "input", "proto": "igmp", "family": "ipv6"}, []
        ),
    )
    expect_error(
        "IGMP rule rejects IPv6 source",
        lambda: rules.normalize_filter_rule(
            {"chain": "input", "proto": "igmp", "source": "fd00::/64"}, []
        ),
    )
    expect_error(
        "extended protocol still rejects ports",
        lambda: rules.normalize_filter_rule(
            {"chain": "input", "proto": "sctp", "dport": "443"}, []
        ),
    )

    # ---------------------------------------------------- custom protocol
    custom = rules.normalize_filter_rule(
        {"chain": "input", "action": "accept", "proto": "other", "ip_proto": " 115 "}, []
    )
    check(
        "custom protocol stores numeric IP protocol",
        custom["proto"] == "other"
        and custom["ip_proto"] == 115
        and rules._filter_line(custom) == "meta nfproto ipv4 meta l4proto 115 accept",
    )
    check(
        "custom protocol accepts boundary values 0 and 255",
        rules.normalize_filter_rule(
            {"proto": "other", "ip_proto": "0"}, []
        )["ip_proto"] == 0
        and rules.normalize_filter_rule(
            {"proto": "other", "ip_proto": "255"}, []
        )["ip_proto"] == 255,
    )
    check(
        "named protocol ignores stray ip_proto input",
        rules.normalize_filter_rule(
            {"proto": "gre", "ip_proto": "99"}, []
        )["ip_proto"] is None,
    )
    for bad in (None, "", "256", "-1", "abc", "1.5", True):
        expect_error(
            f"custom protocol rejects ip_proto {bad!r}",
            lambda bad=bad: rules.normalize_filter_rule(
                {"chain": "input", "proto": "other", "ip_proto": bad}, []
            ),
        )
    expect_error(
        "unknown protocol rejected",
        lambda: rules.normalize_filter_rule({"chain": "input", "proto": "bogus"}, []),
    )

    # ------------------------------------------------------- TCP flags
    flags_rule = rules.normalize_filter_rule(
        {
            "chain": "input",
            "action": "accept",
            "proto": "tcp",
            "tcp_flags": ["ACK", "syn", "syn"],
            "tcp_flags_clear": ["fin"],
        },
        [],
    )
    check(
        "TCP flags normalized in canonical order without duplicates",
        flags_rule["tcp_flags"] == ["syn", "ack"]
        and flags_rule["tcp_flags_clear"] == ["fin"],
    )
    check(
        "TCP flags set and clear render as masked flag match",
        render_line(
            {
                "chain": "input",
                "action": "accept",
                "proto": "tcp",
                "tcp_flags": "syn, ack",
                "tcp_flags_clear": ["fin"],
                "dport": "22",
            }
        )
        == "meta nfproto ipv4 tcp dport 22 tcp flags & (syn | ack | fin) == (syn | ack) accept",
    )
    check(
        "single TCP flag renders parenthesized mask",
        render_line(
            {
                "chain": "input",
                "action": "accept",
                "proto": "tcp",
                "tcp_flags": ["syn"],
                "family": "ipv6",
            }
        )
        == "meta nfproto ipv6 meta l4proto tcp tcp flags & (syn) == syn accept",
    )
    check(
        "TCP flags not-set only render zero comparison",
        render_line(
            {
                "chain": "input",
                "action": "drop",
                "proto": "tcp",
                "tcp_flags_clear": ["rst", "fin"],
                "dport": "80",
            }
        )
        == "meta nfproto ipv4 tcp dport 80 tcp flags & (fin | rst) == 0 drop",
    )
    expect_error(
        "invalid TCP flag rejected",
        lambda: rules.normalize_filter_rule(
            {"chain": "input", "proto": "tcp", "tcp_flags": ["bogus"]}, []
        ),
    )
    expect_error(
        "same TCP flag set and not set rejected",
        lambda: rules.normalize_filter_rule(
            {
                "chain": "input",
                "proto": "tcp",
                "tcp_flags": ["syn"],
                "tcp_flags_clear": ["syn"],
            },
            [],
        ),
    )
    for proto in ("udp", "any", "icmp", "sctp"):
        expect_error(
            f"TCP flags rejected with protocol {proto}",
            lambda proto=proto: rules.normalize_filter_rule(
                {"chain": "input", "proto": proto, "tcp_flags": ["syn"]}, []
            ),
        )

    # ------------------------------------------------------- rate limits
    rate_rule = rules.normalize_filter_rule(
        {
            "chain": "input",
            "action": "accept",
            "proto": "tcp",
            "dport": "22",
            "rate_limit": "10",
            "rate_unit": "second",
            "rate_burst": "20",
        },
        [],
    )
    check(
        "rate limit normalized to integers and unit",
        rate_rule["rate_limit"] == 10
        and rate_rule["rate_unit"] == "second"
        and rate_rule["rate_burst"] == 20,
    )
    check(
        "rate limit renders limit rate and burst packets",
        render_line(
            {
                "chain": "input",
                "action": "accept",
                "proto": "tcp",
                "dport": "22",
                "rate_limit": "10",
                "rate_unit": "second",
                "rate_burst": "20",
            }
        )
        == "meta nfproto ipv4 tcp dport 22 limit rate 10/second burst 20 packets accept",
    )
    check(
        "rate limit defaults to minute and omits optional burst",
        render_line(
            {"chain": "input", "action": "drop", "proto": "gre", "rate_limit": "5"}
        )
        == "meta nfproto ipv4 meta l4proto 47 limit rate 5/minute drop",
    )
    check(
        "all supported rate units render",
        all(
            f"limit rate 3/{unit}" in render_line(
                {
                    "chain": "input",
                    "action": "accept",
                    "proto": "tcp",
                    "rate_limit": "3",
                    "rate_unit": unit,
                }
            )
            for unit in ("second", "minute", "hour", "day")
        ),
    )
    plain = rules.normalize_filter_rule(
        {"chain": "input", "action": "accept", "proto": "tcp", "dport": "443"}, []
    )
    check(
        "empty rate fields disable limit and keep old rule defaults",
        plain["ip_proto"] is None
        and plain["tcp_flags"] == []
        and plain["tcp_flags_clear"] == []
        and plain["rate_limit"] is None
        and plain["rate_unit"] == ""
        and plain["rate_burst"] is None
        and "limit rate" not in rules._filter_line(plain),
    )
    check(
        "empty rate unit with rate defaults to minute",
        rules.normalize_filter_rule(
            {"proto": "tcp", "rate_limit": "7", "rate_unit": " "}, []
        )["rate_unit"] == "minute",
    )
    for bad_rate in (0, -1, 1000001, "abc", True):
        expect_error(
            f"invalid rate limit {bad_rate!r} rejected",
            lambda bad_rate=bad_rate: rules.normalize_filter_rule(
                {"chain": "input", "proto": "tcp", "rate_limit": bad_rate}, []
            ),
        )
    expect_error(
        "invalid rate unit rejected",
        lambda: rules.normalize_filter_rule(
            {
                "chain": "input",
                "proto": "tcp",
                "rate_limit": "5",
                "rate_unit": "week",
            },
            [],
        ),
    )
    for bad_burst in (0, 1000001, "abc"):
        expect_error(
            f"invalid burst {bad_burst!r} rejected",
            lambda bad_burst=bad_burst: rules.normalize_filter_rule(
                {"chain": "input", "proto": "tcp", "rate_limit": "5", "rate_burst": bad_burst},
                [],
            ),
        )
    expect_error(
        "burst without rate limit rejected",
        lambda: rules.normalize_filter_rule(
            {"chain": "input", "proto": "tcp", "rate_burst": "10"}, []
        ),
    )

    combo = rules.normalize_filter_rule(
        {
            "id": "combo",
            "chain": "input",
            "action": "accept",
            "proto": "tcp",
            "dport": "22",
            "ct_state": ["new"],
            "tcp_flags": ["syn"],
            "tcp_flags_clear": ["ack"],
            "rate_limit": "5",
            "rate_unit": "minute",
            "rate_burst": "10",
            "log": True,
            "desc": "SSH limit",
        },
        [],
    )
    check(
        "combined rule renders conditions, flags, rate limit, log and verdict in order",
        rules._filter_line(combo)
        == 'meta nfproto ipv4 ct state { new } tcp dport 22 tcp flags & (syn | ack) == syn '
        'limit rate 5/minute burst 10 packets log prefix "scutarius:RULE:accept:SSH limit " '
        'accept comment "SSH limit"',
        rules._filter_line(combo),
    )

    # ------------------------------------------------- form / template wiring
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    firewall_html = (APP / "templates" / "firewall.html").read_text(encoding="utf-8")
    css = (APP / "static" / "style.css").read_text(encoding="utf-8")
    check(
        "form parsing includes new filter rule fields",
        all(
            needle in main_py
            for needle in (
                '"ip_proto": str(form.get("ip_proto", "")).strip()',
                '"tcp_flags": [str(value) for value in form.getlist("tcp_flags")]',
                '"tcp_flags_clear": [str(value) for value in form.getlist("tcp_flags_clear")]',
                '"rate_limit": str(form.get("rate_limit", "")).strip()',
                '"rate_unit": str(form.get("rate_unit", "")).strip()',
                '"rate_burst": str(form.get("rate_burst", "")).strip()',
            )
        ),
    )
    check(
        "firewall templates expose extended protocols, TCP flags and rate limits",
        all(
            firewall_html.count(f'name="{name}"') == 2
            for name in (
                "ip_proto",
                "tcp_flags",
                "tcp_flags_clear",
                "rate_limit",
                "rate_unit",
                "rate_burst",
            )
        )
        and all(
            firewall_html.count(f'value="{proto}"') >= 2
            for proto in ("gre", "esp", "ah", "sctp", "igmp", "pim", "vrrp", "other")
        )
        and "tcp_flag_values = ['syn', 'ack', 'fin', 'rst', 'psh', 'urg', 'ecn', 'cwr']" in firewall_html
        and 'id="filter-add-ip-proto"' in firewall_html
        and 'id="filter-edit-ip-proto"' in firewall_html
        and 'id="filter-add-rate"' in firewall_html
        and 'id="filter-edit-rate"' in firewall_html
        and 'id="filter-add-rate-burst"' in firewall_html
        and 'id="filter-edit-rate-burst"' in firewall_html
        and "TCP-Flags:" in firewall_html
        and "TCP-Flags nicht:" in firewall_html
        and "Rate:" in firewall_html
        and "Burst:" in firewall_html
        and "Rate-Limit (optional)" in firewall_html
        and "TCP-Flags (nur TCP, optional)" in firewall_html,
    )
    check(
        "firewall template and CSS remain structurally balanced",
        firewall_html.count("<div") == firewall_html.count("</div>")
        and firewall_html.count("<fieldset") == firewall_html.count("</fieldset>")
        and firewall_html.count("<form") == firewall_html.count("</form>")
        and firewall_html.count("{% if") == firewall_html.count("{% endif %}")
        and firewall_html.count("{% for") == firewall_html.count("{% endfor %}")
        and ".ds-tcp-flag-row" in css
        and ".ds-tcp-flag-label" in css
        and "linear-gradient" not in css
        and "radial-gradient" not in css,
    )
    all_template_keys = set()
    for template in sorted((APP / "templates").glob("*.html")):
        all_template_keys.update(i18n.extract_template_keys(template.read_text(encoding="utf-8")))
    check(
        "all templates including new protocol/flag/rate labels are translated",
        all(key in i18n_catalog.TEXT_EN for key in all_template_keys)
        and i18n_catalog.TEXT_EN.get("SCTP (IP-Protokoll 132)") == "SCTP (IP protocol 132)"
        and i18n_catalog.TEXT_EN.get("GRE (IP-Protokoll 47)") == "GRE (IP protocol 47)"
        and i18n_catalog.TEXT_EN.get("Sonstiges (IP-Protokoll 0–255)") == "Other (IP protocol 0–255)"
        and i18n_catalog.TEXT_EN.get("TCP-Flags (nur TCP, optional)") == "TCP flags (TCP only, optional)"
        and i18n_catalog.TEXT_EN.get("Rate-Limit (optional)") == "Rate limit (optional)"
        and i18n_catalog.TEXT_EN.get("pro Sekunde") == "per second"
        and i18n_catalog.TEXT_EN.get("TCP-Flags: §0§") == "TCP flags: {0}"
        and i18n_catalog.TEXT_EN.get("Rate: §0§/§1§") == "Rate: {0}/{1}",
    )

    # ---------------------------------------------------------------- docs
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    check(
        "changelog, READMEs, agenda, docs and wiki record Phase 86 / 0.8.55",
        "## 0.8.55" in changelog
        and "Phase 86" in changelog
        and "`0.8.55`" in (REPO / "README.md").read_text(encoding="utf-8")
        and "`0.8.55`" in (REPO / "README.en.md").read_text(encoding="utf-8")
        and "Phase 86" in agenda
        and "0.8.55" in agenda
        and all(
            "Phase 86" in (REPO / "docs" / name).read_text(encoding="utf-8")
            for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md")
        )
        and "Phase 86" in (REPO / "wiki" / "Betrieb-DE.md").read_text(encoding="utf-8")
        and "Phase 86" in (REPO / "wiki" / "Operations-EN.md").read_text(encoding="utf-8"),
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 86 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
