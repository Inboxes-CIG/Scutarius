"""Phase 52 unit tests: Geo-IP allowlist mode (only selected countries)."""

from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

try:
    import yaml  # noqa: F401
except ModuleNotFoundError:  # local Windows dev environment without PyYAML
    _yaml = types.ModuleType("yaml")
    _yaml.safe_load = lambda text: {}
    _yaml.safe_dump = lambda data, **kwargs: ""
    _yaml.YAMLError = ValueError
    sys.modules["yaml"] = _yaml

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def main() -> int:
    config = load("config")
    geoip = load("geoip")
    rules = load("rules")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    check(
        "Geo-IP defaults to block mode and normalizes allow/block",
        geoip.default_state()["mode"] == "block"
        and geoip.normalize_state({"enabled": False}).get("mode") == "block"
        and geoip.normalize_mode("ALLOW") == "allow"
        and geoip.normalize_state(
            {"enabled": True, "mode": "allow", "countries": ["de"]}
        )["mode"]
        == "allow",
    )
    bad_mode = False
    try:
        geoip.normalize_mode("whitelist")
    except geoip.GeoIpError:
        bad_mode = True
    check("Geo-IP rejects invalid mode", bad_mode)

    base_state = {
        "enabled": True,
        "mode": "allow",
        "countries": ["de"],
        "feeds": {
            "de": {
                "ipv4": ["1.2.3.0/24"],
                "ipv6": ["2001:4860::/32"],
                "updated_at": 100,
            }
        },
    }
    allow_state = geoip.normalize_state(base_state)
    summary = geoip.summary(allow_state)
    check(
        "Geo-IP summary reports mode and effective entries",
        summary["mode"] == "allow"
        and summary["entries_ipv4"] == 1
        and summary["entries_ipv6"] == 1,
        str(summary),
    )

    sets, inp, fwd, out = rules._geoip_fragments(allow_state)
    set_text = "\n".join(sets)
    inp_text, fwd_text, out_text = "\n".join(inp), "\n".join(fwd), "\n".join(out)
    check(
        "Allowlist renders selected-country and local-exempt IPv4/IPv6 sets",
        "set geo_ipv4 {" in set_text
        and "set geo_ipv6 {" in set_text
        and "set geo_local_ipv4 {" in set_text
        and "set geo_local_ipv6 {" in set_text
        and "10.0.0.0/8" in set_text
        and "192.168.0.0/16" in set_text
        and "fc00::/7" in set_text
        and "fe80::/10" in set_text,
        set_text[:1200],
    )
    check(
        "Allowlist input drops non-selected public sources but exempts local nets",
        'ip saddr != @geo_ipv4 ip saddr != @geo_local_ipv4 drop comment "geoip allow ipv4 src"' in inp_text
        and 'ip6 saddr != @geo_ipv6 ip6 saddr != @geo_local_ipv6 drop comment "geoip allow ipv6 src"' in inp_text
        and "ip saddr @geo_ipv4 drop" not in inp_text,
        inp_text,
    )
    check(
        "Allowlist forward checks both source and destination and output checks destination",
        'ip saddr != @geo_ipv4 ip saddr != @geo_local_ipv4 drop comment "geoip allow ipv4 src"' in fwd_text
        and 'ip daddr != @geo_ipv4 ip daddr != @geo_local_ipv4 drop comment "geoip allow ipv4 dst"' in fwd_text
        and 'ip6 saddr != @geo_ipv6 ip6 saddr != @geo_local_ipv6 drop comment "geoip allow ipv6 src"' in fwd_text
        and 'ip6 daddr != @geo_ipv6 ip6 daddr != @geo_local_ipv6 drop comment "geoip allow ipv6 dst"' in fwd_text
        and 'ip daddr != @geo_ipv4 ip daddr != @geo_local_ipv4 drop comment "geoip allow ipv4 dst"' in out_text
        and 'ip6 daddr != @geo_ipv6 ip6 daddr != @geo_local_ipv6 drop comment "geoip allow ipv6 dst"' in out_text,
        fwd_text + out_text,
    )

    block_state = geoip.normalize_state({**base_state, "mode": "block"})
    bsets, binp, bfwd, bout = rules._geoip_fragments(block_state)
    bset_text = "\n".join(bsets)
    check(
        "Blocklist mode keeps existing drop behavior and omits local sets",
        "geo_local_ipv4" not in bset_text
        and "geo_local_ipv6" not in bset_text
        and 'ip saddr @geo_ipv4 drop comment "geoip ipv4"' in "\n".join(binp)
        and 'ip6 daddr @geo_ipv6 drop comment "geoip ipv6"' in "\n".join(bout)
        and "allow" not in "\n".join(binp + bfwd + bout),
    )

    v4_only = geoip.normalize_state(
        {
            "enabled": True,
            "mode": "allow",
            "countries": ["de"],
            "feeds": {"de": {"ipv4": ["1.2.3.0/24"], "ipv6": []}},
        }
    )
    v4_sets, v4_inp, v4_fwd, v4_out = rules._geoip_fragments(v4_only)
    v4_set_text = "\n".join(v4_sets)
    check(
        "Allowlist applies per IP family only when that family has loaded networks",
        "geo_ipv4" in v4_set_text
        and "geo_local_ipv4" in v4_set_text
        and "geo_ipv6" not in v4_set_text
        and "geo_local_ipv6" not in v4_set_text
        and any("ip saddr != @geo_ipv4" in line for line in v4_inp)
        and not any("ip6" in line for line in v4_inp + v4_fwd + v4_out),
    )
    no_feeds = geoip.normalize_state(
        {"enabled": True, "mode": "allow", "countries": ["de"], "feeds": {}}
    )
    check(
        "Allowlist without loaded feeds emits no rules (avoids lockout)",
        rules._geoip_fragments(no_feeds) == ([], [], [], []),
    )
    disabled = geoip.normalize_state({**base_state, "enabled": False})
    check(
        "Disabled allowlist emits no rules",
        rules._geoip_fragments(disabled) == ([], [], [], []),
    )

    html = (APP / "templates" / "geoip.html").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    check(
        "Geo-IP UI exposes blocklist/allowlist mode selector and status",
        'name="mode"' in html
        and 'value="block"' in html
        and 'value="allow"' in html
        and "Ausgewählte Länder blockieren (Blocklist)" in html
        and "Nur ausgewählte Länder zulassen (Allowlist)" in html
        and "geo_state.mode == 'allow'" in html
        and "geo_summary.countries" in html,
    )
    check(
        "Geo-IP settings route saves mode, validates allowlist and audits mode",
        'candidate["mode"] = mode' in main_py
        and 'geomod.normalize_mode(' in main_py
        and 'Allowlist-Modus benoetigt mindestens ein ausgewaehltes Land' in main_py
        and "mode={normalized['mode']}" in main_py
        and "mode_label = \"Allowlist\" if normalized[\"mode\"] == \"allow\" else \"Blocklist\"" in main_py
        and "missing_families" in main_py,
    )
    check(
        "Root helper preserves mode through state normalization on update",
        "state = geomod.normalize_state(raw)" in root_py
        and "normalized = geomod.normalize_state(state)" in root_py,
    )
    check(
        "New Geo-IP mode UI texts and runtime messages are translated",
        all(
            key in i18n_catalog.TEXT_EN
            for template in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        )
        and i18n_catalog.TEXT_EN.get("Filtermodus") == "Filter mode"
        and i18n_catalog.TEXT_EN.get("Ausgewählte Länder blockieren (Blocklist)")
        == "Block selected countries (blocklist)"
        and i18n_catalog.TEXT_EN.get("Nur ausgewählte Länder zulassen (Allowlist)")
        == "Only allow selected countries (allowlist)"
        and i18n_catalog.RUNTIME_EN.get(
            "Allowlist-Modus benoetigt mindestens ein ausgewaehltes Land"
        )
        == "Allowlist mode requires at least one selected country",
    )
    check("product version is 0.8.12", config.PRODUCT_VERSION == "0.8.12", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 52 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
