"""Phase 48 unit tests: prepared Suricata EVE JSON view in the GUI."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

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
    sur = load("suricata")
    config = load("config")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    raw_events = [
        {
            "timestamp": "2026-12-22T09:00:00.000000+0100",
            "event_type": "stats",
            "stats": {"uptime": 42, "decoder": {"pkts": 10, "bytes": 1000}},
        },
        {
            "timestamp": "2026-12-22T09:00:01.000000+0100",
            "event_type": "dns",
            "in_iface": "lan0",
            "src_ip": "192.168.56.20",
            "src_port": 53000,
            "dest_ip": "1.1.1.1",
            "dest_port": 53,
            "proto": "UDP",
            "app_proto": "dns",
            "dns": {
                "type": "answer",
                "rcode": "NOERROR",
                "queries": [{"rrname": "example.com", "rrtype": "A"}],
                "answers": [{"rrname": "example.com", "rdata": "93.184.216.34"}],
            },
        },
        {
            "timestamp": "2026-12-22T09:00:02.000000+0100",
            "event_type": "http",
            "src_ip": "192.168.56.20",
            "src_port": 50000,
            "dest_ip": "93.184.216.34",
            "dest_port": 80,
            "proto": "TCP",
            "app_proto": "http",
            "http": {
                "http_method": "GET",
                "hostname": "example.com",
                "url": "/index.html",
                "status": 200,
            },
        },
        {
            "timestamp": "2026-12-22T09:00:03.000000+0100",
            "event_type": "tls",
            "src_ip": "192.168.56.20",
            "src_port": 50001,
            "dest_ip": "93.184.216.34",
            "dest_port": 443,
            "proto": "TCP",
            "app_proto": "tls",
            "tls": {"sni": "example.com", "version": "TLS 1.3"},
        },
        {
            "timestamp": "2026-12-22T09:00:04.000000+0100",
            "event_type": "alert",
            "src_ip": "203.0.113.5",
            "src_port": 40000,
            "dest_ip": "192.168.88.20",
            "dest_port": 80,
            "proto": "TCP",
            "alert": {
                "action": "blocked",
                "signature_id": 1000001,
                "rev": 1,
                "signature": "TEST BLOCK",
                "severity": 2,
            },
        },
        {
            "timestamp": "2026-12-22T09:00:05.000000+0100",
            "event_type": "flow",
            "src_ip": "192.168.56.20",
            "src_port": 50000,
            "dest_ip": "93.184.216.34",
            "dest_port": 443,
            "proto": "TCP",
            "app_proto": "tls",
            "flow": {
                "state": "closed",
                "pkts_toserver": 5,
                "pkts_toclient": 4,
                "bytes_toserver": 500,
                "bytes_toclient": 900,
            },
        },
        {
            "timestamp": "2026-12-22T09:00:06.000000+0100",
            "event_type": "anomaly",
            "src_ip": "192.168.56.20",
            "dest_ip": "93.184.216.34",
            "anomaly": {"type": "applayer", "event": "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION"},
        },
        {
            "timestamp": "2026-12-22T09:00:07.000000+0100",
            "event_type": "dhcp",
            "src_ip": "192.168.88.20",
            "dest_ip": "192.168.88.1",
            "proto": "UDP",
            "dhcp": {"dhcp_type": "request", "hostname": "client1", "assigned_ip": "192.168.88.20"},
        },
    ]
    text = "\n".join(json.dumps(event) for event in raw_events)
    parsed = sur.parse_eve_events(text, limit=300)
    check(
        "parse_eve_events skips stats by default and returns newest first",
        len(parsed) == 7
        and parsed[0]["event_type"] == "dhcp"
        and parsed[-1]["event_type"] == "dns"
        and all(item["event_type"] != "stats" for item in parsed),
        str([item["event_type"] for item in parsed]),
    )
    by_type = {item["event_type"]: item for item in parsed}
    check(
        "EVE summaries are prepared per event type",
        "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION" in by_type["anomaly"]["summary"]
        and "request" in by_type["dhcp"]["summary"] and "client1" in by_type["dhcp"]["summary"]
        and "example.com A -> 93.184.216.34" == by_type["dns"]["summary"]
        and "GET example.com/index.html -> 200" == by_type["http"]["summary"]
        and "example.com (TLS 1.3)" == by_type["tls"]["summary"]
        and "TEST BLOCK" in by_type["alert"]["summary"] and "SID 1000001" in by_type["alert"]["summary"]
        and "state=closed" in by_type["flow"]["summary"] and "9 Pakete" in by_type["flow"]["summary"],
        str({k: v["summary"] for k, v in by_type.items()}),
    )
    check(
        "formatted EVE event contains endpoints, interface and pretty raw JSON",
        by_type["dns"]["src"] == "192.168.56.20:53000"
        and by_type["dns"]["dst"] == "1.1.1.1:53"
        and by_type["dns"]["in_iface"] == "lan0"
        and '"rrname": "example.com"' in by_type["dns"]["raw_json"]
        and by_type["alert"]["severity"] == "2",
    )
    stats_parsed = sur.parse_eve_events(text, limit=10, event_type="stats", skip_stats=False)
    check(
        "stats events can be selected explicitly",
        len(stats_parsed) == 1
        and stats_parsed[0]["event_type"] == "stats"
        and "uptime=42s" in stats_parsed[0]["summary"],
    )
    check(
        "parse_eve_events respects limit and type filter",
        len(sur.parse_eve_events(text, limit=2)) == 2
        and [e["event_type"] for e in sur.parse_eve_events(text, limit=5, event_type="dns")] == ["dns"]
        and sur.parse_eve_events("") == [],
    )
    check(
        "filter_eve_events filters type, CIDR source/destination and free text",
        [e["event_type"] for e in sur.filter_eve_events(parsed, event_type="http")] == ["http"]
        and len(sur.filter_eve_events(parsed, src="192.168.56.0/24")) == 5
        and [e["event_type"] for e in sur.filter_eve_events(parsed, dst="93.184.216.34")] == ["anomaly", "flow", "tls", "http"]
        and len(sur.filter_eve_events(parsed, query="EXAMPLE.COM")) >= 3
        and len(sur.filter_eve_events(parsed, query="1000001")) == 1,
        str([e["event_type"] for e in sur.filter_eve_events(parsed, src="192.168.56.0/24")]),
    )
    check(
        "long raw JSON is truncated safely",
        sur.format_eve_event({"event_type": "x", "blob": "a" * 20000})["raw_truncated"] is True
        and "gekuerzt" in sur.format_eve_event({"event_type": "x", "blob": "a" * 20000})["raw_json"],
    )
    check(
        "shared EVE alert record still works",
        sur.eve_alert_record(raw_events[4])["signature"] == "TEST BLOCK"
        and sur.parse_eve_alerts(text)[0]["signature"] == "TEST BLOCK",
    )

    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    ids_html = (APP / "templates" / "ids.html").read_text(encoding="utf-8")
    check(
        "root helper reads EVE tail backwards, skips stats cheaply and exposes suricata-eve",
        "def _eve_tail_events(" in root_py
        and "max_bytes: int = 64 * 1024 * 1024" in root_py
        and 'b\'"event_type":"stats"\' in line' in root_py
        and "def suricata_eve(" in root_py
        and 'action == "suricata-eve"' in root_py
        and "events = _eve_tail_events(limit, event_type=\"alert\", skip_stats=True)" in root_py,
    )
    check(
        "IDS view wires EVE tab, filter params and helper call",
        'eve_type = request.query_params.get("eve_type", "")' in main_py
        and '"status", "rules", "categories", "sids", "alerts", "eve"' in main_py
        and 'json_call("suricata-eve", "300", eve_type, timeout=30)' in main_py
        and "surmod.filter_eve_events(" in main_py
        and "eve_events=eve_events" in main_py,
    )
    check(
        "IDS template has EVE tab, filters, prepared table and raw JSON details",
        'data-ids-tab="eve"' in ids_html
        and 'data-ids-panel="eve"' in ids_html
        and 'name="eve_type"' in ids_html
        and 'name="eve_src"' in ids_html
        and 'name="eve_dst"' in ids_html
        and 'name="eve_q"' in ids_html
        and "<th>Zusammenfassung</th>" in ids_html
        and "<summary class=\"muted small\">JSON anzeigen</summary>" in ids_html
        and "e.raw_json" in ids_html
        and ids_html.count("<section") == ids_html.count("</section>")
        and ids_html.count("<form") == ids_html.count("</form>")
        and ids_html.count("<div") == ids_html.count("</div>"),
    )
    check(
        "all template texts have English translations including EVE",
        all(
            key in i18n_catalog.TEXT_EN
            for template in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        )
        and i18n_catalog.TEXT_EN.get("EVE-Log") == "EVE log"
        and i18n_catalog.TEXT_EN.get("Event-Typ") == "Event type",
    )
    check("product version is 0.8.25", config.PRODUCT_VERSION == "0.8.25", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 48 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
