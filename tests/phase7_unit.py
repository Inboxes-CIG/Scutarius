"""Phase 7 unit tests: diagnostics allowlist/builders, scripts/cron, Netwatch, migration."""

from __future__ import annotations

import json
import socket
import sys
import tempfile
import threading
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import automation as auto  # noqa: E402
import diagnostics as diag  # noqa: E402
import migrations  # noqa: E402

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


def expect_error(name: str, fn, exc_type) -> None:
    try:
        fn()
    except exc_type as exc:
        check(name, True, str(exc))
    else:
        check(name, False, f"kein {exc_type.__name__}")


# =========================================================== diagnostics
check("clean_host IPv4", diag.clean_host("192.168.56.10") == "192.168.56.10")
check("clean_host IPv6", diag.clean_host("2001:db8::1") == "2001:db8::1")
check("clean_host hostname", diag.clean_host("Example.COM") == "Example.COM")
for bad in ("1.1.1.1; id", "-c 1", "a b", "", "foo/bar", "$(id)", "-example.com"):
    expect_error(f"clean_host rejects {bad!r}", lambda b=bad: diag.clean_host(b), diag.DiagnosticsError)

ping_v4, display, timeout = diag.build_terminal({"kind": "ping", "target": "1.1.1.1", "count": "3"})
check(
    "terminal ping argv v4",
    ping_v4 == ["/usr/bin/ping", "-n", "-c", "3", "1.1.1.1"]
    and timeout == 14
    and "1.1.1.1" in display,
    str(ping_v4),
)
ping_v6, _, _ = diag.build_terminal({"kind": "ping", "target": "2001:4860:4860::8888"})
check("terminal ping argv v6 default count", ping_v6 == ["/usr/bin/ping", "-6", "-n", "-c", "4", "2001:4860:4860::8888"], str(ping_v6))
expect_error("terminal ping count 0 rejected", lambda: diag.build_terminal({"kind": "ping", "target": "1.1.1.1", "count": "0"}), diag.DiagnosticsError)
expect_error("terminal ping count 21 rejected", lambda: diag.build_terminal({"kind": "ping", "target": "1.1.1.1", "count": "21"}), diag.DiagnosticsError)
expect_error("terminal ping missing target", lambda: diag.build_terminal({"kind": "ping"}), diag.DiagnosticsError)
expect_error("terminal ping count non-numeric", lambda: diag.build_terminal({"kind": "ping", "target": "1.1.1.1", "count": "4;id"}), diag.DiagnosticsError)

trace, _, _ = diag.build_terminal({"kind": "trace", "target": "192.168.56.1"})
check("terminal trace argv", trace == ["/usr/bin/mtr", "-n", "-r", "-w", "-c", "5", "192.168.56.1"], str(trace))
trace6, _, _ = diag.build_terminal({"kind": "trace", "target": "2001:db8::1"})
check("terminal trace v6 argv", "-6" in trace6 and trace6[-1] == "2001:db8::1", str(trace6))

dns, _, _ = diag.build_terminal({"kind": "dns", "target": "example.com", "record": "aaaa"})
check("terminal dns argv", dns == ["/usr/bin/dig", "+time=3", "+tries=1", "example.com", "AAAA"], str(dns))
expect_error("terminal dns invalid type rejected", lambda: diag.build_terminal({"kind": "dns", "target": "example.com", "record": "AXFR"}), diag.DiagnosticsError)

routes, _, _ = diag.build_terminal({"kind": "routes", "family": "v6"})
check("terminal routes v6 argv", routes == ["/usr/bin/ip", "-6", "route", "show"], str(routes))
expect_error("terminal routes invalid family rejected", lambda: diag.build_terminal({"kind": "routes", "family": "ipx"}), diag.DiagnosticsError)
interfaces, _, _ = diag.build_terminal({"kind": "interfaces"})
check("terminal interfaces argv", interfaces == ["/usr/bin/ip", "-br", "addr", "show"], str(interfaces))
neighbors, _, _ = diag.build_terminal({"kind": "neighbors"})
check("terminal neighbors argv", neighbors == ["/usr/bin/ip", "neigh", "show"], str(neighbors))
sockets, _, _ = diag.build_terminal({"kind": "sockets", "sockets_mode": "all"})
check("terminal sockets argv", sockets == ["/usr/bin/ss", "-tunap"], str(sockets))
sockets_def, _, _ = diag.build_terminal({"kind": "sockets"})
check("terminal sockets default listener argv", sockets_def == ["/usr/bin/ss", "-tulpn"], str(sockets_def))
nft, _, _ = diag.build_terminal({"kind": "nft"})
check("terminal nft argv", nft == ["/usr/sbin/nft", "list", "ruleset"], str(nft))
wg, _, _ = diag.build_terminal({"kind": "wg"})
check("terminal wg argv", wg == ["/usr/bin/wg", "show"], str(wg))
ct, _, _ = diag.build_terminal({"kind": "conntrack", "conntrack_mode": "count"})
check("terminal conntrack count argv", ct == ["/usr/sbin/conntrack", "-C"], str(ct))
journal, _, _ = diag.build_terminal({"kind": "journal", "unit": "suricata", "lines": "120"})
check(
    "terminal journal argv",
    journal == ["/usr/bin/journalctl", "-u", "suricata", "-n", "120", "--no-pager", "-o", "short-iso"],
    str(journal),
)
expect_error("terminal journal disallowed unit rejected", lambda: diag.build_terminal({"kind": "journal", "unit": "evil.service"}), diag.DiagnosticsError)
expect_error("terminal journal lines 5 rejected", lambda: diag.build_terminal({"kind": "journal", "lines": "5"}), diag.DiagnosticsError)
expect_error("terminal unknown kind rejected", lambda: diag.build_terminal({"kind": "shell", "target": "id"}), diag.DiagnosticsError)
expect_error("terminal shell metachar in kind rejected", lambda: diag.build_terminal({"kind": "ping;id"}), diag.DiagnosticsError)
expect_error("terminal non-dict params rejected", lambda: diag.build_terminal(["ping"]), diag.DiagnosticsError)

# ---- scan builder
scan, _, timeout = diag.build_scan({"target": "192.168.56.10", "profile": "discovery"})
check(
    "scan discovery single IP argv",
    scan[:3] == ["/usr/bin/nmap", "-n", "-sn"]
    and scan[-1] == "192.168.56.10"
    and timeout == 75,
    str(scan),
)
scan_net, _, _ = diag.build_scan({"target": "192.168.56.0/24", "profile": "discovery"})
check("scan discovery /24 target normalized", scan_net[-1] == "192.168.56.0/24", str(scan_net))
expect_error("scan /23 rejected (too large)", lambda: diag.build_scan({"target": "192.168.0.0/23"}), diag.DiagnosticsError)
scan_v6, _, _ = diag.build_scan({"target": "2001:db8::/120", "profile": "discovery"})
check("scan IPv6 /120 allowed with -6", "-6" in scan_v6 and scan_v6[-1] == "2001:db8::/120", str(scan_v6))
expect_error("scan IPv6 /119 rejected", lambda: diag.build_scan({"target": "2001:db8::/119"}), diag.DiagnosticsError)
expect_error("scan invalid CIDR rejected", lambda: diag.build_scan({"target": "not a target"}), diag.DiagnosticsError)
expect_error("scan injection target rejected", lambda: diag.build_scan({"target": "192.168.56.10;id"}), diag.DiagnosticsError)
scan_top, _, _ = diag.build_scan({"target": "192.168.56.10", "profile": "top"})
check("scan top-100 argv", "-sT" in scan_top and "--top-ports" in scan_top and "100" in scan_top and "-Pn" in scan_top, str(scan_top))
scan_ports, _, _ = diag.build_scan({"target": "192.168.56.10", "profile": "ports", "ports": "22, 80, 8000-8002"})
check(
    "scan custom ports argv normalized",
    "-p" in scan_ports and scan_ports[scan_ports.index("-p") + 1] == "22,80,8000-8002",
    str(scan_ports),
)
expect_error("scan custom ports missing rejected", lambda: diag.build_scan({"target": "192.168.56.10", "profile": "ports"}), diag.DiagnosticsError)
expect_error("scan custom ports injection rejected", lambda: diag.build_scan({"target": "192.168.56.10", "profile": "ports", "ports": "22;id"}), diag.DiagnosticsError)
expect_error("scan port 0 rejected", lambda: diag.build_scan({"target": "192.168.56.10", "profile": "ports", "ports": "0"}), diag.DiagnosticsError)
expect_error("scan port >65535 rejected", lambda: diag.build_scan({"target": "192.168.56.10", "profile": "ports", "ports": "70000"}), diag.DiagnosticsError)
expect_error("scan reversed port range rejected", lambda: diag.build_scan({"target": "192.168.56.10", "profile": "ports", "ports": "90-80"}), diag.DiagnosticsError)
expect_error("scan too many ports rejected", lambda: diag.build_scan({"target": "192.168.56.10", "profile": "ports", "ports": "1-200"}), diag.DiagnosticsError)
expect_error("scan huge single range rejected", lambda: diag.build_scan({"target": "192.168.56.10", "profile": "ports", "ports": "1-65535"}), diag.DiagnosticsError)
expect_error("scan invalid profile rejected", lambda: diag.build_scan({"target": "192.168.56.10", "profile": "syn"}), diag.DiagnosticsError)

# ---- capture builder
cap, display, timeout = diag.build_capture(
    {"iface": "lan0", "proto": "tcp", "host": "192.168.56.1", "port": "443", "count": "5", "timeout_s": "6"},
    ["lan0", "wan0"],
)
check(
    "capture tcp filter argv",
    cap
    == [
        "/usr/bin/tcpdump", "-nn", "-tttt", "-l", "-i", "lan0", "-c", "5",
        "tcp", "and", "host", "192.168.56.1", "and", "port", "443",
    ]
    and timeout == 6
    and "tcpdump" in display,
    str(cap),
)
cap_any, _, _ = diag.build_capture({"iface": "LAN0", "count": "10", "timeout_s": "8"}, ["lan0"])
check("capture default any has no filter clauses", cap_any == ["/usr/bin/tcpdump", "-nn", "-tttt", "-l", "-i", "lan0", "-c", "10"], str(cap_any))
cap_v6, _, _ = diag.build_capture({"iface": "lo", "proto": "icmp6", "host": "::1"}, ["lo", "lan0"])
check("capture IPv6 host accepted", cap_v6[-3:] == ["host", "::1"][-3:] or ("host" in cap_v6 and "::1" in cap_v6), str(cap_v6))
expect_error("capture disallowed interface rejected", lambda: diag.build_capture({"iface": "eth9"}, ["lan0"]), diag.DiagnosticsError)
expect_error("capture interface injection rejected", lambda: diag.build_capture({"iface": "lan0;id"}, ["lan0"]), diag.DiagnosticsError)
expect_error("capture invalid proto rejected", lambda: diag.build_capture({"iface": "lan0", "proto": "gre"}, ["lan0"]), diag.DiagnosticsError)
expect_error("capture port with icmp rejected", lambda: diag.build_capture({"iface": "lan0", "proto": "icmp", "port": "8"}, ["lan0"]), diag.DiagnosticsError)
expect_error("capture host hostname rejected", lambda: diag.build_capture({"iface": "lan0", "host": "example.com"}, ["lan0"]), diag.DiagnosticsError)
expect_error("capture host injection rejected", lambda: diag.build_capture({"iface": "lan0", "host": "1.2.3.4 and tcp"}, ["lan0"]), diag.DiagnosticsError)
expect_error("capture count 101 rejected", lambda: diag.build_capture({"iface": "lan0", "count": "101"}, ["lan0"]), diag.DiagnosticsError)
expect_error("capture timeout 2 rejected", lambda: diag.build_capture({"iface": "lan0", "timeout_s": "2"}, ["lan0"]), diag.DiagnosticsError)
expect_error("capture timeout 16 rejected", lambda: diag.build_capture({"iface": "lan0", "timeout_s": "16"}, ["lan0"]), diag.DiagnosticsError)
expect_error("capture port 0 rejected", lambda: diag.build_capture({"iface": "lan0", "proto": "tcp", "port": "0"}, ["lan0"]), diag.DiagnosticsError)

# ---- output clipping
short = "hello world"
check("clip_output keeps short text", diag.clip_output(short, 100) == short)
long_text = "A" * 40000 + "MIDDLE" + "B" * 40000
clipped = diag.clip_output(long_text)
check(
    "clip_output truncates with marker and respects limit",
    len(clipped) <= diag.MAX_OUTPUT
    and "gekuerzt" in clipped
    and clipped.startswith("A" * 100)
    and clipped.endswith("B" * 100),
    f"len={len(clipped)}",
)
check("clip_output None -> empty", diag.clip_output(None) == "")
clipped_small = diag.clip_output("x" * 5000, 2000)
check("clip_output small limit stays within limit", len(clipped_small) <= 2000 and "gekuerzt" in clipped_small, f"len={len(clipped_small)}")

# ---- conntrack parsing
sample_ct = """
conntrack v1.4.9 (conntrack-tools): 4 flow entries have been shown.
tcp      6 431999 ESTABLISHED src=10.0.0.5 dst=192.168.56.10 sport=51000 dport=8443 src=192.168.56.10 dst=10.0.0.5 sport=8443 dport=51000 [ASSURED] mark=0 use=1
udp      17 20 src=192.168.56.1 dst=192.168.56.10 sport=5353 dport=53 [UNREPLIED] src=192.168.56.10 dst=192.168.56.1 sport=53 dport=5353 mark=0 use=1
tcp      6 118 SYN_SENT src=10.0.0.9 dst=1.1.1.1 sport=40000 dport=443 [UNREPLIED] src=1.1.1.1 dst=10.0.0.9 sport=443 dport=40000 mark=0 use=1
"""
# add extended counters for sorting
sample_ct += "udp      17 25 src=10.0.0.2 dst=9.9.9.9 sport=5000 dport=53 packets=7 bytes=900 src=9.9.9.9 dst=10.0.0.2 sport=53 dport=5000 packets=3 bytes=300 mark=0 use=1\n"
flows = diag.parse_conntrack(sample_ct, 10)
check("conntrack parser skips header/garbage and parses 4 flows", len(flows) == 4, str(flows))
check("conntrack parser sorts by bytes desc", flows[0]["proto"] == "udp" and flows[0]["bytes"] == 900 and flows[0]["packets"] == 7, str(flows[0]))
check("conntrack parser extracts state/proto/ports", flows[1]["proto"] == "tcp" and flows[1]["state"] == "ESTABLISHED" and flows[1]["sport"] == "51000" and flows[1]["dport"] == "8443", str(flows[1]))
check("conntrack parser UNREPLIED and SYN_SENT", flows[2]["state"] == "UNREPLIED" and flows[3]["state"] == "SYN_SENT" and flows[3]["proto"] == "tcp", str(flows))
check("conntrack parser limit respected", len(diag.parse_conntrack(sample_ct, 2)) == 2 and len(diag.parse_conntrack(sample_ct, 0)) == 1)
check("conntrack parser empty input", diag.parse_conntrack("") == [])

# ---- netwatch probe helper
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind(("127.0.0.1", 0))
server.listen(2)
port = server.getsockname()[1]
stop = threading.Event()


def accept_loop() -> None:
    server.settimeout(0.2)
    while not stop.is_set():
        try:
            conn, _ = server.accept()
        except OSError:
            continue
        else:
            conn.close()


thread = threading.Thread(target=accept_loop, daemon=True)
thread.start()
try:
    up, latency, error = diag.probe_netwatch("127.0.0.1", "tcp", port, 800)
    check("netwatch tcp probe to local listener is up", up is True and latency is not None and error == "", f"{up} {latency} {error}")
finally:
    stop.set()
    server.close()
    thread.join(timeout=1)
up_closed, latency_closed, error_closed = diag.probe_netwatch("127.0.0.1", "tcp", port, 300)
check("netwatch tcp probe to closed port is down with error", up_closed is False and latency_closed is None and bool(error_closed), f"{up_closed} {error_closed}")
bad_probe = diag.probe_netwatch("127.0.0.1", "tcp", 0, 300)
check("netwatch tcp probe without port fails cleanly", bad_probe[0] is False and "Port" in bad_probe[2])
unknown_probe = diag.probe_netwatch("127.0.0.1", "bogus", 0, 300)
check("netwatch unknown probe rejected", unknown_probe[0] is False and "Unbekannte" in unknown_probe[2])

# ============================================================ automation
check(
    "default scripts state",
    auto.default_scripts_state() == {"version": 1, "scripts": [], "jobs": []},
)
check(
    "default netwatch state",
    auto.default_netwatch_state() == {"version": 1, "monitors": []},
)
body = auto.normalize_script_body("\r\n#!/bin/bash\r\necho hi\r\n\r\n")
check("script body CRLF normalized and newline appended", body == "#!/bin/bash\necho hi\n", repr(body))
expect_error("empty script body rejected", lambda: auto.normalize_script_body("  \n\n"), auto.AutomationError)
expect_error("NUL byte in script rejected", lambda: auto.normalize_script_body("echo a\x00b"), auto.AutomationError)
expect_error("oversized script rejected", lambda: auto.normalize_script_body("x" * (auto.MAX_SCRIPT_BYTES + 1)), auto.AutomationError)

raw_script = {
    "id": "vpn-restart",
    "name": "  VPN Neustart  ",
    "description": "  startet   ocserv neu ",
    "body": "#!/bin/bash\nsystemctl restart ocserv\n",
    "timeout_s": "45",
    "created_at": 100,
    "updated_at": 200,
}
script = auto.normalize_script(raw_script)
check(
    "normalize_script fields",
    script["id"] == "vpn-restart"
    and script["name"] == "VPN Neustart"
    and script["description"] == "startet ocserv neu"
    and script["timeout_s"] == 45
    and script["created_at"] == 100
    and script["updated_at"] == 200
    and script["body"].endswith("\n"),
    str(script),
)
check("normalize_script default timeout 30", auto.normalize_script({"name": "Test", "body": "echo ok"})["timeout_s"] == 30)
auto_id = auto.normalize_script({"name": "Auto ID", "body": "echo ok"})["id"]
check("normalize_script generates valid id when missing", bool(auto.ID_RE.fullmatch(auto_id)) and len(auto_id) == 12, auto_id)
expect_error("script invalid id rejected", lambda: auto.normalize_script({**raw_script, "id": "Bad ID!"}), auto.AutomationError)
check("script id normalized to lowercase", auto.normalize_script({**raw_script, "id": "ABCD"})["id"] == "abcd")
expect_error("script too short id rejected", lambda: auto.normalize_script({**raw_script, "id": "abc"}), auto.AutomationError)
expect_error("script name required", lambda: auto.normalize_script({**raw_script, "name": "  "}), auto.AutomationError)
expect_error("script timeout 0 rejected", lambda: auto.normalize_script({**raw_script, "timeout_s": "0"}), auto.AutomationError)
expect_error("script timeout 301 rejected", lambda: auto.normalize_script({**raw_script, "timeout_s": "301"}), auto.AutomationError)
check("script name whitespace collapsed", auto.normalize_script({**raw_script, "name": "a\nb"})["name"] == "a b")
expect_error("script control char in name rejected", lambda: auto.normalize_script({**raw_script, "name": "a\x01b"}), auto.AutomationError)
expect_error("script long description rejected", lambda: auto.normalize_script({**raw_script, "description": "x" * 161}), auto.AutomationError)
expect_error("script not dict rejected", lambda: auto.normalize_script("x"), auto.AutomationError)

script2 = auto.normalize_script({"id": "echo-script", "name": "Echo", "body": "echo ok", "timeout_s": 5, "updated_at": 1})
state = auto.normalize_scripts_state({"scripts": [script, script2]})
check("normalize_scripts_state accepts valid state", len(state["scripts"]) == 2 and state["jobs"] == [])
expect_error(
    "duplicate script id rejected",
    lambda: auto.normalize_scripts_state({"scripts": [script, {**script2, "id": "vpn-restart"}]}),
    auto.AutomationError,
)
expect_error(
    "duplicate script name (case-insensitive) rejected",
    lambda: auto.normalize_scripts_state({"scripts": [script, {**script2, "name": "vpn NEUSTART"}]}),
    auto.AutomationError,
)
expect_error("scripts not list rejected", lambda: auto.normalize_scripts_state({"scripts": "x"}), auto.AutomationError)
expect_error("too many scripts rejected", lambda: auto.normalize_scripts_state({"scripts": [{**script2, "id": f"s{i:03d}", "name": f"S{i}"} for i in range(auto.MAX_SCRIPTS + 1)]}), auto.AutomationError)

# cron schedules
check("@hourly macro", auto.normalize_cron_schedule("@hourly") == "0 * * * *")
check("@daily macro", auto.normalize_cron_schedule("@DAILY") == "0 0 * * *")
check("@weekly macro", auto.normalize_cron_schedule("@weekly") == "0 0 * * 0")
check("@monthly macro", auto.normalize_cron_schedule("@monthly") == "0 0 1 * *")
check("5-field schedule normalized spaces", auto.normalize_cron_schedule("  */5   * * * * ") == "*/5 * * * *")
check("range/list schedule", auto.normalize_cron_schedule("0,30 1-5 * * 1-5") == "0,30 1-5 * * 1-5")
check("step range schedule", auto.normalize_cron_schedule("10-50/10 * * * *") == "10-50/10 * * * *")
for bad in ("", "* * * *", "* * * * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8", "*/0 * * * *", "1-0 * * * *", "*/5 * * * MON", "@reboot", "*/5 * * * *; id"):
    expect_error(f"invalid cron schedule rejected: {bad!r}", lambda b=bad: auto.normalize_cron_schedule(b), auto.AutomationError)

job = auto.normalize_cron_job(
    {"id": "nightly", "name": "Nachtlauf", "script_id": "echo-script", "schedule": "@daily", "enabled": "on"},
    {"echo-script"},
)
check(
    "normalize_cron_job fields",
    job["id"] == "nightly"
    and job["script_id"] == "echo-script"
    and job["schedule"] == "0 0 * * *"
    and job["enabled"] is True,
    str(job),
)
check("normalize_cron_job default disabled? enabled defaults true", auto.normalize_cron_job({"name": "J", "script_id": "echo-script", "schedule": "0 * * * *"}, {"echo-script"})["enabled"] is True)
expect_error("cron job unknown script rejected", lambda: auto.normalize_cron_job({"name": "J", "script_id": "nope", "schedule": "0 * * * *"}, {"echo-script"}), auto.AutomationError)
expect_error("cron job missing script rejected", lambda: auto.normalize_cron_job({"name": "J", "schedule": "0 * * * *"}, {"echo-script"}), auto.AutomationError)
expect_error("cron job name required", lambda: auto.normalize_cron_job({"name": "", "script_id": "echo-script", "schedule": "0 * * * *"}, {"echo-script"}), auto.AutomationError)
full_state = auto.normalize_scripts_state(
    {"scripts": [script, script2], "jobs": [job, {"id": "second-job", "name": "Zweiter", "script_id": "vpn-restart", "schedule": "*/5 * * * *", "enabled": "off"}]}
)
check("full scripts state normalizes", len(full_state["jobs"]) == 2 and full_state["jobs"][1]["enabled"] is False)
expect_error(
    "duplicate job id rejected",
    lambda: auto.normalize_scripts_state({"scripts": [script2], "jobs": [job, {**job, "name": "Andere", "id": "nightly"}]}),
    auto.AutomationError,
)
expect_error(
    "duplicate job name rejected",
    lambda: auto.normalize_scripts_state({"scripts": [script2], "jobs": [job, {**job, "id": "other", "name": "nachtlauf"}]}),
    auto.AutomationError,
)
expect_error(
    "too many jobs rejected",
    lambda: auto.normalize_scripts_state({"scripts": [script2], "jobs": [{**job, "id": f"j{i:03d}", "name": f"J{i}"} for i in range(auto.MAX_JOBS + 1)]}),
    auto.AutomationError,
)

rendered_script = auto.render_script_file(script)
check(
    "render_script_file includes shebang/header/body",
    rendered_script.startswith("#!/bin/bash\n# scutarius managed script vpn-restart: VPN Neustart\n")
    and "systemctl restart ocserv" in rendered_script,
    rendered_script,
)
check("script_path uses prefix", auto.script_path("vpn-restart") == "/usr/local/sbin/scutarius-script-vpn-restart")
cron_text = auto.render_cron_file(full_state)
check(
    "render_cron_file contains enabled job only",
    "0 0 * * * root /usr/local/sbin/scutarius-root script-run echo-script cron >/dev/null 2>&1" in cron_text
    and "script-run vpn-restart cron" not in cron_text
    and "SHELL=/bin/bash" in cron_text
    and "PATH=/usr/local/sbin" in cron_text,
    cron_text,
)
empty_cron = auto.render_cron_file(auto.default_scripts_state())
check("render_cron_file empty state has comment and no job lines", "(keine aktiven Cron-Jobs)" in empty_cron and "script-run" not in empty_cron)

# Netwatch monitors
mon = auto.normalize_monitor(
    {
        "id": "gw-ping",
        "name": "Gateway Ping",
        "host": "192.168.56.1",
        "probe": "icmp",
        "port": "1234",
        "interval_s": "30",
        "timeout_ms": "1000",
        "up_script_id": "echo-script",
        "down_script_id": "",
    },
    {"echo-script"},
)
check(
    "normalize_monitor icmp fields (port ignored)",
    mon["id"] == "gw-ping"
    and mon["port"] == 0
    and mon["enabled"] is True
    and mon["up_script_id"] == "echo-script"
    and mon["down_script_id"] == "",
    str(mon),
)
mon_tcp = auto.normalize_monitor(
    {"id": "web-tcp", "name": "Web TCP", "host": "example.com", "probe": "TCP", "port": 443, "interval_s": 3600, "timeout_ms": 5000, "enabled": "false"},
    {"echo-script"},
)
check("normalize_monitor tcp fields", mon_tcp["probe"] == "tcp" and mon_tcp["port"] == 443 and mon_tcp["enabled"] is False and mon_tcp["interval_s"] == 3600, str(mon_tcp))
check("normalize_monitor defaults", auto.normalize_monitor({"name": "Default", "host": "1.1.1.1"})["interval_s"] == 30 and auto.normalize_monitor({"name": "Default", "host": "1.1.1.1"})["timeout_ms"] == 1000)
expect_error("monitor tcp missing port rejected", lambda: auto.normalize_monitor({"name": "T", "host": "1.1.1.1", "probe": "tcp"}), auto.AutomationError)
expect_error("monitor tcp port 0 rejected", lambda: auto.normalize_monitor({"name": "T", "host": "1.1.1.1", "probe": "tcp", "port": "0"}), auto.AutomationError)
expect_error("monitor tcp port 65536 rejected", lambda: auto.normalize_monitor({"name": "T", "host": "1.1.1.1", "probe": "tcp", "port": "65536"}), auto.AutomationError)
expect_error("monitor invalid probe rejected", lambda: auto.normalize_monitor({"name": "T", "host": "1.1.1.1", "probe": "http"}), auto.AutomationError)
expect_error("monitor invalid host rejected", lambda: auto.normalize_monitor({"name": "T", "host": "1.1.1.1;id"}), auto.AutomationError)
expect_error("monitor missing host rejected", lambda: auto.normalize_monitor({"name": "T"}), auto.AutomationError)
expect_error("monitor interval 4 rejected", lambda: auto.normalize_monitor({"name": "T", "host": "1.1.1.1", "interval_s": 4}), auto.AutomationError)
expect_error("monitor interval 3601 rejected", lambda: auto.normalize_monitor({"name": "T", "host": "1.1.1.1", "interval_s": 3601}), auto.AutomationError)
expect_error("monitor timeout 99 rejected", lambda: auto.normalize_monitor({"name": "T", "host": "1.1.1.1", "timeout_ms": 99}), auto.AutomationError)
expect_error("monitor timeout 5001 rejected", lambda: auto.normalize_monitor({"name": "T", "host": "1.1.1.1", "timeout_ms": 5001}), auto.AutomationError)
expect_error("monitor unknown up script rejected", lambda: auto.normalize_monitor({"name": "T", "host": "1.1.1.1", "up_script_id": "nope"}, {"echo-script"}), auto.AutomationError)
expect_error("monitor unknown down script rejected", lambda: auto.normalize_monitor({"name": "T", "host": "1.1.1.1", "down_script_id": "bad id"}, {"echo-script"}), auto.AutomationError)
expect_error("monitor name required", lambda: auto.normalize_monitor({"name": " ", "host": "1.1.1.1"}), auto.AutomationError)

net_state = auto.normalize_netwatch_state({"monitors": [mon, mon_tcp]}, {"echo-script"})
check("normalize_netwatch_state", len(net_state["monitors"]) == 2 and net_state["version"] == 1)
expect_error(
    "duplicate monitor id rejected",
    lambda: auto.normalize_netwatch_state({"monitors": [mon, {**mon_tcp, "id": "gw-ping"}]}, {"echo-script"}),
    auto.AutomationError,
)
expect_error(
    "duplicate monitor name rejected",
    lambda: auto.normalize_netwatch_state({"monitors": [mon, {**mon_tcp, "name": "gateway ping"}]}, {"echo-script"}),
    auto.AutomationError,
)
expect_error(
    "netwatch script reference validated against scripts state",
    lambda: auto.normalize_netwatch_state({"monitors": [mon]}, set()),
    auto.AutomationError,
)
expect_error("netwatch monitors not list rejected", lambda: auto.normalize_netwatch_state({"monitors": "x"}), auto.AutomationError)

# ============================================================ migration v8
with tempfile.TemporaryDirectory(prefix="scutarius-p7-mig-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 7}), encoding="utf-8")
    existing_scripts = {
        "version": 1,
        "scripts": [
            {
                "id": "keep-me",
                "name": "Keep",
                "description": "",
                "body": "echo keep\n",
                "timeout_s": 10,
                "created_at": 1,
                "updated_at": 1,
            }
        ],
        "jobs": [],
    }
    (state_dir / "scripts.json").write_text(json.dumps(existing_scripts), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    mig_schema = json.loads((state_dir / "schema.json").read_text(encoding="utf-8"))
    mig_scripts = json.loads((state_dir / "scripts.json").read_text(encoding="utf-8"))
    mig_netwatch = json.loads((state_dir / "netwatch.json").read_text(encoding="utf-8"))
    check(
        "migration v8+ bumps schema, creates netwatch/filter defaults, preserves scripts",
        version == migrations.CURRENT_SCHEMA
        and version >= 8
        and mig_schema["version"] == migrations.CURRENT_SCHEMA
        and mig_scripts == existing_scripts
        and mig_netwatch == {"version": 1, "monitors": []}
        and json.loads((state_dir / "dns-filter.json").read_text(encoding="utf-8"))["version"] == 1,
        f"{mig_schema} {mig_scripts} {mig_netwatch}",
    )
    backups = list((state_dir / "migration-backups").glob("schema-before-*"))
    check(
        "migration v8 backup contains scripts.json",
        bool(backups) and (backups[0] / "scripts.json").exists(),
    )

    # fresh state directory from 0
with tempfile.TemporaryDirectory(prefix="scutarius-p7-mig0-") as tmp:
    state_dir = Path(tmp)
    version = migrations.ensure_current(state_dir)
    check(
        "migration from scratch creates scripts/netwatch/filter files and current schema",
        version == migrations.CURRENT_SCHEMA
        and version >= 8
        and json.loads((state_dir / "scripts.json").read_text(encoding="utf-8"))
        == {"version": 1, "scripts": [], "jobs": []}
        and json.loads((state_dir / "netwatch.json").read_text(encoding="utf-8"))
        == {"version": 1, "monitors": []}
        and json.loads((state_dir / "dns-filter.json").read_text(encoding="utf-8"))["version"] == 1,
    )

print()
if failures:
    print("FAILURES:", ", ".join(failures))
    raise SystemExit(1)
print("All Phase 7 unit tests passed.")
