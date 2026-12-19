"""Phase 20 unit tests: kernel static routes (main table, incl. default)."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import configbackup as cfg  # noqa: E402
import kernelroutes as kr  # noqa: E402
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
    except kr.KernelRoutesError as exc:
        check(name, True, str(exc))
    else:
        check(name, False, "kein KernelRoutesError")


IFACES = ["wan0", "lan0", "br0", "wg0"]
raw_default = {
    "id": "111111111111",
    "family": "",
    "destination": "default",
    "gateway": "192.168.56.1",
    "device": "lan0",
    "metric": "200",
    "onlink": "on",
    "enabled": "on",
    "description": "  Test Default  ",
}
raw_v4 = {
    "id": "222222222222",
    "destination": "198.51.100.7/24",
    "gateway": "192.168.56.1",
    "device": "",
    "metric": "150",
    "enabled": True,
    "description": "Testnetz",
}
raw_v6 = {
    "id": "333333333333",
    "family": "ipv6",
    "destination": "default",
    "gateway": "fd00:88::2",
    "device": "br0",
    "metric": "100",
    "onlink": False,
    "enabled": True,
    "description": "IPv6 Default",
}

check("default state", kr.default_state() == {"version": 1, "routes": []})
check("normalize empty", kr.normalize_state({}) == kr.default_state())

r_default = kr.normalize_route(raw_default, IFACES)
check(
    "default route normalized",
    r_default["family"] == "ipv4"
    and r_default["destination"] == "0.0.0.0/0"
    and r_default["gateway"] == "192.168.56.1"
    and r_default["device"] == "lan0"
    and r_default["metric"] == 200
    and r_default["onlink"] is True
    and r_default["description"] == "Test Default"
    and kr.is_default(r_default),
    str(r_default),
)
r_v4 = kr.normalize_route(raw_v4, IFACES)
check(
    "IPv4 network normalized (host bits + default metric)",
    r_v4["family"] == "ipv4" and r_v4["destination"] == "198.51.100.0/24"
    and r_v4["metric"] == 150 and not kr.is_default(r_v4),
    str(r_v4),
)
r_v6 = kr.normalize_route(raw_v6, IFACES)
check(
    "IPv6 default route normalized",
    r_v6["family"] == "ipv6" and r_v6["destination"] == "::/0"
    and r_v6["gateway"] == "fd00:88::2" and kr.is_default(r_v6),
    str(r_v6),
)
r_dev_only = kr.normalize_route({"destination": "10.99.0.0/24", "device": "wan0"}, IFACES)
check("device-only route normalized with default metric 100", r_dev_only["metric"] == 100 and r_dev_only["gateway"] == "", str(r_dev_only))
r_family_auto = kr.normalize_route({"family": "auto", "destination": "203.0.113.0/24", "gateway": "192.168.56.1"}, IFACES)
check("family auto accepted", r_family_auto["family"] == "ipv4")

expect_error("missing destination rejected", lambda: kr.normalize_route({**raw_v4, "destination": ""}, IFACES))
expect_error("invalid CIDR rejected", lambda: kr.normalize_route({**raw_v4, "destination": "not-a-net"}, IFACES))
expect_error("family mismatch rejected", lambda: kr.normalize_route({**raw_v4, "family": "ipv6"}, IFACES))
expect_error("invalid family rejected", lambda: kr.normalize_route({**raw_v4, "family": "ipv5"}, IFACES))
expect_error("gateway family mismatch rejected", lambda: kr.normalize_route({**raw_v4, "gateway": "fd00::1"}, IFACES))
expect_error("invalid gateway rejected", lambda: kr.normalize_route({**raw_v4, "gateway": "bad"}, IFACES))
expect_error("loopback gateway rejected", lambda: kr.normalize_route({**raw_v4, "gateway": "127.0.0.1"}, IFACES))
expect_error("multicast gateway rejected", lambda: kr.normalize_route({**raw_v4, "gateway": "224.0.0.1"}, IFACES))
expect_error("unspecified gateway rejected", lambda: kr.normalize_route({**raw_v4, "gateway": "0.0.0.0"}, IFACES))
expect_error("gateway and device missing rejected", lambda: kr.normalize_route({**raw_v4, "gateway": "", "device": ""}, IFACES))
expect_error("invalid device rejected", lambda: kr.normalize_route({**raw_v4, "device": "bad dev"}, IFACES))
expect_error("loopback device rejected", lambda: kr.normalize_route({**raw_v4, "device": "lo"}, IFACES))
expect_error("unknown interface rejected", lambda: kr.normalize_route({**raw_v4, "device": "eth9"}, IFACES))
expect_error("metric 0 rejected", lambda: kr.normalize_route({**raw_v4, "metric": 0}, IFACES))
expect_error("metric >65535 rejected", lambda: kr.normalize_route({**raw_v4, "metric": 70000}, IFACES))
expect_error("onlink without gateway/device rejected", lambda: kr.normalize_route({**raw_v4, "onlink": True, "device": ""}, IFACES))
expect_error("onlink on device-only rejected", lambda: kr.normalize_route({**raw_v4, "gateway": "", "device": "lan0", "onlink": True}, IFACES))
expect_error("bad id rejected", lambda: kr.normalize_route({**raw_v4, "id": "XYZ"}, IFACES))
expect_error("control chars description rejected", lambda: kr.normalize_route({**raw_v4, "description": "x\x01y"}, IFACES))

state = kr.normalize_state({"routes": [raw_v6, raw_v4, raw_default]}, IFACES)
check(
    "state sorted: IPv4 default first, then IPv4 prefix, then IPv6",
    [r["id"] for r in state["routes"]] == ["111111111111", "222222222222", "333333333333"],
    str(state),
)
check(
    "summary counts",
    kr.summary(state) == {"routes": 3, "enabled": 3, "default_routes": 2, "ipv4": 2, "ipv6": 1},
    str(kr.summary(state)),
)
expect_error("duplicate destination + metric rejected", lambda: kr.normalize_state({"routes": [raw_v4, {**raw_v4, "id": "444444444444", "gateway": "192.168.56.2"}]}, IFACES))
check("same destination different metric allowed", len(kr.normalize_state({"routes": [raw_v4, {**raw_v4, "id": "444444444444", "metric": 200}]}, IFACES)["routes"]) == 2)
expect_error("duplicate id rejected", lambda: kr.normalize_state({"routes": [raw_v4, {**raw_default, "id": raw_v4["id"]}]}, IFACES))
expect_error("too many routes rejected", lambda: kr.normalize_state({"routes": [{**raw_v4, "id": f"{i:012x}", "destination": f"10.{i}.0.0/24"} for i in range(101)]}, IFACES))

cmd = kr.render_command(r_default)
check(
    "render replace default with onlink",
    cmd == ["ip", "-4", "route", "replace", "0.0.0.0/0", "via", "192.168.56.1", "dev", "lan0", "onlink", "metric", "200"],
    str(cmd),
)
check(
    "render device-only route",
    kr.render_command(r_dev_only) == ["ip", "-4", "route", "replace", "10.99.0.0/24", "dev", "wan0", "metric", "100"],
)
check(
    "render gateway-only IPv6 route",
    kr.render_command(r_v6) == ["ip", "-6", "route", "replace", "::/0", "via", "fd00:88::2", "dev", "br0", "metric", "100"],
)
check(
    "render delete omits onlink and uses del",
    kr.render_command(r_default, "del") == ["ip", "-4", "route", "del", "0.0.0.0/0", "via", "192.168.56.1", "dev", "lan0", "metric", "200"],
)
expect_error("invalid render action rejected", lambda: kr.render_command(r_v4, "add"))

check("CURRENT_SCHEMA >= 20", migrations.CURRENT_SCHEMA >= 20)
with tempfile.TemporaryDirectory(prefix="scutarius-p20-mig-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 19}), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    mig = json.loads((state_dir / "kernel-routes.json").read_text(encoding="utf-8"))
    check("migration v20 creates kernel-routes default", version == migrations.CURRENT_SCHEMA and mig == kr.default_state(), str(mig))
with tempfile.TemporaryDirectory(prefix="scutarius-p20-mig-existing-") as tmp:
    state_dir = Path(tmp)
    existing = kr.normalize_state({"routes": [raw_v4]}, IFACES)
    (state_dir / "schema.json").write_text(json.dumps({"version": 19}), encoding="utf-8")
    (state_dir / "kernel-routes.json").write_text(json.dumps(existing), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    preserved = json.loads((state_dir / "kernel-routes.json").read_text(encoding="utf-8"))
    check("migration v20 preserves existing routes", version == migrations.CURRENT_SCHEMA and preserved == existing)

check("backup allows kernel-routes state", cfg.is_allowed_archive_path("state/kernel-routes.json"))
check("restore allows kernel-routes state", cfg.is_restore_path("state/kernel-routes.json"))
check("kernel-routes category state", cfg.category("state/kernel-routes.json") == "state")
check("kernel-routes not sensitive", cfg.classify_sensitive("state/kernel-routes.json") is False)

template = (repo / "webgui" / "app" / "templates" / "routing.html").read_text(encoding="utf-8")
form = (repo / "webgui" / "app" / "templates" / "kernel_route_form.html").read_text(encoding="utf-8")
check(
    "routing template has FRR + kernel tabs/panels",
    'data-fw-tab="kernel"' in template and 'data-fw-panel="kernel"' in template
    and "Statische Routen (FRR)" in template and "Kernel-Routen (main-Tabelle)" in template,
)
for endpoint in (
    'action="/routing/kernel/add"',
    'action="/routing/kernel/update"',
    'action="/routing/kernel/delete"',
    'action="/routing/kernel/toggle"',
    'action="/routing/kernel/reapply"',
):
    check(f"kernel routes template contains {endpoint}", endpoint in template)
check(
    "kernel route form accepts default + onlink",
    "0.0.0.0/0 (Default)" in form and 'name="onlink"' in form and 'name="metric"' in form,
)
check(
    "routing templates balanced",
    template.count("<div") == template.count("</div>") and template.count("<form") == template.count("</form>")
    and form.count("<label") == form.count("</label>"),
)

print()
if failures:
    print(f"FAILURES ({len(failures)}): " + "; ".join(failures))
    raise SystemExit(1)
print("All Phase 20 unit tests passed.")
