"""Phase 94 unit tests: Scutarius Custos sender as rsyslog target option."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import monitoring as mon  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {str(detail)[:1800]}")
        FAILURES.append(name)


def expect_error(name: str, fn) -> None:
    try:
        fn()
    except mon.MonitoringError as exc:
        check(name, True, str(exc))
    else:
        check(name, False, "kein MonitoringError")


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def main() -> int:
    config = load("config")
    check("product version is 0.8.55", config.PRODUCT_VERSION == "0.8.55", config.PRODUCT_VERSION)

    # ---------------------------------------------------------- normalization
    default_target = mon.normalize_syslog(
        {"targets": [{"id": "target0001", "name": "SIEM", "host": "192.0.2.1"}]}
    )["targets"][0]
    check(
        "standard syslog target defaults to kind syslog and udp",
        default_target["kind"] == "syslog"
        and default_target["proto"] == "udp"
        and default_target["sources"] == ["all"],
        str(default_target),
    )
    custos = mon.normalize_syslog(
        {
            "targets": [
                {
                    "id": "custos0001",
                    "name": "Custos",
                    "kind": "custos",
                    "host": "192.168.56.50",
                    "port": "514",
                    "proto": "udp",
                    "sources": ["firewall", "suricata"],
                }
            ]
        }
    )["targets"][0]
    check(
        "custos target forces tcp, defaults port 514 and orders custos sources",
        custos
        == {
            "id": "custos0001",
            "name": "Custos",
            "kind": "custos",
            "enabled": True,
            "host": "192.168.56.50",
            "port": 514,
            "proto": "tcp",
            "sources": ["suricata", "firewall"],
        },
        str(custos),
    )
    check(
        "custos kind aliases are normalized",
        mon.normalize_syslog(
            {"targets": [{"id": "target0001", "kind": "scutarius-custos", "host": "192.0.2.1"}]}
        )["targets"][0]["kind"]
        == "custos",
    )
    expect_error(
        "unknown syslog kind rejected",
        lambda: mon.normalize_syslog(
            {"targets": [{"id": "target0001", "kind": "other", "host": "192.0.2.1"}]}
        ),
    )
    expect_error(
        "custos target rejects generic source keys",
        lambda: mon.normalize_syslog(
            {
                "targets": [
                    {
                        "id": "target0001",
                        "kind": "custos",
                        "host": "192.0.2.1",
                        "sources": ["vpn"],
                    }
                ]
            }
        ),
    )
    expect_error(
        "custos target rejects empty source selection",
        lambda: mon.normalize_syslog(
            {
                "targets": [
                    {"id": "target0001", "kind": "custos", "host": "192.0.2.1", "sources": []}
                ]
            }
        ),
    )

    # -------------------------------------------------------------- rendering
    custos_state = mon.normalize_state(
        {
            **mon.default_state(),
            "syslog": {
                "targets": [
                    {
                        "id": "custos0001",
                        "name": "Custos",
                        "kind": "custos",
                        "enabled": True,
                        "host": "192.168.56.50",
                        "port": 514,
                        "sources": ["all"],
                    }
                ]
            },
        }
    )
    conf = mon.render_syslog_conf(custos_state)
    check(
        "custos renderer creates all four imfile inputs with Custos tags/facilities",
        'module(load="imfile" mode="inotify")' in conf
        and 'File="/var/log/suricata/eve.json"' in conf
        and 'Tag="suricata-eve"' in conf
        and 'Facility="local0"' in conf
        and 'File="/var/log/audit/audit.log"' in conf
        and 'Tag="auditd"' in conf
        and 'Facility="local1"' in conf
        and 'File="/var/log/auth.log"' in conf
        and 'Tag="custos-auth"' in conf
        and 'Facility="local2"' in conf
        and 'File="/var/log/kern.log"' in conf
        and 'Tag="custos-kern"' in conf
        and 'Facility="local3"' in conf
        and conf.count('persistStateInterval="100"') == 4
        and conf.count('reopenOnTruncate="on"') == 4
        and conf.count('freshStartTail="on"') == 4
        and conf.count('addMetadata="off"') == 4
        and conf.count('readMode="0"') == 4,
        conf[:2500],
    )
    check(
        "custos renderer creates disk-queued TCP actions per source",
        conf.count('target="192.168.56.50"') == 4
        and conf.count('protocol="tcp"') == 4
        and conf.count('template="RSYSLOG_ForwardFormat"') == 4
        and conf.count('queue.type="Disk"') == 4
        and conf.count('queue.saveonshutdown="on"') == 4
        and conf.count('action.resumeRetryCount="-1"') == 4
        and conf.count('action.resumeInterval="5"') == 4
        and 'action.sendTimeout' not in conf
        and 'queue.filename="custos_custos0001_suricata"' in conf
        and 'queue.maxdiskspace="512m"' in conf
        and 'queue.filename="custos_custos0001_audit"' in conf
        and 'queue.filename="custos_custos0001_auth"' in conf
        and 'queue.filename="custos_custos0001_firewall"' in conf
        and 'queue.maxdiskspace="256m"' in conf
        and "*.*" not in conf,
        conf,
    )
    check(
        "custos firewall action filters Scutarius/nftables kernel lines",
        'if $syslogtag contains "custos-kern" and '
        '($msg contains "SCT_" or $msg contains "scutarius:" or $msg contains "SRC=") then {'
        in conf
        and 'if $syslogtag contains "suricata-eve" then {' in conf
        and 'if $syslogtag contains "auditd" then {' in conf
        and 'if $syslogtag contains "custos-auth" then {' in conf,
        conf,
    )

    subset_state = mon.normalize_state(
        {
            **mon.default_state(),
            "syslog": {
                "targets": [
                    {
                        "id": "custos0002",
                        "name": "CustosSubset",
                        "kind": "custos",
                        "enabled": True,
                        "host": "192.0.2.60",
                        "port": 5514,
                        "sources": ["firewall", "suricata"],
                    }
                ]
            },
        }
    )
    subset_conf = mon.render_syslog_conf(subset_state)
    check(
        "custos renderer emits only selected sources and respects custom port",
        'File="/var/log/suricata/eve.json"' in subset_conf
        and 'File="/var/log/kern.log"' in subset_conf
        and 'File="/var/log/audit/audit.log"' not in subset_conf
        and 'File="/var/log/auth.log"' not in subset_conf
        and subset_conf.count('port="5514"') == 2
        and subset_conf.count("queue.type=\"Disk\"") == 2,
        subset_conf,
    )

    multi_state = mon.normalize_state(
        {
            **mon.default_state(),
            "syslog": {
                "targets": [
                    {
                        "id": "custos0001",
                        "name": "CustosA",
                        "kind": "custos",
                        "enabled": True,
                        "host": "192.168.56.50",
                        "sources": ["all"],
                    },
                    {
                        "id": "custos0002",
                        "name": "CustosB",
                        "kind": "custos",
                        "enabled": True,
                        "host": "192.168.56.51",
                        "sources": ["all"],
                    },
                ]
            },
        }
    )
    multi_conf = mon.render_syslog_conf(multi_state)
    check(
        "multiple custos targets share imfile inputs and use unique queue names",
        multi_conf.count('File="/var/log/suricata/eve.json"') == 1
        and multi_conf.count('queue.filename="custos_custos0001_suricata"') == 1
        and multi_conf.count('queue.filename="custos_custos0002_suricata"') == 1
        and multi_conf.count('target="192.168.56.50"') == 4
        and multi_conf.count('target="192.168.56.51"') == 4,
        multi_conf,
    )

    mixed_state = mon.normalize_state(
        {
            **mon.default_state(),
            "syslog": {
                "targets": [
                    {
                        "id": "generic001",
                        "name": "SIEM",
                        "kind": "syslog",
                        "enabled": True,
                        "host": "192.0.2.50",
                        "port": 5514,
                        "proto": "udp",
                        "sources": ["vpn"],
                    },
                    {
                        "id": "custos0001",
                        "name": "Custos",
                        "kind": "custos",
                        "enabled": True,
                        "host": "192.168.56.50",
                        "sources": ["all"],
                    },
                ]
            },
        }
    )
    mixed_conf = mon.render_syslog_conf(mixed_state)
    check(
        "generic and custos targets can coexist without cross-source inputs",
        'File="/var/log/scutarius/vpn.log" Tag="scutarius-vpn"' in mixed_conf
        and "$syslogtag startswith 'scutarius-vpn'" in mixed_conf
        and 'File="/var/log/suricata/fast.log"' not in mixed_conf
        and 'File="/var/log/suricata/eve.json"' in mixed_conf
        and 'Tag="suricata-eve"' in mixed_conf
        and mixed_conf.count("module(load=\"imfile\"") == 1,
        mixed_conf,
    )
    check(
        "custos target port is excluded from Suricata AF_PACKET capture",
        mon.syslog_target_ports(custos_state) == [514]
        and mon.syslog_bpf_filter(custos_state) == "not (dst port 514)"
        and mon.syslog_target_ports(subset_state) == [5514],
    )
    check(
        "summary reports custos target",
        mon.summary(custos_state)["syslog_enabled"] is True
        and mon.summary(custos_state)["syslog_target"] == "192.168.56.50:514/tcp",
        str(mon.summary(custos_state)),
    )

    # ------------------------------------------------------------- UI / wiring
    system_html = (APP / "templates" / "system.html").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    app_js = (APP / "static" / "app.js").read_text(encoding="utf-8")
    check(
        "monitoring UI exposes target type and Custos sources in add/edit forms",
        system_html.count('name="kind"') == 2
        and system_html.count("data-syslog-kind") == 2
        and system_html.count("data-syslog-proto") == 2
        and system_html.count('data-syslog-sources="syslog"') == 2
        and system_html.count('data-syslog-sources="custos"') == 2
        and system_html.count('name="custos_sources"') == 2
        and "Zieltyp Scutarius Custos (Sender)" in system_html
        and "Custos-Quellen (Scutarius Custos)" in system_html
        and "Scutarius Custos" in system_html,
    )
    check(
        "monitoring UI syncs kind-dependent fields via app.js",
        'form[data-syslog-form]' in app_js
        and 'data-syslog-kind' in app_js
        and 'data-syslog-sources="custos"' in app_js
        and 'proto.value = "tcp"' in app_js
        and "custosGroup.disabled = !isCustos" in app_js,
    )
    check(
        "system page and syslog form handler pass Custos fields",
        "custos_sources=monmod.CUSTOS_SOURCES" in main_py
        and "syslog_kinds=monmod.SYSLOG_KINDS" in main_py
        and "syslog_sources=monmod.SYSLOG_SOURCES" in main_py
        and 'source_field = "custos_sources" if kind == "custos" else "sources"' in main_py
        and '"kind": kind,' in main_py
        and "kind={target.get('kind', 'syslog')}" in main_py,
    )
    template_keys = set()
    for page in sorted((APP / "templates").glob("*.html")):
        template_keys.update(i18n.extract_template_keys(page.read_text(encoding="utf-8")))
    check(
        "all template texts including Custos option have English translations",
        all(key in i18n_catalog.TEXT_EN for key in template_keys)
        and i18n_catalog.TEXT_EN.get("Custos-Quellen (Scutarius Custos)")
        == "Custos sources (Scutarius Custos)"
        and i18n_catalog.RUNTIME_EN.get("Scutarius Custos (Sender)")
        == "Scutarius Custos (sender)"
        and i18n_catalog.RUNTIME_EN.get(
            "Suricata EVE (Alerts, DNS, HTTP, TLS; /var/log/suricata/eve.json)"
        )
        == "Suricata EVE (alerts, DNS, HTTP, TLS; /var/log/suricata/eve.json)",
        str([k for k in template_keys if k not in i18n_catalog.TEXT_EN][:5]),
    )

    # ----------------------------------------------------------- docs/version
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    readme_de = (REPO / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO / "README.en.md").read_text(encoding="utf-8")
    wiki_de = (REPO / "wiki" / "Betrieb-DE.md").read_text(encoding="utf-8")
    wiki_en = (REPO / "wiki" / "Operations-EN.md").read_text(encoding="utf-8")
    check(
        "changelog, READMEs, agenda, docs and wiki record Phase 94 / 0.8.55",
        "## 0.8.55" in changelog
        and "Phase 94" in changelog
        and "Scutarius Custos" in changelog
        and "`0.8.55`" in readme_de
        and "`0.8.55`" in readme_en
        and "Scutarius Custos" in readme_de
        and "Scutarius Custos" in readme_en
        and "Phase 94" in agenda
        and "0.8.55" in agenda
        and "Scutarius Custos" in agenda
        and "Scutarius Custos" in wiki_de
        and "Scutarius Custos" in wiki_en
        and all(
            "Phase 94" in (REPO / "docs" / name).read_text(encoding="utf-8")
            for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md")
        ),
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 94 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
