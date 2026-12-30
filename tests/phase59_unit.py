"""Phase 59 unit tests: prepared Audit-Log tab."""

from __future__ import annotations

import importlib.util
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
    security = load("security")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    parsed = security.parse_audit_line(
        "2026-12-22 12:34:56 user=admin action=system.update.install ip=192.168.56.1 detail=from=0.8.18 target=0.8.48 unit=scutarius-update-x"
    )
    check(
        "Audit parser extracts time/user/action/ip/detail and category",
        parsed["time"] == "2026-12-22 12:34:56"
        and parsed["user"] == "admin"
        and parsed["action"] == "system.update.install"
        and parsed["ip"] == "192.168.56.1"
        and parsed["detail"] == "from=0.8.18 target=0.8.48 unit=scutarius-update-x"
        and parsed["category"] == "update"
        and parsed["category_label"] == "Update"
        and parsed["badge"] == "warn"
        and parsed["action_label"] == "Update-Installation gestartet",
        str(parsed),
    )
    failed = security.parse_audit_line(
        "2026-12-22 12:35:00 user=admin action=login.failed ip=203.0.113.5 detail="
    )
    check(
        "Failed login gets auth category, bad badge and label",
        failed["category"] == "auth"
        and failed["category_label"] == "Anmeldung/Zugriff"
        and failed["badge"] == "bad"
        and failed["action_label"] == "Login fehlgeschlagen",
        str(failed),
    )
    malformed = security.parse_audit_line("legacy audit line without fields")
    check(
        "Malformed audit line falls back safely",
        malformed["action"] == "unknown"
        and malformed["user"] == "-"
        and malformed["detail"] == "legacy audit line without fields"
        and malformed["category"] == "other",
        str(malformed),
    )
    firewall = security.parse_audit_line(
        "2026-12-22 12:36:00 user=op action=firewall.defaults ip=- detail=restored=3"
    )
    check(
        "Firewall action gets firewall category",
        firewall["category"] == "firewall"
        and firewall["category_label"] == "Firewall/NAT"
        and firewall["action_label"] == "Standardregeln wiederhergestellt",
        str(firewall),
    )

    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "audit.log"
        log.write_text(
            "\n".join(
                [
                    "2026-12-22 10:00:00 user=admin action=login.ok ip=192.168.56.1 detail=",
                    "2026-12-22 10:01:00 user=admin action=system.user.add ip=192.168.56.1 detail=user=operator1 role=operator",
                    "2026-12-22 10:02:00 user=ops action=firewall.defaults ip=192.168.56.1 detail=restored=2",
                    "2026-12-22 10:03:00 user=admin action=system.update.check ip=192.168.56.1 detail=current=0.8.48 latest=0.8.48",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        old_path = security._audit_path
        security._audit_path = lambda: log
        try:
            all_entries = security.read_audit_entries(limit=100)
            user_entries = security.read_audit_entries(limit=100, query="operator1")
            update_entries = security.read_audit_entries(limit=100, query="UPDATE")
        finally:
            security._audit_path = old_path
        check(
            "Prepared audit reader returns newest first with search",
            len(all_entries) == 4
            and all_entries[0]["action"] == "system.update.check"
            and all_entries[-1]["action"] == "login.ok"
            and len(user_entries) == 1
            and user_entries[0]["action"] == "system.user.add"
            and len(update_entries) == 1
            and update_entries[0]["category"] == "update",
            str([e["action"] for e in all_entries]),
        )

    system_html = (APP / "templates" / "system.html").read_text(encoding="utf-8")
    logs_html = (APP / "templates" / "logs.html").read_text(encoding="utf-8")
    control = system_html.split('data-sys-panel="control"', 1)[1].split("{% endblock %}", 1)[0]
    audit_panel = logs_html.split("{% elif tab == 'audit' %}", 1)[1].split("{% else %}", 1)[0]
    check(
        "Audit-Log is a Logs tab with structured table",
        'href="/logs?tab=audit">Audit-Log</a>' in logs_html
        and 'name="tab" value="audit"' in logs_html
        and 'name="q"' in logs_html
        and "audit_entries" in audit_panel
        and "<th>Zeit</th><th>Benutzer</th><th>Bereich</th><th>Aktion</th><th>IP</th><th>Details</th>" in audit_panel
        and "e.category_label|tr" in audit_panel
        and "e.action_label|tr" in audit_panel
        and "e.detail" in audit_panel,
    )
    check(
        "System control panel has no audit tab or raw audit pre block",
        'data-sys-tab="audit"' not in system_html
        and 'data-sys-panel="audit"' not in system_html
        and "<pre" not in control
        and "audit|join" not in control,
    )
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    check(
        "Logs page loads prepared audit entries with search/limit and system redirects",
        'if tab == "audit":\n        return RedirectResponse("/logs?tab=audit", status_code=303)' in main_py
        and 'if tab not in ("services", "blocks", "audit", "vpn"):' in main_py
        and "security.read_audit_entries(limit=min(lines, 1000), query=query)" in main_py
        and "audit_entries=audit_entries" in main_py
        and "audit_query=query" in main_py
        and "audit=security.read_audit(80)" not in main_py,
    )
    check(
        "Audit labels/texts are translated and all template keys exist",
        all(
            key in i18n_catalog.TEXT_EN
            for template in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        )
        and i18n_catalog.TEXT_EN.get("Audit-Log") == "Audit log"
        and i18n_catalog.TEXT_EN.get("Bereich") == "Area"
        and i18n_catalog.RUNTIME_EN.get("Anmeldung/Zugriff") == "Login/Access"
        and i18n_catalog.RUNTIME_EN.get("Login fehlgeschlagen") == "Login failed"
        and i18n.translate_runtime("Anmeldung/Zugriff", "en") == "Login/Access",
    )
    check("product version is 0.8.48", config.PRODUCT_VERSION == "0.8.48", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 59 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
