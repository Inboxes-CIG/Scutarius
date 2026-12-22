"""Phase 58 unit tests: user add panel moved to the users table (above table)."""

from __future__ import annotations

import importlib.util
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
    config = load("config")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")
    html = (APP / "templates" / "system.html").read_text(encoding="utf-8")
    users_panel = html.split('data-sys-panel="users"', 1)[1].split('data-sys-panel="gui"', 1)[0]
    details_pos = users_panel.find('<details class="add-rule">')
    table_pos = users_panel.find('<table class="table">')
    form_pos = users_panel.find('action="/system/users/add"')
    password_pos = users_panel.find("Passwort zurücksetzen")
    check(
        "User add panel is inside the users table card above the table",
        details_pos >= 0
        and table_pos > details_pos
        and form_pos > details_pos
        and password_pos > table_pos
        and users_panel.count('action="/system/users/add"') == 1,
        str((details_pos, form_pos, table_pos, password_pos)),
    )
    check(
        "User add panel keeps unified collapsed + Hinzufügen details form",
        '<details class="add-rule">' in users_panel
        and '<summary class="btn primary">+ Hinzufügen</summary>' in users_panel
        and 'name="username"' in users_panel
        and 'name="password_confirm"' in users_panel
        and 'action="/system/users/add" class="form-grid"' in users_panel,
    )
    check(
        "No separate add-button card remains before password reset",
        users_panel.find('<div class="grid two">') == -1
        and users_panel.count('<details class="add-rule">') == 1
        and users_panel.count('<section class="card">') == 2,
    )
    check(
        "All template keys are still translated",
        all(
            key in i18n_catalog.TEXT_EN
            for template in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        ),
    )
    check("product version is 0.8.20", config.PRODUCT_VERSION == "0.8.20", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 58 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
