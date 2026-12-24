"""Phase 68 unit tests: TOTP QR code opens in a dialog instead of the table."""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import i18n  # noqa: E402
import i18n_catalog  # noqa: E402

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


oc_html = (APP / "templates" / "openconnect.html").read_text(encoding="utf-8")
css = (APP / "static" / "style.css").read_text(encoding="utf-8")
totp_panel = oc_html.split('data-oc-panel="totp"', 1)[1]

check(
    "TOTP table no longer embeds QR details inline",
    "totp-enroll" not in oc_html
    and "QR / URI" not in oc_html
    and "<details style=\"display:inline-block" not in oc_html
    and "totp-qr-view" in oc_html,
)
check(
    "TOTP row opens per-entry QR dialog",
    'data-dialog-open="totp-qr-{{ loop.index }}"' in totp_panel
    and 'aria-haspopup="dialog"' in totp_panel
    and "ui.dialog('totp-qr-' ~ loop.index" in totp_panel
    and "data-dialog-close>Schließen</button>" in totp_panel
    and "class=\"totp-qr-view\"" in totp_panel
    and "class=\"qr\" src=\"{{ e.qr }}\"" in totp_panel
    and "class=\"totp-qr-uri\">{{ e.uri }}</code>" in totp_panel,
)
check(
    "TOTP QR dialogs are rendered after the table, not inside rows",
    totp_panel.index('data-dialog-open="totp-qr-{{ loop.index }}"')
    < totp_panel.index("</table>")
    < totp_panel.index("ui.dialog('totp-qr-' ~ loop.index")
    and totp_panel.index("ui.dialog('totp-qr-' ~ loop.index")
    < totp_panel.index("ui.dialog('totp-add'"),
)
check(
    "TOTP QR dialog uses the shared dialog macro with translated title",
    "ui.dialog('totp-qr-' ~ loop.index, 'TOTP-QR-Code'|tr, size='sm')" in oc_html
    and i18n_catalog.RUNTIME_EN.get("TOTP-QR-Code") == "TOTP QR code"
    and i18n_catalog.TEXT_EN.get("Schließen") == "Close",
)
check(
    "TOTP QR dialog CSS enlarges the QR code and wraps the URI",
    ".totp-qr-view .qr { width: 240px; height: 240px; max-width: 100%; }" in css
    and ".totp-qr-uri {" in css
    and "word-break: break-all" in css
    and ".totp-enroll" not in css,
)
missing = sorted(
    {
        key
        for path in (APP / "templates").glob("*.html")
        for key in i18n.extract_template_keys(path.read_text(encoding="utf-8"))
        if key not in i18n_catalog.TEXT_EN
    }
)
check("All template keys are translated", not missing, str(missing[:5]))
check(
    "Template HTML/Jinja blocks stay balanced",
    oc_html.count("<div") == oc_html.count("</div>")
    and oc_html.count("{% if") == oc_html.count("{% endif %}")
    and oc_html.count("{% for") == oc_html.count("{% endfor %}")
    and oc_html.count("{% call") == oc_html.count("{% endcall %}"),
)
check("product version is 0.8.30", config.PRODUCT_VERSION == "0.8.30", config.PRODUCT_VERSION)

print()
if failures:
    print(f"FAILURES ({len(failures)}): " + "; ".join(failures))
    raise SystemExit(1)
print("All Phase 68 unit tests passed.")
