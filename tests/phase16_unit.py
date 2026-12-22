"""Phase 16 unit tests: certificate UI structure + backup allowlist for CSR/chain."""

from __future__ import annotations

import re
import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import configbackup as cfg  # noqa: E402

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


template = (repo / "webgui" / "app" / "templates" / "system.html").read_text(encoding="utf-8")
panel_expected = ["users", "gui", "update", "ntp", "monitoring", "backup", "pki", "certs", "control", "audit"]
starts = [(m.group(1), m.start()) for m in re.finditer(r'<div data-sys-panel="([^"]+)"', template)]
check("10 System-Panels vorhanden", [name for name, _ in starts] == panel_expected, str([n for n, _ in starts]))

chunks: dict[str, str] = {}
valid_panels = True
for index, (name, start) in enumerate(starts):
    end = starts[index + 1][1] if index + 1 < len(starts) else template.index("{% endblock %}")
    chunk = template[start:end]
    depth = 0
    close_at = None
    for match in re.finditer(r"<div\b|</div>", chunk):
        depth += 1 if match.group(0).startswith("<div") else -1
        if depth == 0:
            close_at = match.end()
            break
    trailing = chunk[close_at:].strip() if close_at is not None else "<nicht geschlossen>"
    if depth != 0 or trailing:
        valid_panels = False
    chunks[name] = chunk[:close_at] if close_at is not None else chunk
check("jedes Panel ist sauber geschlossen (keine verirrten divs)", valid_panels)
div_opens = len(re.findall(r"<div\b", template))
div_closes = len(re.findall(r"</div>", template))
check(
    "div-Tags global ausgeglichen",
    div_opens == div_closes,
    f"{div_opens} / {div_closes}",
)
check("ACME nur im PKI-Panel", "Encrypt (ACME, HTTP-01)" in chunks.get("pki", ""))
check(
    "ACME in keinem anderen Panel",
    all("Encrypt (ACME, HTTP-01)" not in chunks[name] for name in panel_expected if name != "pki"),
)

certs = chunks.get("certs", "")
check(
    "Zertifikate-Panel hat einheitlichen Hinzufügen-Button und beide Typ-Buttons",
    '<details class="add-rule" id="add-cert-panel">' in certs
    and '<summary class="btn primary">+ Hinzufügen</summary>' in certs
    and 'data-cert-open="selfsigned"' in certs
    and 'data-cert-open="own"' in certs,
)
check(
    "Zertifikate-Formulare liegen im geschlossenen Add-Panel",
    '<details class="add-rule" id="add-cert-panel">' in certs
    and 'data-cert-form="selfsigned"' in certs
    and 'data-cert-form="own"' in certs
    and '<dialog' not in certs,
)
visible_part = certs.split('<details class="add-rule" id="add-cert-panel">', 1)[0]
check(
    "keine dauerhaft sichtbaren Zertifikatsformulare in der Liste",
    'action="/system/certificates/generate"' not in visible_part
    and 'action="/system/certificates/import"' not in visible_part,
)
def form_chunk(marker: str) -> str:
    attr_at = certs.find(marker)
    if attr_at < 0:
        return ""
    start = certs.rfind("<form", 0, attr_at)
    end = certs.find("</form>", attr_at)
    return certs[start:end] if start >= 0 and end >= 0 else ""


own_form = form_chunk('data-cert-form="own"')
for field in ("csr_pem", "key_pem", "cert_pem", "chain_pem", "name"):
    check(f"Eigenes-Zertifikat-Formular enthält {field}", f'name="{field}"' in own_form)
check(
    "Import-Formular nutzt /system/certificates/import",
    'action="/system/certificates/import"' in own_form,
)
self_form = form_chunk('data-cert-form="selfsigned"')
check(
    "Selbstsigniert-Formular nutzt /system/certificates/generate",
    'action="/system/certificates/generate"' in self_form and 'name="cn"' in self_form,
)

app_js = (repo / "webgui" / "app" / "static" / "app.js").read_text(encoding="utf-8")
check(
    "app.js steuert Zertifikat-Add-Panel",
    'getElementById("add-cert-panel")' in app_js and "data-cert-open" in app_js
    and 'getElementById("add-iface-panel")' in app_js,
)

# Backup allowlist: new certificate store files
for filename in ("req.csr", "chain.pem"):
    path = f"certificates/0123abcd/{filename}"
    check(f"Backup erlaubt {path}", cfg.is_allowed_archive_path(path))
    check(f"Restore erlaubt {path}", cfg.is_restore_path(path))
check("Backup lehnt unbekannte Zertifikatsdatei ab", not cfg.is_allowed_archive_path("certificates/0123abcd/evil.pem"))
check("Backup lehnt ungültige Zertifikats-ID ab", not cfg.is_allowed_archive_path("certificates/XYZ!/req.csr"))
check("Kategorie certificates für req.csr", cfg.category("certificates/0123abcd/req.csr") == "certificates")
check("key.pem als sensibel eingestuft", cfg.classify_sensitive("certificates/0123abcd/key.pem") is True)
check("chain.pem nicht als sensibel eingestuft", cfg.classify_sensitive("certificates/0123abcd/chain.pem") is False)

print()
if failures:
    print(f"FAILURES ({len(failures)}): " + "; ".join(failures))
    raise SystemExit(1)
print("All Phase 16 unit tests passed.")
