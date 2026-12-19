"""Phase 31 unit tests: no default OpenConnect user in provisioning or UI."""

from __future__ import annotations

import re
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
install_text = (repo / "provision" / "install.sh").read_text(encoding="utf-8")
verify_text = (repo / "provision" / "verify.sh").read_text(encoding="utf-8")
root_text = (repo / "webgui" / "app" / "roothelper.py").read_text(encoding="utf-8")
oc_text = (repo / "webgui" / "app" / "openconnect.py").read_text(encoding="utf-8")
tpl_text = (repo / "webgui" / "app" / "templates" / "openconnect.html").read_text(encoding="utf-8")
readme = (repo / "README.md").read_text(encoding="utf-8")
FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


check(
    "install.sh defines no default OpenConnect user/password variables",
    "OC_USER" not in install_text
    and "OC_PASS" not in install_text
    and "vpnuser" not in install_text
    and "ocpasswd -c" not in install_text
    and "SHOW_OC_PASS" not in install_text,
)
check(
    "install.sh creates an empty ocpasswd only when missing and preserves existing users",
    "# No default OpenConnect user is created" in install_text
    and "if [[ ! -e /etc/ocserv/ocpasswd ]]; then" in install_text
    and "install -m 0640 -o root -g ocserv /dev/null /etc/ocserv/ocpasswd" in install_text
    and "else\n    chown root:ocserv /etc/ocserv/ocpasswd" in install_text
    and "keine Standard-Benutzer; Konten in der WebGUI anlegen" in install_text,
)
check(
    "install.sh has no OpenConnect default password generation left",
    "OC_PASS_GENERATED" not in install_text
    and "OCPASSWD_EXISTED" not in install_text
    and "validate_secret OC_PASS" not in install_text
    and "validate_secret ADMIN_PASS" in install_text
    and "validate_secret IPSEC_PSK" in install_text,
)
check(
    "root helper empty-passwd initializer never creates a user",
    "def _ensure_ocserv_passwd() -> None:" in root_text
    and 'if not OCSERV_PASSWD.exists():\n        write_file(OCSERV_PASSWD, "", 0o640)' in root_text
    and "vpnuser" not in root_text,
)
check(
    "OpenConnect module has no default user",
    "vpnuser" not in oc_text and "default_user" not in oc_text,
)
check(
    "OpenConnect GUI no longer advertises or prefills a default user",
    "Standardbenutzer nach dem Provisioning" not in tpl_text
    and 'placeholder="vpnuser"' not in tpl_text
    and "kein Standard-Benutzer" in tpl_text
    and tpl_text.count("<form") == tpl_text.count("</form>")
    and tpl_text.count("<section") == tpl_text.count("</section>")
    and tpl_text.count("<div") == tpl_text.count("</div>")
    and tpl_text.count("<details") == tpl_text.count("</details>"),
)
check(
    "verify.sh accepts empty ocpasswd and no longer requires vpnuser",
    "kein Standard-Benutzer in ocpasswd" in verify_text
    and "NSS-Gruppenbindung vpnuser" not in verify_text
    and "grep -q '^vpnuser:'" not in verify_text
    and "if [[ -f /etc/ocserv/ocpasswd ]]; then" in verify_text,
)
check(
    "README installation reference has no default OpenConnect credentials",
    "OC_USER" not in readme
    and "OC_PASS" not in readme
    and "Benutzer: vpnuser" not in readme,
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 31 unit tests passed.")
