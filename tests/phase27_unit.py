"""Phase 27 unit tests: editability of OpenConnect LDAP/RADIUS/TOTP/local users."""

from __future__ import annotations

import re
import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
tpl = repo / "webgui" / "app" / "templates" / "openconnect.html"
main_py = repo / "webgui" / "app" / "main.py"
roothelper_py = repo / "webgui" / "app" / "roothelper.py"
oc = (tpl.read_text(encoding="utf-8"))
main = main_py.read_text(encoding="utf-8")
root = roothelper_py.read_text(encoding="utf-8")
failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


check(
    "LDAP mapping: edit link + edit form + update route",
    'edit_ldap_user={{ username|urlencode }}#edit-ldap-user' in oc
    and "ui.dialog('edit-ldap-user'" in oc
    and 'action="/openconnect/ldap/users/update"' in oc
    and 'name="original_username" value="{{ edit_ldap_user.username }}"' in oc
    and 'name="username" value="{{ edit_ldap_user.username }}"' in oc
    and '{% if g.id == edit_ldap_user.group %}selected{% endif %}' in oc
    and '@app.post("/openconnect/ldap/users/update")' in main
    and '"openconnect.ldap.user.update"' in main,
)
check(
    "RADIUS mapping: edit link + edit form + update route",
    'edit_radius_user={{ username|urlencode }}#edit-radius-user' in oc
    and "ui.dialog('edit-radius-user'" in oc
    and 'action="/openconnect/radius/users/update"' in oc
    and 'name="original_username" value="{{ edit_radius_user.username }}"' in oc
    and 'name="username" value="{{ edit_radius_user.username }}"' in oc
    and '{% if g.id == edit_radius_user.group %}selected{% endif %}' in oc
    and '@app.post("/openconnect/radius/users/update")' in main
    and '"openconnect.radius.user.update"' in main,
)
check(
    "TOTP entry: edit link + edit form + update route",
    'edit_totp={{ e.username|urlencode }}#edit-totp' in oc
    and "ui.dialog('edit-totp'" in oc
    and 'action="/openconnect/totp/update"' in oc
    and 'name="original_username" value="{{ edit_totp.username }}"' in oc
    and 'name="username" value="{{ edit_totp.username }}"' in oc
    and 'name="desc" value="{{ edit_totp.desc }}"' in oc
    and 'name="secret" maxlength="128"' in oc
    and '@app.post("/openconnect/totp/update")' in main
    and '"openconnect.totp.update"' in main,
)
check(
    "Local user rename: optional field + update route + helper action",
    'name="new_username"' in oc
    and 'name="username" value="{{ edit_user.username }}" readonly' in oc
    and 'action="/openconnect/users/update"' in oc
    and '"ocserv-user-rename"' in main
    and "def ocserv_user_rename(" in root
    and 'action == "ocserv-user-rename"' in root
    and "TOTP-Eintrag" in root
    and "renamed_to=" in main,
)
check(
    "Template variables wired from page route",
    'edit_ldap_raw = request.query_params.get("edit_ldap_user"' in main
    and 'edit_radius_raw = request.query_params.get("edit_radius_user"' in main
    and 'edit_totp_raw = request.query_params.get("edit_totp"' in main
    and "edit_ldap_user=edit_ldap_user" in main
    and "edit_radius_user=edit_radius_user" in main
    and "edit_totp=edit_totp" in main
    and 'if "tab" not in request.query_params:' in main,
)
check(
    "OpenConnect add panels migrated to dialogs",
    len(re.findall(r'<details class="add-rule"', oc)) == 0
    and "ui.dialog('ldap-user-add'" in oc
    and "ui.dialog('radius-user-add'" in oc
    and "ui.dialog('totp-add'" in oc
    and "ui.dialog('group-rule-add'" in oc,
)
check(
    "openconnect.html tags remain balanced",
    oc.count("<div") == oc.count("</div>")
    and oc.count("<section") == oc.count("</section>")
    and oc.count("<form") == oc.count("</form>")
    and oc.count("<details") == oc.count("</details>"),
)
check(
    "Rename rollback path restores previous local user name",
    main.count('"ocserv-user-rename"') >= 2
    and "Rueckbenennung fehlgeschlagen" in main,
)

print()
if failures:
    print(f"FAILURES ({len(failures)}): " + "; ".join(failures))
    raise SystemExit(1)
print("All Phase 27 unit tests passed.")
