"""Phase 71 unit tests: IPsec builder/labels, TOTP auto-secret, large DNS sources."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import dnsfilter as dnsf  # noqa: E402
import ipsecprofiles as ipm  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


# ------------------------------------------------------------ DNS large files
with tempfile.TemporaryDirectory() as tmp:
    tmp_path = Path(tmp)
    data_file = tmp_path / "bigsrc1-12345678.txt"
    data_file.write_text("one.test\ntwo.test\nallowed.test\n", encoding="utf-8")
    src = {
        "id": "bigsrc1",
        "name": "Big Source",
        "url": "https://example.org/list.txt",
        "enabled": True,
        "domains": [],
        "domains_file": "bigsrc1-12345678.txt",
        "domain_count": 3,
    }
    normalized = dnsf.normalize_source(src)
    check(
        "file-backed DNS source normalizes metadata",
        normalized["domains"] == []
        and normalized["domains_file"] == "bigsrc1-12345678.txt"
        and normalized["domain_count"] == 3,
        str(normalized),
    )
    state = dnsf.normalize_state(
        {
            "enabled": True,
            "mode": "nxdomain",
            "custom_block": ["custom.test"],
            "custom_allow": ["allowed.test"],
            "sources": [src],
        }
    )
    text = dnsf.render_filter_conf(state, tmp_path)
    check(
        "file-backed DNS source renders streamed rules respecting allowlist",
        "local=/custom.test/" in text
        and "local=/one.test/" in text
        and "local=/two.test/" in text
        and "local=/allowed.test/" not in text
        and "server=/allowed.test/#" in text
        and "# Modus: nxdomain - 4 Sperrdomains" in text,
        text[:600],
    )
    summ = dnsf.summary(state)
    check(
        "DNS summary counts file-backed domains",
        summ["source_domains"] == 3 and summ["effective_blocked"] == 4 and summ["sources"] == 1,
        str(summ),
    )
    try:
        dnsf.normalize_source({**src, "domains_file": "../evil.txt"})
    except dnsf.DnsFilterError:
        pass
    else:
        check("unsafe source file name rejected", False)

# ------------------------------------------------------------ IPsec builder/labels
check(
    "IPsec builder option catalog and start labels exist",
    ipm.START_ACTION_LABELS == {"trap": "Auto", "start": "Always-On", "none": "Receiver"}
    and "aes256gcm16" in ipm.BUILDER_ENCRYPTIONS
    and "aes256gcm16" in ipm.BUILDER_AEAD_ENCRYPTIONS
    and "sha256" in ipm.BUILDER_INTEGRITIES
    and "prfsha256" in ipm.BUILDER_PRFS
    and "modp2048" in ipm.BUILDER_DH_GROUPS,
)
ipsec_html = (APP / "templates" / "ipsec.html").read_text(encoding="utf-8")
proposal_form = (APP / "templates" / "ipsec_proposal_form.html").read_text(encoding="utf-8")
profile_form = (APP / "templates" / "ipsec_profile_form.html").read_text(encoding="utf-8")
s2s_form = (APP / "templates" / "s2s_form.html").read_text(encoding="utf-8")
app_js = (APP / "static" / "app.js").read_text(encoding="utf-8")
check(
    "IPsec proposals are split into separate IKE and ESP lists",
    "IKE-Proposals" in ipsec_html
    and "ESP-Proposals" in ipsec_html
    and "dialog=proposal-add&amp;kind=ike" in ipsec_html
    and "dialog=proposal-add&amp;kind=esp" in ipsec_html
    and "IKE-SA / Phase 1" in ipsec_html
    and "ESP / CHILD-SA / Phase 2" in ipsec_html,
)
check(
    "Proposal dialog uses combination builder with ordered list",
    'data-ipsec-proposal-builder' in ipsec_html
    and 'data-ipsec-combo-list' in proposal_form
    and 'data-builder-field="encryption"' in proposal_form
    and 'data-builder-field="integrity"' in proposal_form
    and 'data-builder-field="prf"' in proposal_form
    and 'data-builder-field="dh"' in proposal_form
    and "Kombination hinzufügen" in proposal_form
    and "data-ipsec-builder-add" in proposal_form
    and "data-ipsec-proposal-builder" in app_js
    and 'parseCombo' in app_js
    and "rowValues" in app_js,
)
check(
    "Start action and MOBIKE/Mobility labels are used consistently",
    ">Auto</option>" in profile_form
    and ">Always-On</option>" in profile_form
    and ">Receiver</option>" in profile_form
    and "MOBIKE/Mobility (nur IKEv2)" in profile_form
    and ">Auto</option>" in s2s_form
    and ">Always-On</option>" in s2s_form
    and ">Receiver</option>" in s2s_form
    and "MOBIKE/Mobility (nur IKEv2)" in s2s_form
    and "MOBIKE/Mobility {{ 'an' if p.mobike else 'aus' }}" in ipsec_html
    and "DPD / Start / MOBIKE/Mobility" in ipsec_html
    and "start_action_label" in (APP / "main.py").read_text(encoding="utf-8"),
)

# ------------------------------------------------------------ TOTP auto-secret
helper_py = (REPO / "provision" / "helper" / "scutarius-vpn-auth").read_text(encoding="utf-8")
oc_html = (APP / "templates" / "openconnect.html").read_text(encoding="utf-8")
main_py = (APP / "main.py").read_text(encoding="utf-8")
root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
check(
    "PAM helper enforces TOTP automatically when a user secret exists",
    "user_totp_required = isinstance(secret, str) and bool(secret)" in helper_py
    and "or user_totp_required" in helper_py
    and "group_select_enabled and any_totp_required" in helper_py,
)
check(
    "OpenConnect UI shows automatic 2FA status",
    "totp_user_keys" in main_py
    and "totp_user_keys=totp_user_keys" in main_py
    and 'totp_user_keys %} <span class="ds-badge ds-badge--warn">2FA</span>' in oc_html
    and "Secret = 2FA automatisch" in oc_html
    and "automatisch Pflicht, sobald hier ein" in oc_html,
)

# ------------------------------------------------------------ DNS helper wiring
check(
    "Root helper streams large DNS sources and file-backed apply",
    "def _dns_filter_fetch_one(" in root_py
    and "for raw_line in resp:" in root_py
    and "dnsfmod.INLINE_DOMAIN_LIMIT" in root_py
    and '"domains_file": final_name' in root_py
    and "def iter_filter_lines" in (APP / "dnsfilter.py").read_text(encoding="utf-8")
    and "def _dns_filter_source_dir(" in root_py
    and "if file_backed:" in root_py
    and "_dnsmasq_test_file(render_file, timeout=600)" in root_py
    and "timeout=1800" in main_py
    and 'source["domains_file"] = domains_file' in root_py
    and "def dns_filter_update_start(" in root_py
    and "def dns_filter_update_run(" in root_py
    and "dns-filter-update-start" in main_py
    and "s.domain_count" in (APP / "templates" / "dnsfilter_panel.html").read_text(encoding="utf-8"),
)

check("product version is 0.8.43", config.PRODUCT_VERSION == "0.8.43", config.PRODUCT_VERSION)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 71 unit tests passed.")
