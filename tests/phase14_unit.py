"""Phase 14 unit tests: ACME state/validation/args, migration."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import acme as acme  # noqa: E402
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
    except acme.AcmeError as exc:
        check(name, True, str(exc))
    else:
        check(name, False, "kein AcmeError")


# ---------------------------------------------------------------- defaults
check(
    "default state",
    acme.default_state()
    == {
        "version": 1,
        "email": "",
        "domains": [],
        "key_type": "rsa2048",
        "server": "production",
        "agree_tos": False,
        "targets": {"gui": True, "ocserv": True},
        "last_run": 0,
        "last_error": "",
        "last_deploy": 0,
    },
)
check("normalize empty = default", acme.normalize_state({}) == acme.default_state())
check("normalize None = default-ish", acme.normalize_state(None)["domains"] == [])

# ---------------------------------------------------------------- domains
check("domain ok lowercased", acme.normalize_domain("VPN.Example.ORG") == "vpn.example.org")
check("domain subdomain ok", acme.normalize_domain("fw01.vpn.example.org") == "fw01.vpn.example.org")
expect_error("wildcard rejected", lambda: acme.normalize_domain("*.example.org"))
expect_error("ip rejected", lambda: acme.normalize_domain("192.168.56.10"))
expect_error("ipv6 rejected", lambda: acme.normalize_domain("fd00:88::1"))
expect_error("single label rejected", lambda: acme.normalize_domain("fw01"))
expect_error("injection rejected", lambda: acme.normalize_domain("example.org;id"))
expect_error("space rejected", lambda: acme.normalize_domain("bad host.example"))
check(
    "domains split + dedup",
    acme.normalize_domains("vpn.example.org, fw01.example.org\nvpn.example.org") == ["vpn.example.org", "fw01.example.org"],
)
expect_error("too many domains rejected", lambda: acme.normalize_domains([f"h{i}.example.org" for i in range(11)]))
expect_error("domains wrong type rejected", lambda: acme.normalize_domains(42))

# ------------------------------------------------------------------ email
check("email ok", acme.normalize_email("Admin@Example.org") == "Admin@Example.org")
check("email empty ok (state)", acme.normalize_email("") == "")
expect_error("email invalid rejected", lambda: acme.normalize_email("not-an-email"))
expect_error("email no tld rejected", lambda: acme.normalize_email("a@localhost"))

# ------------------------------------------------------------------- state
state = acme.normalize_state(
    {
        "email": "admin@example.org",
        "domains": ["vpn.example.org"],
        "key_type": "ECDSA256",
        "server": "STAGING",
        "agree_tos": "on",
        "targets": {"gui": "on", "ocserv": ""},
        "last_run": "123",
        "last_error": "boom",
        "last_deploy": 456,
    }
)
check(
    "normalize_state fields",
    state["key_type"] == "ecdsa256"
    and state["server"] == "staging"
    and state["agree_tos"] is True
    and state["targets"] == {"gui": True, "ocserv": False}
    and state["last_run"] == 123
    and state["last_deploy"] == 456,
    str(state),
)
expect_error("bad key type rejected", lambda: acme.normalize_state({"key_type": "ed25519"}))
expect_error("bad server rejected", lambda: acme.normalize_state({"server": "acme.local"}))
expect_error("targets not dict rejected", lambda: acme.normalize_state({"targets": "gui"}))
expect_error("state not dict rejected", lambda: acme.normalize_state("x"))

# ------------------------------------------------------------ issue ready
expect_error("issue without domains rejected", lambda: acme.validate_issue_ready(acme.default_state()))
expect_error(
    "issue without email rejected",
    lambda: acme.validate_issue_ready({**state, "email": ""}),
)
expect_error(
    "issue without tos rejected",
    lambda: acme.validate_issue_ready({**state, "agree_tos": False}),
)
try:
    acme.validate_issue_ready(state)
    check("issue ready ok", True)
except acme.AcmeError as exc:
    check("issue ready ok", False, str(exc))

# -------------------------------------------------------------------- args
args = acme.build_issue_args(state)
check(
    "issue args staging+ecdsa256+domains",
    args[:3] == ["certbot", "certonly", "--standalone"]
    and "--preferred-challenges" in args and "http" in args
    and "--server" in args and acme.SERVERS["staging"] in args
    and "--email" in args and "admin@example.org" in args
    and "--cert-name" in args and "vpn.example.org" in args
    and "--elliptic-curve-key-size" in args and "256" in args
    and "-d" in args,
    str(args),
)
args_rsa = acme.build_issue_args({**state, "key_type": "rsa4096", "server": "production", "domains": ["a.example.org", "b.example.org"]})
check(
    "issue args rsa4096 production multi-domain",
    "--rsa-key-size" in args_rsa and "4096" in args_rsa
    and acme.SERVERS["production"] in args_rsa
    and args_rsa.count("-d") == 2
    and "--deploy-hook" not in args_rsa,
    str(args_rsa),
)
renew_args = acme.build_renew_args(state, False)
check(
    "renew args",
    renew_args == ["certbot", "renew", "--non-interactive", "--cert-name", "vpn.example.org"],
    str(renew_args),
)
check("renew dry-run arg", "--dry-run" in acme.build_renew_args(state, True))
expect_error("renew without domain rejected", lambda: acme.build_renew_args(acme.default_state()))
expect_error("issue args not ready rejected", lambda: acme.build_issue_args(acme.default_state()))
check("primary domain", acme.primary_domain(state) == "vpn.example.org")
check("primary empty", acme.primary_domain(acme.default_state()) == "")
check("live_dir", acme.live_dir("vpn.example.org") == "/etc/letsencrypt/live/vpn.example.org")
summ = acme.summary(state, {"valid": True})
check(
    "summary",
    summ["primary"] == "vpn.example.org" and summ["cert_exists"] is True and summ["targets"] == {"gui": True, "ocserv": False},
    str(summ),
)

# --------------------------------------------------------------- migration
with tempfile.TemporaryDirectory(prefix="scutarius-p14-mig-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 14}), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    mig = json.loads((state_dir / "acme.json").read_text(encoding="utf-8"))
    check(
        "migration v15 bumps schema + creates acme defaults",
        version == migrations.CURRENT_SCHEMA >= 15 and mig == acme.default_state(),
        str(mig),
    )

with tempfile.TemporaryDirectory(prefix="scutarius-p14-mig-existing-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 14}), encoding="utf-8")
    existing = acme.normalize_state({**acme.default_state(), "email": "a@example.org", "domains": ["vpn.example.org"], "agree_tos": True})
    (state_dir / "acme.json").write_text(json.dumps(existing), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    preserved = json.loads((state_dir / "acme.json").read_text(encoding="utf-8"))
    check(
        "migration v15 preserves existing acme state",
        version == migrations.CURRENT_SCHEMA and preserved == existing,
        str(preserved),
    )

with tempfile.TemporaryDirectory(prefix="scutarius-p14-mig0-") as tmp:
    state_dir = Path(tmp)
    version = migrations.ensure_current(state_dir)
    check(
        "migration from scratch schema 15 + acme defaults",
        version == migrations.CURRENT_SCHEMA >= 15
        and json.loads((state_dir / "acme.json").read_text(encoding="utf-8")) == acme.default_state(),
    )

print()
if failures:
    print("FAILURES:", ", ".join(failures))
    raise SystemExit(1)
print("All Phase 14 unit tests passed.")
