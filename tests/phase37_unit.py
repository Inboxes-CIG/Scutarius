"""Phase 37 unit tests: installer SSH hardening with socket-activated SSH (Ubuntu 26.04)."""

from __future__ import annotations

from pathlib import Path

repo = Path(__file__).resolve().parent.parent
FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


install_text = (repo / "provision" / "install.sh").read_text(encoding="utf-8")
verify_text = (repo / "provision" / "verify.sh").read_text(encoding="utf-8")
root_text = (repo / "webgui" / "app" / "roothelper.py").read_text(encoding="utf-8")
ssh_text = (repo / "webgui" / "app" / "sshconfig.py").read_text(encoding="utf-8")
readme = (repo / "README.md").read_text(encoding="utf-8")
ops = (repo / "docs" / "OPERATIONS.md").read_text(encoding="utf-8")
changelog = (repo / "CHANGELOG.md").read_text(encoding="utf-8")

check(
    "SSH hardening still validates sshd config before any reload/activation",
    'run(["sshd", *args], timeout=20)' in root_text
    and 'SSHD_CONFIG = Path(sshmod.CONFIG_FILE)' in root_text
    and 'check = _sshd_command(["-t"])' in root_text
    and "/etc/ssh/sshd_config.d/00-fw01.conf" in ssh_text
    and "PasswordAuthentication {password_auth}" in ssh_text
    and "PermitRootLogin no" in ssh_text
    and "scutarius-root ssh-apply" in install_text,
)
check(
    "installer no longer unconditionally calls systemctl reload ssh",
    "\nsystemctl reload ssh\n" not in install_text
    and "systemctl reload ssh\n" not in install_text.replace(
        "systemctl reload ssh.service", ""
    ),
)
check(
    "helper handles active ssh.service by reload with safe fallback",
    'service_state("ssh.service") == "active"' in root_text
    and 'run(["systemctl", "reload", "ssh.service"], timeout=20)' in root_text
    and 'run(["systemctl", "try-restart", "ssh.service"], timeout=20)' in root_text,
)
check(
    "helper handles socket-activated SSH without reloading inactive service",
    'service_state("ssh.socket") == "active"' in root_text
    and "Socket activation: the next SSH connection reads the new config." in root_text
    and 'run(["systemctl", "enable", "--now", "ssh.socket"], timeout=30)' in root_text,
)
check(
    "helper also supports sshd.service alias and warns instead of aborting",
    'service_state("sshd.service") == "active"' in root_text
    and 'run(["systemctl", "reload", "sshd.service"], timeout=20)' in root_text
    and 'run(["systemctl", "try-restart", "sshd.service"], timeout=20)' in root_text
    and 'SSH-Konfiguration konnte nicht angewendet werden' in install_text
    and 'SSH configuration could not be applied' in install_text,
)
check(
    "verify.sh accepts ssh.service or ssh.socket as active SSH",
    'SSH_SERVICE_STATE=$(systemctl is-active ssh.service 2>/dev/null || true)' in verify_text
    and 'SSH_SOCKET_STATE=$(systemctl is-active ssh.socket 2>/dev/null || true)' in verify_text
    and '[[ $SSH_SERVICE_STATE = active || $SSH_SOCKET_STATE = active ]]' in verify_text
    and 'for unit in nftables suricata scutarius fail2ban; do' in verify_text,
)
check(
    "docs/changelog record the SSH socket-activation fix",
    "ssh.socket" in ops
    and "ssh.service" in ops
    and "ssh.socket" in changelog
    and "SSH-Passwortanmeldung" in readme,
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 37 unit tests passed.")
