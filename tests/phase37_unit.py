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
readme = (repo / "README.md").read_text(encoding="utf-8")
ops = (repo / "docs" / "OPERATIONS.md").read_text(encoding="utf-8")
changelog = (repo / "CHANGELOG.md").read_text(encoding="utf-8")

check(
    "SSH hardening still validates sshd config before any reload/activation",
    "sshd -t\n" in install_text
    and "/etc/ssh/sshd_config.d/00-fw01.conf" in install_text
    and "PasswordAuthentication no" in install_text
    and "PermitRootLogin no" in install_text,
)
check(
    "installer no longer unconditionally calls systemctl reload ssh",
    "\nsystemctl reload ssh\n" not in install_text
    and "systemctl reload ssh\n" not in install_text.replace(
        "systemctl reload ssh.service", ""
    ),
)
check(
    "installer handles active ssh.service by reload with safe fallback",
    'if systemctl is-active --quiet ssh.service; then' in install_text
    and "systemctl reload ssh.service" in install_text
    and "systemctl try-restart ssh.service" in install_text,
)
check(
    "installer handles socket-activated SSH without reloading inactive service",
    'elif systemctl is-active --quiet ssh.socket; then' in install_text
    and "ssh.socket aktiv; neue Konfiguration gilt ab der naechsten Verbindung" in install_text
    and 'systemctl enable --now ssh.socket' in install_text,
)
check(
    "installer also supports sshd.service alias and warns instead of aborting",
    'elif systemctl is-active --quiet sshd.service; then' in install_text
    and "systemctl reload sshd.service" in install_text
    and 'SSH-Konfiguration geschrieben (sshd -t ok), aber weder ssh.service noch ssh.socket ist aktiv' in install_text
    and 'SSH configuration written (sshd -t ok), but neither ssh.service nor ssh.socket is active' in install_text,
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
