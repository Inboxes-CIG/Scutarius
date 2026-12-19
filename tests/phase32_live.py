"""Live test Phase 32: interactive console installer + pre-installation backup."""

from __future__ import annotations

import os
import pty
import re
import select
import subprocess
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
BACKUP_DIR = "/var/backups/scutarius"
LATEST = f"{BACKUP_DIR}/preinstall-latest.tar.gz"
STATE_FILES = (
    "/etc/scutarius/config.json",
    "/etc/scutarius/users.json",
    "/etc/scutarius/ipsec.json",
    "/etc/scutarius/openconnect.json",
    "/etc/ocserv/ocpasswd",
)
FAILURES: list[str] = []
INITIAL: dict = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(
    cmd: list[str],
    timeout: int = 180,
    input_text: str | None = None,
    env: dict | None = None,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=timeout,
        input=input_text,
        env=env,
    )


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path], timeout=30).stdout


def list_backups() -> list[str]:
    proc = run(
        [
            "sudo", "-n", "find", BACKUP_DIR, "-maxdepth", "1",
            "-type", "f", "-name", "preinstall-*.tar.gz", "-printf", "%f\n",
        ],
        timeout=30,
    )
    if proc.returncode != 0:
        return []
    return sorted(line.strip() for line in proc.stdout.splitlines() if line.strip())


def latest_target() -> str:
    proc = run(["sudo", "-n", "readlink", LATEST], timeout=30)
    return proc.stdout.strip() if proc.returncode == 0 else ""


def sudo_env(values: dict[str, str]) -> list[str]:
    cmd = ["sudo", "-n", "env"]
    for key, value in values.items():
        cmd.append(f"{key}={value}")
    cmd += ["bash", "provision/install.sh"]
    return cmd


def cleanup() -> None:
    if not INITIAL:
        return
    try:
        for name in INITIAL.get("created_backups", []):
            run(["sudo", "-n", "rm", "-f", f"{BACKUP_DIR}/{name}"], timeout=30)
        if INITIAL.get("had_latest") and INITIAL.get("latest_before"):
            run(
                ["sudo", "-n", "ln", "-sfn", INITIAL["latest_before"], LATEST],
                timeout=30,
            )
        elif not INITIAL.get("had_latest"):
            run(["sudo", "-n", "rm", "-f", LATEST], timeout=30)
    except Exception as exc:  # noqa: BLE001
        print(f"WARN backup cleanup failed: {exc}")


def hover_iface() -> tuple[str, str, str, str]:
    return ("wan0", "lan0", "192.168.56.10", "192.168.56.0/24")


def main() -> int:
    for path in STATE_FILES:
        INITIAL[path] = sudo_read(path)
    initial_backups = list_backups()
    INITIAL["had_latest"] = bool(latest_target())
    INITIAL["latest_before"] = latest_target()
    INITIAL["created_backups"] = []
    created: list[str] = []
    try:
        # ------------------------------------------------------------ syntax/help
        for script in ("provision/install.sh", "provision/console_wizard.sh"):
            proc = run(["bash", "-n", script], timeout=30)
            check(f"bash syntax ok: {script}", proc.returncode == 0, proc.stderr[:300])
        help_proc = run(["sudo", "-n", "bash", "provision/install.sh", "--help"], timeout=30)
        check(
            "installer --help documents interactive, dry-run and backup-only",
            help_proc.returncode == 0
            and "interaktive Konsolen-Assistent" in help_proc.stdout
            and "--interactive" in help_proc.stdout
            and "--non-interactive" in help_proc.stdout
            and "--dry-run" in help_proc.stdout
            and "--backup-only" in help_proc.stdout
            and "preinstall-" in help_proc.stdout,
            help_proc.stdout[:500],
        )

        # --------------------------------------------------------- backup-only
        backup_proc = run(
            ["sudo", "-n", "bash", "provision/install.sh", "--backup-only"], timeout=180
        )
        match = re.search(
            r"Pre-Installations-Backup:\s+(/var/backups/scutarius/preinstall-\d{8}-\d{6}(?:-\d+)?\.tar\.gz)",
            backup_proc.stdout,
        )
        check(
            "--backup-only creates pre-installation archive and prints path",
            backup_proc.returncode == 0 and match is not None,
            f"rc={backup_proc.returncode} out={backup_proc.stdout[-500:]} err={backup_proc.stderr[-300:]}",
        )
        backup_file = match.group(1) if match else ""
        if backup_file:
            INITIAL["created_backups"].append(Path(backup_file).name)
            created.append(backup_file)
            mode_proc = run(
                ["sudo", "-n", "stat", "-c", "%a %U:%G %s", backup_file], timeout=30
            )
            parts = mode_proc.stdout.strip().split()
            check(
                "pre-install backup is 0600 root:root and non-trivial",
                len(parts) == 3
                and parts[0] == "600"
                and parts[1] == "root:root"
                and int(parts[2]) > 1000,
                mode_proc.stdout,
            )
            check(
                "preinstall-latest symlink points to the new backup",
                latest_target() == Path(backup_file).name,
                f"latest={latest_target()}",
            )
            tar_proc = run(["sudo", "-n", "tar", "-tzf", backup_file], timeout=60)
            names = [line for line in tar_proc.stdout.splitlines() if line]
            expected = [
                "etc/scutarius/config.json",
                "etc/scutarius/users.json",
                "etc/ocserv/ocpasswd",
                "etc/swanctl/conf.d/30-scutarius-s2s.conf",
                "etc/strongswan.d/scutarius.conf",
                "etc/netplan/",
            ]
            check(
                "backup contains Scutarius state, VPN/system config and netplan",
                tar_proc.returncode == 0
                and all(any(n == e or n.startswith(e) for n in names) for e in expected)
                and any(n.startswith("etc/scutarius/pki/") for n in names)
                and any(n.startswith("var/lib/extrausers/") for n in names)
                and all(not n.startswith("/") and ".." not in n.split("/") for n in names),
                f"count={len(names)} sample={names[:15]}",
            )
            check(
                "backup-only leaves state files unchanged",
                all(sudo_read(path) == INITIAL[path] for path in STATE_FILES),
            )

        # ------------------------------------------- non-interactive dry-run
        backups_before_dry = list_backups()
        dry = run(
            ["sudo", "-n", "bash", "provision/install.sh", "--non-interactive", "--dry-run"],
            timeout=60,
        )
        check(
            "non-interactive --dry-run validates defaults and prints summary",
            dry.returncode == 0
            and "Scutarius - Installationszusammenfassung" in dry.stdout
            and "Hostname / FQDN" in dry.stdout
            and "WAN-Interface" in dry.stdout
            and "LAN-IP / Netz" in dry.stdout
            and "Pre-Installations-Backup" in dry.stdout
            and "Dry-Run: keine Pakete installiert und keine Dateien geaendert" in dry.stdout,
            f"rc={dry.returncode} out={dry.stdout[-700:]} err={dry.stderr[-300:]}",
        )
        check(
            "dry-run creates no backup",
            list_backups() == backups_before_dry,
            f"before={backups_before_dry} after={list_backups()}",
        )

        # --------------------------------------- custom env non-interactive
        wan_if, lan_if, lan_ip, lan_net = hover_iface()
        custom_env = {
            "WAN_IF": wan_if,
            "LAN_IF": lan_if,
            "LAN_IP": lan_ip,
            "LAN_NET": lan_net,
            "SCUTARIUS_HOSTNAME": "p32fw",
            "SCUTARIUS_FQDN": "p32fw.example.lan",
            "GUI_PORT": "9443",
            "WG_NET": "10.77.0.0/24",
            "WG_PORT": "51821",
            "ADMIN_USER": "p32admin",
            "ADMIN_PASS": "P32Admin!Pass",
            "IPSEC_PSK": "P32PSK!Secret",
        }
        custom = run(sudo_env(custom_env) + ["--non-interactive", "--dry-run"], timeout=60)
        check(
            "custom environment values appear in non-interactive summary",
            custom.returncode == 0
            and "p32fw / p32fw.example.lan" in custom.stdout
            and "https://192.168.56.10:9443" in custom.stdout
            and "10.77.0.0/24, UDP 51821" in custom.stdout
            and "p32admin (Passwort manuell gesetzt)" in custom.stdout
            and "IPsec-PSK             : manuell gesetzt" in custom.stdout
            and "kein Standardbenutzer" in custom.stdout,
            custom.stdout[-800:],
        )

        bad_env = dict(custom_env)
        bad_env["LAN_IP"] = "10.99.0.5"
        bad_env["LAN_NET"] = "192.168.56.0/24"
        bad = run(sudo_env(bad_env) + ["--non-interactive", "--dry-run"], timeout=60)
        check(
            "invalid non-interactive LAN IP is rejected before backup/install",
            bad.returncode != 0
            and "liegt nicht in LAN-Netz" in (bad.stdout + bad.stderr)
            and list_backups() == backups_before_dry,
            (bad.stdout + bad.stderr)[-500:],
        )
        bad_gui_env = dict(custom_env)
        bad_gui_env["GUI_PORT"] = "443"
        bad_gui = run(sudo_env(bad_gui_env) + ["--non-interactive", "--dry-run"], timeout=60)
        check(
            "invalid GUI port 443 is rejected",
            bad_gui.returncode != 0 and "GUI-Port" in (bad_gui.stdout + bad_gui.stderr),
            (bad_gui.stdout + bad_gui.stderr)[-300:],
        )

        # ------------------------------------------ interactive dry-run input
        answers = "\n".join(
            [
                "bad name",          # hostname invalid -> retry
                "p32fw",             # hostname
                "p32fw.example.lan", # fqdn
                "wan0",              # WAN
                "lan0",              # LAN
                "192.168.56.10",     # LAN IP
                "192.168.56.0/24",   # LAN net
                "443",               # GUI port invalid -> retry
                "9443",              # GUI port
                "192.168.56.0/24",   # WG net overlaps LAN -> retry
                "10.77.0.0/24",      # WG net
                "notaport",          # WG port invalid -> retry
                "51821",             # WG port
                "p32admin",          # admin user
                "short",             # admin pass too short -> retry
                "P32Admin!Pass",     # admin pass
                "P32Admin!Pass",     # confirm
                "short",             # IPsec PSK too short -> retry
                "P32PSK!Secret",     # IPsec PSK
                "P32PSK!Secret",     # confirm
            ]
        ) + "\n"
        interactive = run(
            ["sudo", "-n", "bash", "provision/install.sh", "--interactive", "--dry-run"],
            input_text=answers,
            timeout=60,
        )
        out = interactive.stdout
        check(
            "interactive wizard re-prompts invalid inputs and accepts corrections",
            interactive.returncode == 0
            and "Ungueltiger Hostname" in out
            and "Port muss zwischen 1024 und 65535" in out
            and "Privates IPv4-Netz" in out
            and "Port muss zwischen 1 und 65535" in out
            and out.count("Mindestens 8 Zeichen erforderlich") >= 2
            and "Eingaben stimmen nicht ueberein" not in out,
            out[-1200:],
        )
        check(
            "interactive summary reflects all custom choices",
            interactive.returncode == 0
            and "p32fw / p32fw.example.lan" in out
            and "WAN-Interface         : wan0" in out
            and "LAN-Interface         : lan0" in out
            and "LAN-IP / Netz         : 192.168.56.10 / 192.168.56.0/24" in out
            and "https://192.168.56.10:9443" in out
            and "10.77.0.0/24, UDP 51821" in out
            and "p32admin (Passwort manuell gesetzt)" in out
            and "IPsec-PSK             : manuell gesetzt" in out
            and "kein Standardbenutzer" in out
            and "Dry-Run: keine Pakete installiert und keine Dateien geaendert" in out,
            out[-1000:],
        )
        check(
            "interactive dry-run creates no backup and changes no state",
            list_backups() == backups_before_dry
            and all(sudo_read(path) == INITIAL[path] for path in STATE_FILES),
        )

        # ---------------------------------------------------- PTY auto wizard
        master, slave = pty.openpty()
        proc = subprocess.Popen(
            ["sudo", "-n", "bash", "provision/install.sh", "--dry-run"],
            cwd=str(REPO),
            stdin=slave,
            stdout=slave,
            stderr=slave,
            close_fds=True,
        )
        os.close(slave)
        os.write(master, ("\n" * 12).encode())
        chunks: list[bytes] = []
        deadline = time.time() + 45
        try:
            while time.time() < deadline:
                ready, _, _ = select.select([master], [], [], 0.2)
                if ready:
                    try:
                        data = os.read(master, 65536)
                    except OSError:
                        data = b""
                    if data:
                        chunks.append(data)
                if proc.poll() is not None:
                    while True:
                        ready, _, _ = select.select([master], [], [], 0.1)
                        if not ready:
                            break
                        try:
                            data = os.read(master, 65536)
                        except OSError:
                            break
                        if not data:
                            break
                        chunks.append(data)
                    break
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        finally:
            os.close(master)
        pty_out = b"".join(chunks).decode("utf-8", "replace")
        check(
            "TTY launch automatically starts interactive wizard and dry-run",
            proc.returncode == 0
            and "Willkommen beim Scutarius-Installer" in pty_out
            and "Erkannte Netzwerk-Interfaces" in pty_out
            and "Scutarius - Installationszusammenfassung" in pty_out
            and "Dry-Run: keine Pakete installiert" in pty_out,
            f"rc={proc.returncode} out={pty_out[-1000:]}",
        )
        check(
            "auto-wizard dry-run creates no backup and state unchanged",
            list_backups() == backups_before_dry
            and all(sudo_read(path) == INITIAL[path] for path in STATE_FILES),
        )
    finally:
        cleanup()

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 32 live tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
