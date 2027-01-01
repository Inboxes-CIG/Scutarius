"""Phase 96 unit tests: cluster follow-up fixes and two-node setup guide."""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import cluster as cl  # noqa: E402
import config  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def main() -> int:
    readme_de = (REPO / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO / "README.en.md").read_text(encoding="utf-8")
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    guide = (REPO / "docs" / "CLUSTER-SETUP.md").read_text(encoding="utf-8")
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    interfaces_py = (APP / "interfaces.py").read_text(encoding="utf-8")
    cluster_py = (APP / "cluster.py").read_text(encoding="utf-8")
    ui_js = (APP / "static" / "ui.js").read_text(encoding="utf-8")
    install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
    verify_sh = (REPO / "provision" / "verify.sh").read_text(encoding="utf-8")
    notify = (REPO / "provision" / "helper" / "scutarius-vrrp-notify").read_text(encoding="utf-8")
    notify_stop = (REPO / "provision" / "helper" / "scutarius-vrrp-notify-stop").read_text(encoding="utf-8")

    check("product version is 0.8.63", config.PRODUCT_VERSION == "0.8.63", config.PRODUCT_VERSION)
    check(
        "README files document 0.8.63",
        "`0.8.63`" in readme_de and "`0.8.63`" in readme_en,
    )
    check(
        "changelog records release 0.8.63 / Phase 96",
        "## 0.8.63 - " in changelog
        and "Phase 96" in changelog
        and "docs/CLUSTER-SETUP.md" in changelog
        and "## 0.8.56 - " in changelog,
    )
    check(
        "agenda records Phase 96 / 0.8.63",
        "Phase 96" in agenda and "0.8.63" in agenda and "Phasen 0–101" in agenda,
    )
    for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md"):
        text = (REPO / "docs" / name).read_text(encoding="utf-8")
        check(f"docs/{name} documents Phase 96", "Phase 96" in text and "0.8.63" in text)

    check(
        "two-node guide covers setup, tests, fixes and limits",
        all(
            marker in guide
            for marker in (
                "fw01",
                "fw02",
                "sync0",
                "10.99.0.10",
                "10.99.0.11",
                "192.168.56.50",
                "cluster-switch",
                "conntrackd -c",
                "verify.sh",
                "Rollierendes Update",
                "Gefundene und behobene Fehler",
                "Grenzen des Testaufbaus",
                "phase95-v0.8.56",
            )
        ),
    )
    check(
        "stop helper is detached and forces backup",
        "systemd-run" in notify_stop
        and "SCUTARIUS_CLUSTER_FORCE_BACKUP=1" in notify_stop
        and "systemd-run" not in notify,
    )
    check(
        "keepalived renders dedicated stop/fault helper",
        "notify_fault /usr/local/sbin/scutarius-vrrp-notify-stop" in interfaces_py
        and "notify_stop /usr/local/sbin/scutarius-vrrp-notify-stop" in interfaces_py
        and "notify_stop /usr/local/sbin/scutarius-vrrp-notify stop" not in interfaces_py,
    )
    check(
        "known_hosts renderer rewrites host to effective sync peer",
        "effective_peer_ip(state)" in cluster_py
        and "10.99.0.11 ssh-ed25519" in cl.render_known_hosts(
            {
                "peer_host": "192.168.56.12",
                "sync_peer_ip": "10.99.0.11",
                "peer_host_key": "192.168.56.12 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG2ecE+CAaPZLAdepxJu6fYHVb6ZORXtYu7Cfbsx7hXR",
            }
        ),
    )
    check(
        "root helper carries cluster failover fixes",
        "def _cluster_conntrackd_transition" in root_py
        and '[["-c"], ["-f"], ["-R"], ["-B"]]' in root_py
        and 'if local_priority >= peer_priority:' in root_py
        and '"vrrp_priorities"' in root_py
        and "services = _cluster_services_sync(interfaces_state)" in root_py
        and 'applied.append("cluster-services")' in root_py
        and 'result["receiver_node_id"]' in root_py,
    )
    check(
        "UI guard marker and cluster-role-aware verify.sh",
        'data-ds-guard-disabled' in ui_js
        and "dnsmasq im Cluster-Standby deaktiviert" in verify_sh
        and "scutarius-vrrp-notify-stop" in verify_sh
        and "scutarius-vrrp-notify-stop" in install_sh,
    )

    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + ", ".join(FAILURES))
        return 1
    print("All Phase 96 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
