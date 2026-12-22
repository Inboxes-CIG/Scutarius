"""Phase 42 unit tests: virtio/virtual NICs without autonegotiation must not
break network adoption (Proxmox/KVM ens18)."""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))
import config  # noqa: E402
import interfaces as ifc  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def make_state(autoneg: bool = True, speed: int = 0, duplex: str = "") -> dict:
    raw = {
        "version": ifc.STATE_VERSION,
        "adopted": True,
        "zones": ifc.default_zones(),
        "interfaces": [
            {
                "name": "ens19",
                "kind": "physical",
                "mac": "bc:24:11:aa:bb:cd",
                "zone": "wan",
                "dhcp4": True,
            },
            {
                "name": "ens18",
                "kind": "physical",
                "mac": "bc:24:11:aa:bb:cc",
                "zone": "lan",
                "addresses": ["192.168.56.10/24"],
                "autoneg": autoneg,
                "speed": speed,
                "duplex": duplex,
            },
        ],
        "vrrp": [],
        "dhcp_static": [],
        "dns_static": [],
        "dns": {"upstream": ["1.1.1.1"]},
        "management": None,
    }
    inv = [
        {
            "name": "ens19",
            "kind": "physical",
            "mac": "bc:24:11:aa:bb:cd",
            "master": "",
            "addresses": [],
        },
        {
            "name": "ens18",
            "kind": "physical",
            "mac": "bc:24:11:aa:bb:cc",
            "master": "",
            "addresses": ["192.168.56.10/24"],
        },
    ]
    return ifc.normalize_state(raw, inv)


l2 = ifc.render_l2_script(make_state())
check(
    "L2 script probes autonegotiation support before ethtool autoneg on",
    "ethtool_autoneg_supported() {" in l2
    and "LC_ALL=C ethtool" in l2
    and "Supports auto-negotiation:" in l2
    and 'if ethtool_autoneg_supported "ens18"; then' in l2
    and 'ethtool -s "ens18" autoneg on >/dev/null 2>&1 || fail' in l2
    and "autoneg on fuer ens18 nicht unterstuetzt - uebersprungen" in l2,
)
check(
    "default autoneg on is no longer an unconditional fatal ethtool call",
    not any(
        line.startswith('ethtool -s "ens18" autoneg on')
        for line in l2.splitlines()
    ),
)
l2_manual = ifc.render_l2_script(make_state(autoneg=False, speed=1000, duplex="full"))
check(
    "explicit manual speed/duplex stays enforced and fails clearly on unsupported NIC",
    'if ethtool_autoneg_supported "ens18"; then' in l2_manual
    and 'ethtool -s "ens18" speed 1000 duplex full autoneg off' in l2_manual
    and "ethtool speed/duplex fuer ens18 wird von dieser NIC nicht unterstuetzt" in l2_manual,
)

match = re.search(r"ethtool_autoneg_supported\(\) \{.*?\n\}", l2, re.S)
check("helper function can be extracted from generated L2 script", match is not None)
bash = shutil.which("bash")
if match and bash:
    with tempfile.TemporaryDirectory(prefix="scutarius-p42-") as tmp:
        bin_dir = Path(tmp) / "bin"
        bin_dir.mkdir()
        ethtool = bin_dir / "ethtool"
        ethtool.write_text(
            "#!/bin/bash\n"
            "case \"$FAKE_ETHTOOL\" in\n"
            "  yes) echo '        Supports auto-negotiation: Yes'; exit 0 ;;\n"
            "  no) echo '        Supports auto-negotiation: No'; exit 0 ;;\n"
            "  *) echo 'Cannot get device settings: Operation not supported' >&2; exit 1 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        ethtool.chmod(ethtool.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        script = Path(tmp) / "check.sh"
        script.write_text(
            "#!/bin/bash\n"
            + match.group(0)
            + "\nif ethtool_autoneg_supported ens18; then echo YES; else echo NO; fi\n",
            encoding="utf-8",
        )
        results = {}
        for mode in ("yes", "no", "fail"):
            env = dict(os.environ)
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            env["FAKE_ETHTOOL"] = mode
            proc = subprocess.run(
                [bash, str(script)], capture_output=True, text=True, env=env, timeout=15
            )
            results[mode] = (proc.returncode, proc.stdout.strip())
        check(
            "autoneg helper handles real NIC (yes), virtio (No) and ethtool error",
            results["yes"] == (0, "YES")
            and results["no"] == (0, "NO")
            and results["fail"] == (0, "NO"),
            str(results),
        )
else:
    check("autoneg helper runtime check skipped (bash not available)", True)

check(
    "product version is 0.8.16 (patch bump after 0.8.3)",
    config.PRODUCT_VERSION == "0.8.16",
    config.PRODUCT_VERSION,
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 42 unit tests passed.")
