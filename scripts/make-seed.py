#!/usr/bin/env python3
"""Build a cloud-init NoCloud seed ISO (volume label CIDATA).

Usage: python make-seed.py <source-dir> <target.iso>

The source directory must contain "user-data" and "meta-data".
Requires pycdlib:  py -m pip install pycdlib
"""

import os
import sys

import pycdlib


def build(src: str, dst: str) -> None:
    for name in ("user-data", "meta-data"):
        if not os.path.isfile(os.path.join(src, name)):
            raise SystemExit(f"missing {name} in {src}")

    iso = pycdlib.PyCdlib()
    iso.new(
        interchange_level=3,
        joliet=3,
        rock_ridge="1.09",
        vol_ident="CIDATA",
    )
    for name in ("user-data", "meta-data"):
        path = os.path.join(src, name)
        iso.add_file(
            path,
            iso_path=f"/{name.upper().replace('-', '_')}.;1",
            rr_name=name,
            joliet_path=f"/{name}",
        )

    if os.path.exists(dst):
        os.remove(dst)
    iso.write(dst)
    iso.close()

    # Re-open and list the image as a smoke test.
    check = pycdlib.PyCdlib()
    check.open(dst)
    try:
        names = []
        for child in check.list_children(iso_path="/"):
            names.append(child.rock_ridge.name().decode() if child.rock_ridge else child.iso_name)
        missing = [n for n in ("user-data", "meta-data") if n not in names]
        if missing:
            raise SystemExit(f"seed ISO is missing {missing} (found {names})")
        if check.pvd.volume_identifier.decode().strip() != "CIDATA":
            raise SystemExit("seed ISO has wrong volume label")
    finally:
        check.close()

    print(f"seed ISO written: {dst} ({os.path.getsize(dst)} bytes)")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    build(sys.argv[1], sys.argv[2])
