"""Small JSON state store with atomic writes and strict permissions."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from config import STATE_DIR


class StateError(RuntimeError):
    pass


def load(name: str, default):
    path = STATE_DIR / name
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as exc:
        raise StateError(f"State {name} nicht lesbar: {exc}") from exc


def save(name: str, data) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    path = STATE_DIR / name
    fd, tmp = tempfile.mkstemp(dir=str(STATE_DIR), prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def upsert(name: str, key: str, item: dict) -> list:
    items = load(name, [])
    if not isinstance(items, list):
        raise StateError(f"State {name} ist keine Liste")
    items = [entry for entry in items if entry.get("id") != item.get(key)]
    items.append(item)
    save(name, items)
    return items


def delete(name: str, key: str, item_id: str) -> list:
    items = load(name, [])
    if not isinstance(items, list):
        raise StateError(f"State {name} ist keine Liste")
    items = [entry for entry in items if entry.get("id") != item_id]
    save(name, items)
    return items
