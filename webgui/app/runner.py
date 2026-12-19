"""Thin wrapper around the privileged root helper and local utilities."""

from __future__ import annotations

import json
import subprocess

from config import ROOT_HELPER


class HelperError(RuntimeError):
    pass


def call(
    action: str,
    *args: str,
    timeout: int = 180,
    input_text: str | None = None,
) -> subprocess.CompletedProcess:
    cmd = ["sudo", "-n", ROOT_HELPER, action, *args]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            input=input_text if input_text is not None else "",
            timeout=timeout,
            check=False,
            env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"},
        )
    except FileNotFoundError as exc:
        raise HelperError("sudo/root-helper nicht gefunden") from exc
    except subprocess.TimeoutExpired as exc:
        raise HelperError("Zeitueberschreitung beim Root-Helper") from exc
    if proc.returncode != 0 and not proc.stdout.strip():
        raise HelperError(proc.stderr.strip() or f"Root-Helper exit {proc.returncode}")
    return proc


def json_call(
    action: str,
    *args: str,
    timeout: int = 180,
    input_text: str | None = None,
):
    proc = call(action, *args, timeout=timeout, input_text=input_text)
    raw = proc.stdout.strip()
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise HelperError(f"Ungueltige Antwort vom Root-Helper: {raw[:200] or proc.stderr[:200]}") from exc
    if isinstance(data, dict) and data.get("ok") is False:
        raise HelperError(str(data.get("error", "unbekannter Fehler")))
    return data


def text_call(action: str, *args: str, timeout: int = 60) -> str:
    proc = call(action, *args, timeout=timeout)
    return proc.stdout


def local_cmd(cmd: list[str], timeout: int = 15) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HelperError(f"{' '.join(cmd)} fehlgeschlagen: {exc}") from exc
    if proc.returncode != 0:
        raise HelperError(proc.stderr.strip() or f"{' '.join(cmd)} exit {proc.returncode}")
    return proc.stdout.strip()
