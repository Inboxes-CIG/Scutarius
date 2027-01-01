"""scutarius - WebGUI for the fw01 firewall gateway."""

from __future__ import annotations

import base64
import copy
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import subprocess
import threading
import time
import urllib.parse
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from fastapi import UploadFile
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool

import acme as acmemod
import automation as autmod
import blocklists as blmod
import blocklog as blocklogmod
import cluster as clmod
import config as appconfig
import configbackup as cfgmod
import ddns as ddnsmod
import diagnostics as diagmod
import dnsfilter as dnsfmod
import geoip as geomod
import guiaccess as giamod
import i18n
import interfaces as ifaces
import ipsecprofiles as ipsecprofmod
import kernelroutes as kernmod
import migrations
import monitoring as monmod
import multiwan as mwmod
import openconnect as ocmod
import openconnect_hashes as ochash
import openvpn as ovpnmod
import pbr as pbrmod
import pki as pkimod
import qos as qosmod
import routing as routingmod
import rules as fwrules
import s2s as s2smod
import sshconfig as sshmod
import suricata as surmod
import vpnlog as vpnlogmod
import wireguard as wgmod
import security
import state as store
import systemconf
from config import (
    SERVICES,
    SESSION_HOURS,
    STATIC_DIR,
    STATE_DIR,
    TEMPLATE_DIR,
    UNITS,
    load_config,
)
from runner import HelperError, json_call, local_cmd, text_call

try:
    import qrcode

    HAVE_QR = True
except ImportError:  # pragma: no cover - GUI still works without QR
    HAVE_QR = False

app = FastAPI(title="scutarius", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATE_DIR))
templates_en = Jinja2Templates(directory=str(TEMPLATE_DIR))
templates_en.env.loader = i18n.TranslatedLoader(TEMPLATE_DIR, "en")
templates_en.env.cache.clear()


def templates_for(request: Request):
    return templates_en if i18n.get_request_language(request) == "en" else templates

try:
    migrations.ensure_current()
except Exception:  # noqa: BLE001 - a broken migration must not hide the login page
    pass

SERVICE_ACTIONS = {"start", "stop", "restart", "reload", "try-restart"}


# --------------------------------------------------------------------------
# template helpers
# --------------------------------------------------------------------------
def human_bytes(value: Any) -> str:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return "?"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(num) < 1024 or unit == "TiB":
            return f"{num:.1f} {unit}" if unit != "B" else f"{int(num)} B"
        num /= 1024
    return f"{num:.1f} TiB"


def human_duration(value: Any) -> str:
    try:
        seconds = int(value)
    except (TypeError, ValueError):
        return "?"
    if seconds <= 0:
        return "-"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def fmt_ts(value: Any) -> str:
    try:
        return datetime.fromtimestamp(int(value)).strftime("%d.%m.%Y %H:%M")
    except (TypeError, ValueError, OSError):
        return "-"


def fmt_elapsed(value: Any) -> str:
    try:
        seconds = int(value)
    except (TypeError, ValueError):
        return "?"
    if seconds < 0:
        return "?"
    if seconds < 60:
        return f"{seconds}s"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {sec}s"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {minutes}m"
    days, hours = divmod(hours, 24)
    return f"{days}d {hours}h"


def vpn_log_load() -> dict:
    try:
        raw = store.load(vpnlogmod.STATE_FILE, vpnlogmod.default_state())
        return vpnlogmod.normalize_state(copy.deepcopy(raw))
    except Exception:  # noqa: BLE001 - history is optional
        return vpnlogmod.default_state()


for _env in (templates.env, templates_en.env):
    _env.globals.update(
        product_name=appconfig.PRODUCT_NAME,
        product_vendor=appconfig.PRODUCT_VENDOR,
        product_version=appconfig.PRODUCT_VERSION,
        vpn_service_labels=vpnlogmod.SERVICE_LABELS,
        vpn_reason_labels=vpnlogmod.REASON_LABELS,
    )
    _env.filters["bytes"] = human_bytes
    _env.filters["duration"] = human_duration
    _env.filters["elapsed"] = fmt_elapsed
    _env.filters["ts"] = fmt_ts
    _env.filters["ipv4"] = lambda values: next(
        (value for value in (values or []) if ":" not in value), ""
    )
    _env.filters["ipv6"] = lambda values: next(
        (value for value in (values or []) if ":" in value), ""
    )
templates.env.filters["tr"] = lambda value: i18n.translate_runtime(value, "de")
templates_en.env.filters["tr"] = lambda value: i18n.translate_runtime(value, "en")


def network_adopted() -> bool:
    try:
        raw = store.load("interfaces.json", {})
    except store.StateError:
        return False
    return bool(isinstance(raw, dict) and raw.get("adopted"))


def page(request: Request, name: str, title: str, page_name: str, **ctx):
    session = getattr(request.state, "session", None) or {}
    role = session.get("role", "")
    lang = i18n.get_request_language(request)
    ok = request.query_params.get("ok", "")[:300]
    err = request.query_params.get("err", "")[:300]
    context = {
        "request": request,
        "title": title,
        "page": page_name,
        "lang": lang,
        "csrf": session.get("csrf", ""),
        "user": session.get("u", ""),
        "role": role,
        "role_label": security.ROLES.get(role, role),
        "cfg": load_config(),
        "network_adopted": network_adopted(),
        "ok": i18n.translate_runtime(ok, lang),
        "err": i18n.translate_runtime(err, lang),
        "fw_family": _firewall_family(request.query_params.get("family", "")) if page_name == "firewall" else "",
        "fw_tab": (request.query_params.get("tab", "filter") if page_name == "firewall" else ""),
        **ctx,
    }
    return templates_for(request).TemplateResponse(request=request, name=name, context=context)


def login_page(request: Request, error: str = "", status_code: int = 200):
    lang = i18n.get_request_language(request)
    return templates_for(request).TemplateResponse(
        request=request,
        name="login.html",
        context={
            "request": request,
            "error": i18n.translate_runtime(error, lang),
            "cfg": load_config(),
            "lang": lang,
        },
        status_code=status_code,
    )


def back(url: str, ok: str | None = None, err: str | None = None) -> RedirectResponse:
    params = {}
    if ok:
        params["ok"] = ok
    if err:
        params["err"] = err
    base_url, _hash, fragment = url.partition("#")
    if params:
        sep = "&" if "?" in base_url else "?"
        base_url += sep + urllib.parse.urlencode(params)
    if fragment:
        base_url += "#" + fragment
    return RedirectResponse(base_url, status_code=303)


def safe_next(value: str | None) -> str:
    value = (value or "/").strip()
    if not value.startswith("/") or value.startswith("//"):
        return "/"
    return value[:200]


def check_csrf(session: dict, form) -> bool:
    token = str(form.get("csrf", ""))
    expected = str(session.get("csrf", ""))
    return bool(token and expected and hmac.compare_digest(token, expected))


# --------------------------------------------------------------------------
# interfaces helpers
# --------------------------------------------------------------------------
def net_pending() -> dict | None:
    try:
        with open(STATE_DIR / "pending.json", "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict):
            return None
        data["expired"] = int(data.get("expires", 0)) < int(time.time())
        return data
    except (OSError, ValueError):
        return None


def net_state() -> dict:
    return store.load("interfaces.json", ifaces.default_state())


def net_save(state: dict) -> str | None:
    try:
        try:
            inv = ifaces.inventory()
        except Exception:  # noqa: BLE001 - validation can still work without inventory
            inv = None
        normalized = ifaces.normalize_state(state, inv, strict=False)
    except ifaces.InterfaceError as exc:
        return str(exc)
    store.save("interfaces.json", normalized)
    return None


def membership_context(state: dict) -> dict:
    interfaces = state.get("interfaces", []) if isinstance(state, dict) else []
    maps = ifaces.membership_maps(interfaces)
    return {
        "interfaces": interfaces,
        "bridge_of": maps["bridge_of"],
        "bond_of": maps["bond_of"],
        "enslaved": set(maps["bridge_of"]) | set(maps["bond_of"]),
    }


def net_mutation_guard() -> str | None:
    pending = net_pending()
    if pending is not None:
        return "Es laeuft noch eine Bestaetigung. Bitte zuerst bestaetigen oder rollback."
    return None


def csv_list(value) -> list[str]:
    return [part for part in re.split(r"[,\s;]+", str(value or "").strip()) if part]


def dhcp_from_form(form) -> dict:
    return {
        "enabled": form.get("dhcp_enabled") == "on",
        "start": str(form.get("dhcp_start", "")).strip(),
        "end": str(form.get("dhcp_end", "")).strip(),
        "lease": str(form.get("dhcp_lease", "12h")).strip() or "12h",
        "dns_servers": _address_list_from_value(form.get("dhcp_dns_servers", "")),
        "ntp_servers": _address_list_from_value(form.get("dhcp_ntp_servers", "")),
        "domain": str(form.get("dhcp_domain", "")).strip(),
        "gateway": str(form.get("dhcp_gateway", "")).strip(),
        "mtu": str(form.get("dhcp_mtu", "")).strip(),
    }


def _address_list_from_value(value) -> list[str]:
    return [
        part.strip()
        for part in re.split(r"[,\s;]+", str(value or "").strip())
        if part.strip()
    ]


def addresses_from_form(form) -> list[str]:
    # Additional static addresses are allowed alongside DHCP (e.g. a DHCP WAN
    # with extra routed WAN IPs), so keep them regardless of DHCP flags.
    addresses: list[str] = []
    for field in ("address4", "address4_extra", "address6", "address6_extra"):
        for address in _address_list_from_value(form.get(field, "")):
            if address not in addresses:
                addresses.append(address)
    return addresses


def interface_common_from_form(form) -> dict:
    return {
        "label": str(form.get("label", "")).strip(),
        "zone": str(form.get("zone", "lan")),
        "addresses": addresses_from_form(form),
        "dhcp4": form.get("dhcp4") == "on",
        "dhcp6": form.get("dhcp6") == "on",
        "dhcp_use_routes": str(form.get("dhcp_use_routes", "on"))
        .strip()
        .lower()
        not in ("off", "0", "false", "no", "aus"),
        "accept_ra": form.get("accept_ra") == "on",
        "gateway": str(form.get("gateway", "")).strip(),
        "gateway6": str(form.get("gateway6", "")).strip(),
        "dns_servers": csv_list(form.get("dns_servers")),
        "mtu": str(form.get("mtu", "1500")).strip() or "1500",
        "arp_mode": str(form.get("arp_mode", "enabled")).strip() or "enabled",
        "managed": True,
    }


def interface_service_defaults(form) -> dict:
    """Default DHCP server/DNS state for newly created interfaces.

    Existing interfaces keep their service settings when edited via
    /interfaces/update; DHCP and DNS have their own configuration pages.
    """
    dhcp_fields = any(
        key in form for key in ("dhcp_enabled", "dhcp_start", "dhcp_end", "dhcp_lease")
    )
    return {
        "dhcp_server": dhcp_from_form(form)
        if dhcp_fields
        else {"enabled": False, "start": "", "end": "", "lease": ifaces.DEFAULT_LEASE},
        "dns": {"enabled": form.get("dns_enabled") == "on"},
    }


def physical_l2_from_form(form) -> dict:
    autoneg = form.get("autoneg") == "on"
    return {
        "mac_override": str(form.get("mac_override", "")).strip(),
        "autoneg": autoneg,
        "speed": 0 if autoneg else str(form.get("speed", "0")).strip() or "0",
        "duplex": "" if autoneg else str(form.get("duplex", "")).strip(),
        "pause_mode": str(form.get("pause_mode", "auto")).strip() or "auto",
        "pause_rx": form.get("pause_rx") == "on",
        "pause_tx": form.get("pause_tx") == "on",
        "loop_protect": form.get("loop_protect") == "on",
    }


def bond_l2_from_form(form) -> dict:
    slaves = [str(slave) for slave in form.getlist("slaves") if str(slave).strip()]
    mode = str(form.get("mode", "active-backup")).strip() or "active-backup"
    monitor = str(form.get("monitor", "mii")).strip() or "mii"
    return {
        "slaves": slaves,
        "mode": mode,
        "monitor": monitor,
        "mii_interval": str(form.get("mii_interval", "100")).strip() or "100",
        "arp_interval": str(form.get("arp_interval", "0")).strip() or "0",
        "arp_targets": csv_list(form.get("arp_targets")),
        "arp_validate": str(form.get("arp_validate", "none")).strip() or "none",
        "transmit_hash_policy": str(form.get("transmit_hash_policy", "layer2")).strip() or "layer2",
        "min_links": str(form.get("min_links", "0")).strip() or "0",
        "lacp_rate": str(form.get("lacp_rate", "slow")).strip() or "slow",
        "lacp_active": form.get("lacp_active") == "on",
        "lacp_user_key": str(form.get("lacp_user_key", "0")).strip() or "0",
        "ad_select": str(form.get("ad_select", "stable")).strip() or "stable",
        "mac": str(form.get("mac", "")).strip(),
    }


def bridge_from_form(form, existing: dict | None = None) -> tuple[dict | None, str | None]:
    members = [str(member) for member in form.getlist("members") if str(member).strip()]
    stp_mode = str(form.get("stp_mode", "none")).strip() or "none"
    stp_priority = str(form.get("stp_priority", "32768")).strip() or "32768"
    pvid = str(form.get("pvid", "1")).strip() or "1"
    ethertype = str(form.get("ethertype", "8100")).strip() or "8100"
    port_vlans: dict[str, dict] = {}
    old_ports = (existing or {}).get("port_vlans") if isinstance(existing, dict) else {}
    old_ports = old_ports if isinstance(old_ports, dict) else {}
    for member in members:
        old = old_ports.get(member) if isinstance(old_ports.get(member), dict) else {}
        port_pvid = str(form.get(f"port_pvid_{member}", "")).strip()
        if not port_pvid:
            port_pvid = str(old.get("pvid", pvid))
        port_tagged = form.get(f"port_tagged_{member}")
        if port_tagged is None:
            port_tagged = old.get("tagged", [])
        port_untagged = form.get(f"port_untagged_{member}")
        if port_untagged is None:
            port_untagged = old.get("untagged", [])
        port_vlans[member] = {
            "pvid": port_pvid,
            "tagged": port_tagged if isinstance(port_tagged, str) else list(port_tagged or []),
            "untagged": port_untagged if isinstance(port_untagged, str) else list(port_untagged or []),
        }
    return (
        {
            "members": members,
            "stp_mode": stp_mode,
            "stp_priority": stp_priority,
            "vlan_filtering": form.get("vlan_filtering") == "on",
            "pvid": pvid,
            "ethertype": ethertype,
            "port_vlans": port_vlans,
            "mac": str(form.get("mac", "")).strip(),
        },
        None,
    )


def set_vxlan_bridge(
    state: dict, vxlan_name: str, bridge_name: str, pvid_value: str
) -> str | None:
    bridge_name = (bridge_name or "").strip()
    bridge = None
    old_cfg = None
    for entry in state.get("interfaces", []):
        if entry.get("kind") != "bridge":
            continue
        members = entry.get("members") or []
        if vxlan_name in members:
            ports = entry.get("port_vlans") if isinstance(entry.get("port_vlans"), dict) else {}
            if bridge_name and entry.get("name") == bridge_name:
                old_cfg = ports.get(vxlan_name) if isinstance(ports.get(vxlan_name), dict) else None
            entry["members"] = [member for member in members if member != vxlan_name]
            if isinstance(entry.get("port_vlans"), dict):
                entry["port_vlans"].pop(vxlan_name, None)
    if bridge_name:
        bridge = next(
            (
                entry
                for entry in state.get("interfaces", [])
                if entry.get("kind") == "bridge" and entry.get("name") == bridge_name
            ),
            None,
        )
        if bridge is None:
            return f"Bridge {bridge_name} nicht gefunden"
        members = list(bridge.get("members") or [])
        if vxlan_name not in members:
            members.append(vxlan_name)
        bridge["members"] = members
        ports = bridge.get("port_vlans")
        if not isinstance(ports, dict):
            ports = {}
        cfg = dict(old_cfg or {"tagged": [], "untagged": []})
        cfg["pvid"] = str(pvid_value or bridge.get("pvid", 1)).strip() or str(bridge.get("pvid", 1))
        ports[vxlan_name] = cfg
        bridge["port_vlans"] = ports
    return None


def vrrp_from_form(form, existing: dict | None = None) -> dict:
    auth_type = str(form.get("auth_type", "none")).strip().lower() or "none"
    auth_pass = str(form.get("auth_pass", ""))
    if auth_type == "none":
        auth_pass = ""
    elif not auth_pass and isinstance(existing, dict):
        auth_pass = str(existing.get("auth_pass", ""))
    version = str(form.get("version", "2")).strip() or "2"
    family = str(form.get("family", "ipv4")).strip().lower() or "ipv4"
    if version == "2":
        family = "ipv4"
    existing_health = (existing or {}).get("health_check") if isinstance(existing, dict) else None
    if not isinstance(existing_health, dict):
        existing_health = {}
    return {
        "name": str(form.get("name", "")).strip(),
        "interface": str(form.get("interface", "")).strip(),
        "vrid": str(form.get("vrid", "")).strip(),
        "priority": str(form.get("priority", "100")).strip() or "100",
        "advert_int": str(form.get("advert_int", "1")).strip() or "1",
        "preempt": form.get("preempt") == "on",
        "version": version,
        "family": family,
        "auth_type": auth_type,
        "auth_pass": auth_pass,
        "vips": csv_list(form.get("vips")),
        "unicast": form.get("unicast") == "on",
        "unicast_peer": csv_list(form.get("unicast_peer")),
        "track_interfaces": csv_list(form.get("track_interfaces")),
        "health_check": {
            "enabled": form.get("health_check_enabled") == "on",
            "kind": str(form.get("health_check_kind", "ping")).strip() or "ping",
            "target": str(form.get("health_check_target", "")).strip(),
            "port": str(form.get("health_check_port", "0")).strip() or "0",
            "interval": str(form.get("health_check_interval", "5")).strip() or "5",
            "timeout": str(form.get("health_check_timeout", "2")).strip() or "2",
            "failures": str(form.get("health_check_failures", "3")).strip() or "3",
            "weight": str(form.get("health_check_weight", "20")).strip() or "20",
        },
    }


def dhcp_static_from_form(form, existing: dict | None = None) -> dict:
    ident = str((existing or {}).get("id") or "").strip() or uuid.uuid4().hex[:12]
    return {
        "id": ident,
        "interface": str(form.get("interface", "")).strip(),
        "mac": str(form.get("mac", "")).strip(),
        "ip": str(form.get("ip", "")).strip(),
        "hostname": str(form.get("hostname", "")).strip(),
    }


def dns_static_from_form(form, existing: dict | None = None) -> dict:
    ident = str((existing or {}).get("id") or "").strip() or uuid.uuid4().hex[:12]
    return {
        "id": ident,
        "name": str(form.get("name", "")).strip(),
        "type": str(form.get("type", "A")).strip().upper() or "A",
        "value": str(form.get("value", "")).strip(),
    }


# --------------------------------------------------------------------------
# middleware
# --------------------------------------------------------------------------
PUBLIC_PATHS = {"/login", "/healthz"}
_CLUSTER_ROLE_CACHE: dict[str, object] = {"at": 0.0, "enabled": False, "master": True}
_CLUSTER_SYNC_EVENT = threading.Event()
_CLUSTER_SYNC_THREAD: threading.Thread | None = None


def _cluster_sync_worker() -> None:
    while True:
        _CLUSTER_SYNC_EVENT.wait()
        _CLUSTER_SYNC_EVENT.clear()
        time.sleep(1.5)
        try:
            json_call(
                "cluster-sync",
                timeout=240,
                input_text=json.dumps({"force": False}),
            )
        except Exception:  # noqa: BLE001 - background sync must never crash
            pass


def _cluster_sync_trigger() -> None:
    global _CLUSTER_SYNC_THREAD
    if _CLUSTER_SYNC_THREAD is None or not _CLUSTER_SYNC_THREAD.is_alive():
        _CLUSTER_SYNC_THREAD = threading.Thread(
            target=_cluster_sync_worker, name="scutarius-cluster-sync", daemon=True
        )
        _CLUSTER_SYNC_THREAD.start()
    _CLUSTER_SYNC_EVENT.set()
STANDBY_POST_ALLOWED = (
    "/account",
    "/interfaces",
    "/system/cluster",
    "/system/power",
    "/system/update",
    "/logout",
)


async def _cluster_role_cached() -> dict:
    now = time.time()
    if now - float(_CLUSTER_ROLE_CACHE.get("at") or 0.0) < 3.0:
        return _CLUSTER_ROLE_CACHE
    try:
        result = await run_in_threadpool(json_call, "cluster-role", timeout=5)
    except Exception:  # noqa: BLE001 - never break requests on cluster lookup
        result = {"ok": False, "enabled": False, "master": True}
    _CLUSTER_ROLE_CACHE.update(
        {
            "at": now,
            "enabled": bool(result.get("enabled")),
            "master": bool(result.get("master", True)),
        }
    )
    return _CLUSTER_ROLE_CACHE


@app.middleware("http")
async def session_and_headers(request: Request, call_next):
    path = request.url.path
    public = (
        path in PUBLIC_PATHS
        or path.startswith("/static/")
        or path.startswith("/language/")
    )
    client_ip = request.client.host if request.client else ""

    if not public:
        session = security.read_session(request.cookies.get("scutarius_session"))
        if session is None:
            if path.startswith("/api/"):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            return RedirectResponse("/login", status_code=303)
        role = security.role_for(str(session.get("u", "")))
        if role is None:
            if path.startswith("/api/"):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            response = RedirectResponse("/login", status_code=303)
            response.delete_cookie("scutarius_session", path="/")
            return response
        session = {**session, "role": role}
        request.state.session = session

        if (
            path.startswith("/system")
            or path.startswith("/scripts")
            or path.startswith("/diagnose/netwatch")
        ) and role != "admin":
            security.audit_log(
                str(session.get("u", "-")),
                "access.denied",
                f"path={path} method={request.method} role={role}",
                ip=client_ip,
            )
            if path.startswith("/api/"):
                return JSONResponse({"error": "forbidden"}, status_code=403)
            message = urllib.parse.quote("Keine Berechtigung fuer die Systemverwaltung")
            return RedirectResponse(f"/?err={message}", status_code=303)
        if (
            request.method not in ("GET", "HEAD", "OPTIONS")
            and role == "readonly"
            and path not in ("/logout", "/account/password")
        ):
            security.audit_log(
                str(session.get("u", "-")),
                "access.denied",
                f"path={path} method={request.method} role={role}",
                ip=client_ip,
            )
            if path.startswith("/api/"):
                return JSONResponse({"error": "read-only"}, status_code=403)
            message = urllib.parse.quote("Read-only-Rolle: Aenderungen sind nicht erlaubt")
            return RedirectResponse(f"/?err={message}", status_code=303)
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            standby_allowed = path.startswith(STANDBY_POST_ALLOWED)
            if standby_allowed and path.startswith("/interfaces") and (
                any(token in path for token in ("/zone/", "dhcp-static", "dns-static"))
                or path in ("/interfaces/dns", "/interfaces/ipv6-server")
            ):
                standby_allowed = False
            cluster_role = await _cluster_role_cached()
            if (
                not standby_allowed
                and cluster_role.get("enabled")
                and not cluster_role.get("master", True)
            ):
                security.audit_log(
                    str(session.get("u", "-")),
                    "access.denied",
                    f"path={path} method={request.method} reason=cluster-standby",
                    ip=client_ip,
                )
                if path.startswith("/api/"):
                    return JSONResponse({"error": "cluster-standby-read-only"}, status_code=403)
                message = urllib.parse.quote(
                    "Cluster-Standby: gemeinsame Konfiguration ist schreibgeschuetzt (Master noetig)"
                )
                return RedirectResponse(f"/?err={message}", status_code=303)

    response = await call_next(request)
    if (
        request.method == "POST"
        and response.status_code < 400
        and not path.startswith(
            ("/login", "/logout", "/language", "/static/", "/api/", "/system/cluster/")
        )
    ):
        _cluster_sync_trigger()

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; connect-src 'self'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    )
    if not public:
        response.headers["Cache-Control"] = "no-store"
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.method == "POST" and path != "/login" and not path.startswith("/static/"):
        session = getattr(request.state, "session", None) or {}
        security.audit_log(
            str(session.get("u", "-")),
            "http.post",
            f"path={path} status={response.status_code}",
            ip=client_ip,
        )
    if (
        i18n.get_request_language(request) == "en"
        and str(response.headers.get("content-type", "")).startswith("text/html")
    ):
        try:
            if hasattr(response, "body_iterator"):
                body = b"".join([chunk async for chunk in response.body_iterator])
            else:
                body = bytes(response.body)
            translated = i18n.translate_rendered_html(
                body.decode("utf-8"), "en"
            ).encode("utf-8")
            headers = dict(response.headers)
            headers.pop("content-length", None)
            response = Response(
                content=translated,
                status_code=response.status_code,
                headers=headers,
                background=getattr(response, "background", None),
            )
        except Exception:  # noqa: BLE001 - never break a page on translation
            pass
    return response


# --------------------------------------------------------------------------
# auth
# --------------------------------------------------------------------------
@app.get("/language/{code}")
def set_language(request: Request, code: str):
    next_url = safe_next(request.query_params.get("next"))
    normalized = str(code or "").strip().lower()
    response = RedirectResponse(next_url, status_code=303)
    if normalized in i18n.SUPPORTED_LANGUAGES:
        response.set_cookie(
            i18n.LANGUAGE_COOKIE,
            normalized,
            max_age=i18n.LANGUAGE_COOKIE_MAX_AGE,
            httponly=False,
            secure=request.url.scheme == "https",
            samesite="lax",
            path="/",
        )
    return response


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    if security.read_session(request.cookies.get("scutarius_session")):
        return RedirectResponse("/", status_code=303)
    return login_page(request)


@app.post("/login")
async def login(request: Request):
    origin = request.headers.get("origin", "")
    host = request.headers.get("host", "")
    if origin and host:
        # Do not reject on a differing Origin: browsers/proxies/hostnames may
        # legitimately send a different netloc, and login CSRF is already
        # covered by the SameSite=Strict session cookie. Keep an audit trail.
        origin_host = (urllib.parse.urlsplit(origin).hostname or "").lower()
        request_host = (urllib.parse.urlsplit("//" + host).hostname or "").lower()
        if origin_host != request_host:
            security.auth_log(f"LOGIN ORIGIN MISMATCH origin={origin} host={host}")

    form = await request.form()
    ip = request.client.host if request.client else "?"
    if security.limiter.blocked(ip):
        return login_page(
            request,
            error="Zu viele Fehlversuche. Bitte 5 Minuten warten.",
            status_code=429,
        )

    username = str(form.get("username", "")).strip()[:64]
    password = str(form.get("password", ""))[:256]
    users = security.load_users()
    record = users.get(username)

    if record and security.verify_password(password, str(record.get("hash", ""))):
        security.limiter.reset(ip)
        token, _payload = security.create_session(username)
        security.auth_log(f"LOGIN OK user={username} ip={ip}")
        security.audit_log(username, "login.ok", f"role={security.role_of(record)}", ip=ip)
        response = RedirectResponse("/", status_code=303)
        response.set_cookie(
            "scutarius_session",
            token,
            max_age=SESSION_HOURS * 3600,
            httponly=True,
            secure=True,
            samesite="strict",
            path="/",
        )
        return response

    security.limiter.fail(ip)
    security.auth_log(f"LOGIN FAILED user={username or '-'} ip={ip}")
    security.audit_log(username or "-", "login.failed", "", ip=ip)
    time.sleep(0.4)
    return login_page(request, error="Benutzername oder Passwort falsch.", status_code=401)


@app.post("/logout")
async def logout(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/", err="CSRF-Token ungueltig")
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie("scutarius_session", path="/")
    return response


@app.get("/healthz")
def healthz():
    return JSONResponse({"ok": True})


# --------------------------------------------------------------------------
# dashboard
# --------------------------------------------------------------------------
_status_cache: dict[str, Any] = {"at": 0.0, "data": None}
_dash_lock = threading.Lock()
_dash_prev: dict[str, Any] = {"time": 0.0, "total": 0, "idle": 0, "procs": {}, "net": {}}
_dash_cache: dict[str, Any] = {"at": 0.0, "data": None}


def get_status(max_age: float = 4.0) -> dict:
    if _status_cache["data"] is not None and time.time() - _status_cache["at"] < max_age:
        return _status_cache["data"]
    data = json_call("status", timeout=60)
    _status_cache.update({"at": time.time(), "data": data})
    return data


def _dashboard_snapshot() -> dict:
    if _dash_cache["data"] is not None and time.time() - _dash_cache["at"] < 1.0:
        return _dash_cache["data"]
    raw = json_call("dashboard-data", timeout=25)
    now = float(raw.get("time") or time.time())
    cpu = raw.get("cpu") or {}
    total = int(cpu.get("total", 0))
    idle = int(cpu.get("idle", 0)) + int(cpu.get("iowait", 0))
    ncpu = int(raw.get("cpu_count") or 1)
    with _dash_lock:
        prev = _dash_prev
        dtotal = total - int(prev.get("total", 0))
        didle = idle - int(prev.get("idle", 0))
        cpu_pct = (
            max(0.0, min(100.0, (dtotal - didle) / dtotal * 100.0))
            if dtotal > 0
            else 0.0
        )
        prev_time = float(prev.get("time") or 0.0)
        dt = max(0.001, now - prev_time) if prev_time else 0.0
        prev_net = prev.get("net") or {}
        net_out: dict[str, dict] = {}
        for name, stats in (raw.get("net") or {}).items():
            out = dict(stats)
            old = prev_net.get(name) or {}
            if dt > 0:
                rx_s = max(0, int(stats.get("rx_bytes", 0)) - int(old.get("rx_bytes", stats.get("rx_bytes", 0))))
                tx_s = max(0, int(stats.get("tx_bytes", 0)) - int(old.get("tx_bytes", stats.get("tx_bytes", 0))))
                rxp_s = max(0, int(stats.get("rx_packets", 0)) - int(old.get("rx_packets", stats.get("rx_packets", 0))))
                txp_s = max(0, int(stats.get("tx_packets", 0)) - int(old.get("tx_packets", stats.get("tx_packets", 0))))
                out["rx_bps"] = round(rx_s / dt, 1)
                out["tx_bps"] = round(tx_s / dt, 1)
                out["rx_pps"] = round(rxp_s / dt, 1)
                out["tx_pps"] = round(txp_s / dt, 1)
            else:
                out.update({"rx_bps": 0.0, "tx_bps": 0.0, "rx_pps": 0.0, "tx_pps": 0.0})
            net_out[name] = out

        prev_procs = prev.get("procs") or {}
        new_procs: dict[str, int] = {}
        processes: list[dict] = []
        for proc in raw.get("processes") or []:
            key = f"{proc.get('pid')}:{proc.get('starttime')}"
            ticks = int(proc.get("cpu_ticks", 0))
            new_procs[key] = ticks
            old_ticks = prev_procs.get(key)
            proc_pct = 0.0
            if old_ticks is not None and dtotal > 0:
                proc_pct = max(0.0, (ticks - int(old_ticks)) / dtotal * 100.0 * ncpu)
            item = dict(proc)
            item["cpu_pct"] = round(min(proc_pct, ncpu * 100.0), 1)
            processes.append(item)
        processes.sort(key=lambda item: (-item["cpu_pct"], -int(item.get("rss_kb", 0))))
        top = processes[:40]

        mem = raw.get("mem") or {}
        mem_total = int(mem.get("total", 0))
        mem_used = max(0, mem_total - int(mem.get("available", 0)))
        swap_total = int(mem.get("swap_total", 0))
        swap_used = max(0, swap_total - int(mem.get("swap_free", 0)))
        disk = raw.get("disk") or {}
        disk_total = int(disk.get("total", 0))
        disk_used = int(disk.get("used", 0))
        cpu_temp = None
        raw_temp = raw.get("cpu_temp")
        if isinstance(raw_temp, dict):
            try:
                temp_c = round(float(raw_temp.get("celsius")), 1)
            except (TypeError, ValueError):
                temp_c = None
            if temp_c is not None and -40.0 <= temp_c <= 150.0:
                cpu_temp = {
                    "celsius": temp_c,
                    "label": str(raw_temp.get("label") or "CPU")[:64],
                }
        result = {
            "ok": True,
            "time": now,
            "uptime": raw.get("uptime", 0),
            "load": raw.get("load", [0, 0, 0]),
            "cpu_count": ncpu,
            "cpu_pct": round(cpu_pct, 1),
            "mem": {
                "total": mem_total,
                "used": mem_used,
                "available": mem.get("available", 0),
                "percent": round(mem_used / mem_total * 100.0, 1) if mem_total else 0,
                "swap_total": swap_total,
                "swap_used": swap_used,
                "swap_percent": round(swap_used / swap_total * 100.0, 1) if swap_total else 0,
            },
            "disk": {
                "total": disk_total,
                "used": disk_used,
                "percent": round(disk_used / disk_total * 100.0, 1) if disk_total else 0,
            },
            "cpu_temp": cpu_temp,
            "net": net_out,
            "processes": top,
            "process_count": len(processes),
        }
        _dash_prev.clear()
        _dash_prev.update(
            {
                "time": now,
                "total": total,
                "idle": idle,
                "procs": new_procs,
                "net": {
                    name: {
                        "rx_bytes": stats.get("rx_bytes", 0),
                        "tx_bytes": stats.get("tx_bytes", 0),
                        "rx_packets": stats.get("rx_packets", 0),
                        "tx_packets": stats.get("tx_packets", 0),
                    }
                    for name, stats in (raw.get("net") or {}).items()
                },
            }
        )
    _dash_cache.update({"at": time.time(), "data": result})
    return result


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    if not network_adopted():
        return RedirectResponse("/interfaces", status_code=303)
    try:
        status = get_status(max_age=0)
        error = ""
    except HelperError as exc:
        status = None
        error = str(exc)
    try:
        telemetry = _dashboard_snapshot()
        telemetry_error = ""
    except HelperError as exc:
        telemetry = None
        telemetry_error = str(exc)
    try:
        pending_raw = store.load("pending.json", None)
        if isinstance(pending_raw, dict):
            pending = dict(pending_raw)
            pending["expired"] = int(pending.get("expires", 0)) < int(time.time())
        else:
            pending = None
    except store.StateError:
        pending = None
    alerts_raw: list = []
    alerts_error = ""
    try:
        alerts_resp = json_call("suricata-alerts", "50", timeout=20)
        if isinstance(alerts_resp, list):
            alerts_raw = [item for item in alerts_resp if isinstance(item, dict)]
    except HelperError as exc:
        alerts_error = str(exc)
    critical_alerts = [
        item
        for item in alerts_raw
        if str(item.get("severity")) == "1"
        or str(item.get("action") or "").lower() in ("blocked", "drop", "reject")
    ][:5]
    cfg_now = load_config()
    gui_access = {
        "enabled": bool(cfg_now.get("gui_access_enabled")),
        "ips": list(cfg_now.get("gui_access_ips") or []),
    }
    vpn_log = vpn_log_load()
    return page(
        request,
        "dashboard.html",
        "Dashboard",
        "dashboard",
        status=status,
        status_error=error,
        telemetry=telemetry,
        telemetry_error=telemetry_error,
        units=SERVICES,
        pending=pending,
        alerts_total=len(alerts_raw),
        critical_alerts=critical_alerts,
        alerts_error=alerts_error,
        gui_access=gui_access,
        vpn_events=vpnlogmod.recent_events(vpn_log, 6),
        vpn_active=vpnlogmod.active_counts(vpn_log),
    )


@app.get("/api/status")
def api_status():
    try:
        return JSONResponse(get_status())
    except HelperError as exc:
        return JSONResponse({"error": str(exc)}, status_code=503)


@app.get("/api/dashboard")
def api_dashboard():
    try:
        return JSONResponse(_dashboard_snapshot())
    except HelperError as exc:
        return JSONResponse({"error": str(exc)}, status_code=503)


# --------------------------------------------------------------------------
# firewall
# --------------------------------------------------------------------------
def _apply_firewall_or_revert(name: str, before, err_prefix: str) -> str | None:
    try:
        json_call("firewall-apply", timeout=60)
        return None
    except HelperError as exc:
        store.save(name, before)
        return f"{err_prefix}: {exc}"


def _wan_name() -> str:
    net = store.load("interfaces.json", {})
    for item in net.get("interfaces", []):
        if item.get("zone") == "wan":
            return item["name"]
    return load_config().get("wan_if", "wan0")


def _wan_interfaces() -> list[str]:
    net = store.load("interfaces.json", {})
    names: list[str] = []
    if isinstance(net, dict):
        for item in net.get("interfaces") or []:
            if isinstance(item, dict) and item.get("zone") == "wan" and item.get("name"):
                name = str(item["name"])
                if name not in names:
                    names.append(name)
    if not names:
        names = [str(load_config().get("wan_if") or "wan0")]
    return names


def wan_address_options() -> list[dict]:
    try:
        state = net_state()
        return ifaces.wan_address_entries(state)
    except Exception:  # noqa: BLE001
        return []


def firewall_address_lists_raw() -> list[dict]:
    data = store.load("address-lists.json", {"lists": []})
    if isinstance(data, dict):
        lists = data.get("lists") or []
    elif isinstance(data, list):
        lists = data
    else:
        lists = []
    return [entry for entry in lists if isinstance(entry, dict)] if isinstance(lists, list) else []


def firewall_lists_index() -> dict[str, dict]:
    return fwrules.address_lists_index(firewall_address_lists_raw())


def _wg_interface_names() -> list[str]:
    cfg = load_config()
    try:
        raw = store.load("wireguard.json", {"peers": []})
        state = wgmod.normalize_state(copy.deepcopy(raw), cfg)
        return [item["name"] for item in state["interfaces"]]
    except Exception:  # noqa: BLE001
        return ["wg0"]


def firewall_interfaces() -> list[str]:
    net = store.load("interfaces.json", {})
    names = [
        str(item.get("name"))
        for item in (net.get("interfaces") or [])
        if isinstance(item, dict) and item.get("name")
    ]
    for extra in [*_wg_interface_names(), "wg0", "vpns*"]:
        if extra and extra not in names:
            names.append(extra)
    return sorted(set(names))


def firewall_zone_ifaces() -> dict[str, list[str]]:
    try:
        raw = store.load("interfaces.json", {})
    except store.StateError:
        return {}
    return fwrules.zone_interface_map(raw)


def firewall_zone_options() -> list[dict]:
    try:
        raw = store.load("interfaces.json", {})
    except store.StateError:
        raw = {}
    zones = (
        raw.get("zones")
        if isinstance(raw, dict) and isinstance(raw.get("zones"), dict)
        else {}
    )
    mapping = fwrules.zone_interface_map(raw if isinstance(raw, dict) else {})
    options: list[dict] = []
    seen: set[str] = set()
    for zid, info in zones.items():
        key = str(zid or "").strip().lower()
        if not key or key in seen:
            continue
        seen.add(key)
        label = str((info or {}).get("label") or key.upper()) if isinstance(info, dict) else key.upper()
        members = mapping.get(key, [])
        detail = ", ".join(members) if members else "keine Interfaces"
        options.append(
            {
                "id": key,
                "label": label,
                "interfaces": members,
                "display": f"{label} ({key}: {detail})",
            }
        )
    for key in sorted(set(mapping) - seen):
        members = mapping.get(key, [])
        detail = ", ".join(members) if members else "keine Interfaces"
        options.append(
            {
                "id": key,
                "label": key.upper(),
                "interfaces": members,
                "display": f"{key.upper()} ({key}: {detail})",
            }
        )
    return options


INTERFACE_KIND_LABELS = {
    "physical": "Ethernet",
    "vlan": "VLAN",
    "bridge": "Bridge",
    "bond": "Bond",
    "vxlan": "VXLAN",
}


def _interface_catalog() -> dict[str, dict]:
    net = store.load("interfaces.json", {})
    if not isinstance(net, dict):
        return {}
    zones = net.get("zones") if isinstance(net.get("zones"), dict) else {}
    catalog: dict[str, dict] = {}
    for item in net.get("interfaces") or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip().lower()
        if not name:
            continue
        zone_id = str(item.get("zone") or "").strip().lower()
        zone_label = str((zones.get(zone_id) or {}).get("label") or zone_id.upper())
        kind = str(item.get("kind") or "").strip().lower()
        catalog[name] = {
            "name": name,
            "alias": str(item.get("label") or "").strip(),
            "zone": zone_id,
            "zone_label": zone_label,
            "kind": kind,
            "kind_label": INTERFACE_KIND_LABELS.get(kind, kind.title()),
        }
    return catalog


def interface_choice(name: str, catalog: dict[str, dict] | None = None) -> dict:
    raw_name = str(name or "").strip()
    key = raw_name.lower()
    info = (catalog or {}).get(key)
    if info is None:
        if key.startswith("wg") or key == "wg0":
            extra = ("VPN", "WireGuard")
        elif key == "vpns*":
            extra = ("VPN", "OpenConnect")
        else:
            extra = ()
        display = raw_name + (f" ({', '.join(extra)})" if extra else "")
        return {
            "name": raw_name,
            "label": raw_name,
            "display": display,
            "alias": "",
            "zone": "",
            "zone_label": "",
            "kind": "",
            "kind_label": "",
            "extra": ", ".join(extra),
        }
    alias = info["alias"]
    primary = alias or info["name"]
    parts: list[str] = []
    if alias and alias != info["name"]:
        parts.append(info["name"])
    zone_label = info["zone_label"]
    if zone_label and primary.casefold() != zone_label.casefold():
        parts.append(zone_label)
    kind_label = info["kind_label"]
    if (
        kind_label
        and info["kind"] not in ("", "physical")
        and primary.casefold() != kind_label.casefold()
        and zone_label.casefold() != kind_label.casefold()
    ):
        parts.append(kind_label)
    display = primary + (f" ({', '.join(parts)})" if parts else "")
    return {
        "name": info["name"],
        "label": primary,
        "display": display,
        "alias": alias,
        "zone": info["zone"],
        "zone_label": zone_label,
        "kind": info["kind"],
        "kind_label": kind_label,
        "extra": ", ".join(parts),
    }


def interface_choices(names: list[str]) -> list[dict]:
    catalog = _interface_catalog()
    return [interface_choice(name, catalog) for name in names]


def filter_rule_from_form(form, existing: dict | None = None) -> dict:
    existing = existing or {}
    ident = str(existing.get("id") or "").strip() or uuid.uuid4().hex
    is_default = bool(existing.get("default"))
    candidate = {
        "id": ident,
        "chain": str(existing.get("chain") if is_default else form.get("chain", "input")),
        "action": str(form.get("action", "accept")),
        "target": str(form.get("target", "")),
        "family": str(form.get("family") or existing.get("family") or "").strip(),
        "proto": str(form.get("proto", "any")),
        "ip_proto": str(form.get("ip_proto", "")).strip(),
        "source": str(form.get("source", "")).strip(),
        "source_list": str(form.get("source_list", "")).strip(),
        "dest": str(form.get("dest", "")).strip(),
        "dest_list": str(form.get("dest_list", "")).strip(),
        "dport": str(form.get("dport", "")).strip(),
        "iif": str(form.get("iif", "")).strip(),
        "oif": str(form.get("oif", "")).strip(),
        "source_zone": str(form.get("source_zone", "")).strip(),
        "dest_zone": str(form.get("dest_zone", "")).strip(),
        "ct_state": [str(value) for value in form.getlist("ct_state")],
        "icmp_types": str(form.get("icmp_types", "")).strip(),
        "tcp_flags": [str(value) for value in form.getlist("tcp_flags")],
        "tcp_flags_clear": [str(value) for value in form.getlist("tcp_flags_clear")],
        "hoplimit": str(form.get("hoplimit", "")).strip(),
        "rate_limit": str(form.get("rate_limit", "")).strip(),
        "rate_unit": str(form.get("rate_unit", "")).strip(),
        "rate_burst": str(form.get("rate_burst", "")).strip(),
        "log": form.get("log") == "on",
        "desc": str(form.get("desc", "")),
        "enabled": form.get("enabled") == "on",
    }
    if is_default:
        candidate["default"] = True
        candidate["hook"] = str(existing.get("hook") or "")
        candidate["stage"] = str(existing.get("stage") or "")
    return candidate


def srcnat_from_form(form, existing: dict | None = None) -> dict:
    ident = str((existing or {}).get("id") or "").strip() or uuid.uuid4().hex
    return {
        "id": ident,
        "action": str(form.get("action", "masquerade")),
        "oif": str(form.get("oif", "")),
        "source": str(form.get("source", "")),
        "source_list": str(form.get("source_list", "")),
        "dest": str(form.get("dest", "")),
        "dest_list": str(form.get("dest_list", "")),
        "to": str(form.get("to", "")),
        "desc": str(form.get("desc", "")),
        "enabled": form.get("enabled") == "on",
    }


def dstnat_from_form(form, existing: dict | None = None) -> dict:
    ident = str((existing or {}).get("id") or "").strip() or uuid.uuid4().hex
    return {
        "id": ident,
        "proto": str(form.get("proto", "tcp")),
        "iif": str(form.get("iif", "")),
        "ext_ip": str(form.get("ext_ip", "")).strip(),
        "source": str(form.get("source", "")),
        "source_list": str(form.get("source_list", "")),
        "ext_port": str(form.get("ext_port", "")),
        "int_ip": str(form.get("int_ip", "")),
        "int_port": str(form.get("int_port", "")),
        "desc": str(form.get("desc", "")),
        "enabled": form.get("enabled") == "on",
    }


def _address_list_in_use(name: str) -> bool:
    for rule in store.load("filter-rules.json", []) or []:
        if isinstance(rule, dict) and (
            rule.get("source_list") == name or rule.get("dest_list") == name
        ):
            return True
    nat = store.load("nat-rules.json", {"srcnat": [], "dstnat": []})
    if isinstance(nat, dict):
        for rule in (nat.get("srcnat") or []) + (nat.get("dstnat") or []):
            if isinstance(rule, dict) and (
                rule.get("source_list") == name or rule.get("dest_list") == name
            ):
                return True
    return False


FIREWALL_FAMILIES = ("ipv4", "ipv6")


def _firewall_family(value: object = None) -> str:
    text = str(value or "").strip().lower()
    return "ipv6" if text in ("ipv6", "v6", "6") else "ipv4"


def _firewall_url(family: str, tab: str = "filter", **params: str) -> str:
    query = {"family": _firewall_family(family), "tab": tab}
    for key, value in params.items():
        if value:
            query[key] = value
    return "/firewall?" + urllib.parse.urlencode(query)


def _firewall_form_family(form, request: Request | None = None) -> str:
    value = ""
    try:
        value = str(form.get("family", "") or "").strip()
    except AttributeError:
        value = ""
    if not value and request is not None:
        value = str(request.query_params.get("family", "") or "").strip()
    return _firewall_family(value)


@app.get("/firewall", response_class=HTMLResponse)
def firewall(request: Request):
    try:
        ruleset = text_call("nft-ruleset")
        ruleset_error = ""
    except HelperError as exc:
        ruleset = ""
        ruleset_error = str(exc)

    active_tab = request.query_params.get("tab", "filter")
    if active_tab not in ("filter", "nat", "lists"):
        active_tab = "filter"
    edit_rule_id = request.query_params.get("edit_rule", "")
    edit_list_name = request.query_params.get("edit_list", "")
    edit_srcnat_id = request.query_params.get("edit_srcnat", "")
    edit_dstnat_id = request.query_params.get("edit_dstnat", "")
    if edit_list_name and "tab" not in request.query_params:
        active_tab = "lists"
    if (edit_srcnat_id or edit_dstnat_id) and "tab" not in request.query_params:
        active_tab = "nat"

    nat = store.load("nat-rules.json", {"srcnat": [], "dstnat": []})
    if not isinstance(nat, dict):
        nat = {}
    nat = {
        "srcnat": list(nat.get("srcnat") or []) if isinstance(nat.get("srcnat"), list) else [],
        "dstnat": list(nat.get("dstnat") or []) if isinstance(nat.get("dstnat"), list) else [],
    }
    all_filter_rules = store.load("filter-rules.json", [])
    if not isinstance(all_filter_rules, list):
        all_filter_rules = []
    chains = store.load("filter-chains.json", [])
    if not isinstance(chains, list):
        chains = []
    try:
        all_address_lists = fwrules.normalize_address_lists(firewall_address_lists_raw())
    except fwrules.RuleError:
        all_address_lists = fwrules.normalize_address_lists([])
    lists_index = {entry["name"]: entry for entry in all_address_lists}
    edit_rule_raw = next(
        (entry for entry in all_filter_rules if isinstance(entry, dict) and entry.get("id") == edit_rule_id),
        None,
    )
    edit_list_raw = next(
        (entry for entry in all_address_lists if entry.get("name") == edit_list_name),
        None,
    )
    family_query = request.query_params.get("family", "")
    if family_query:
        family = _firewall_family(family_query)
    elif edit_rule_raw is not None:
        families = fwrules.filter_rule_families(edit_rule_raw, lists_index)
        family = "ipv6" if families == ("ipv6",) else "ipv4"
    elif edit_list_raw is not None:
        family = _firewall_family(edit_list_raw.get("family"))
    else:
        family = "ipv4"

    filter_rules: list[dict] = []
    for entry in all_filter_rules:
        if not isinstance(entry, dict):
            continue
        families = fwrules.filter_rule_families(entry, lists_index)
        if str(entry.get("family") or "").strip().lower() != family or families != (family,):
            continue
        shown = dict(entry)
        shown["families"] = list(families)
        filter_rules.append(shown)
    address_lists = [
        entry for entry in all_address_lists if entry.get("family") == family
    ]
    edit_rule = None
    if edit_rule_raw is not None:
        families = fwrules.filter_rule_families(edit_rule_raw, lists_index)
        if str(edit_rule_raw.get("family") or "").strip().lower() == family and families == (family,):
            edit_rule = dict(edit_rule_raw)
            edit_rule["families"] = list(families)
    edit_list = edit_list_raw if edit_list_raw and edit_list_raw.get("family") == family else None
    if family == "ipv4":
        edit_srcnat = next(
            (entry for entry in nat["srcnat"] if entry.get("id") == edit_srcnat_id), None
        )
        edit_dstnat = next(
            (entry for entry in nat["dstnat"] if entry.get("id") == edit_dstnat_id), None
        )
    else:
        nat = {"srcnat": [], "dstnat": []}
        edit_srcnat = None
        edit_dstnat = None
    fw_ifaces = firewall_interfaces()
    iface_options = interface_choices(fw_ifaces)
    zone_options = firewall_zone_options()
    ipsec_state_raw = store.load("ipsec.json", {})
    if not isinstance(ipsec_state_raw, dict):
        ipsec_state_raw = {}
    nat_exempt_nets = fwrules.ipsec_policy_nets_from_state(ipsec_state_raw)
    wan_opts = [
        entry
        for entry in wan_address_options()
        if entry.get("version") == (6 if family == "ipv6" else 4)
    ]
    open_dialog = request.query_params.get("dialog", "").strip()
    if open_dialog not in ("chain-add", "filter-add", "srcnat-add", "dstnat-add", "list-add"):
        open_dialog = ""
    return page(
        request,
        "firewall.html",
        "Firewall",
        "firewall",
        family=family,
        family_label="IPv6" if family == "ipv6" else "IPv4",
        filter_rules=filter_rules,
        chains=chains,
        nat=nat,
        wan=_wan_name(),
        address_lists=address_lists,
        bridge_interfaces=fw_ifaces,
        interface_options=iface_options,
        zone_options=zone_options,
        zone_labels={entry["id"]: entry["label"] for entry in zone_options},
        wan_address_options=wan_opts,
        interface_labels={entry["name"]: entry["label"] for entry in iface_options},
        interface_display={entry["name"]: entry["display"] for entry in iface_options},
        source_placeholder="fd00::/8 oder @bad_ipv6" if family == "ipv6" else "192.168.56.0/24",
        dest_placeholder="2001:db8::1/128 oder @bad_ipv6" if family == "ipv6" else "192.168.56.50/32",
        filter_url=_firewall_url(family, "filter"),
        nat_url=_firewall_url(family, "nat"),
        lists_url=_firewall_url(family, "lists"),
        open_dialog=open_dialog,
        edit_rule=edit_rule,
        edit_list=edit_list,
        edit_srcnat=edit_srcnat,
        edit_dstnat=edit_dstnat,
        active_tab=active_tab,
        ruleset=ruleset,
        ruleset_error=ruleset_error,
        nat_exempt_nets=nat_exempt_nets,
    )


@app.post("/firewall/filter/add")
async def firewall_filter_add(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "filter")
    form_target = _firewall_url(family, "filter", dialog="filter-add") + "#filter-add"
    session = request.state.session
    if not check_csrf(session, form):
        return back(form_target, err="CSRF-Token ungueltig")

    chains = store.load("filter-chains.json", [])
    candidate = filter_rule_from_form(form)
    lists_index = firewall_lists_index()
    zone_ifaces = firewall_zone_ifaces()
    try:
        candidate = fwrules.normalize_filter_rule(
            candidate, chains, lists_index, zone_ifaces=zone_ifaces
        )
    except fwrules.RuleError as exc:
        return back(form_target, err=str(exc))
    if not fwrules.filter_rule_matches_family(candidate, family, lists_index):
        return back(form_target, err="Filterregel passt nicht zur gewaehlten Adressfamilie")

    before = store.load("filter-rules.json", [])
    store.save("filter-rules.json", before + [candidate])
    error = _apply_firewall_or_revert("filter-rules.json", before, "Filterregel abgelehnt")
    if error:
        return back(form_target, err=error)
    return back(target, ok="Filterregel angelegt")


@app.post("/firewall/filter/update")
async def firewall_filter_update(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "filter")
    session = request.state.session
    rule_id = str(form.get("id", "")).strip()
    edit_target = _firewall_url(family, "filter", edit_rule=rule_id) + "#edit-rule"
    if not check_csrf(session, form):
        return back(edit_target, err="CSRF-Token ungueltig")
    chains = store.load("filter-chains.json", [])
    before = store.load("filter-rules.json", [])
    existing = next(
        (entry for entry in before if isinstance(entry, dict) and entry.get("id") == rule_id),
        None,
    )
    if existing is None:
        return back(edit_target, err="Filterregel nicht gefunden")
    if fwrules.filter_rule_families(existing, firewall_lists_index()) != (family,):
        return back(edit_target, err="Filterregel gehoert zur anderen Adressfamilie")
    candidate = filter_rule_from_form(form, existing)
    candidate["id"] = rule_id
    lists_index = firewall_lists_index()
    zone_ifaces = firewall_zone_ifaces()
    try:
        candidate = fwrules.normalize_filter_rule(
            candidate, chains, lists_index, zone_ifaces=zone_ifaces
        )
    except fwrules.RuleError as exc:
        return back(edit_target, err=str(exc))
    if not fwrules.filter_rule_matches_family(candidate, family, lists_index):
        return back(edit_target, err="Filterregel passt nicht zur gewaehlten Adressfamilie")
    after = [
        candidate if isinstance(entry, dict) and entry.get("id") == rule_id else entry
        for entry in before
    ]
    store.save("filter-rules.json", after)
    error = _apply_firewall_or_revert("filter-rules.json", before, "Filterregel abgelehnt")
    if error:
        return back(edit_target, err=error)
    return back(target, ok="Filterregel gespeichert")


@app.post("/firewall/lists/add")
async def firewall_list_add(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "lists")
    form_target = _firewall_url(family, "lists", dialog="list-add") + "#list-add"
    session = request.state.session
    if not check_csrf(session, form):
        return back(form_target, err="CSRF-Token ungueltig")
    candidate = {
        "name": str(form.get("name", "")).strip(),
        "family": family,
        "entries": str(form.get("entries", "")),
        "description": str(form.get("description", "")),
    }
    try:
        normalized = fwrules.normalize_address_list(candidate)
        before = store.load("address-lists.json", {"lists": []})
        current = fwrules.normalize_address_lists(before)
        if any(entry["name"] == normalized["name"] for entry in current):
            return back(form_target, err="Adressliste existiert bereits")
        updated = fwrules.normalize_address_lists(current + [normalized])
    except fwrules.RuleError as exc:
        return back(form_target, err=str(exc))
    payload = {"lists": updated}
    store.save("address-lists.json", payload)
    error = _apply_firewall_or_revert(
        "address-lists.json", before, "Adressliste abgelehnt"
    )
    if error:
        return back(form_target, err=error)
    return back(target, ok=f"Adressliste {normalized['name']} angelegt")


@app.post("/firewall/lists/update")
async def firewall_list_update(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "lists")
    session = request.state.session
    name = str(form.get("name", "")).strip().lower()
    edit_target = _firewall_url(family, "lists", edit_list=name) + "#edit-list"
    if not check_csrf(session, form):
        return back(edit_target, err="CSRF-Token ungueltig")
    candidate = {
        "name": name,
        "family": family,
        "entries": str(form.get("entries", "")),
        "description": str(form.get("description", "")),
    }
    try:
        normalized = fwrules.normalize_address_list(candidate)
        before = store.load("address-lists.json", {"lists": []})
        current = fwrules.normalize_address_lists(before)
        existing_list = next((entry for entry in current if entry["name"] == name), None)
        if existing_list is None:
            return back(edit_target, err="Adressliste nicht gefunden")
        if existing_list.get("family") != family:
            return back(edit_target, err="Adressliste gehoert zur anderen Adressfamilie")
        updated = [
            normalized if entry["name"] == name else entry for entry in current
        ]
    except fwrules.RuleError as exc:
        return back(edit_target, err=str(exc))
    store.save("address-lists.json", {"lists": updated})
    error = _apply_firewall_or_revert(
        "address-lists.json", before, "Adressliste abgelehnt"
    )
    if error:
        return back(edit_target, err=error)
    return back(target, ok=f"Adressliste {name} gespeichert")


@app.post("/firewall/lists/delete")
async def firewall_list_delete(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "lists")
    session = request.state.session
    if not check_csrf(session, form):
        return back(target, err="CSRF-Token ungueltig")
    name = str(form.get("name", "")).strip().lower()
    if _address_list_in_use(name):
        return back(
            target,
            err=f"Adressliste {name} wird noch von Filter-/NAT-Regeln verwendet",
        )
    try:
        before = store.load("address-lists.json", {"lists": []})
        current = fwrules.normalize_address_lists(before)
    except fwrules.RuleError as exc:
        return back(target, err=str(exc))
    existing_list = next((entry for entry in current if entry["name"] == name), None)
    if existing_list is None:
        return back(target, err="Adressliste nicht gefunden")
    if existing_list.get("family") != family:
        return back(target, err="Adressliste gehoert zur anderen Adressfamilie")
    updated = [entry for entry in current if entry["name"] != name]
    store.save("address-lists.json", {"lists": updated})
    error = _apply_firewall_or_revert(
        "address-lists.json", before, "Adressliste abgelehnt"
    )
    if error:
        return back(target, err=error)
    return back(target, ok=f"Adressliste {name} entfernt")


@app.post("/firewall/filter/delete")
async def firewall_filter_delete(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "filter")
    session = request.state.session
    if not check_csrf(session, form):
        return back(target, err="CSRF-Token ungueltig")
    rule_id = str(form.get("id", ""))
    before = store.load("filter-rules.json", [])
    existing = next(
        (entry for entry in before if isinstance(entry, dict) and entry.get("id") == rule_id),
        None,
    )
    if existing is None:
        return back(target, err="Filterregel nicht gefunden")
    if fwrules.filter_rule_families(existing, firewall_lists_index()) != (family,):
        return back(target, err="Filterregel gehoert zur anderen Adressfamilie")
    after = [entry for entry in before if not (isinstance(entry, dict) and entry.get("id") == rule_id)]
    store.save("filter-rules.json", after)
    error = _apply_firewall_or_revert("filter-rules.json", before, "Loeschen abgelehnt")
    if error:
        return back(target, err=error)
    return back(target, ok="Filterregel entfernt")


@app.post("/firewall/filter/defaults")
async def firewall_filter_defaults(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "filter")
    if not check_csrf(request.state.session, form):
        return back(target, err="CSRF-Token ungueltig")
    before = store.load("filter-rules.json", [])
    if not isinstance(before, list):
        before = []
    merged, added = fwrules.merge_default_filter_rules(before, _wan_interfaces())
    if not added:
        return back(target, ok="Alle Standardregeln sind bereits vorhanden")
    store.save("filter-rules.json", merged)
    error = _apply_firewall_or_revert("filter-rules.json", before, "Standardregeln abgelehnt")
    if error:
        return back(target, err=error)
    _audit_action(request, "firewall.defaults", f"added={added}")
    return back(target, ok=f"Standardregeln wiederhergestellt ({added} hinzugefuegt)")


@app.post("/firewall/chain/add")
async def firewall_chain_add(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "filter")
    form_target = _firewall_url(family, "filter", dialog="chain-add") + "#chain-add"
    session = request.state.session
    if not check_csrf(session, form):
        return back(form_target, err="CSRF-Token ungueltig")
    try:
        name = fwrules.normalize_chain_name(form.get("name", ""))
    except fwrules.RuleError as exc:
        return back(form_target, err=str(exc))
    before = store.load("filter-chains.json", [])
    if name in before:
        return back(form_target, err="Chain existiert bereits")
    store.save("filter-chains.json", before + [name])
    error = _apply_firewall_or_revert("filter-chains.json", before, "Chain abgelehnt")
    if error:
        return back(form_target, err=error)
    return back(target, ok=f"Chain {name} angelegt")


@app.post("/firewall/chain/delete")
async def firewall_chain_delete(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "filter")
    session = request.state.session
    if not check_csrf(session, form):
        return back(target, err="CSRF-Token ungueltig")
    name = str(form.get("name", ""))
    rules = store.load("filter-rules.json", [])
    if any(r.get("chain") == name or r.get("target") == name for r in rules):
        return back(target, err="Chain wird noch von Regeln verwendet")
    before = store.load("filter-chains.json", [])
    after = [c for c in before if c != name]
    if len(after) == len(before):
        return back(target, err="Chain nicht gefunden")
    store.save("filter-chains.json", after)
    error = _apply_firewall_or_revert("filter-chains.json", before, "Loeschen abgelehnt")
    if error:
        return back(target, err=error)
    return back(target, ok=f"Chain {name} entfernt")


@app.post("/firewall/nat/srcnat/add")
async def firewall_srcnat_add(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "nat")
    form_target = _firewall_url(family, "nat", dialog="srcnat-add") + "#srcnat-add"
    session = request.state.session
    if not check_csrf(session, form):
        return back(form_target, err="CSRF-Token ungueltig")
    if family != "ipv4":
        return back(form_target, err="IPv6-NAT wird nicht unterstuetzt (IPv6 wird geroutet)")
    candidate = srcnat_from_form(form)
    try:
        candidate = fwrules.normalize_srcnat(candidate, firewall_lists_index())
    except fwrules.RuleError as exc:
        return back(form_target, err=str(exc))
    before = store.load("nat-rules.json", {"srcnat": [], "dstnat": []})
    if not isinstance(before, dict):
        before = {"srcnat": [], "dstnat": []}
    state = {"srcnat": list(before.get("srcnat") or []), "dstnat": list(before.get("dstnat") or [])}
    state["srcnat"].append(candidate)
    store.save("nat-rules.json", state)
    error = _apply_firewall_or_revert("nat-rules.json", before, "srcnat-Regel abgelehnt")
    if error:
        return back(form_target, err=error)
    return back(target, ok="srcnat-Regel angelegt")


@app.post("/firewall/nat/srcnat/update")
async def firewall_srcnat_update(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "nat")
    rule_id = str(form.get("id", "")).strip()
    edit_target = _firewall_url(family, "nat", edit_srcnat=rule_id) + "#edit-srcnat"
    if not check_csrf(request.state.session, form):
        return back(edit_target, err="CSRF-Token ungueltig")
    if family != "ipv4":
        return back(edit_target, err="IPv6-NAT wird nicht unterstuetzt (IPv6 wird geroutet)")
    before = store.load("nat-rules.json", {"srcnat": [], "dstnat": []})
    if not isinstance(before, dict):
        before = {"srcnat": [], "dstnat": []}
    src_before = list(before.get("srcnat") or [])
    existing = next(
        (entry for entry in src_before if entry.get("id") == rule_id), None
    )
    if existing is None:
        return back(edit_target, err="srcnat-Regel nicht gefunden")
    candidate = srcnat_from_form(form, existing)
    candidate["id"] = rule_id
    try:
        candidate = fwrules.normalize_srcnat(candidate, firewall_lists_index())
    except fwrules.RuleError as exc:
        return back(edit_target, err=str(exc))
    state = {
        "srcnat": [candidate if entry.get("id") == rule_id else entry for entry in src_before],
        "dstnat": list(before.get("dstnat") or []),
    }
    store.save("nat-rules.json", state)
    error = _apply_firewall_or_revert("nat-rules.json", before, "srcnat-Regel abgelehnt")
    if error:
        return back(edit_target, err=error)
    return back(target, ok="srcnat-Regel gespeichert")


@app.post("/firewall/nat/srcnat/delete")
async def firewall_srcnat_delete(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "nat")
    if not check_csrf(request.state.session, form):
        return back(target, err="CSRF-Token ungueltig")
    if family != "ipv4":
        return back(target, err="IPv6-NAT wird nicht unterstuetzt (IPv6 wird geroutet)")
    rule_id = str(form.get("id", ""))
    before = store.load("nat-rules.json", {"srcnat": [], "dstnat": []})
    state = {"srcnat": [r for r in before.get("srcnat", []) if r.get("id") != rule_id], "dstnat": list(before.get("dstnat", []))}
    if len(state["srcnat"]) == len(before.get("srcnat", [])):
        return back(target, err="srcnat-Regel nicht gefunden")
    store.save("nat-rules.json", state)
    error = _apply_firewall_or_revert("nat-rules.json", before, "Loeschen abgelehnt")
    if error:
        return back(target, err=error)
    return back(target, ok="srcnat-Regel entfernt")


@app.post("/firewall/nat/dstnat/add")
async def firewall_dstnat_add(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "nat")
    form_target = _firewall_url(family, "nat", dialog="dstnat-add") + "#dstnat-add"
    if not check_csrf(request.state.session, form):
        return back(form_target, err="CSRF-Token ungueltig")
    if family != "ipv4":
        return back(form_target, err="IPv6-NAT wird nicht unterstuetzt (IPv6 wird geroutet)")
    candidate = dstnat_from_form(form)
    try:
        candidate = fwrules.normalize_dstnat(
            candidate, _wan_name(), firewall_lists_index()
        )
    except fwrules.RuleError as exc:
        return back(form_target, err=str(exc))
    before = store.load("nat-rules.json", {"srcnat": [], "dstnat": []})
    state = {"srcnat": list(before.get("srcnat") or []), "dstnat": list(before.get("dstnat") or [])}
    state["dstnat"].append(candidate)
    store.save("nat-rules.json", state)
    error = _apply_firewall_or_revert("nat-rules.json", before, "dstnat-Regel abgelehnt")
    if error:
        return back(form_target, err=error)
    return back(target, ok="dstnat-Regel angelegt")


@app.post("/firewall/nat/dstnat/update")
async def firewall_dstnat_update(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "nat")
    rule_id = str(form.get("id", "")).strip()
    edit_target = _firewall_url(family, "nat", edit_dstnat=rule_id) + "#edit-dstnat"
    if not check_csrf(request.state.session, form):
        return back(edit_target, err="CSRF-Token ungueltig")
    if family != "ipv4":
        return back(edit_target, err="IPv6-NAT wird nicht unterstuetzt (IPv6 wird geroutet)")
    before = store.load("nat-rules.json", {"srcnat": [], "dstnat": []})
    if not isinstance(before, dict):
        before = {"srcnat": [], "dstnat": []}
    dst_before = list(before.get("dstnat") or [])
    existing = next(
        (entry for entry in dst_before if entry.get("id") == rule_id), None
    )
    if existing is None:
        return back(edit_target, err="dstnat-Regel nicht gefunden")
    candidate = dstnat_from_form(form, existing)
    candidate["id"] = rule_id
    try:
        candidate = fwrules.normalize_dstnat(
            candidate, _wan_name(), firewall_lists_index()
        )
    except fwrules.RuleError as exc:
        return back(edit_target, err=str(exc))
    state = {
        "srcnat": list(before.get("srcnat") or []),
        "dstnat": [candidate if entry.get("id") == rule_id else entry for entry in dst_before],
    }
    store.save("nat-rules.json", state)
    error = _apply_firewall_or_revert("nat-rules.json", before, "dstnat-Regel abgelehnt")
    if error:
        return back(edit_target, err=error)
    return back(target, ok="dstnat-Regel gespeichert")


@app.post("/firewall/nat/dstnat/delete")
async def firewall_dstnat_delete(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "nat")
    if not check_csrf(request.state.session, form):
        return back(target, err="CSRF-Token ungueltig")
    if family != "ipv4":
        return back(target, err="IPv6-NAT wird nicht unterstuetzt (IPv6 wird geroutet)")
    rule_id = str(form.get("id", ""))
    before = store.load("nat-rules.json", {"srcnat": [], "dstnat": []})
    state = {"srcnat": list(before.get("srcnat", [])), "dstnat": [r for r in before.get("dstnat", []) if r.get("id") != rule_id]}
    if len(state["dstnat"]) == len(before.get("dstnat", [])):
        return back(target, err="dstnat-Regel nicht gefunden")
    store.save("nat-rules.json", state)
    error = _apply_firewall_or_revert("nat-rules.json", before, "Loeschen abgelehnt")
    if error:
        return back(target, err=error)
    return back(target, ok="dstnat-Regel entfernt")


@app.post("/firewall/reorder")
async def firewall_reorder(request: Request):
    session = request.state.session
    try:
        payload = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"ok": False, "error": "Ungueltige Anfrage"}, status_code=400)
    if not isinstance(payload, dict):
        return JSONResponse({"ok": False, "error": "Ungueltige Anfrage"}, status_code=400)
    token = str(payload.get("csrf") or request.headers.get("x-csrf-token") or "")
    if not token or not hmac.compare_digest(token, str(session.get("csrf", ""))):
        return JSONResponse({"ok": False, "error": "CSRF-Token ungueltig"}, status_code=403)
    kind = str(payload.get("kind") or "")
    ids = payload.get("ids")
    if kind not in ("filter", "srcnat", "dstnat"):
        return JSONResponse({"ok": False, "error": "Unbekannter Regeltyp"}, status_code=400)
    if (
        not isinstance(ids, list)
        or any(not isinstance(value, str) or not value for value in ids)
        or len(set(ids)) != len(ids)
    ):
        return JSONResponse({"ok": False, "error": "Ungueltige Reihenfolge"}, status_code=400)

    if kind == "filter":
        before = store.load("filter-rules.json", [])
        if not isinstance(before, list):
            return JSONResponse({"ok": False, "error": "Filter-State korrupt"}, status_code=400)
        after = fwrules.reorder_selected_items(before, ids)
        if after is None:
            return JSONResponse(
                {"ok": False, "error": "Regelliste ist nicht mehr aktuell - bitte neu laden"},
                status_code=409,
            )
        if after == before:
            return JSONResponse({"ok": True})
        store.save("filter-rules.json", after)
        try:
            await run_in_threadpool(json_call, "firewall-apply", timeout=60)
        except HelperError as exc:
            store.save("filter-rules.json", before)
            return JSONResponse(
                {"ok": False, "error": f"Reihenfolge abgelehnt: {exc}"}, status_code=400
            )
        return JSONResponse({"ok": True})

    before = store.load("nat-rules.json", {"srcnat": [], "dstnat": []})
    if not isinstance(before, dict):
        before = {"srcnat": [], "dstnat": []}
    current = list(before.get(kind) or [])
    new_list = fwrules.reorder_selected_items(current, ids)
    if new_list is None:
        return JSONResponse(
            {"ok": False, "error": "Regelliste ist nicht mehr aktuell - bitte neu laden"},
            status_code=409,
        )
    if new_list == current:
        return JSONResponse({"ok": True})
    after_nat = {
        "srcnat": list(before.get("srcnat") or []),
        "dstnat": list(before.get("dstnat") or []),
    }
    after_nat[kind] = new_list
    store.save("nat-rules.json", after_nat)
    try:
        await run_in_threadpool(json_call, "firewall-apply", timeout=60)
    except HelperError as exc:
        store.save("nat-rules.json", before)
        return JSONResponse(
            {"ok": False, "error": f"Reihenfolge abgelehnt: {exc}"}, status_code=400
        )
    return JSONResponse({"ok": True})


@app.post("/firewall/reload")
async def firewall_reload(request: Request):
    form = await request.form()
    family = _firewall_form_family(form)
    target = _firewall_url(family, "filter")
    session = request.state.session
    if not check_csrf(session, form):
        return back(target, err="CSRF-Token ungueltig")
    try:
        json_call("firewall-apply", timeout=60)
    except HelperError as exc:
        return back(target, err=str(exc))
    return back(target, ok="Ruleset validiert und neu geladen")


# --------------------------------------------------------------------------
# routing (FRR)
# --------------------------------------------------------------------------
def network_interface_names() -> list[str]:
    net = store.load("interfaces.json", {})
    names = set()
    for item in (net.get("interfaces") or []) if isinstance(net, dict) else []:
        if isinstance(item, dict) and item.get("name"):
            names.add(str(item["name"]))
    for wg_name in [*_wg_interface_names(), "wg0"]:
        names.add(wg_name)
    return sorted(names)


def _routing_load() -> tuple[dict | None, dict | None, list[str], str | None]:
    names = network_interface_names()
    raw = store.load("routing.json", routingmod.default_routing())
    try:
        normalized = routingmod.normalize_routing(copy.deepcopy(raw), names)
        return normalized, copy.deepcopy(normalized), names, None
    except routingmod.RoutingError as exc:
        return None, None, names, str(exc)


def _routing_edit_url(tab: str, param: str, value: str, anchor: str) -> str:
    if not value:
        return f"/routing?tab={tab}"
    return f"/routing?tab={tab}&{param}={urllib.parse.quote(value, safe='')}#{anchor}"


def _routing_error_url(
    tab: str,
    dialog: str = "",
    form=None,
    edit_field: str = "",
    edit_param: str = "",
    edit_anchor: str = "",
) -> str:
    if form is not None and edit_field and edit_param:
        value = str(form.get(edit_field, "")).strip()
        if value:
            return _routing_edit_url(tab, edit_param, value, edit_anchor or edit_param.replace("_", "-"))
    if dialog:
        return f"/routing?tab={tab}&dialog={dialog}#{dialog}"
    return f"/routing?tab={tab}"


async def _routing_prepare(
    request: Request,
    tab: str,
    dialog: str = "",
    edit_field: str = "",
    edit_param: str = "",
    edit_anchor: str = "",
):
    form = await request.form()
    error_url = _routing_error_url(tab, dialog, form, edit_field, edit_param, edit_anchor)
    if not check_csrf(request.state.session, form):
        return None, None, None, back(error_url, err="CSRF-Token ungueltig")
    state, before, names, error = _routing_load()
    if error or before is None:
        return None, None, None, back(error_url, err=error or "Routing-State ungueltig")
    return form, state, (before, names), None


def _routing_finish(
    before: dict,
    candidate: dict,
    names: list[str],
    tab: str,
    ok_msg: str,
    dialog: str = "",
    error_url: str = "",
):
    err_target = error_url or f"/routing?tab={tab}" + (f"&dialog={dialog}#{dialog}" if dialog else "")
    try:
        normalized = routingmod.normalize_routing(candidate, names)
    except routingmod.RoutingError as exc:
        return back(err_target, err=str(exc))
    store.save("routing.json", normalized)
    try:
        json_call("routing-apply", timeout=120)
    except HelperError as exc:
        store.save("routing.json", before)
        return back(err_target, err=f"FRR: {exc}")
    return back(f"/routing?tab={tab}", ok=ok_msg)


def _parse_prefix_entries(text: str) -> list[dict]:
    entries: list[dict] = []
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.split()
        if len(tokens) < 3:
            raise routingmod.RoutingError(
                f"Prefix-Listen-Zeile ungueltig (erwartet: seq action prefix [ge N] [le N]): {raw_line!r}"
            )
        entry: dict = {"seq": tokens[0], "action": tokens[1], "prefix": tokens[2], "ge": None, "le": None}
        rest = tokens[3:]
        index = 0
        while index < len(rest):
            key = rest[index]
            if key not in ("ge", "le") or index + 1 >= len(rest):
                raise routingmod.RoutingError(
                    f"Prefix-Listen-Zeile ungueltig (nur ge/le erlaubt): {raw_line!r}"
                )
            entry[key] = rest[index + 1]
            index += 2
        entries.append(entry)
    return entries


def _split_entry_lines(text: str) -> list[str]:
    result = []
    for line in str(text or "").replace(",", "\n").splitlines():
        item = line.strip()
        if item and not item.startswith("#"):
            result.append(item)
    return result


@app.get("/routing", response_class=HTMLResponse)
def routing_page(request: Request):
    tab = request.query_params.get("tab", "kernel")
    if tab not in ("bgp", "ospf", "static", "kernel", "policies", "policy"):
        tab = "kernel"
    open_dialog = request.query_params.get("dialog", "").strip()
    dialog_tabs = {
        "neighbor-add": "bgp",
        "bgp-network-add": "bgp",
        "bgp-redistribute-add": "bgp",
        "ospf-network-add": "ospf",
        "ospf-area-filter-add": "ospf",
        "ospf-redistribute-add": "ospf",
        "ospf6-interface-add": "ospf",
        "ospf6-area-filter-add": "ospf",
        "ospf6-redistribute-add": "ospf",
        "static-add": "static",
        "kernel-add": "kernel",
        "prefix-list-add": "policies",
        "community-list-add": "policies",
        "route-map-add": "policies",
        "pbr-add": "policy",
    }
    if open_dialog not in dialog_tabs:
        open_dialog = ""
    names = network_interface_names()
    raw = store.load("routing.json", routingmod.default_routing())
    routing_error = ""
    try:
        state = routingmod.normalize_routing(copy.deepcopy(raw), names)
    except routingmod.RoutingError as exc:
        routing_error = str(exc)
        state = routingmod.normalize_routing(routingmod.default_routing(), names)

    edit_static_id = request.query_params.get("edit_static", "")
    edit_prefix_name = request.query_params.get("edit_prefix", "")
    edit_community_name = request.query_params.get("edit_community", "")
    edit_route_map_name = request.query_params.get("edit_route_map", "")
    edit_neighbor_id = request.query_params.get("edit_neighbor", "")
    edit_pbr_id = request.query_params.get("edit_pbr", "")
    edit_kernel_id = request.query_params.get("edit_kernel", "")
    if "tab" not in request.query_params:
        if edit_static_id:
            tab = "static"
        elif edit_kernel_id:
            tab = "kernel"
        elif edit_pbr_id:
            tab = "policy"
        elif edit_prefix_name or edit_community_name or edit_route_map_name:
            tab = "policies"
        elif edit_neighbor_id:
            tab = "bgp"
    if open_dialog:
        tab = dialog_tabs[open_dialog]

    edit_static = next((e for e in state["static_routes"] if e.get("id") == edit_static_id), None)
    edit_prefix = next((e for e in state["prefix_lists"] if e.get("name") == edit_prefix_name), None)
    edit_community = next((e for e in state["community_lists"] if e.get("name") == edit_community_name), None)
    edit_route_map = next((e for e in state["route_maps"] if e.get("name") == edit_route_map_name), None)
    edit_route_map_seq = None
    edit_seq_raw = request.query_params.get("edit_seq", "").strip()
    if edit_route_map and edit_seq_raw:
        edit_route_map_seq = next(
            (e for e in edit_route_map.get("entries") or [] if str(e.get("seq")) == edit_seq_raw),
            None,
        )
    edit_neighbor = next((e for e in state["bgp"]["neighbors"] if e.get("id") == edit_neighbor_id), None)

    try:
        live = json_call("routing-status", timeout=30)
        live_error = ""
    except HelperError as exc:
        live = None
        live_error = str(exc)

    # Phase 15: policy-based routing (own state, Multi-WAN providers as targets)
    try:
        mw_raw = store.load(mwmod.STATE_FILE, mwmod.default_state())
        mw_state_pbr = mwmod.normalize_state(copy.deepcopy(mw_raw), names)
        mw_error_pbr = ""
    except Exception as exc:  # noqa: BLE001
        mw_state_pbr = mwmod.default_state()
        mw_error_pbr = str(exc)
    try:
        pbr_raw = store.load(pbrmod.STATE_FILE, pbrmod.default_state())
        pbr_state = pbrmod.normalize_state(
            copy.deepcopy(pbr_raw),
            {str(p["id"]) for p in mw_state_pbr.get("providers") or []},
            names,
        )
        pbr_error = ""
    except Exception as exc:  # noqa: BLE001
        pbr_state = pbrmod.default_state()
        pbr_error = str(exc)
    edit_pbr = next((r for r in pbr_state["rules"] if r.get("id") == edit_pbr_id), None)
    kernel_errors: list[str] = []
    try:
        kernel_raw = store.load(kernmod.STATE_FILE, kernmod.default_state())
        kernel_state = kernmod.normalize_state(copy.deepcopy(kernel_raw), names)
    except (store.StateError, kernmod.KernelRoutesError) as exc:
        kernel_state = kernmod.default_state()
        kernel_errors.append(str(exc))
    edit_kernel = next((r for r in kernel_state["routes"] if r.get("id") == edit_kernel_id), None)
    try:
        kernel_status = json_call("kernel-routes-status", timeout=20)
        kernel_status_error = ""
    except HelperError as exc:
        kernel_status = {"summary": kernmod.summary(kernel_state), "runtime": {"applied": [], "last_run": 0}, "service": "unknown"}
        kernel_status_error = str(exc)
    try:
        mw_status_pbr = json_call("multiwan-status", timeout=20)
        mw_runtime_pbr = mw_status_pbr.get("runtime") or {}
    except HelperError:
        mw_runtime_pbr = {}

    prefix_text = ""
    if edit_prefix:
        prefix_text = "\n".join(
            f"{entry['seq']} {entry['action']} {entry['prefix']}"
            + (f" ge {entry['ge']}" if entry.get("ge") is not None else "")
            + (f" le {entry['le']}" if entry.get("le") is not None else "")
            for entry in edit_prefix["entries"]
        )
    return page(
        request,
        "routing.html",
        "Routing",
        "routing",
        routing=state,
        routing_error=routing_error,
        interfaces=names,
        active_tab=tab,
        edit_static=edit_static,
        edit_prefix=edit_prefix,
        edit_prefix_text=prefix_text,
        edit_community=edit_community,
        edit_route_map=edit_route_map,
        edit_route_map_seq=edit_route_map_seq,
        edit_neighbor=edit_neighbor,
        live=live,
        live_error=live_error,
        pbr_state=pbr_state,
        pbr_error=pbr_error,
        mw_state_pbr=mw_state_pbr,
        mw_error_pbr=mw_error_pbr,
        mw_runtime_pbr=mw_runtime_pbr,
        edit_pbr=edit_pbr,
        kernel_state=kernel_state,
        kernel_errors=kernel_errors,
        kernel_status=kernel_status,
        kernel_status_error=kernel_status_error,
        edit_kernel=edit_kernel,
        open_dialog=open_dialog,
    )


@app.post("/routing/static/add")
async def routing_static_add(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "static", "static-add")
    if form is None:
        return redirect
    before, names = extra
    state["static_routes"].append(
        {
            "id": uuid.uuid4().hex[:12],
            "prefix": str(form.get("prefix", "")),
            "via": str(form.get("via", "")),
            "distance": str(form.get("distance", "1")),
            "desc": str(form.get("desc", "")),
            "enabled": form.get("enabled") == "on",
        }
    )
    return _routing_finish(before, state, names, "static", "Statische Route gespeichert", "static-add")


@app.post("/routing/static/update")
async def routing_static_update(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "static", edit_field="id", edit_param="edit_static", edit_anchor="edit-static")
    if form is None:
        return redirect
    before, names = extra
    edit_url = _routing_edit_url("static", "edit_static", str(form.get("id", "")).strip(), "edit-static")
    ident = str(form.get("id", ""))
    existing = next((e for e in state["static_routes"] if e.get("id") == ident), None)
    if existing is None:
        return back(edit_url, err="Statische Route nicht gefunden")
    existing.update(
        {
            "prefix": str(form.get("prefix", "")),
            "via": str(form.get("via", "")),
            "distance": str(form.get("distance", "1")),
            "desc": str(form.get("desc", "")),
            "enabled": form.get("enabled") == "on",
        }
    )
    return _routing_finish(before, state, names, "static", "Statische Route gespeichert", error_url=edit_url)


@app.post("/routing/static/delete")
async def routing_static_delete(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "static")
    if form is None:
        return redirect
    before, names = extra
    ident = str(form.get("id", ""))
    state["static_routes"] = [e for e in state["static_routes"] if e.get("id") != ident]
    return _routing_finish(before, state, names, "static", "Statische Route entfernt")


# --------------------------------------------------------------------------
# Phase 20: kernel static routes (main table, incl. default)
# --------------------------------------------------------------------------
def _kernel_routes_load(interfaces: list[str]) -> tuple[dict, list[str]]:
    errors: list[str] = []
    try:
        raw = store.load(kernmod.STATE_FILE, kernmod.default_state())
        return kernmod.normalize_state(copy.deepcopy(raw), interfaces), errors
    except (store.StateError, kernmod.KernelRoutesError) as exc:
        errors.append(str(exc))
        return kernmod.default_state(), errors


def _kernel_route_from_form(form, existing: dict | None = None) -> dict:
    return {
        "id": (existing or {}).get("id") or uuid.uuid4().hex[:12],
        "family": str(form.get("family", "")).strip(),
        "destination": str(form.get("destination", "")),
        "gateway": str(form.get("gateway", "")),
        "device": str(form.get("device", "")),
        "metric": str(form.get("metric", "100") or "100"),
        "onlink": form.get("onlink") == "on",
        "enabled": form.get("enabled") == "on",
        "description": str(form.get("description", "")),
    }


async def _kernel_routes_apply_commit(before: dict, normalized: dict) -> tuple[dict | None, str | None]:
    store.save(kernmod.STATE_FILE, normalized)
    try:
        result = await run_in_threadpool(json_call, "kernel-routes-apply", timeout=90)
    except HelperError as exc:
        store.save(kernmod.STATE_FILE, before)
        try:
            await run_in_threadpool(json_call, "kernel-routes-apply", timeout=90)
        except HelperError:
            pass
        return None, str(exc)
    return result, None


@app.post("/routing/kernel/add")
async def routing_kernel_add(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/routing?tab=kernel&dialog=kernel-add#kernel-add", err="CSRF-Token ungueltig")
    interfaces = network_interface_names()
    before, errors = _kernel_routes_load(interfaces)
    if errors:
        return back("/routing?tab=kernel&dialog=kernel-add#kernel-add", err=f"Kernel-Routen-State: {errors[0]}")
    candidate = copy.deepcopy(before)
    raw_new = _kernel_route_from_form(form)
    candidate["routes"].append(raw_new)
    try:
        normalized = kernmod.normalize_state(candidate, interfaces)
    except kernmod.KernelRoutesError as exc:
        return back("/routing?tab=kernel&dialog=kernel-add#kernel-add", err=f"Kernel-Route: {exc}")
    result, error = await _kernel_routes_apply_commit(before, normalized)
    if error:
        return back("/routing?tab=kernel&dialog=kernel-add#kernel-add", err=f"Kernel-Routen: {error}")
    record = kernmod.find_route(normalized, raw_new["id"]) or raw_new
    _audit_action(
        request,
        "routing.kernel.add",
        f"id={record.get('id', '')} dest={record.get('destination', '')} metric={record.get('metric', '')}",
    )
    return back(
        "/routing?tab=kernel",
        ok=f"Kernel-Route {record.get('destination', '')} gespeichert und angewendet "
           f"({result.get('applied', 0)} aktiv)",
    )


@app.post("/routing/kernel/update")
async def routing_kernel_update(request: Request):
    form = await request.form()
    ident = str(form.get("id", "")).strip().lower()
    error_url = (
        _routing_edit_url("kernel", "edit_kernel", ident, "edit-kernel")
        if ident
        else "/routing?tab=kernel&dialog=kernel-add#kernel-add"
    )
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    interfaces = network_interface_names()
    before, errors = _kernel_routes_load(interfaces)
    if errors:
        return back(error_url, err=f"Kernel-Routen-State: {errors[0]}")
    existing = kernmod.find_route(before, ident)
    if existing is None:
        return back(error_url, err="Kernel-Route nicht gefunden")
    candidate = copy.deepcopy(before)
    updated = _kernel_route_from_form(form, existing)
    candidate["routes"] = [updated if r["id"] == ident else r for r in candidate["routes"]]
    try:
        normalized = kernmod.normalize_state(candidate, interfaces)
    except kernmod.KernelRoutesError as exc:
        return back(error_url, err=f"Kernel-Route: {exc}")
    result, error = await _kernel_routes_apply_commit(before, normalized)
    if error:
        return back(error_url, err=f"Kernel-Routen: {error}")
    record = kernmod.find_route(normalized, ident) or updated
    _audit_action(
        request,
        "routing.kernel.update",
        f"id={ident} dest={record.get('destination', '')} metric={record.get('metric', '')}",
    )
    return back(
        "/routing?tab=kernel",
        ok=f"Kernel-Route {record.get('destination', '')} gespeichert und angewendet "
           f"({result.get('applied', 0)} aktiv)",
    )


@app.post("/routing/kernel/delete")
async def routing_kernel_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/routing?tab=kernel", err="CSRF-Token ungueltig")
    ident = str(form.get("id", "")).strip().lower()
    interfaces = network_interface_names()
    before, errors = _kernel_routes_load(interfaces)
    if errors:
        return back("/routing?tab=kernel", err=f"Kernel-Routen-State: {errors[0]}")
    existing = kernmod.find_route(before, ident)
    if existing is None:
        return back("/routing?tab=kernel", err="Kernel-Route nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["routes"] = [r for r in candidate["routes"] if r["id"] != ident]
    try:
        normalized = kernmod.normalize_state(candidate, interfaces)
    except kernmod.KernelRoutesError as exc:
        return back("/routing?tab=kernel", err=f"Kernel-Route: {exc}")
    result, error = await _kernel_routes_apply_commit(before, normalized)
    if error:
        return back("/routing?tab=kernel", err=f"Kernel-Routen: {error}")
    _audit_action(
        request, "routing.kernel.delete",
        f"id={ident} dest={existing.get('destination', '')} metric={existing.get('metric', '')}",
    )
    return back(
        "/routing?tab=kernel",
        ok=f"Kernel-Route {existing.get('destination', '')} geloescht "
           f"({result.get('applied', 0)} aktiv, {result.get('removed', 0)} entfernt)",
    )


@app.post("/routing/kernel/toggle")
async def routing_kernel_toggle(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/routing?tab=kernel", err="CSRF-Token ungueltig")
    ident = str(form.get("id", "")).strip().lower()
    interfaces = network_interface_names()
    before, errors = _kernel_routes_load(interfaces)
    if errors:
        return back("/routing?tab=kernel", err=f"Kernel-Routen-State: {errors[0]}")
    existing = kernmod.find_route(before, ident)
    if existing is None:
        return back("/routing?tab=kernel", err="Kernel-Route nicht gefunden")
    candidate = copy.deepcopy(before)
    new_enabled = False
    for route in candidate["routes"]:
        if route["id"] == ident:
            route["enabled"] = not route.get("enabled", True)
            new_enabled = route["enabled"]
            break
    try:
        normalized = kernmod.normalize_state(candidate, interfaces)
    except kernmod.KernelRoutesError as exc:
        return back("/routing?tab=kernel", err=f"Kernel-Route: {exc}")
    result, error = await _kernel_routes_apply_commit(before, normalized)
    if error:
        return back("/routing?tab=kernel", err=f"Kernel-Routen: {error}")
    _audit_action(request, "routing.kernel.toggle", f"id={ident} enabled={int(new_enabled)}")
    return back(
        "/routing?tab=kernel",
        ok=f"Kernel-Route {'aktiviert' if new_enabled else 'deaktiviert'} "
           f"({result.get('applied', 0)} aktiv, {result.get('removed', 0)} entfernt)",
    )


@app.post("/routing/kernel/reapply")
async def routing_kernel_reapply(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/routing?tab=kernel", err="CSRF-Token ungueltig")
    try:
        result = await run_in_threadpool(json_call, "kernel-routes-apply", timeout=90)
    except HelperError as exc:
        _audit_action(request, "routing.kernel.reapply", f"error={str(exc)[:160]}")
        return back("/routing?tab=kernel", err=f"Kernel-Routen: {exc}")
    _audit_action(
        request, "routing.kernel.reapply",
        f"applied={result.get('applied', 0)} removed={result.get('removed', 0)}",
    )
    return back(
        "/routing?tab=kernel",
        ok=f"Kernel-Routen angewendet: {result.get('applied', 0)} aktiv, {result.get('removed', 0)} entfernt",
    )


@app.post("/routing/prefix-list/add")
async def routing_prefix_add(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "policies", "prefix-list-add")
    if form is None:
        return redirect
    before, names = extra
    try:
        entries = _parse_prefix_entries(str(form.get("entries", "")))
    except routingmod.RoutingError as exc:
        return back("/routing?tab=policies&dialog=prefix-list-add#prefix-list-add", err=str(exc))
    state["prefix_lists"].append(
        {
            "name": str(form.get("name", "")),
            "family": str(form.get("family", "ipv4")),
            "desc": str(form.get("desc", "")),
            "entries": entries,
        }
    )
    return _routing_finish(before, state, names, "policies", "Prefix-Liste gespeichert", "prefix-list-add")


@app.post("/routing/prefix-list/update")
async def routing_prefix_update(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "policies", edit_field="name", edit_param="edit_prefix", edit_anchor="edit-prefix")
    if form is None:
        return redirect
    before, names = extra
    edit_url = _routing_edit_url("policies", "edit_prefix", str(form.get("name", "")).strip(), "edit-prefix")
    name = str(form.get("name", ""))
    existing = next((e for e in state["prefix_lists"] if e.get("name") == name), None)
    if existing is None:
        return back(edit_url, err="Prefix-Liste nicht gefunden")
    try:
        entries = _parse_prefix_entries(str(form.get("entries", "")))
    except routingmod.RoutingError as exc:
        return back(edit_url, err=str(exc))
    existing.update(
        {"family": str(form.get("family", "ipv4")), "desc": str(form.get("desc", "")), "entries": entries}
    )
    return _routing_finish(before, state, names, "policies", "Prefix-Liste gespeichert", error_url=edit_url)


@app.post("/routing/prefix-list/delete")
async def routing_prefix_delete(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "policies")
    if form is None:
        return redirect
    before, names = extra
    name = str(form.get("name", ""))
    state["prefix_lists"] = [e for e in state["prefix_lists"] if e.get("name") != name]
    return _routing_finish(before, state, names, "policies", "Prefix-Liste entfernt")


@app.post("/routing/community-list/add")
async def routing_community_add(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "policies", "community-list-add")
    if form is None:
        return redirect
    before, names = extra
    state["community_lists"].append(
        {
            "name": str(form.get("name", "")),
            "type": str(form.get("type", "standard")),
            "desc": str(form.get("desc", "")),
            "entries": _split_entry_lines(str(form.get("entries", ""))),
        }
    )
    return _routing_finish(before, state, names, "policies", "Community-Liste gespeichert", "community-list-add")


@app.post("/routing/community-list/update")
async def routing_community_update(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "policies", edit_field="name", edit_param="edit_community", edit_anchor="edit-community")
    if form is None:
        return redirect
    before, names = extra
    edit_url = _routing_edit_url("policies", "edit_community", str(form.get("name", "")).strip(), "edit-community")
    name = str(form.get("name", ""))
    existing = next((e for e in state["community_lists"] if e.get("name") == name), None)
    if existing is None:
        return back(edit_url, err="Community-Liste nicht gefunden")
    existing.update(
        {
            "type": str(form.get("type", "standard")),
            "desc": str(form.get("desc", "")),
            "entries": _split_entry_lines(str(form.get("entries", ""))),
        }
    )
    return _routing_finish(before, state, names, "policies", "Community-Liste gespeichert", error_url=edit_url)


@app.post("/routing/community-list/delete")
async def routing_community_delete(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "policies")
    if form is None:
        return redirect
    before, names = extra
    name = str(form.get("name", ""))
    state["community_lists"] = [e for e in state["community_lists"] if e.get("name") != name]
    return _routing_finish(before, state, names, "policies", "Community-Liste entfernt")


@app.post("/routing/route-map/add")
async def routing_rm_add(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "policies", "route-map-add")
    if form is None:
        return redirect
    before, names = extra
    state["route_maps"].append(
        {"name": str(form.get("name", "")), "desc": str(form.get("desc", "")), "entries": []}
    )
    return _routing_finish(before, state, names, "policies", "Route-Map angelegt - jetzt Sequenzen hinzufuegen", "route-map-add")


@app.post("/routing/route-map/update")
async def routing_rm_update(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "policies", edit_field="name", edit_param="edit_route_map", edit_anchor="edit-route-map")
    if form is None:
        return redirect
    before, names = extra
    edit_url = _routing_edit_url("policies", "edit_route_map", str(form.get("name", "")).strip(), "edit-route-map")
    name = str(form.get("name", ""))
    existing = next((e for e in state["route_maps"] if e.get("name") == name), None)
    if existing is None:
        return back(edit_url, err="Route-Map nicht gefunden")
    existing["desc"] = str(form.get("desc", ""))
    return _routing_finish(before, state, names, "policies", "Route-Map gespeichert", error_url=edit_url)


@app.post("/routing/route-map/delete")
async def routing_rm_delete(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "policies")
    if form is None:
        return redirect
    before, names = extra
    name = str(form.get("name", ""))
    state["route_maps"] = [e for e in state["route_maps"] if e.get("name") != name]
    return _routing_finish(before, state, names, "policies", "Route-Map entfernt")


def _route_map_seq_from_form(form) -> dict:
    return {
        "seq": str(form.get("seq", "")),
        "action": str(form.get("action", "permit")),
        "match_prefix_list": str(form.get("match_prefix_list", "")),
        "match_prefix": str(form.get("match_prefix", "")).strip(),
        "match_ge": str(form.get("match_ge", "")).strip(),
        "match_le": str(form.get("match_le", "")).strip(),
        "match_community_list": str(form.get("match_community_list", "")),
        "set_local_pref": str(form.get("set_local_pref", "")).strip(),
        "set_metric": str(form.get("set_metric", "")).strip(),
        "set_community": str(form.get("set_community", "")),
        "set_community_additive": form.get("set_community_additive") == "on",
        "set_next_hop": str(form.get("set_next_hop", "")).strip(),
    }


@app.post("/routing/route-map/seq/add")
async def routing_rm_seq_add(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "policies", edit_field="map_name", edit_param="edit_route_map", edit_anchor="edit-route-map")
    if form is None:
        return redirect
    before, names = extra
    map_name = str(form.get("map_name", "")).strip()
    edit_url = _routing_edit_url("policies", "edit_route_map", map_name, "edit-route-map")
    route_map = next((e for e in state["route_maps"] if e.get("name") == map_name), None)
    if route_map is None:
        return back(edit_url, err="Route-Map nicht gefunden")
    route_map.setdefault("entries", []).append(_route_map_seq_from_form(form))
    return _routing_finish(
        before, state, names, "policies", f"Sequenz fuer Route-Map {map_name} gespeichert", error_url=edit_url)


@app.post("/routing/route-map/seq/update")
async def routing_rm_seq_update(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "policies", edit_field="map_name", edit_param="edit_route_map", edit_anchor="edit-route-map")
    if form is None:
        return redirect
    before, names = extra
    map_name = str(form.get("map_name", "")).strip()
    original_seq = str(form.get("original_seq", "")).strip()
    edit_url = _routing_edit_url("policies", "edit_route_map", map_name, "edit-route-map")
    if original_seq:
        edit_url = (
            f"/routing?tab=policies&edit_route_map={urllib.parse.quote(map_name, safe='')}"
            f"&edit_seq={urllib.parse.quote(original_seq, safe='')}#edit-route-map"
        )
    route_map = next((e for e in state["route_maps"] if e.get("name") == map_name), None)
    if route_map is None:
        return back(edit_url, err="Route-Map nicht gefunden")
    entries = route_map.setdefault("entries", [])
    existing = next(
        (index for index, entry in enumerate(entries) if str(entry.get("seq")) == original_seq),
        None,
    )
    if existing is None:
        return back(edit_url, err="Route-Map-Sequenz nicht gefunden")
    entries[existing] = _route_map_seq_from_form(form)
    return _routing_finish(
        before, state, names, "policies", f"Sequenz fuer Route-Map {map_name} gespeichert", error_url=edit_url)


@app.post("/routing/route-map/seq/move")
async def routing_rm_seq_move(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "policies", edit_field="map_name", edit_param="edit_route_map", edit_anchor="edit-route-map")
    if form is None:
        return redirect
    before, names = extra
    map_name = str(form.get("map_name", "")).strip()
    seq = str(form.get("seq", "")).strip()
    direction = str(form.get("direction", "")).strip().lower()
    edit_url = _routing_edit_url("policies", "edit_route_map", map_name, "edit-route-map")
    route_map = next((e for e in state["route_maps"] if e.get("name") == map_name), None)
    if route_map is None:
        return back(edit_url, err="Route-Map nicht gefunden")
    entries = route_map.setdefault("entries", [])
    index = next((i for i, entry in enumerate(entries) if str(entry.get("seq")) == seq), None)
    if index is None:
        return back(edit_url, err="Route-Map-Sequenz nicht gefunden")
    target = index - 1 if direction == "up" else index + 1 if direction == "down" else None
    if target is not None and 0 <= target < len(entries):
        entries[index]["seq"], entries[target]["seq"] = entries[target]["seq"], entries[index]["seq"]
    return _routing_finish(
        before, state, names, "policies", f"Sequenz fuer Route-Map {map_name} verschoben", error_url=edit_url)


@app.post("/routing/route-map/seq/delete")
async def routing_rm_seq_delete(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "policies")
    if form is None:
        return redirect
    before, names = extra
    map_name = str(form.get("map_name", ""))
    seq = str(form.get("seq", ""))
    route_map = next((e for e in state["route_maps"] if e.get("name") == map_name), None)
    if route_map is None:
        return back("/routing?tab=policies", err="Route-Map nicht gefunden")
    route_map["entries"] = [e for e in route_map.get("entries", []) if str(e.get("seq")) != seq]
    return _routing_finish(before, state, names, "policies", "Sequenz entfernt")


@app.post("/routing/bgp/settings")
async def routing_bgp_settings(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "bgp")
    if form is None:
        return redirect
    before, names = extra
    state["bgp"]["enabled"] = form.get("enabled") == "on"
    state["bgp"]["asn"] = str(form.get("asn", "65001"))
    state["bgp"]["router_id"] = str(form.get("router_id", "")).strip()
    return _routing_finish(before, state, names, "bgp", "BGP-Einstellungen gespeichert")


@app.post("/routing/bgp/neighbor/add")
async def routing_bgp_neighbor_add(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "bgp", "neighbor-add")
    if form is None:
        return redirect
    before, names = extra
    state["bgp"]["neighbors"].append(
        {
            "id": uuid.uuid4().hex[:12],
            "address": str(form.get("address", "")),
            "remote_as": str(form.get("remote_as", "")),
            "description": str(form.get("description", "")),
            "update_source": str(form.get("update_source", "")),
            "password": str(form.get("password", "")),
            "ebgp_multihop": str(form.get("ebgp_multihop", "0") or "0"),
            "next_hop_self": form.get("next_hop_self") == "on",
            "route_map_in": str(form.get("route_map_in", "")),
            "route_map_out": str(form.get("route_map_out", "")),
            "prefix_list_in": str(form.get("prefix_list_in", "")),
            "prefix_list_out": str(form.get("prefix_list_out", "")),
            "enabled": form.get("enabled") == "on",
        }
    )
    return _routing_finish(before, state, names, "bgp", "BGP-Neighbor gespeichert", "neighbor-add")


@app.post("/routing/bgp/neighbor/update")
async def routing_bgp_neighbor_update(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "bgp", edit_field="id", edit_param="edit_neighbor", edit_anchor="edit-neighbor")
    if form is None:
        return redirect
    before, names = extra
    edit_url = _routing_edit_url("bgp", "edit_neighbor", str(form.get("id", "")).strip(), "edit-neighbor")
    ident = str(form.get("id", ""))
    existing = next((n for n in state["bgp"]["neighbors"] if n.get("id") == ident), None)
    if existing is None:
        return back(edit_url, err="BGP-Neighbor nicht gefunden")
    password = str(form.get("password", ""))
    if form.get("clear_password") == "on":
        password = ""
    elif not password:
        password = str(existing.get("password", ""))
    existing.update(
        {
            "address": str(form.get("address", "")),
            "remote_as": str(form.get("remote_as", "")),
            "description": str(form.get("description", "")),
            "update_source": str(form.get("update_source", "")),
            "password": password,
            "ebgp_multihop": str(form.get("ebgp_multihop", "0") or "0"),
            "next_hop_self": form.get("next_hop_self") == "on",
            "route_map_in": str(form.get("route_map_in", "")),
            "route_map_out": str(form.get("route_map_out", "")),
            "prefix_list_in": str(form.get("prefix_list_in", "")),
            "prefix_list_out": str(form.get("prefix_list_out", "")),
            "enabled": form.get("enabled") == "on",
        }
    )
    return _routing_finish(before, state, names, "bgp", "BGP-Neighbor gespeichert", error_url=edit_url)


@app.post("/routing/bgp/neighbor/delete")
async def routing_bgp_neighbor_delete(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "bgp")
    if form is None:
        return redirect
    before, names = extra
    ident = str(form.get("id", ""))
    state["bgp"]["neighbors"] = [n for n in state["bgp"]["neighbors"] if n.get("id") != ident]
    return _routing_finish(before, state, names, "bgp", "BGP-Neighbor entfernt")


@app.post("/routing/bgp/network/add")
async def routing_bgp_network_add(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "bgp", "bgp-network-add")
    if form is None:
        return redirect
    before, names = extra
    state["bgp"]["networks"].append(
        {
            "id": uuid.uuid4().hex[:12],
            "prefix": str(form.get("prefix", "")),
            "route_map": str(form.get("route_map", "")),
            "enabled": form.get("enabled") == "on",
        }
    )
    return _routing_finish(before, state, names, "bgp", "BGP-Network gespeichert", "bgp-network-add")


@app.post("/routing/bgp/network/delete")
async def routing_bgp_network_delete(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "bgp")
    if form is None:
        return redirect
    before, names = extra
    ident = str(form.get("id", ""))
    state["bgp"]["networks"] = [n for n in state["bgp"]["networks"] if n.get("id") != ident]
    return _routing_finish(before, state, names, "bgp", "BGP-Network entfernt")


@app.post("/routing/bgp/redistribute/add")
async def routing_bgp_redist_add(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "bgp", "bgp-redistribute-add")
    if form is None:
        return redirect
    before, names = extra
    state["bgp"]["redistribute"].append(
        {
            "id": uuid.uuid4().hex[:12],
            "family": str(form.get("family", "ipv4")),
            "source": str(form.get("source", "connected")),
            "route_map": str(form.get("route_map", "")),
            "enabled": form.get("enabled") == "on",
        }
    )
    return _routing_finish(before, state, names, "bgp", "BGP-Redistribution gespeichert", "bgp-redistribute-add")


@app.post("/routing/bgp/redistribute/delete")
async def routing_bgp_redist_delete(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "bgp")
    if form is None:
        return redirect
    before, names = extra
    ident = str(form.get("id", ""))
    state["bgp"]["redistribute"] = [r for r in state["bgp"]["redistribute"] if r.get("id") != ident]
    return _routing_finish(before, state, names, "bgp", "BGP-Redistribution entfernt")


@app.post("/routing/ospf/settings")
async def routing_ospf_settings(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "ospf")
    if form is None:
        return redirect
    before, names = extra
    state["ospf"]["enabled"] = form.get("enabled") == "on"
    state["ospf"]["router_id"] = str(form.get("router_id", "")).strip()
    state["ospf"]["passive_interfaces"] = [str(v) for v in form.getlist("passive_interfaces")]
    return _routing_finish(before, state, names, "ospf", "OSPF-Einstellungen gespeichert")


@app.post("/routing/ospf/network/add")
async def routing_ospf_network_add(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "ospf", "ospf-network-add")
    if form is None:
        return redirect
    before, names = extra
    state["ospf"]["networks"].append(
        {
            "id": uuid.uuid4().hex[:12],
            "prefix": str(form.get("prefix", "")),
            "area": str(form.get("area", "0.0.0.0")),
            "enabled": form.get("enabled") == "on",
        }
    )
    return _routing_finish(before, state, names, "ospf", "OSPF-Network gespeichert", "ospf-network-add")


@app.post("/routing/ospf/network/delete")
async def routing_ospf_network_delete(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "ospf")
    if form is None:
        return redirect
    before, names = extra
    ident = str(form.get("id", ""))
    state["ospf"]["networks"] = [n for n in state["ospf"]["networks"] if n.get("id") != ident]
    return _routing_finish(before, state, names, "ospf", "OSPF-Network entfernt")


@app.post("/routing/ospf/redistribute/add")
async def routing_ospf_redist_add(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "ospf", "ospf-redistribute-add")
    if form is None:
        return redirect
    before, names = extra
    state["ospf"]["redistribute"].append(
        {
            "id": uuid.uuid4().hex[:12],
            "source": str(form.get("source", "connected")),
            "route_map": str(form.get("route_map", "")),
            "enabled": form.get("enabled") == "on",
        }
    )
    return _routing_finish(before, state, names, "ospf", "OSPF-Redistribution gespeichert", "ospf-redistribute-add")


@app.post("/routing/ospf/redistribute/delete")
async def routing_ospf_redist_delete(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "ospf")
    if form is None:
        return redirect
    before, names = extra
    ident = str(form.get("id", ""))
    state["ospf"]["redistribute"] = [r for r in state["ospf"]["redistribute"] if r.get("id") != ident]
    return _routing_finish(before, state, names, "ospf", "OSPF-Redistribution entfernt")


@app.post("/routing/ospf/area-filter/add")
async def routing_ospf_area_filter_add(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "ospf", "ospf-area-filter-add")
    if form is None:
        return redirect
    before, names = extra
    state["ospf"]["area_filters"].append(
        {
            "id": uuid.uuid4().hex[:12],
            "area": str(form.get("area", "0.0.0.0")),
            "direction": str(form.get("direction", "out")),
            "prefix_list": str(form.get("prefix_list", "")),
            "desc": str(form.get("desc", "")),
            "enabled": form.get("enabled") == "on",
        }
    )
    return _routing_finish(before, state, names, "ospf", "OSPF-Area-Filter gespeichert", "ospf-area-filter-add")


@app.post("/routing/ospf/area-filter/delete")
async def routing_ospf_area_filter_delete(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "ospf")
    if form is None:
        return redirect
    before, names = extra
    ident = str(form.get("id", ""))
    state["ospf"]["area_filters"] = [
        f for f in state["ospf"].get("area_filters", []) if f.get("id") != ident
    ]
    return _routing_finish(before, state, names, "ospf", "OSPF-Area-Filter entfernt")


@app.post("/routing/ospf6/settings")
async def routing_ospf6_settings(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "ospf")
    if form is None:
        return redirect
    before, names = extra
    state["ospf6"]["enabled"] = form.get("enabled") == "on"
    state["ospf6"]["router_id"] = str(form.get("router_id", "")).strip()
    return _routing_finish(before, state, names, "ospf", "OSPFv3-Einstellungen gespeichert")


@app.post("/routing/ospf6/interface/add")
async def routing_ospf6_iface_add(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "ospf", "ospf6-interface-add")
    if form is None:
        return redirect
    before, names = extra
    state["ospf6"]["interfaces"].append(
        {
            "id": uuid.uuid4().hex[:12],
            "name": str(form.get("name", "")),
            "area": str(form.get("area", "0.0.0.0")),
            "cost": str(form.get("cost", "0") or "0"),
            "passive": form.get("passive") == "on",
            "enabled": form.get("enabled") == "on",
        }
    )
    return _routing_finish(before, state, names, "ospf", "OSPFv3-Interface gespeichert", "ospf6-interface-add")


@app.post("/routing/ospf6/interface/delete")
async def routing_ospf6_iface_delete(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "ospf")
    if form is None:
        return redirect
    before, names = extra
    ident = str(form.get("id", ""))
    state["ospf6"]["interfaces"] = [i for i in state["ospf6"]["interfaces"] if i.get("id") != ident]
    return _routing_finish(before, state, names, "ospf", "OSPFv3-Interface entfernt")


@app.post("/routing/ospf6/redistribute/add")
async def routing_ospf6_redist_add(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "ospf", "ospf6-redistribute-add")
    if form is None:
        return redirect
    before, names = extra
    state["ospf6"]["redistribute"].append(
        {
            "id": uuid.uuid4().hex[:12],
            "source": str(form.get("source", "connected")),
            "route_map": str(form.get("route_map", "")),
            "enabled": form.get("enabled") == "on",
        }
    )
    return _routing_finish(before, state, names, "ospf", "OSPFv3-Redistribution gespeichert", "ospf6-redistribute-add")


@app.post("/routing/ospf6/redistribute/delete")
async def routing_ospf6_redist_delete(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "ospf")
    if form is None:
        return redirect
    before, names = extra
    ident = str(form.get("id", ""))
    state["ospf6"]["redistribute"] = [r for r in state["ospf6"]["redistribute"] if r.get("id") != ident]
    return _routing_finish(before, state, names, "ospf", "OSPFv3-Redistribution entfernt")


@app.post("/routing/ospf6/area-filter/add")
async def routing_ospf6_area_filter_add(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "ospf", "ospf6-area-filter-add")
    if form is None:
        return redirect
    before, names = extra
    state["ospf6"]["area_filters"].append(
        {
            "id": uuid.uuid4().hex[:12],
            "area": str(form.get("area", "0.0.0.0")),
            "direction": str(form.get("direction", "out")),
            "prefix_list": str(form.get("prefix_list", "")),
            "desc": str(form.get("desc", "")),
            "enabled": form.get("enabled") == "on",
        }
    )
    return _routing_finish(before, state, names, "ospf", "OSPFv3-Area-Filter gespeichert", "ospf6-area-filter-add")


@app.post("/routing/ospf6/area-filter/delete")
async def routing_ospf6_area_filter_delete(request: Request):
    form, state, extra, redirect = await _routing_prepare(request, "ospf")
    if form is None:
        return redirect
    before, names = extra
    ident = str(form.get("id", ""))
    state["ospf6"]["area_filters"] = [
        f for f in state["ospf6"].get("area_filters", []) if f.get("id") != ident
    ]
    return _routing_finish(before, state, names, "ospf", "OSPFv3-Area-Filter entfernt")


# --------------------------------------------------------------------------
# qos (tc)
# --------------------------------------------------------------------------
def _qos_load() -> tuple[dict | None, dict | None, list[str], str | None]:
    names = network_interface_names()
    raw = store.load("qos.json", qosmod.default_qos())
    try:
        normalized = qosmod.normalize_qos(copy.deepcopy(raw), names)
        return normalized, copy.deepcopy(normalized), names, None
    except qosmod.QosError as exc:
        return None, None, names, str(exc)


async def _qos_prepare(request: Request, error_url: str = "/qos"):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return None, None, None, back(error_url, err="CSRF-Token ungueltig")
    state, before, names, error = _qos_load()
    if error or before is None:
        return None, None, None, back(error_url, err=error or "QoS-State ungueltig")
    return form, state, (before, names), None


def _qos_finish(
    before: dict,
    candidate: dict,
    names: list[str],
    ok_msg: str,
    redirect: str = "/qos",
    error_redirect: str | None = None,
):
    fail_url = error_redirect or redirect
    try:
        normalized = qosmod.normalize_qos(candidate, names)
    except qosmod.QosError as exc:
        return back(fail_url, err=str(exc))
    store.save("qos.json", normalized)
    try:
        json_call("qos-apply", timeout=180)
    except HelperError as exc:
        store.save("qos.json", before)
        return back(fail_url, err=f"QoS: {exc}")
    return back(redirect, ok=ok_msg)


@app.get("/qos", response_class=HTMLResponse)
def qos_page(request: Request):
    names = network_interface_names()
    raw = store.load("qos.json", qosmod.default_qos())
    qos_error = ""
    try:
        state = qosmod.normalize_qos(copy.deepcopy(raw), names)
    except qosmod.QosError as exc:
        qos_error = str(exc)
        state = qosmod.normalize_qos(qosmod.default_qos(), names)
    edit_id = request.query_params.get("edit", "")
    edit_class_id = request.query_params.get("edit_class", "")
    edit_item = next((e for e in state["interfaces"] if e.get("id") == edit_id), None)
    edit_class = None
    if edit_item:
        edit_class = next((c for c in edit_item["classes"] if c.get("id") == edit_class_id), None)
    open_dialog = request.query_params.get("dialog", "").strip()
    if open_dialog not in ("qos-add", "class-add"):
        open_dialog = ""
    if open_dialog == "class-add" and not edit_item:
        open_dialog = ""
    try:
        runtime = json_call("qos-runtime", timeout=20)
        runtime_error = ""
    except HelperError as exc:
        runtime = None
        runtime_error = str(exc)
    return page(
        request,
        "qos.html",
        "QoS",
        "qos",
        qos=state,
        qos_error=qos_error,
        interfaces=names,
        edit_item=edit_item,
        edit_class=edit_class,
        open_dialog=open_dialog,
        runtime=runtime,
        runtime_error=runtime_error,
    )


@app.post("/qos/interface/add")
async def qos_interface_add(request: Request):
    add_target = "/qos?dialog=qos-add#qos-add"
    form, state, extra, redirect = await _qos_prepare(request, add_target)
    if form is None:
        return redirect
    before, names = extra
    state["interfaces"].append(
        {
            "id": uuid.uuid4().hex[:12],
            "interface": str(form.get("interface", "")),
            "enabled": form.get("enabled") == "on",
            "egress_kbps": str(form.get("egress_kbps", "0") or "0"),
            "ingress_kbps": str(form.get("ingress_kbps", "0") or "0"),
            "classes": [],
        }
    )
    return _qos_finish(
        before,
        state,
        names,
        "QoS-Interface gespeichert",
        error_redirect=add_target,
    )


@app.post("/qos/interface/update")
async def qos_interface_update(request: Request):
    form, state, extra, redirect = await _qos_prepare(request)
    if form is None:
        return redirect
    before, names = extra
    ident = str(form.get("id", ""))
    existing = next((e for e in state["interfaces"] if e.get("id") == ident), None)
    if existing is None:
        return back("/qos", err="QoS-Interface nicht gefunden")
    existing.update(
        {
            "enabled": form.get("enabled") == "on",
            "egress_kbps": str(form.get("egress_kbps", "0") or "0"),
            "ingress_kbps": str(form.get("ingress_kbps", "0") or "0"),
        }
    )
    return _qos_finish(before, state, names, "QoS-Interface gespeichert", f"/qos?edit={ident}")


@app.post("/qos/interface/delete")
async def qos_interface_delete(request: Request):
    form, state, extra, redirect = await _qos_prepare(request)
    if form is None:
        return redirect
    before, names = extra
    ident = str(form.get("id", ""))
    state["interfaces"] = [e for e in state["interfaces"] if e.get("id") != ident]
    return _qos_finish(before, state, names, "QoS-Interface entfernt")


@app.post("/qos/class/add")
async def qos_class_add(request: Request):
    form, state, extra, redirect = await _qos_prepare(request)
    if form is None:
        return redirect
    before, names = extra
    item_id = str(form.get("interface_id", ""))
    entry = next((e for e in state["interfaces"] if e.get("id") == item_id), None)
    if entry is None:
        return back("/qos", err="QoS-Interface nicht gefunden")
    entry.setdefault("classes", []).append(
        {
            "id": uuid.uuid4().hex[:12],
            "name": str(form.get("name", "")),
            "priority": str(form.get("priority", "0") or "0"),
            "rate_kbps": str(form.get("rate_kbps", "")),
            "ceil_kbps": str(form.get("ceil_kbps", "")),
            "match_src": str(form.get("match_src", "")),
            "match_dst": str(form.get("match_dst", "")),
            "match_proto": str(form.get("match_proto", "")),
            "match_sport": str(form.get("match_sport", "")),
            "match_dport": str(form.get("match_dport", "")),
        }
    )
    return _qos_finish(
        before,
        state,
        names,
        "QoS-Klasse gespeichert",
        f"/qos?edit={item_id}",
        error_redirect=f"/qos?edit={item_id}&dialog=class-add#class-add",
    )


@app.post("/qos/class/update")
async def qos_class_update(request: Request):
    form, state, extra, redirect = await _qos_prepare(request)
    if form is None:
        return redirect
    before, names = extra
    item_id = str(form.get("interface_id", ""))
    class_id = str(form.get("class_id", ""))
    entry = next((e for e in state["interfaces"] if e.get("id") == item_id), None)
    if entry is None:
        return back("/qos", err="QoS-Interface nicht gefunden")
    existing = next((c for c in entry["classes"] if c.get("id") == class_id), None)
    if existing is None:
        return back(
            f"/qos?edit={item_id}&edit_class={class_id}#edit-class",
            err="QoS-Klasse nicht gefunden",
        )
    existing.update(
        {
            "name": str(form.get("name", "")),
            "priority": str(form.get("priority", "0") or "0"),
            "rate_kbps": str(form.get("rate_kbps", "")),
            "ceil_kbps": str(form.get("ceil_kbps", "")),
            "match_src": str(form.get("match_src", "")),
            "match_dst": str(form.get("match_dst", "")),
            "match_proto": str(form.get("match_proto", "")),
            "match_sport": str(form.get("match_sport", "")),
            "match_dport": str(form.get("match_dport", "")),
        }
    )
    return _qos_finish(
        before,
        state,
        names,
        "QoS-Klasse gespeichert",
        f"/qos?edit={item_id}",
        error_redirect=f"/qos?edit={item_id}&edit_class={class_id}#edit-class",
    )


@app.post("/qos/class/delete")
async def qos_class_delete(request: Request):
    form, state, extra, redirect = await _qos_prepare(request)
    if form is None:
        return redirect
    before, names = extra
    item_id = str(form.get("interface_id", ""))
    class_id = str(form.get("class_id", ""))
    entry = next((e for e in state["interfaces"] if e.get("id") == item_id), None)
    if entry is None:
        return back("/qos", err="QoS-Interface nicht gefunden")
    entry["classes"] = [c for c in entry["classes"] if c.get("id") != class_id]
    return _qos_finish(before, state, names, "QoS-Klasse entfernt", f"/qos?edit={item_id}")


# --------------------------------------------------------------------------
# wireguard
# --------------------------------------------------------------------------
def wg_pubkey(private: str) -> str:
    private = wgmod.validate_key(private, "PrivateKey")
    proc = subprocess.run(
        ["wg", "pubkey"], input=private + "\n", capture_output=True, text=True, timeout=15, check=False
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise HelperError("wg pubkey fehlgeschlagen")
    return wgmod.validate_key(proc.stdout.strip(), "PublicKey")


def wg_keypair() -> tuple[str, str]:
    private = wgmod.validate_key(local_cmd(["wg", "genkey"]), "PrivateKey")
    return private, wg_pubkey(private)


def parse_wg_dump(dump: str) -> dict[str, dict]:
    peers: dict[str, dict] = {}
    for line in dump.splitlines()[1:]:
        fields = line.split("\t")
        if len(fields) < 8:
            continue
        peers[fields[0]] = {
            "endpoint": fields[2] if fields[2] != "(none)" else "",
            "handshake": int(fields[4]) if fields[4].isdigit() else 0,
            "rx": int(fields[5]) if fields[5].isdigit() else 0,
            "tx": int(fields[6]) if fields[6].isdigit() else 0,
        }
    return peers


def _wg_load_state(cfg: dict | None = None) -> tuple[dict, list[str]]:
    cfg = cfg or load_config()
    errors: list[str] = []
    try:
        raw = store.load("wireguard.json", {"peers": []})
        return wgmod.normalize_state(copy.deepcopy(raw), cfg), errors
    except (store.StateError, wgmod.WireGuardError) as exc:
        errors.append(str(exc))
        try:
            return wgmod.default_state(cfg), errors
        except wgmod.WireGuardError:
            return {"version": 2, "interfaces": [], "peers": []}, errors


def _wg_server_pub(interface_name: str) -> str:
    candidates = [STATE_DIR / f"wg-{interface_name}.pub"]
    if interface_name == "wg0":
        candidates.append(STATE_DIR / "wg-server.pub")
    for path in candidates:
        try:
            text = path.read_text(encoding="utf-8").strip()
            if text:
                return text
        except OSError:
            continue
    return "<ServerPublicKey fehlt>"


def peer_config(peer: dict, cfg: dict, state: dict | None = None) -> str:
    if state is None:
        state, _ = _wg_load_state(cfg)
    interface = wgmod.find_interface(state, peer.get("interface", "wg0"))
    if interface is None:
        interface = state["interfaces"][0] if state.get("interfaces") else wgmod.default_interface(cfg)
    return wgmod.client_config(peer, cfg, interface, _wg_server_pub(interface["name"]))


def wg_qr_data_uri(text: str) -> str:
    if not HAVE_QR:
        return ""
    image = qrcode.make(text)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode()


def _wg_iface_keys_from_form(
    form, existing: dict | None = None, generate_keys: bool = False
) -> tuple[str, str]:
    existing_private = str((existing or {}).get("private_key") or "").strip()
    existing_public = str((existing or {}).get("public_key") or "").strip()
    private_in = str(form.get("private_key") or "").strip()
    public_in = str(form.get("public_key") or "").strip()
    if not private_in and not public_in:
        if generate_keys and not (existing_private and existing_public):
            try:
                return wg_keypair()
            except HelperError as exc:
                raise wgmod.WireGuardError(str(exc)) from exc
        return existing_private, existing_public
    if not private_in:
        raise wgmod.WireGuardError("PrivateKey fehlt zum konfigurierten PublicKey")
    private_key = wgmod.validate_key(private_in, "PrivateKey")
    try:
        derived_public = wg_pubkey(private_key)
    except HelperError as exc:
        raise wgmod.WireGuardError(str(exc)) from exc
    if public_in:
        public_key = wgmod.validate_key(public_in, "PublicKey")
        if public_key != derived_public:
            raise wgmod.WireGuardError("PublicKey passt nicht zum PrivateKey")
    else:
        public_key = derived_public
    return private_key, public_key


def _wg_iface_from_form(
    form,
    existing: dict | None = None,
    suggested: dict | None = None,
    generate_keys: bool = False,
) -> dict:
    result = {
        "name": str(form.get("name", "")).strip().lower()
        or (existing or {}).get("name", "")
        or (suggested or {}).get("name", ""),
        "port": str(form.get("port", "") or (existing or {}).get("port", "") or (suggested or {}).get("port", "")),
        "network": str(form.get("network", "")).strip(),
        "endpoint": str(form.get("endpoint", "")).strip(),
        "enabled": form.get("enabled") == "on",
    }
    mtu_raw = form.get("mtu") if hasattr(form, "get") else None
    if mtu_raw is not None:
        result["mtu"] = str(mtu_raw).strip()
    elif existing is not None and existing.get("mtu") is not None:
        result["mtu"] = existing["mtu"]
    private_key, public_key = _wg_iface_keys_from_form(
        form, existing=existing, generate_keys=generate_keys
    )
    if private_key or public_key:
        result["private_key"] = private_key
        result["public_key"] = public_key
    return result


def _wg_peer_keys_from_edit_form(form, existing: dict) -> tuple[str, str, str]:
    existing_private = str(existing.get("private") or "").strip()
    existing_public = str(existing.get("pubkey") or "").strip()
    private_in = str(form.get("private") or "").strip()
    public_in = str(form.get("pubkey") or "").strip()
    private_key = existing_private
    public_key = existing_public
    if private_in or public_in:
        base_private = private_in or existing_private
        if not base_private:
            raise wgmod.WireGuardError("PrivateKey fehlt zum konfigurierten PublicKey")
        base_private = wgmod.validate_key(base_private, "PrivateKey")
        try:
            derived_public = wg_pubkey(base_private)
        except HelperError as exc:
            raise wgmod.WireGuardError(str(exc)) from exc
        if public_in:
            candidate_public = wgmod.validate_key(public_in, "PublicKey")
            if candidate_public != derived_public:
                if private_in and private_in != existing_private and public_in == existing_public:
                    candidate_public = derived_public
                else:
                    raise wgmod.WireGuardError("PublicKey passt nicht zum PrivateKey")
            public_key = candidate_public
        else:
            public_key = derived_public
        private_key = base_private
    preshared = str(existing.get("preshared") or "").strip()
    if form.get("preshared") is not None:
        preshared = wgmod.validate_key(form.get("preshared"), "PresharedKey", required=False)
    return private_key, public_key, preshared


async def _wg_apply_commit(before: dict, normalized: dict) -> tuple[dict | None, str | None]:
    store.save("wireguard.json", normalized)
    try:
        result = await run_in_threadpool(json_call, "wg-apply", timeout=90)
        await run_in_threadpool(json_call, "firewall-apply", timeout=90)
    except HelperError as exc:
        store.save("wireguard.json", before)
        try:
            await run_in_threadpool(json_call, "wg-apply", timeout=90)
            await run_in_threadpool(json_call, "firewall-apply", timeout=90)
        except HelperError:
            pass
        return None, str(exc)
    return result, None


@app.get("/wireguard", response_class=HTMLResponse)
def wireguard(request: Request):
    cfg = load_config()
    session = getattr(request.state, "session", None) or {}
    can_manage = str(session.get("role", "")) != "readonly"
    wg_state, wg_errors = _wg_load_state(cfg)
    live_errors: list[str] = []
    live_by_iface: dict[str, dict] = {}
    intervals: list[dict] = []
    for iface in wg_state["interfaces"]:
        live: dict = {}
        running = False
        if iface.get("enabled"):
            try:
                live = parse_wg_dump(text_call("wg-show", iface["name"], timeout=20))
                running = True
            except HelperError as exc:
                live_errors.append(f"{iface['name']}: {exc}")
        live_by_iface[iface["name"]] = live
        view_iface = (
            iface
            if can_manage
            else {k: v for k, v in iface.items() if k not in ("private_key", "public_key")}
        )
        intervals.append(
            {
                **view_iface,
                "running": running,
                "peer_count": sum(1 for p in wg_state["peers"] if p.get("interface") == iface["name"]),
            }
        )
    enriched = []
    for peer in wg_state["peers"]:
        info = live_by_iface.get(peer.get("interface", "wg0"), {}).get(peer.get("pubkey", ""), {})
        view_peer = (
            peer
            if can_manage
            else {k: v for k, v in peer.items() if k not in ("private", "preshared", "pubkey")}
        )
        enriched.append(
            {
                **view_peer,
                "handshake": info.get("handshake", 0),
                "rx": info.get("rx", 0),
                "tx": info.get("tx", 0),
                "endpoint": info.get("endpoint", ""),
            }
        )
    wg_error = "; ".join(wg_errors + live_errors)
    edit_iface_name = request.query_params.get("edit_iface", "").strip().lower()
    edit_interface = (
        next((i for i in intervals if i["name"] == edit_iface_name), None)
        if can_manage
        else None
    )
    if edit_interface is not None and not (
        edit_interface.get("private_key") and edit_interface.get("public_key")
    ):
        try:
            key_info = json_call("wg-interface-keys", edit_interface["name"], timeout=20)
            edit_interface["private_key"] = str(key_info.get("private_key") or "")
            edit_interface["public_key"] = str(key_info.get("public_key") or "")
        except HelperError as exc:
            live_errors.append(f"Schluessel {edit_interface['name']}: {exc}")
            edit_interface["private_key"] = ""
            edit_interface["public_key"] = ""
    edit_peer_id = request.query_params.get("edit_peer", "").strip()
    edit_peer = wgmod.find_peer(wg_state, edit_peer_id) if can_manage else None
    active_tab = request.query_params.get("tab", "interfaces")
    if active_tab not in ("interfaces", "peers", "log"):
        active_tab = "interfaces"
    open_dialog_raw = request.query_params.get("dialog", "").strip()
    if edit_iface_name or open_dialog_raw == "iface-add":
        active_tab = "interfaces"
    if edit_peer_id or open_dialog_raw == "peer-add":
        active_tab = "peers"
    suggested = None
    if can_manage and len(wg_state["interfaces"]) < wgmod.MAX_INTERFACES:
        try:
            suggested = wgmod.suggest_interface(wg_state, cfg)
        except wgmod.WireGuardError:
            suggested = None
    health = {"enabled": 0, "running": 0, "stopped": 0, "peers": len(enriched)}
    for iface in intervals:
        if iface.get("enabled"):
            health["enabled"] += 1
            if iface.get("running"):
                health["running"] += 1
            else:
                health["stopped"] += 1
    open_dialog = open_dialog_raw
    if open_dialog not in ("iface-add", "peer-add"):
        open_dialog = ""
    if open_dialog == "iface-add" and (not can_manage or suggested is None):
        open_dialog = ""
    if open_dialog == "peer-add" and not can_manage:
        open_dialog = ""
    vpn_log = vpn_log_load()
    return page(
        request,
        "wireguard.html",
        "WireGuard",
        "wireguard",
        peers=enriched,
        interfaces=intervals,
        enabled_interfaces=[i for i in intervals if i.get("enabled")],
        edit_interface=edit_interface,
        edit_peer=edit_peer,
        suggested_interface=suggested,
        open_dialog=open_dialog,
        wg_health=health,
        wg_state=wg_state if can_manage else {},
        wg_errors=wg_errors,
        wg_error=wg_error,
        can_manage=can_manage,
        config=cfg,
        active_tab=active_tab,
        wg_events=vpnlogmod.wireguard_events(vpn_log),
    )

@app.post("/wireguard/settings")
async def wireguard_settings(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/wireguard", err="CSRF-Token ungueltig")

    cfg = load_config()
    endpoint = str(form.get("endpoint", "")).strip()
    if endpoint and not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]{3,120}", endpoint):
        return back("/wireguard", err="Ungueltiger Endpoint")
    if endpoint:
        cfg["wg_endpoint"] = endpoint
    store.save("config.json", cfg)
    return back("/wireguard", ok="Standard-Endpoint gespeichert (gilt fuer neue Interfaces)")


@app.post("/wireguard/interface/add")
async def wireguard_interface_add(request: Request):
    form = await request.form()
    add_target = "/wireguard?dialog=iface-add#iface-add"
    if not check_csrf(request.state.session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    cfg = load_config()
    before, errors = _wg_load_state(cfg)
    if errors:
        return back(add_target, err=f"WireGuard-State: {errors[0]}")
    suggested = wgmod.suggest_interface(before, cfg)
    candidate = copy.deepcopy(before)
    try:
        raw_new = _wg_iface_from_form(form, suggested=suggested, generate_keys=True)
        candidate["interfaces"].append(raw_new)
        normalized = wgmod.normalize_state(candidate, cfg)
    except wgmod.WireGuardError as exc:
        return back(add_target, err=f"WireGuard-Interface: {exc}")
    _result, error = await _wg_apply_commit(before, normalized)
    if error:
        return back(add_target, err=f"WireGuard-Interface: {error}")
    iface = wgmod.find_interface(normalized, raw_new["name"]) or raw_new
    _audit_action(
        request,
        "wireguard.interface.add",
        f"name={iface.get('name', '')} port={iface.get('port', '')} mtu={iface.get('mtu', 'auto')} network={iface.get('network', '')}",
    )
    return back("/wireguard", ok=f"WireGuard-Interface {iface.get('name', '')} angelegt")


@app.post("/wireguard/interface/update")
async def wireguard_interface_update(request: Request):
    form = await request.form()
    name = str(form.get("name", "")).strip().lower()
    error_url = (
        f"/wireguard?edit_iface={urllib.parse.quote(name)}#edit-iface"
        if name
        else "/wireguard"
    )
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    cfg = load_config()
    before, errors = _wg_load_state(cfg)
    if errors:
        return back(error_url, err=f"WireGuard-State: {errors[0]}")
    existing = wgmod.find_interface(before, name)
    if existing is None:
        return back(error_url, err="WireGuard-Interface nicht gefunden")
    try:
        updated = _wg_iface_from_form(form, existing=existing)
    except wgmod.WireGuardError as exc:
        return back(error_url, err=f"WireGuard-Interface: {exc}")
    updated["name"] = name
    if updated["network"] != existing["network"] and wgmod.peers_for_interface(before, name):
        return back(error_url, err="Netz kann nicht geaendert werden, solange Peers zugeordnet sind")
    candidate = copy.deepcopy(before)
    candidate["interfaces"] = [updated if i["name"] == name else i for i in candidate["interfaces"]]
    try:
        normalized = wgmod.normalize_state(candidate, cfg)
    except wgmod.WireGuardError as exc:
        return back(error_url, err=f"WireGuard-Interface: {exc}")
    _result, error = await _wg_apply_commit(before, normalized)
    if error:
        return back(error_url, err=f"WireGuard-Interface: {error}")
    record = wgmod.find_interface(normalized, name) or updated
    _audit_action(
        request,
        "wireguard.interface.update",
        f"name={name} port={record.get('port', '')} mtu={record.get('mtu', 'auto')} endpoint={str(record.get('endpoint', ''))[:60]} enabled={int(record.get('enabled', False))}",
    )
    return back("/wireguard", ok=f"WireGuard-Interface {name} gespeichert")


@app.post("/wireguard/interface/delete")
async def wireguard_interface_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/wireguard", err="CSRF-Token ungueltig")
    cfg = load_config()
    before, errors = _wg_load_state(cfg)
    if errors:
        return back("/wireguard", err=f"WireGuard-State: {errors[0]}")
    name = str(form.get("name", "")).strip().lower()
    existing = wgmod.find_interface(before, name)
    if existing is None:
        return back("/wireguard", err="WireGuard-Interface nicht gefunden")
    if name == "wg0":
        return back("/wireguard", err="wg0 ist das Standard-Interface und kann nicht geloescht werden")
    peers = wgmod.peers_for_interface(before, name)
    if peers:
        return back("/wireguard", err=f"Interface {name} hat noch {len(peers)} Peer(s) - zuerst loeschen")
    candidate = copy.deepcopy(before)
    candidate["interfaces"] = [i for i in candidate["interfaces"] if i["name"] != name]
    try:
        normalized = wgmod.normalize_state(candidate, cfg)
    except wgmod.WireGuardError as exc:
        return back("/wireguard", err=f"WireGuard-Interface: {exc}")
    _result, error = await _wg_apply_commit(before, normalized)
    if error:
        return back("/wireguard", err=f"WireGuard-Interface: {error}")
    _audit_action(request, "wireguard.interface.delete", f"name={name} port={existing.get('port', '')}")
    return back("/wireguard", ok=f"WireGuard-Interface {name} geloescht")


@app.post("/wireguard/interface/toggle")
async def wireguard_interface_toggle(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/wireguard", err="CSRF-Token ungueltig")
    cfg = load_config()
    before, errors = _wg_load_state(cfg)
    if errors:
        return back("/wireguard", err=f"WireGuard-State: {errors[0]}")
    name = str(form.get("name", "")).strip().lower()
    existing = wgmod.find_interface(before, name)
    if existing is None:
        return back("/wireguard", err="WireGuard-Interface nicht gefunden")
    candidate = copy.deepcopy(before)
    new_enabled = False
    for iface in candidate["interfaces"]:
        if iface["name"] == name:
            iface["enabled"] = not iface.get("enabled", True)
            new_enabled = iface["enabled"]
            break
    try:
        normalized = wgmod.normalize_state(candidate, cfg)
    except wgmod.WireGuardError as exc:
        return back("/wireguard", err=f"WireGuard-Interface: {exc}")
    _result, error = await _wg_apply_commit(before, normalized)
    if error:
        return back("/wireguard", err=f"WireGuard-Interface: {error}")
    _audit_action(request, "wireguard.interface.toggle", f"name={name} enabled={int(new_enabled)}")
    return back("/wireguard", ok=f"WireGuard-Interface {name} {'aktiviert' if new_enabled else 'deaktiviert'}")


@app.post("/wireguard/interface/rotate-key")
async def wireguard_interface_rotate_key(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/wireguard", err="CSRF-Token ungueltig")
    cfg = load_config()
    before, errors = _wg_load_state(cfg)
    if errors:
        return back("/wireguard", err=f"WireGuard-State: {errors[0]}")
    name = str(form.get("name", "")).strip().lower()
    error_url = f"/wireguard?edit_iface={urllib.parse.quote(name)}#edit-iface"
    existing = wgmod.find_interface(before, name)
    if existing is None:
        return back("/wireguard", err="WireGuard-Interface nicht gefunden")
    try:
        private, public = wg_keypair()
    except HelperError as exc:
        return back(error_url, err=f"Schluessel erzeugen: {exc}")
    candidate = copy.deepcopy(before)
    for iface in candidate["interfaces"]:
        if iface.get("name") == name:
            iface["private_key"] = private
            iface["public_key"] = public
    try:
        normalized = wgmod.normalize_state(candidate, cfg)
    except wgmod.WireGuardError as exc:
        return back(error_url, err=f"WireGuard-Interface: {exc}")
    _result, error = await _wg_apply_commit(before, normalized)
    if error:
        return back(error_url, err=f"Schluesselrotation fehlgeschlagen: {error}")
    _audit_action(request, "wireguard.interface.rotate_key", f"name={name}")
    return back(
        "/wireguard",
        ok=f"Schluesselpaar fuer {name} rotiert - bestehende Client-Konfigurationen muessen neu importiert werden",
    )


@app.get("/wireguard/export")
def wireguard_export(request: Request):
    session = getattr(request.state, "session", None) or {}
    if str(session.get("role", "")) == "readonly":
        return back("/wireguard", err="Read-only-Rolle: Export ist nicht erlaubt")
    cfg = load_config()
    state, errors = _wg_load_state(cfg)
    if errors:
        return back("/wireguard", err=f"WireGuard-State: {errors[0]}")
    payload = wgmod.build_export(state, int(time.time()))
    data = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    filename = f"wireguard-export-{time.strftime('%Y%m%d-%H%M%S')}.json"
    _audit_action(
        request,
        "wireguard.export",
        f"interfaces={len(state.get('interfaces') or [])} peers={len(state.get('peers') or [])}",
    )
    return Response(
        content=data,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(data)),
        },
    )


@app.post("/wireguard/import")
async def wireguard_import(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/wireguard", err="CSRF-Token ungueltig")
    cfg = load_config()
    before, errors = _wg_load_state(cfg)
    if errors:
        return back("/wireguard", err=f"WireGuard-State: {errors[0]}")
    upload = form.get("import_file")
    if not (hasattr(upload, "read") and hasattr(upload, "filename")):
        return back("/wireguard", err="Keine Importdatei ausgewaehlt")
    data = await upload.read()
    if not data:
        return back("/wireguard", err="Importdatei ist leer")
    try:
        raw = wgmod.parse_export(data)
        normalized = wgmod.normalize_state(raw, cfg)
    except wgmod.WireGuardError as exc:
        return back("/wireguard", err=f"Import: {exc}")
    _result, error = await _wg_apply_commit(before, normalized)
    if error:
        return back("/wireguard", err=f"Import-Uebernahme fehlgeschlagen: {error}")
    _audit_action(
        request,
        "wireguard.import",
        f"interfaces={len(normalized['interfaces'])} peers={len(normalized['peers'])}",
    )
    return back(
        "/wireguard",
        ok=f"WireGuard-Konfiguration importiert ({len(normalized['interfaces'])} Interfaces, {len(normalized['peers'])} Peers)",
    )


@app.post("/wireguard/add")
async def wireguard_add(request: Request):
    form = await request.form()
    session = request.state.session
    add_target = "/wireguard?dialog=peer-add#peer-add"
    if not check_csrf(session, form):
        return back(add_target, err="CSRF-Token ungueltig")

    cfg = load_config()
    name = fwrules.clean_desc(form.get("name"), "")
    if not name:
        return back(add_target, err="Name fehlt")
    before, errors = _wg_load_state(cfg)
    if errors:
        return back(add_target, err=f"WireGuard-State: {errors[0]}")
    interface_name = str(form.get("interface") or "wg0").strip().lower()
    interface = wgmod.find_interface(before, interface_name)
    if interface is None:
        return back(add_target, err="WireGuard-Interface nicht gefunden")
    if not interface.get("enabled"):
        return back(add_target, err=f"WireGuard-Interface {interface_name} ist deaktiviert")
    full_tunnel = form.get("full_tunnel") == "on"
    allowed_ips: list[str] = []
    dns: list[str] = []
    if not full_tunnel:
        try:
            allowed_ips = wgmod.build_split_routes(form.get("allowed_ips", ""), cfg, interface)
            dns = wgmod.parse_dns(form.get("dns", ""))
        except wgmod.WireGuardError as exc:
            return back(add_target, err=f"Split-Tunnel: {exc}")
    address = wgmod.allocate_address(before, interface_name)
    if address is None:
        return back(add_target, err=f"Keine freie VPN-Adresse in {interface['network']} mehr")
    try:
        private, public = wg_keypair()
        psk = local_cmd(["wg", "genpsk"]) if form.get("use_psk") == "on" else ""
    except HelperError as exc:
        return back(add_target, err=str(exc))

    peer = {
        "id": uuid.uuid4().hex,
        "name": name,
        "interface": interface_name,
        "address": address,
        "pubkey": public,
        "private": private,
        "preshared": psk,
        "full_tunnel": full_tunnel,
        "allowed_ips": allowed_ips,
        "dns": dns,
        "created": int(time.time()),
    }
    candidate = copy.deepcopy(before)
    candidate["peers"].append(peer)
    try:
        normalized = wgmod.normalize_state(candidate, cfg)
    except wgmod.WireGuardError as exc:
        return back(add_target, err=f"WireGuard-Peer: {exc}")
    _result, error = await _wg_apply_commit(before, normalized)
    if error:
        return back(add_target, err=f"WireGuard-Uebernahme fehlgeschlagen: {error}")
    _audit_action(
        request,
        "wireguard.peer.add",
        f"id={peer['id']} name={name[:40]} iface={interface_name} full={int(full_tunnel)}",
    )
    return back(f"/wireguard/peer/{peer['id']}", ok="Peer angelegt")


@app.post("/wireguard/peer/update")
async def wireguard_peer_update(request: Request):
    form = await request.form()
    session = request.state.session
    peer_id = str(form.get("id", "")).strip()
    error_url = (
        f"/wireguard?edit_peer={urllib.parse.quote(peer_id)}#edit-peer"
        if peer_id
        else "/wireguard"
    )
    if not check_csrf(session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    cfg = load_config()
    before, errors = _wg_load_state(cfg)
    if errors:
        return back(error_url, err=f"WireGuard-State: {errors[0]}")
    existing = wgmod.find_peer(before, peer_id)
    if existing is None:
        return back(error_url, err="Peer nicht gefunden")
    name = fwrules.clean_desc(form.get("name"), "")
    if not name:
        return back(error_url, err="Name fehlt")
    interface_name = str(form.get("interface") or existing.get("interface") or "wg0").strip().lower()
    interface = wgmod.find_interface(before, interface_name)
    if interface is None:
        return back(error_url, err="WireGuard-Interface nicht gefunden")
    if not interface.get("enabled"):
        return back(error_url, err=f"WireGuard-Interface {interface_name} ist deaktiviert")
    address = str(form.get("address") or existing.get("address") or "").strip()
    full_tunnel = form.get("full_tunnel") == "on"
    allowed_ips: list[str] = []
    dns: list[str] = []
    if not full_tunnel:
        try:
            allowed_ips = wgmod.build_split_routes(form.get("allowed_ips", ""), cfg, interface)
            dns = wgmod.parse_dns(form.get("dns", ""))
        except wgmod.WireGuardError as exc:
            return back(error_url, err=f"Split-Tunnel: {exc}")
    try:
        private, public, psk = _wg_peer_keys_from_edit_form(form, existing)
    except wgmod.WireGuardError as exc:
        return back(error_url, err=f"WireGuard-Peer: {exc}")
    updated = {
        "id": existing["id"],
        "name": name,
        "interface": interface_name,
        "address": address,
        "pubkey": public,
        "private": private,
        "preshared": psk,
        "full_tunnel": full_tunnel,
        "allowed_ips": allowed_ips,
        "dns": dns,
        "created": existing.get("created", 0),
    }
    candidate = copy.deepcopy(before)
    candidate["peers"] = [updated if p.get("id") == peer_id else p for p in candidate["peers"]]
    try:
        normalized = wgmod.normalize_state(candidate, cfg)
    except wgmod.WireGuardError as exc:
        return back(error_url, err=f"WireGuard-Peer: {exc}")
    _result, error = await _wg_apply_commit(before, normalized)
    if error:
        return back(error_url, err=f"WireGuard-Uebernahme fehlgeschlagen: {error}")
    _audit_action(
        request,
        "wireguard.peer.update",
        f"id={peer_id} name={name[:40]} iface={interface_name} full={int(full_tunnel)}",
    )
    return back("/wireguard", ok=f"Peer {name} gespeichert")


@app.post("/wireguard/peer/rotate-key")
async def wireguard_peer_rotate_key(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/wireguard", err="CSRF-Token ungueltig")
    cfg = load_config()
    before, errors = _wg_load_state(cfg)
    if errors:
        return back("/wireguard", err=f"WireGuard-State: {errors[0]}")
    peer_id = str(form.get("id", "")).strip()
    existing = wgmod.find_peer(before, peer_id)
    if existing is None:
        return back("/wireguard", err="Peer nicht gefunden")
    error_url = f"/wireguard?edit_peer={urllib.parse.quote(peer_id)}#edit-peer"
    try:
        private, public = wg_keypair()
    except HelperError as exc:
        return back(error_url, err=f"Schluessel erzeugen: {exc}")
    candidate = copy.deepcopy(before)
    for peer in candidate["peers"]:
        if peer.get("id") == peer_id:
            peer["private"] = private
            peer["pubkey"] = public
    try:
        normalized = wgmod.normalize_state(candidate, cfg)
    except wgmod.WireGuardError as exc:
        return back(error_url, err=f"WireGuard-Peer: {exc}")
    _result, error = await _wg_apply_commit(before, normalized)
    if error:
        return back(error_url, err=f"Schluesselrotation fehlgeschlagen: {error}")
    _audit_action(
        request,
        "wireguard.peer.rotate_key",
        f"id={peer_id} name={str(existing.get('name', ''))[:40]} iface={existing.get('interface', 'wg0')}",
    )
    return back(
        f"/wireguard/peer/{peer_id}",
        ok="Schluesselpaar rotiert - Client-Konfiguration/QR-Code neu exportieren",
    )


@app.post("/wireguard/delete")
async def wireguard_delete(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/wireguard", err="CSRF-Token ungueltig")
    cfg = load_config()
    before, errors = _wg_load_state(cfg)
    if errors:
        return back("/wireguard", err=f"WireGuard-State: {errors[0]}")
    peer_id = str(form.get("id", ""))
    peer = wgmod.find_peer(before, peer_id)
    if peer is None:
        return back("/wireguard", err="Peer nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["peers"] = [p for p in candidate["peers"] if p.get("id") != peer_id]
    try:
        normalized = wgmod.normalize_state(candidate, cfg)
    except wgmod.WireGuardError as exc:
        return back("/wireguard", err=f"WireGuard-Peer: {exc}")
    _result, error = await _wg_apply_commit(before, normalized)
    if error:
        return back("/wireguard", err=f"Loeschen fehlgeschlagen: {error}")
    _audit_action(request, "wireguard.peer.delete", f"id={peer_id} name={peer.get('name', '')[:40]}")
    return back("/wireguard", ok="Peer entfernt")


@app.get("/wireguard/peer/{peer_id}", response_class=HTMLResponse)
def wireguard_peer(request: Request, peer_id: str):
    cfg = load_config()
    session = getattr(request.state, "session", None) or {}
    can_manage = str(session.get("role", "")) != "readonly"
    state, errors = _wg_load_state(cfg)
    peer = wgmod.find_peer(state, peer_id)
    if peer is None:
        return back("/wireguard", err="Peer nicht gefunden")
    interface = wgmod.find_interface(state, peer.get("interface", "wg0")) or wgmod.default_interface(cfg)
    config = ""
    qr = ""
    if can_manage:
        config = wgmod.client_config(peer, cfg, interface, _wg_server_pub(interface["name"]))
        qr = wg_qr_data_uri(config)
        view_peer = peer
    else:
        view_peer = {k: v for k, v in peer.items() if k not in ("private", "preshared", "pubkey")}
    return page(
        request,
        "wireguard_peer.html",
        f"Peer {peer.get('name', '')}",
        "wireguard",
        peer=view_peer,
        peer_interface=interface,
        peer_allowed=wgmod.effective_allowed(peer, cfg, interface),
        peer_dns=wgmod.effective_dns(peer),
        peer_config=config,
        qr=qr,
        can_manage=can_manage,
    )


@app.get("/wireguard/peer/{peer_id}/config")
def wireguard_peer_config(request: Request, peer_id: str):
    session = getattr(request.state, "session", None) or {}
    if str(session.get("role", "")) == "readonly":
        return PlainTextResponse(
            "Read-only-Rolle: Client-Konfiguration mit privatem Schluessel ist nicht erlaubt",
            status_code=403,
        )
    cfg = load_config()
    state, errors = _wg_load_state(cfg)
    peer = wgmod.find_peer(state, peer_id)
    if peer is None:
        return Response("Peer nicht gefunden", status_code=404)
    interface = wgmod.find_interface(state, peer.get("interface", "wg0")) or wgmod.default_interface(cfg)
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", peer.get("name", "peer"))
    return Response(
        wgmod.client_config(peer, cfg, interface, _wg_server_pub(interface["name"])),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}.conf"'},
    )


# --------------------------------------------------------------------------
# ipsec
# --------------------------------------------------------------------------
@app.get("/ipsec", response_class=HTMLResponse)
def ipsec(request: Request):
    try:
        status = text_call("ipsec-status", timeout=30)
        ipsec_error = ""
    except HelperError as exc:
        status = ""
        ipsec_error = str(exc)
    data = store.load("ipsec.json", {"psk": ""})
    try:
        s2s_state = s2smod.normalize_state(copy.deepcopy(data))
        s2s_error = ""
    except s2smod.S2sError as exc:
        s2s_state = s2smod.default_state()
        s2s_error = str(exc)
    profiles_errors: list[str] = []
    try:
        raw_profiles = store.load(ipsecprofmod.STATE_FILE, ipsecprofmod.default_state())
        profiles_state = ipsecprofmod.normalize_state(copy.deepcopy(raw_profiles))
    except (store.StateError, ipsecprofmod.IpsecProfilesError) as exc:
        profiles_state = ipsecprofmod.default_state()
        profiles_errors.append(str(exc))
    try:
        pki_raw = store.load(pkimod.STATE_FILE, pkimod.default_state())
        pki_certs = pkimod.normalize_state(copy.deepcopy(pki_raw))["certificates"]
    except Exception:  # noqa: BLE001
        pki_certs = []
    active_tab = request.query_params.get("tab", "s2s")
    if active_tab not in ("s2s", "profiles", "active"):
        active_tab = "s2s"
    edit_conn_id = request.query_params.get("edit_conn", "")
    edit_conn = next((c for c in s2s_state["connections"] if c["id"] == edit_conn_id), None)
    proposal_by_id = {p["id"]: p for p in profiles_state["proposals"]}
    proposal_use_counts: dict[str, int] = {}
    for profile in profiles_state["profiles"]:
        for key in ("ike_proposal_id", "esp_proposal_id"):
            pid = profile.get(key) or ""
            if pid:
                proposal_use_counts[pid] = proposal_use_counts.get(pid, 0) + 1
    profile_use_counts: dict[str, int] = {}
    for conn in s2s_state["connections"]:
        pid = conn.get("profile_id") or ""
        if pid:
            profile_use_counts[pid] = profile_use_counts.get(pid, 0) + 1
    proposals_view = [
        {**p, "used_by": proposal_use_counts.get(p["id"], 0)}
        for p in profiles_state["proposals"]
    ]
    profiles_view = []
    for profile in profiles_state["profiles"]:
        ike = proposal_by_id.get(profile["ike_proposal_id"]) or {}
        esp = proposal_by_id.get(profile["esp_proposal_id"]) or {}
        profiles_view.append(
            {
                **profile,
                "start_action_label": ipsecprofmod.START_ACTION_LABELS.get(
                    profile.get("start_action", "trap"),
                    profile.get("start_action", "trap"),
                ),
                "ike_name": ike.get("name", "?"),
                "ike_value": ike.get("value", ""),
                "esp_name": esp.get("name", "?"),
                "esp_value": esp.get("value", ""),
                "used_by": profile_use_counts.get(profile["id"], 0),
            }
        )
    edit_proposal_id = request.query_params.get("edit_proposal", "")
    edit_proposal = next((p for p in proposals_view if p["id"] == edit_proposal_id), None)
    edit_profile_id = request.query_params.get("edit_profile", "")
    edit_profile = next((p for p in profiles_view if p["id"] == edit_profile_id), None)
    ike_proposals = [p for p in proposals_view if p["kind"] == "ike"]
    esp_proposals = [p for p in proposals_view if p["kind"] == "esp"]
    profile_names = {p["id"]: p["name"] for p in profiles_view}
    open_dialog = request.query_params.get("dialog", "").strip()
    if open_dialog not in ("s2s-add", "proposal-add", "profile-add"):
        open_dialog = ""
    proposal_kind = request.query_params.get("kind", "").strip().lower()
    if proposal_kind not in ("ike", "esp"):
        proposal_kind = "ike"
    if open_dialog == "s2s-add" or edit_conn:
        active_tab = "s2s"
    if open_dialog in ("proposal-add", "profile-add") or edit_proposal or edit_profile:
        active_tab = "profiles"
    if open_dialog == "profile-add" and not (ike_proposals and esp_proposals):
        open_dialog = ""
    try:
        active_res = json_call("ipsec-active", timeout=30)
        ipsec_active = (
            active_res
            if isinstance(active_res, dict)
            else {"ikes": [], "sas": [], "summary": {"ikes": 0, "sas": 0}}
        )
        ipsec_active_error = ""
    except HelperError as exc:
        ipsec_active = {
            "ikes": [],
            "sas": [],
            "summary": {"ikes": 0, "sas": 0},
            "configured": bool(data.get("psk") or data.get("connections")),
        }
        ipsec_active_error = str(exc)
    return page(
        request,
        "ipsec.html",
        "IPsec",
        "ipsec",
        status=status,
        ipsec_error=ipsec_error,
        ipsec_active=ipsec_active,
        ipsec_active_error=ipsec_active_error,
        psk_set=bool(data.get("psk")),
        s2s_state=s2s_state,
        s2s_error=s2s_error,
        pki_certs=pki_certs,
        edit_conn=edit_conn,
        active_tab=active_tab,
        profiles_state=profiles_state,
        profiles_errors=profiles_errors,
        proposals_view=proposals_view,
        profiles_view=profiles_view,
        ike_proposals=ike_proposals,
        esp_proposals=esp_proposals,
        profile_names=profile_names,
        edit_proposal=edit_proposal,
        edit_profile=edit_profile,
        open_dialog=open_dialog,
        proposal_kind=proposal_kind,
        builder_encryptions=ipsecprofmod.BUILDER_ENCRYPTIONS,
        builder_aead=ipsecprofmod.BUILDER_AEAD_ENCRYPTIONS,
        builder_integrities=ipsecprofmod.BUILDER_INTEGRITIES,
        builder_prfs=ipsecprofmod.BUILDER_PRFS,
        builder_dh_groups=ipsecprofmod.BUILDER_DH_GROUPS,
        default_local_id=appconfig.effective_fqdn(),
    )


@app.post("/ipsec/psk")
async def ipsec_psk(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/ipsec", err="CSRF-Token ungueltig")

    psk = str(form.get("psk", ""))
    if len(psk) < 8:
        return back("/ipsec", err="PSK muss mindestens 8 Zeichen haben")
    before = store.load("ipsec.json", {})
    candidate = copy.deepcopy(before) if isinstance(before, dict) else {}
    candidate["psk"] = psk
    try:
        saved = s2smod.normalize_state(candidate)
    except s2smod.S2sError as exc:
        return back("/ipsec", err=str(exc))
    store.save("ipsec.json", saved)
    try:
        json_call("ipsec-psk-apply", timeout=30)
        json_call("ipsec-s2s-apply", timeout=120)
    except HelperError as exc:
        store.save("ipsec.json", before)
        try:
            json_call("ipsec-psk-apply", timeout=30)
            json_call("ipsec-s2s-apply", timeout=120)
        except HelperError:
            pass
        return back("/ipsec", err=str(exc))
    return back("/ipsec", ok="PSK gespeichert, IPsec aktiviert und geladen")


@app.post("/ipsec/reload")
async def ipsec_reload(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/ipsec", err="CSRF-Token ungueltig")
    try:
        result = json_call("ipsec-reload", timeout=30)
    except HelperError as exc:
        return back("/ipsec", err=str(exc))
    if result.get("enabled") is False:
        return back(
            "/ipsec",
            ok="IPsec ist deaktiviert (Standard) - in der GUI eine Verbindung oder einen PSK konfigurieren",
        )
    return back("/ipsec", ok="strongSwan-Konfiguration neu geladen")


# --------------------------------------------------------------------------
# openconnect (ocserv) + groups + LDAP/AD
# --------------------------------------------------------------------------
def ocserv_settings() -> tuple[dict, list[str]]:
    errors: list[str] = []
    try:
        raw = store.load("openconnect.json", ocmod.default_settings())
        return ocmod.normalize_settings(raw), errors
    except (store.StateError, ocmod.OpenConnectError) as exc:
        errors.append(str(exc))
        return ocmod.default_settings(), errors


def ocserv_groups(settings: dict | None = None) -> tuple[dict, list[str]]:
    errors: list[str] = []
    if settings is None:
        settings, _ = ocserv_settings()
    default = ocmod.default_groups_state(
        settings["network"],
        settings.get("full_tunnel", True),
        settings.get("ipv6_network", ""),
    )
    try:
        raw = store.load("openconnect-groups.json", default)
        return ocmod.normalize_groups_state(raw, settings.get("ipv6_network", "")), errors
    except (store.StateError, ocmod.OpenConnectError) as exc:
        errors.append(str(exc))
        return default, errors


def ocserv_ldap(groups_state: dict) -> tuple[dict, list[str]]:
    errors: list[str] = []
    try:
        raw = store.load("openconnect-ldap.json", ocmod.default_ldap_settings())
        return ocmod.normalize_ldap_settings(raw, groups_state), errors
    except (store.StateError, ocmod.OpenConnectError) as exc:
        errors.append(str(exc))
        return ocmod.default_ldap_settings(), errors


def ocserv_radius(groups_state: dict) -> tuple[dict, list[str]]:
    errors: list[str] = []
    try:
        raw = store.load("openconnect-radius.json", ocmod.default_radius_settings())
        return ocmod.normalize_radius_settings(raw, groups_state), errors
    except (store.StateError, ocmod.OpenConnectError) as exc:
        errors.append(str(exc))
        return ocmod.default_radius_settings(), errors


def ocserv_totp() -> tuple[dict, list[str]]:
    errors: list[str] = []
    try:
        raw = store.load("openconnect-totp.json", ocmod.default_totp_state())
        return ocmod.normalize_totp_state(raw), errors
    except (store.StateError, ocmod.OpenConnectError) as exc:
        errors.append(str(exc))
        return ocmod.default_totp_state(), errors


async def _apply_ocserv_file(name: str, before, after) -> str | None:
    store.save(name, after)
    try:
        await run_in_threadpool(json_call, "ocserv-apply", timeout=120)
    except HelperError as exc:
        store.save(name, before)
        return str(exc)
    return None


def _group_candidate(form, group_id: str, existing_rules: list[dict]) -> dict:
    return {
        "id": group_id,
        "label": str(form.get("label", "")),
        "description": str(form.get("description", "")),
        "network": str(form.get("network", "")).strip(),
        "ipv6_network": str(form.get("ipv6_network", "")).strip(),
        "full_tunnel": form.get("full_tunnel") == "on",
        "routes": str(form.get("routes", "")),
        "no_routes": str(form.get("no_routes", "")),
        "dns": csv_list(form.get("dns", "")),
        "filter_default": str(form.get("filter_default", "allow")),
        "filter_rules": existing_rules,
        "ldap_groups": str(form.get("ldap_groups", "")),
        "radius_groups": str(form.get("radius_groups", "")),
        "totp_required": form.get("totp_required") == "on",
    }


@app.get("/openconnect", response_class=HTMLResponse)
def openconnect_page(request: Request):
    cfg = load_config()
    settings, s_errors = ocserv_settings()
    groups_state, g_errors = ocserv_groups(settings)
    ldap_state, l_errors = ocserv_ldap(groups_state)
    radius_state, r_errors = ocserv_radius(groups_state)
    totp_state, t_errors = ocserv_totp()
    state_errors = s_errors + g_errors + l_errors + r_errors + t_errors
    try:
        status = json_call("ocserv-status", timeout=30)
        status_error = ""
    except HelperError as exc:
        status_error = str(exc)
        status = {
            "settings": settings,
            "service": {"state": "unknown", "enabled": "unknown", "version": ""},
            "users": [],
            "sessions": [],
            "session_error": "",
            "occtl": None,
            "routes": [],
            "certificate": None,
            "auth": {"events": [], "lockouts": []},
            "groups_count": len(groups_state["groups"]),
            "ldap_enabled": bool(ldap_state.get("enabled")),
            "radius_enabled": bool(radius_state.get("enabled")),
            "totp_entries": len(totp_state["entries"]),
            "errors": state_errors,
        }
    edit_group_id = request.query_params.get("edit_group", "")
    edit_group = next((g for g in groups_state["groups"] if g["id"] == edit_group_id), None)
    open_dialog = request.query_params.get("dialog", "").strip()
    if open_dialog not in (
        "group-add",
        "user-add",
        "group-rule-add",
        "ldap-user-add",
        "radius-user-add",
        "totp-add",
    ):
        open_dialog = ""
    if open_dialog == "group-rule-add" and not edit_group:
        open_dialog = ""
    edit_group_rule_id = request.query_params.get("edit_rule", "").strip()
    edit_group_rule = None
    if edit_group and edit_group_rule_id:
        edit_group_rule = next(
            (
                rule
                for rule in (edit_group.get("filter_rules") or [])
                if isinstance(rule, dict) and str(rule.get("id")) == edit_group_rule_id
            ),
            None,
        )
    edit_username = request.query_params.get("edit_user", "").strip()
    edit_user = next(
        (u for u in (status.get("users") if isinstance(status, dict) else []) if str(u.get("username")) == edit_username),
        None,
    )
    edit_ldap_raw = request.query_params.get("edit_ldap_user", "").strip()
    edit_ldap_user = None
    if edit_ldap_raw:
        ldap_key = next(
            (
                name
                for name in (ldap_state.get("user_groups") or {})
                if str(name).casefold() == edit_ldap_raw.casefold()
            ),
            None,
        )
        if ldap_key is not None:
            edit_ldap_user = {
                "username": ldap_key,
                "group": (ldap_state.get("user_groups") or {})[ldap_key],
            }
    edit_radius_raw = request.query_params.get("edit_radius_user", "").strip()
    edit_radius_user = None
    if edit_radius_raw:
        radius_key = next(
            (
                name
                for name in (radius_state.get("user_groups") or {})
                if str(name).casefold() == edit_radius_raw.casefold()
            ),
            None,
        )
        if radius_key is not None:
            edit_radius_user = {
                "username": radius_key,
                "group": (radius_state.get("user_groups") or {})[radius_key],
            }
    edit_totp_raw = request.query_params.get("edit_totp", "").strip()
    edit_totp = next(
        (
            entry
            for entry in totp_state["entries"]
            if entry["username"].casefold() == edit_totp_raw.casefold()
        ),
        None,
    ) if edit_totp_raw else None
    tab_param = request.query_params.get("tab", "server")
    active_tab = tab_param
    if active_tab == "auth":
        # Backwards-compatible old combined RADIUS/TOTP tab URL
        active_tab = "totp" if edit_totp_raw else "radius"
    if active_tab not in ("server", "groups", "users", "sessions", "log", "ldap", "radius", "totp"):
        active_tab = "server"
    if "tab" not in request.query_params:
        if edit_group_id or open_dialog == "group-rule-add":
            active_tab = "groups"
        elif edit_username:
            active_tab = "users"
        elif edit_ldap_raw or open_dialog == "ldap-user-add":
            active_tab = "ldap"
        elif edit_radius_raw or open_dialog == "radius-user-add":
            active_tab = "radius"
        elif edit_totp_raw or open_dialog == "totp-add":
            active_tab = "totp"
    used_networks = [g["network"] for g in groups_state["groups"]]
    suggested_network = ocmod.suggest_group_network(settings["network"], used_networks)
    used_ipv6 = [g["ipv6_network"] for g in groups_state["groups"] if g.get("ipv6_network")]
    suggested_ipv6_network = (
        ocmod.suggest_group_ipv6_network(settings.get("ipv6_network", ""), used_ipv6)
        if settings.get("ipv6_network")
        else ""
    )
    group_labels = {g["id"]: g["label"] for g in groups_state["groups"]}
    totp_issuer = ocmod.default_totp_issuer(cfg)
    totp_entries = []
    for entry in totp_state["entries"]:
        uri = ocmod.build_otpauth_uri(
            entry["username"], entry["secret"], issuer=totp_issuer
        )
        totp_entries.append({**entry, "uri": uri, "qr": wg_qr_data_uri(uri)})
    totp_user_keys = {str(entry["username"]).casefold() for entry in totp_entries}
    page_name = "openconnect"
    vpn_log = vpn_log_load()
    auth_state = status.get("auth") if isinstance(status, dict) else {}
    if not isinstance(auth_state, dict):
        auth_state = {}
    oc_events = []
    for entry in vpnlogmod.openconnect_events(vpn_log):
        oc_events.append({**entry, "event_kind": "session"})
    for entry in auth_state.get("events") or []:
        if isinstance(entry, dict):
            oc_events.append({**entry, "event_kind": "auth"})
    oc_events.sort(
        key=lambda item: (
            int(item.get("time") or 0),
            1 if item.get("type") in ("disconnect", "auth_blocked") else 0,
        ),
        reverse=True,
    )
    return page(
        request,
        "openconnect.html",
        "OpenConnect",
        page_name,
        settings=settings,
        wan_address_options=wan_address_options(),
        status=status,
        status_error=status_error,
        vpn_log=vpn_log,
        oc_events=oc_events[:600],
        auth_lockouts=auth_state.get("lockouts") or [],
        groups=groups_state["groups"],
        ldap=ldap_state,
        radius=radius_state,
        totp_entries=totp_entries,
        totp_user_keys=totp_user_keys,
        active_tab=active_tab,
        edit_group=edit_group,
        open_dialog=open_dialog,
        edit_group_rule=edit_group_rule,
        edit_user=edit_user,
        edit_ldap_user=edit_ldap_user,
        edit_radius_user=edit_radius_user,
        edit_totp=edit_totp,
        suggested_network=suggested_network,
        suggested_ipv6_network=suggested_ipv6_network,
        group_labels=group_labels,
        ldap_password_set=bool(ldap_state.get("bind_password")),
        radius_secret_set=bool(radius_state.get("secret")),
        state_errors=state_errors,
    )


@app.post("/openconnect/sessions/disconnect")
async def openconnect_session_disconnect(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=sessions", err="CSRF-Token ungueltig")
    session_id = str(form.get("session_id", "")).strip()
    username = str(form.get("username", "")).strip()
    try:
        result = await run_in_threadpool(
            json_call, "ocserv-disconnect", session_id, username, timeout=20
        )
    except HelperError as exc:
        return back("/openconnect?tab=sessions", err=f"Trennen fehlgeschlagen: {exc}")
    _audit_action(
        request,
        "openconnect.session.disconnect",
        f"id={session_id[:60]} user={username[:60]}",
    )
    label = username or session_id or "Sitzung"
    return back("/openconnect?tab=sessions", ok=f"Sitzung {label} getrennt")


@app.post("/openconnect/lockout/clear")
async def openconnect_lockout_clear(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=log", err="CSRF-Token ungueltig")
    ip = str(form.get("ip", "")).strip()
    try:
        await run_in_threadpool(json_call, "vpn-auth-unban", ip, timeout=20)
    except HelperError as exc:
        return back("/openconnect?tab=log", err=f"Sperre nicht aufhebbar: {exc}")
    _audit_action(request, "openconnect.lockout.clear", f"ip={ip[:64]}")
    return back("/openconnect?tab=log", ok=f"IP-Sperre für {ip} aufgehoben")


@app.post("/openconnect/settings")
async def openconnect_settings(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect", err="CSRF-Token ungueltig")
    candidate = {
        "enabled": form.get("enabled") == "on",
        "port": str(form.get("port", "443")),
        "network": str(form.get("network", "")),
        "ipv6_network": str(form.get("ipv6_network", "")).strip(),
        "dns": csv_list(form.get("dns", "")),
        "full_tunnel": form.get("full_tunnel") == "on",
        "max_clients": str(form.get("max_clients", "16")),
        "max_same_clients": str(form.get("max_same_clients", "2")),
        "bind_ip": str(form.get("bind_ip", "")).strip(),
        "group_select": form.get("group_select") == "on",
        "lockout_enabled": form.get("lockout_enabled") == "on",
        "lockout_attempts": str(form.get("lockout_attempts", "5") or "5"),
        "lockout_minutes": str(form.get("lockout_minutes", "15") or "15"),
    }
    try:
        settings = ocmod.normalize_settings(candidate)
    except ocmod.OpenConnectError as exc:
        return back("/openconnect", err=str(exc))
    try:
        default_groups = ocmod.default_groups_state(
            settings["network"],
            settings.get("full_tunnel", True),
            settings.get("ipv6_network", ""),
        )
        raw_groups = store.load("openconnect-groups.json", default_groups)
        ocmod.normalize_groups_state(raw_groups, settings.get("ipv6_network", ""))
    except (store.StateError, ocmod.OpenConnectError) as exc:
        return back("/openconnect", err=f"OpenConnect-Einstellungen nicht gueltig: {exc}")

    before = store.load("openconnect.json", ocmod.default_settings())
    store.save("openconnect.json", settings)
    try:
        await run_in_threadpool(json_call, "ocserv-apply", timeout=120)
    except HelperError as exc:
        store.save("openconnect.json", before)
        return back("/openconnect", err=f"OpenConnect-Uebernahme fehlgeschlagen: {exc}")
    state = "aktiviert" if settings["enabled"] else "deaktiviert"
    return back("/openconnect", ok=f"OpenConnect-Einstellungen gespeichert und {state}")


@app.post("/openconnect/users")
async def openconnect_user_set(request: Request):
    form = await request.form()
    error_target = "/openconnect?tab=users&dialog=user-add#user-add"
    if not check_csrf(request.state.session, form):
        return back(error_target, err="CSRF-Token ungueltig")
    username = str(form.get("username", "")).strip()
    group_id = str(form.get("group", "default")).strip() or "default"
    mode = str(form.get("credential_mode", "password") or "password").strip().lower()
    if mode not in ("password", "hash"):
        return back(error_target, err="Unbekannte Passwortquelle")
    password = str(form.get("password", ""))
    confirm = str(form.get("password_confirm", ""))
    if mode == "hash":
        if password or confirm:
            return back(error_target, err="Bitte entweder Passwort oder Hash angeben")
        try:
            record = ochash.normalize_hash_record(
                str(form.get("hash_type", "pbkdf2") or "pbkdf2").strip(),
                str(form.get("hash_value", "")),
                str(form.get("binding_username", "")).strip() or username,
                username=username,
            )
        except ochash.HashError as exc:
            return back(error_target, err=str(exc))
        try:
            await run_in_threadpool(
                json_call,
                "ocserv-user-set-hash",
                username,
                group_id,
                record["type"],
                record.get("binding_username", ""),
                timeout=30,
                input_text=record["hash"],
            )
        except HelperError as exc:
            return back(error_target, err=f"Benutzer konnte nicht gespeichert werden: {exc}")
        _audit_action(
            request,
            "openconnect.user.add",
            f"username={username} group={group_id} credential=hash:{record['type']}",
        )
        return back(
            "/openconnect?tab=users",
            ok=f"Benutzer {username} gespeichert (Gruppe {group_id}, Hash: {record['type']})",
        )
    if password != confirm:
        return back(error_target, err="Passwoerter stimmen nicht ueberein")
    if password and len(password) < 8:
        return back(error_target, err="Passwort muss mindestens 8 Zeichen haben")
    try:
        await run_in_threadpool(
            json_call,
            "ocserv-user-set",
            username,
            group_id,
            timeout=30,
            input_text=password,
        )
    except HelperError as exc:
        return back(error_target, err=f"Benutzer konnte nicht gespeichert werden: {exc}")
    _audit_action(
        request,
        "openconnect.user.add",
        f"username={username} group={group_id} credential=password",
    )
    if password:
        msg = f"Benutzer {username} gespeichert (Passwort und Gruppe gesetzt)"
    else:
        msg = f"Gruppe fuer Benutzer {username} gesetzt"
    return back("/openconnect?tab=users", ok=msg)


@app.post("/openconnect/users/update")
async def openconnect_user_update(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=users", err="CSRF-Token ungueltig")
    username = str(form.get("username", "")).strip()
    new_username = str(form.get("new_username", "")).strip()
    group_id = str(form.get("group", "default")).strip() or "default"
    error_url = f"/openconnect?tab=users&edit_user={urllib.parse.quote(username)}#edit-user"
    if not username:
        return back("/openconnect?tab=users", err="Benutzername fehlt")
    mode = str(form.get("credential_mode", "password") or "password").strip().lower()
    if mode not in ("password", "hash"):
        return back(error_url, err="Unbekannte Passwortquelle")
    password = str(form.get("password", ""))
    confirm = str(form.get("password_confirm", ""))
    record: dict | None = None
    if mode == "hash":
        if password or confirm:
            return back(error_url, err="Bitte entweder Passwort oder Hash angeben")
        try:
            record = ochash.normalize_hash_record(
                str(form.get("hash_type", "pbkdf2") or "pbkdf2").strip(),
                str(form.get("hash_value", "")),
                str(form.get("binding_username", "")).strip() or username,
                username=username,
            )
        except ochash.HashError as exc:
            return back(error_url, err=str(exc))
    else:
        if password != confirm:
            return back(error_url, err="Passwoerter stimmen nicht ueberein")
        if password and len(password) < 8:
            return back(error_url, err="Passwort muss mindestens 8 Zeichen haben")
    rename_target = ""
    if new_username and new_username != username:
        try:
            rename_target = ocmod.normalize_username(new_username)
        except ocmod.OpenConnectError as exc:
            return back(error_url, err=f"Neuer Benutzername: {exc}")
    try:
        status = await run_in_threadpool(json_call, "ocserv-status", timeout=30)
    except HelperError as exc:
        return back(error_url, err=f"OpenConnect-Status nicht verfuegbar: {exc}")
    users = status.get("users") if isinstance(status, dict) else []
    if not any(str(item.get("username")) == username for item in users or []):
        return back("/openconnect?tab=users", err=f"Benutzer {username} nicht gefunden")
    renamed = False
    if rename_target:
        try:
            rename_result = await run_in_threadpool(
                json_call,
                "ocserv-user-rename",
                username,
                rename_target,
                timeout=30,
            )
        except HelperError as exc:
            return back(error_url, err=f"Benutzer konnte nicht umbenannt werden: {exc}")
        renamed = bool(rename_result.get("ok", True))
    target_username = rename_target or username
    try:
        if mode == "hash":
            await run_in_threadpool(
                json_call,
                "ocserv-user-set-hash",
                target_username,
                group_id,
                record["type"],
                record.get("binding_username", ""),
                timeout=30,
                input_text=record["hash"],
            )
        else:
            await run_in_threadpool(
                json_call,
                "ocserv-user-set",
                target_username,
                group_id,
                timeout=30,
                input_text=password,
            )
    except HelperError as exc:
        rollback_error = ""
        if renamed:
            try:
                await run_in_threadpool(
                    json_call,
                    "ocserv-user-rename",
                    target_username,
                    username,
                    timeout=30,
                )
            except HelperError as rollback_exc:
                rollback_error = f" (Rueckbenennung fehlgeschlagen: {rollback_exc})"
        return back(error_url, err=f"Benutzer konnte nicht gespeichert werden: {exc}{rollback_error}")
    if mode == "hash":
        _audit_action(
            request,
            "openconnect.user.update",
            f"username={username}{' renamed_to=' + rename_target if renamed else ''} "
            f"group={group_id} password=hash:{record['type']}",
        )
        if renamed:
            msg = (
                f"Benutzer {username} in {target_username} umbenannt und gespeichert "
                f"(Gruppe {group_id}, Hash: {record['type']})"
            )
        else:
            msg = f"Benutzer {username} gespeichert (Gruppe {group_id}, Hash: {record['type']})"
        return back("/openconnect?tab=users", ok=msg)
    _audit_action(
        request,
        "openconnect.user.update",
        f"username={username}{' renamed_to=' + rename_target if renamed else ''} group={group_id} password={'changed' if password else 'kept'}",
    )
    if renamed:
        msg = (
            f"Benutzer {username} in {target_username} umbenannt und gespeichert "
            f"(Gruppe {group_id}{', Passwort geändert' if password else ', Passwort unverändert'})"
        )
    else:
        msg = f"Benutzer {username} gespeichert (Gruppe {group_id}{', Passwort geändert' if password else ', Passwort unverändert'})"
    return back("/openconnect?tab=users", ok=msg)


@app.post("/openconnect/users/delete")
async def openconnect_user_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=users", err="CSRF-Token ungueltig")
    username = str(form.get("username", "")).strip()
    try:
        await run_in_threadpool(json_call, "ocserv-user-delete", username, timeout=30)
    except HelperError as exc:
        return back("/openconnect?tab=users", err=f"Benutzer konnte nicht geloescht werden: {exc}")
    return back("/openconnect?tab=users", ok=f"Benutzer {username} geloescht")


@app.post("/openconnect/groups/add")
async def openconnect_group_add(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=groups", err="CSRF-Token ungueltig")
    settings, _ = ocserv_settings()
    groups_state, _ = ocserv_groups(settings)
    try:
        gid = ocmod.normalize_group_id(form.get("id", ""))
    except ocmod.OpenConnectError as exc:
        return back("/openconnect?tab=groups", err=str(exc))
    if any(g["id"] == gid for g in groups_state["groups"]):
        return back("/openconnect?tab=groups", err=f"Gruppe {gid} existiert bereits")
    candidate = _group_candidate(form, gid, [])
    if not candidate["network"]:
        candidate["network"] = (
            ocmod.suggest_group_network(
                settings["network"], [g["network"] for g in groups_state["groups"]]
            )
            or ""
        )
        if not candidate["network"]:
            return back(
                "/openconnect?tab=groups",
                err="Kein freier IP-Pool mehr im OpenConnect-Netz - bitte Netz der Gruppe manuell angeben",
            )
    if settings.get("ipv6_network"):
        if not candidate["ipv6_network"]:
            candidate["ipv6_network"] = ocmod.suggest_group_ipv6_network(
                settings["ipv6_network"],
                [g["ipv6_network"] for g in groups_state["groups"] if g.get("ipv6_network")],
            )
            if not candidate["ipv6_network"]:
                return back(
                    "/openconnect?tab=groups",
                    err="Kein freier IPv6-Pool (/64) im globalen IPv6-Netz - bitte Netz vergroessern",
                )
    elif candidate["ipv6_network"]:
        return back(
            "/openconnect?tab=groups",
            err="IPv6-Pool erfordert ein globales IPv6-Netz in den OpenConnect-Einstellungen",
        )
    try:
        group = ocmod.normalize_group(candidate)
        after = ocmod.normalize_groups_state(
            {"groups": groups_state["groups"] + [group]},
            settings.get("ipv6_network", ""),
        )
    except ocmod.OpenConnectError as exc:
        return back("/openconnect?tab=groups", err=str(exc))
    error = await _apply_ocserv_file("openconnect-groups.json", groups_state, after)
    if error:
        return back("/openconnect?tab=groups", err=f"Gruppe konnte nicht angewendet werden: {error}")
    pool_text = group["network"] + (
        f", IPv6 {group['ipv6_network']}" if group["ipv6_network"] else ""
    )
    return back("/openconnect?tab=groups", ok=f"Gruppe {gid} angelegt (Pool {pool_text})")


@app.post("/openconnect/groups/update")
async def openconnect_group_update(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=groups", err="CSRF-Token ungueltig")
    settings, _ = ocserv_settings()
    groups_state, _ = ocserv_groups(settings)
    try:
        gid = ocmod.normalize_group_id(form.get("id", ""))
    except ocmod.OpenConnectError as exc:
        return back("/openconnect?tab=groups", err=str(exc))
    existing = next((g for g in groups_state["groups"] if g["id"] == gid), None)
    if existing is None:
        return back("/openconnect?tab=groups", err="Gruppe nicht gefunden")
    candidate = _group_candidate(form, gid, list(existing.get("filter_rules") or []))
    if not candidate["network"]:
        candidate["network"] = existing["network"]
    if not settings.get("ipv6_network"):
        if candidate["ipv6_network"] and candidate["ipv6_network"] != existing.get("ipv6_network", ""):
            return back(
                f"/openconnect?tab=groups&edit_group={gid}",
                err="IPv6-Pool erfordert ein globales IPv6-Netz in den OpenConnect-Einstellungen",
            )
    elif not candidate["ipv6_network"]:
        candidate["ipv6_network"] = ocmod.suggest_group_ipv6_network(
            settings["ipv6_network"],
            [
                g["ipv6_network"]
                for g in groups_state["groups"]
                if g["id"] != gid and g.get("ipv6_network")
            ],
        )
        if not candidate["ipv6_network"]:
            return back(
                f"/openconnect?tab=groups&edit_group={gid}",
                err="Kein freier IPv6-Pool (/64) im globalen IPv6-Netz - bitte Netz vergroessern",
            )
    try:
        group = ocmod.normalize_group(candidate)
        after_groups = [group if g["id"] == gid else g for g in groups_state["groups"]]
        after = ocmod.normalize_groups_state(
            {"groups": after_groups}, settings.get("ipv6_network", "")
        )
    except ocmod.OpenConnectError as exc:
        return back(f"/openconnect?tab=groups&edit_group={gid}", err=str(exc))
    error = await _apply_ocserv_file("openconnect-groups.json", groups_state, after)
    if error:
        return back(
            f"/openconnect?tab=groups&edit_group={gid}",
            err=f"Gruppe konnte nicht angewendet werden: {error}",
        )
    return back("/openconnect?tab=groups", ok=f"Gruppe {gid} gespeichert")


@app.post("/openconnect/groups/delete")
async def openconnect_group_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=groups", err="CSRF-Token ungueltig")
    settings, _ = ocserv_settings()
    groups_state, _ = ocserv_groups(settings)
    ldap_state, _ = ocserv_ldap(groups_state)
    radius_state, _ = ocserv_radius(groups_state)
    try:
        gid = ocmod.normalize_group_id(form.get("id", ""))
    except ocmod.OpenConnectError as exc:
        return back("/openconnect?tab=groups", err=str(exc))
    if gid == "default":
        return back("/openconnect?tab=groups", err="Die Standard-Gruppe default kann nicht geloescht werden")
    if not any(g["id"] == gid for g in groups_state["groups"]):
        return back("/openconnect?tab=groups", err="Gruppe nicht gefunden")
    try:
        status = json_call("ocserv-status", timeout=30)
        if any(u.get("group") == gid for u in status.get("users", [])):
            return back("/openconnect?tab=groups", err="Gruppe ist noch lokalen Benutzern zugewiesen")
    except HelperError:
        pass
    if ldap_state.get("default_group") == gid or gid in (ldap_state.get("user_groups") or {}).values():
        return back("/openconnect?tab=groups", err="Gruppe ist noch LDAP-/AD-Benutzern zugewiesen")
    if radius_state.get("default_group") == gid or gid in (radius_state.get("user_groups") or {}).values():
        return back("/openconnect?tab=groups", err="Gruppe ist noch RADIUS-Benutzern zugewiesen")
    try:
        after = ocmod.normalize_groups_state(
            {"groups": [g for g in groups_state["groups"] if g["id"] != gid]},
            settings.get("ipv6_network", ""),
        )
    except ocmod.OpenConnectError as exc:
        return back("/openconnect?tab=groups", err=str(exc))
    error = await _apply_ocserv_file("openconnect-groups.json", groups_state, after)
    if error:
        return back("/openconnect?tab=groups", err=f"Gruppe konnte nicht geloescht werden: {error}")
    return back("/openconnect?tab=groups", ok=f"Gruppe {gid} geloescht")


@app.post("/openconnect/groups/filter/add")
async def openconnect_group_filter_add(request: Request):
    form = await request.form()
    gid_raw = str(form.get("id", "")).strip()
    add_target = (
        f"/openconnect?tab=groups&edit_group={urllib.parse.quote(gid_raw)}&rules=1&dialog=group-rule-add#group-rule-add"
        if gid_raw
        else "/openconnect?tab=groups"
    )
    if not check_csrf(request.state.session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    settings, _ = ocserv_settings()
    groups_state, _ = ocserv_groups(settings)
    try:
        gid = ocmod.normalize_group_id(gid_raw)
    except ocmod.OpenConnectError as exc:
        return back(add_target, err=str(exc))
    existing = next((g for g in groups_state["groups"] if g["id"] == gid), None)
    if existing is None:
        return back(add_target, err="Gruppe nicht gefunden")
    candidate = {
        "id": uuid.uuid4().hex,
        "action": str(form.get("action", "accept")),
        "proto": str(form.get("proto", "any")),
        "dest": str(form.get("dest", "")),
        "dport": str(form.get("dport", "")),
        "desc": str(form.get("desc", "")),
        "enabled": form.get("enabled", "on") == "on",
    }
    try:
        rule = ocmod.normalize_group_filter_rule(candidate)
        group = dict(existing)
        group["filter_rules"] = list(existing.get("filter_rules") or []) + [rule]
        group = ocmod.normalize_group(group)
        after_groups = [group if g["id"] == gid else g for g in groups_state["groups"]]
        after = ocmod.normalize_groups_state(
            {"groups": after_groups}, settings.get("ipv6_network", "")
        )
    except ocmod.OpenConnectError as exc:
        return back(add_target, err=str(exc))
    error = await _apply_ocserv_file("openconnect-groups.json", groups_state, after)
    if error:
        return back(
            add_target,
            err=f"Filterregel konnte nicht angewendet werden: {error}",
        )
    return back(
        f"/openconnect?tab=groups&edit_group={gid}&rules=1#group-rules",
        ok="Gruppen-Filterregel angelegt",
    )


@app.post("/openconnect/groups/filter/update")
async def openconnect_group_filter_update(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=groups", err="CSRF-Token ungueltig")
    settings, _ = ocserv_settings()
    groups_state, _ = ocserv_groups(settings)
    try:
        gid = ocmod.normalize_group_id(form.get("group", ""))
    except ocmod.OpenConnectError as exc:
        return back("/openconnect?tab=groups", err=str(exc))
    rule_id = str(form.get("rule", "")).strip()
    existing = next((g for g in groups_state["groups"] if g["id"] == gid), None)
    if existing is None:
        return back("/openconnect?tab=groups", err="Gruppe nicht gefunden")
    current_rules = list(existing.get("filter_rules") or [])
    rule_index = next(
        (
            idx
            for idx, rule in enumerate(current_rules)
            if isinstance(rule, dict) and str(rule.get("id")) == rule_id
        ),
        None,
    )
    edit_url = (
        f"/openconnect?tab=groups&edit_group={gid}&edit_rule={urllib.parse.quote(rule_id)}#edit-group-rule"
    )
    if rule_index is None:
        return back(f"/openconnect?tab=groups&edit_group={gid}", err="Filterregel nicht gefunden")
    candidate = {
        "id": rule_id,
        "action": str(form.get("action", "accept")),
        "proto": str(form.get("proto", "any")),
        "dest": str(form.get("dest", "")),
        "dport": str(form.get("dport", "")),
        "desc": str(form.get("desc", "")),
        "enabled": form.get("enabled") == "on",
    }
    try:
        rule = ocmod.normalize_group_filter_rule(candidate)
        updated_rules = list(current_rules)
        updated_rules[rule_index] = rule
        group = dict(existing)
        group["filter_rules"] = updated_rules
        group = ocmod.normalize_group(group)
        after_groups = [group if g["id"] == gid else g for g in groups_state["groups"]]
        after = ocmod.normalize_groups_state(
            {"groups": after_groups}, settings.get("ipv6_network", "")
        )
    except ocmod.OpenConnectError as exc:
        return back(edit_url, err=str(exc))
    error = await _apply_ocserv_file("openconnect-groups.json", groups_state, after)
    if error:
        return back(
            edit_url,
            err=f"Filterregel konnte nicht angewendet werden: {error}",
        )
    return back(
        f"/openconnect?tab=groups&edit_group={gid}&rules=1#group-rules",
        ok="Gruppen-Filterregel gespeichert",
    )


@app.post("/openconnect/groups/filter/reorder")
async def openconnect_group_filter_reorder(request: Request):
    session = request.state.session
    try:
        payload = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"ok": False, "error": "Ungueltige Anfrage"}, status_code=400)
    if not isinstance(payload, dict):
        return JSONResponse({"ok": False, "error": "Ungueltige Anfrage"}, status_code=400)
    token = str(payload.get("csrf") or request.headers.get("x-csrf-token") or "")
    if not token or not hmac.compare_digest(token, str(session.get("csrf", ""))):
        return JSONResponse({"ok": False, "error": "CSRF-Token ungueltig"}, status_code=403)
    try:
        gid = ocmod.normalize_group_id(payload.get("group", ""))
    except ocmod.OpenConnectError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    ids = payload.get("ids")
    if (
        not isinstance(ids, list)
        or not ids
        or any(not isinstance(value, str) or not value for value in ids)
        or len(set(ids)) != len(ids)
    ):
        return JSONResponse({"ok": False, "error": "Ungueltige Reihenfolge"}, status_code=400)
    settings, _ = ocserv_settings()
    groups_state, _ = ocserv_groups(settings)
    existing = next((g for g in groups_state["groups"] if g["id"] == gid), None)
    if existing is None:
        return JSONResponse({"ok": False, "error": "Gruppe nicht gefunden"}, status_code=404)
    current_rules = list(existing.get("filter_rules") or [])
    new_rules = fwrules.reorder_selected_items(current_rules, ids)
    if new_rules is None:
        return JSONResponse(
            {"ok": False, "error": "Regelliste ist nicht mehr aktuell - bitte neu laden"},
            status_code=409,
        )
    if new_rules == current_rules:
        return JSONResponse({"ok": True})
    group = dict(existing)
    group["filter_rules"] = new_rules
    try:
        after_groups = [group if g["id"] == gid else g for g in groups_state["groups"]]
        after = ocmod.normalize_groups_state(
            {"groups": after_groups}, settings.get("ipv6_network", "")
        )
    except ocmod.OpenConnectError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    error = await _apply_ocserv_file("openconnect-groups.json", groups_state, after)
    if error:
        return JSONResponse(
            {"ok": False, "error": f"Reihenfolge abgelehnt: {error}"}, status_code=400
        )
    return JSONResponse({"ok": True})


@app.post("/openconnect/groups/filter/delete")
async def openconnect_group_filter_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=groups", err="CSRF-Token ungueltig")
    settings, _ = ocserv_settings()
    groups_state, _ = ocserv_groups(settings)
    try:
        gid = ocmod.normalize_group_id(form.get("group", ""))
    except ocmod.OpenConnectError as exc:
        return back("/openconnect?tab=groups", err=str(exc))
    rule_id = str(form.get("rule", "")).strip()
    existing = next((g for g in groups_state["groups"] if g["id"] == gid), None)
    if existing is None:
        return back("/openconnect?tab=groups", err="Gruppe nicht gefunden")
    rules = [r for r in (existing.get("filter_rules") or []) if r.get("id") != rule_id]
    if len(rules) == len(existing.get("filter_rules") or []):
        return back(f"/openconnect?tab=groups&edit_group={gid}", err="Filterregel nicht gefunden")
    group = dict(existing)
    group["filter_rules"] = rules
    try:
        after_groups = [group if g["id"] == gid else g for g in groups_state["groups"]]
        after = ocmod.normalize_groups_state(
            {"groups": after_groups}, settings.get("ipv6_network", "")
        )
    except ocmod.OpenConnectError as exc:
        return back(f"/openconnect?tab=groups&edit_group={gid}", err=str(exc))
    error = await _apply_ocserv_file("openconnect-groups.json", groups_state, after)
    if error:
        return back(
            f"/openconnect?tab=groups&edit_group={gid}",
            err=f"Filterregel konnte nicht geloescht werden: {error}",
        )
    return back(f"/openconnect?tab=groups&edit_group={gid}", ok="Gruppen-Filterregel entfernt")


@app.post("/openconnect/ldap")
async def openconnect_ldap_save(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=ldap", err="CSRF-Token ungueltig")
    settings, _ = ocserv_settings()
    groups_state, _ = ocserv_groups(settings)
    current_ldap, _ = ocserv_ldap(groups_state)
    bind_password = str(form.get("bind_password", ""))
    if form.get("clear_bind_password") == "on":
        bind_password = ""
    elif bind_password == "":
        bind_password = str(current_ldap.get("bind_password", ""))
    candidate = {
        "enabled": form.get("enabled") == "on",
        "server": str(form.get("server", "")),
        "port": str(form.get("port", "389")),
        "encryption": str(form.get("encryption", "starttls")),
        "verify_tls": form.get("verify_tls") == "on",
        "ca_cert": str(form.get("ca_cert", "")),
        "bind_dn": str(form.get("bind_dn", "")),
        "bind_password": bind_password,
        "base_dn": str(form.get("base_dn", "")),
        "user_filter": str(form.get("user_filter", "")),
        "group_filter": str(form.get("group_filter", "")),
        "group_base_dn": str(form.get("group_base_dn", "")),
        "default_group": str(form.get("default_group", "")),
        "user_groups": current_ldap.get("user_groups") or {},
    }
    try:
        normalized = ocmod.normalize_ldap_settings(candidate, groups_state)
    except ocmod.OpenConnectError as exc:
        return back("/openconnect?tab=ldap", err=str(exc))
    error = await _apply_ocserv_file("openconnect-ldap.json", current_ldap, normalized)
    if error:
        return back("/openconnect?tab=ldap", err=f"LDAP-Einstellungen konnten nicht angewendet werden: {error}")
    state = "aktiviert" if normalized["enabled"] else "deaktiviert"
    return back("/openconnect?tab=ldap", ok=f"LDAP/AD-Einstellungen gespeichert und {state}")


@app.post("/openconnect/ldap/test")
async def openconnect_ldap_test(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=ldap", err="CSRF-Token ungueltig")
    try:
        result = await run_in_threadpool(json_call, "ocserv-ldap-test", timeout=35)
    except HelperError as exc:
        return back("/openconnect?tab=ldap", err=f"LDAP-Test fehlgeschlagen: {exc}")
    return back("/openconnect?tab=ldap", ok=f"LDAP-Test: {result.get('message', 'erfolgreich')}")


@app.post("/openconnect/ldap/users/add")
async def openconnect_ldap_user_add(request: Request):
    error_url = "/openconnect?tab=ldap&dialog=ldap-user-add#ldap-user-add"
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    settings, _ = ocserv_settings()
    groups_state, _ = ocserv_groups(settings)
    current_ldap, _ = ocserv_ldap(groups_state)
    try:
        username = ocmod.normalize_ldap_username(form.get("username", ""))
        group_id = ocmod.normalize_group_id(form.get("group", ""))
    except ocmod.OpenConnectError as exc:
        return back(error_url, err=str(exc))
    if not any(g["id"] == group_id for g in groups_state["groups"]):
        return back(error_url, err=f"Gruppe {group_id} existiert nicht")
    candidate = dict(current_ldap)
    user_groups = {
        key: value
        for key, value in (current_ldap.get("user_groups") or {}).items()
        if key.casefold() != username.casefold()
    }
    user_groups[username] = group_id
    candidate["user_groups"] = user_groups
    try:
        normalized = ocmod.normalize_ldap_settings(candidate, groups_state)
    except ocmod.OpenConnectError as exc:
        return back(error_url, err=str(exc))
    error = await _apply_ocserv_file("openconnect-ldap.json", current_ldap, normalized)
    if error:
        return back(error_url, err=f"LDAP-Benutzer konnte nicht gespeichert werden: {error}")
    return back("/openconnect?tab=ldap", ok=f"LDAP-/AD-Benutzer {username} der Gruppe {group_id} zugeordnet")


@app.post("/openconnect/ldap/users/update")
async def openconnect_ldap_user_update(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=ldap", err="CSRF-Token ungueltig")
    settings, _ = ocserv_settings()
    groups_state, _ = ocserv_groups(settings)
    current_ldap, _ = ocserv_ldap(groups_state)
    original_raw = str(form.get("original_username", "") or form.get("username", "")).strip()
    error_url = f"/openconnect?tab=ldap&edit_ldap_user={urllib.parse.quote(original_raw)}#edit-ldap-user"
    try:
        original = ocmod.normalize_ldap_username(original_raw)
        username = ocmod.normalize_ldap_username(form.get("username", original))
        group_id = ocmod.normalize_group_id(form.get("group", ""))
    except ocmod.OpenConnectError as exc:
        return back(error_url, err=str(exc))
    if not any(g["id"] == group_id for g in groups_state["groups"]):
        return back(error_url, err=f"Gruppe {group_id} existiert nicht")
    user_groups = dict(current_ldap.get("user_groups") or {})
    existing_key = next(
        (key for key in user_groups if key.casefold() == original.casefold()), None
    )
    if existing_key is None:
        return back("/openconnect?tab=ldap", err="LDAP-Benutzerzuordnung nicht gefunden")
    if any(
        key.casefold() == username.casefold() and key.casefold() != original.casefold()
        for key in user_groups
    ):
        return back(error_url, err=f"LDAP-/AD-Benutzer {username} existiert bereits")
    updated_groups = {
        key: value for key, value in user_groups.items() if key.casefold() != original.casefold()
    }
    updated_groups[username] = group_id
    candidate = dict(current_ldap)
    candidate["user_groups"] = updated_groups
    try:
        normalized = ocmod.normalize_ldap_settings(candidate, groups_state)
    except ocmod.OpenConnectError as exc:
        return back(error_url, err=str(exc))
    error = await _apply_ocserv_file("openconnect-ldap.json", current_ldap, normalized)
    if error:
        return back(error_url, err=f"LDAP-Benutzer konnte nicht gespeichert werden: {error}")
    _audit_action(
        request,
        "openconnect.ldap.user.update",
        f"original={original} username={username} group={group_id}",
    )
    if username != existing_key:
        return back(
            "/openconnect?tab=ldap",
            ok=f"LDAP-/AD-Benutzer {existing_key} in {username} umbenannt (Gruppe {group_id})",
        )
    return back("/openconnect?tab=ldap", ok=f"LDAP-/AD-Benutzerzuordnung {username} auf Gruppe {group_id} gesetzt")


@app.post("/openconnect/ldap/users/delete")
async def openconnect_ldap_user_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=ldap", err="CSRF-Token ungueltig")
    settings, _ = ocserv_settings()
    groups_state, _ = ocserv_groups(settings)
    current_ldap, _ = ocserv_ldap(groups_state)
    username = str(form.get("username", "")).strip()
    candidate = dict(current_ldap)
    user_groups = {
        key: value
        for key, value in (current_ldap.get("user_groups") or {}).items()
        if key.casefold() != username.casefold()
    }
    if len(user_groups) == len(current_ldap.get("user_groups") or {}):
        return back("/openconnect?tab=ldap", err="LDAP-Benutzerzuordnung nicht gefunden")
    candidate["user_groups"] = user_groups
    try:
        normalized = ocmod.normalize_ldap_settings(candidate, groups_state)
    except ocmod.OpenConnectError as exc:
        return back("/openconnect?tab=ldap", err=str(exc))
    error = await _apply_ocserv_file("openconnect-ldap.json", current_ldap, normalized)
    if error:
        return back("/openconnect?tab=ldap", err=f"Zuordnung konnte nicht geloescht werden: {error}")
    return back("/openconnect?tab=ldap", ok=f"LDAP-/AD-Benutzerzuordnung {username} geloescht")


# --------------------------------------------------------------------------
# OpenConnect RADIUS + TOTP (Phase 5)
# --------------------------------------------------------------------------
@app.post("/openconnect/radius")
async def openconnect_radius_save(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=radius", err="CSRF-Token ungueltig")
    settings, _ = ocserv_settings()
    groups_state, _ = ocserv_groups(settings)
    current, _ = ocserv_radius(groups_state)
    secret = str(form.get("secret", ""))
    if form.get("clear_secret") == "on":
        secret = ""
    elif secret == "":
        secret = str(current.get("secret", ""))
    candidate = {
        "enabled": form.get("enabled") == "on",
        "server": str(form.get("server", "")),
        "port": str(form.get("port", "1812")),
        "secret": secret,
        "timeout": str(form.get("timeout", "5")),
        "retries": str(form.get("retries", "2")),
        "nas_id": str(form.get("nas_id", ocmod.default_radius_settings()["nas_id"])),
        "default_group": str(form.get("default_group", "")),
        "user_groups": current.get("user_groups") or {},
    }
    try:
        normalized = ocmod.normalize_radius_settings(candidate, groups_state)
    except ocmod.OpenConnectError as exc:
        return back("/openconnect?tab=radius", err=str(exc))
    error = await _apply_ocserv_file("openconnect-radius.json", current, normalized)
    if error:
        return back("/openconnect?tab=radius", err=f"RADIUS-Einstellungen konnten nicht angewendet werden: {error}")
    state = "aktiviert" if normalized["enabled"] else "deaktiviert"
    return back("/openconnect?tab=radius", ok=f"RADIUS-Einstellungen gespeichert und {state}")


@app.post("/openconnect/radius/test")
async def openconnect_radius_test(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=radius", err="CSRF-Token ungueltig")
    try:
        result = await run_in_threadpool(json_call, "ocserv-radius-test", timeout=70)
    except HelperError as exc:
        return back("/openconnect?tab=radius", err=f"RADIUS-Test fehlgeschlagen: {exc}")
    return back("/openconnect?tab=radius", ok=f"RADIUS-Test: {result.get('message', 'erreichbar')}")


@app.post("/openconnect/radius/users/add")
async def openconnect_radius_user_add(request: Request):
    error_url = "/openconnect?tab=radius&dialog=radius-user-add#radius-user-add"
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    settings, _ = ocserv_settings()
    groups_state, _ = ocserv_groups(settings)
    current, _ = ocserv_radius(groups_state)
    try:
        username = ocmod.normalize_radius_username(form.get("username", ""))
        group_id = ocmod.normalize_group_id(form.get("group", ""))
    except ocmod.OpenConnectError as exc:
        return back(error_url, err=str(exc))
    if not any(g["id"] == group_id for g in groups_state["groups"]):
        return back(error_url, err=f"Gruppe {group_id} existiert nicht")
    candidate = dict(current)
    user_groups = {
        key: value
        for key, value in (current.get("user_groups") or {}).items()
        if key.casefold() != username.casefold()
    }
    user_groups[username] = group_id
    candidate["user_groups"] = user_groups
    try:
        normalized = ocmod.normalize_radius_settings(candidate, groups_state)
    except ocmod.OpenConnectError as exc:
        return back(error_url, err=str(exc))
    error = await _apply_ocserv_file("openconnect-radius.json", current, normalized)
    if error:
        return back(error_url, err=f"RADIUS-Benutzer konnte nicht gespeichert werden: {error}")
    return back("/openconnect?tab=radius", ok=f"RADIUS-Benutzer {username} der Gruppe {group_id} zugeordnet")


@app.post("/openconnect/radius/users/update")
async def openconnect_radius_user_update(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=radius", err="CSRF-Token ungueltig")
    settings, _ = ocserv_settings()
    groups_state, _ = ocserv_groups(settings)
    current, _ = ocserv_radius(groups_state)
    original_raw = str(form.get("original_username", "") or form.get("username", "")).strip()
    error_url = f"/openconnect?tab=radius&edit_radius_user={urllib.parse.quote(original_raw)}#edit-radius-user"
    try:
        original = ocmod.normalize_radius_username(original_raw)
        username = ocmod.normalize_radius_username(form.get("username", original))
        group_id = ocmod.normalize_group_id(form.get("group", ""))
    except ocmod.OpenConnectError as exc:
        return back(error_url, err=str(exc))
    if not any(g["id"] == group_id for g in groups_state["groups"]):
        return back(error_url, err=f"Gruppe {group_id} existiert nicht")
    user_groups = dict(current.get("user_groups") or {})
    existing_key = next(
        (key for key in user_groups if key.casefold() == original.casefold()), None
    )
    if existing_key is None:
        return back("/openconnect?tab=radius", err="RADIUS-Benutzerzuordnung nicht gefunden")
    if any(
        key.casefold() == username.casefold() and key.casefold() != original.casefold()
        for key in user_groups
    ):
        return back(error_url, err=f"RADIUS-Benutzer {username} existiert bereits")
    updated_groups = {
        key: value for key, value in user_groups.items() if key.casefold() != original.casefold()
    }
    updated_groups[username] = group_id
    candidate = dict(current)
    candidate["user_groups"] = updated_groups
    try:
        normalized = ocmod.normalize_radius_settings(candidate, groups_state)
    except ocmod.OpenConnectError as exc:
        return back(error_url, err=str(exc))
    error = await _apply_ocserv_file("openconnect-radius.json", current, normalized)
    if error:
        return back(error_url, err=f"RADIUS-Benutzer konnte nicht gespeichert werden: {error}")
    _audit_action(
        request,
        "openconnect.radius.user.update",
        f"original={original} username={username} group={group_id}",
    )
    if username != existing_key:
        return back(
            "/openconnect?tab=radius",
            ok=f"RADIUS-Benutzer {existing_key} in {username} umbenannt (Gruppe {group_id})",
        )
    return back("/openconnect?tab=radius", ok=f"RADIUS-Benutzerzuordnung {username} auf Gruppe {group_id} gesetzt")


@app.post("/openconnect/radius/users/delete")
async def openconnect_radius_user_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=radius", err="CSRF-Token ungueltig")
    settings, _ = ocserv_settings()
    groups_state, _ = ocserv_groups(settings)
    current, _ = ocserv_radius(groups_state)
    username = str(form.get("username", "")).strip()
    candidate = dict(current)
    user_groups = {
        key: value
        for key, value in (current.get("user_groups") or {}).items()
        if key.casefold() != username.casefold()
    }
    if len(user_groups) == len(current.get("user_groups") or {}):
        return back("/openconnect?tab=radius", err="RADIUS-Benutzerzuordnung nicht gefunden")
    candidate["user_groups"] = user_groups
    try:
        normalized = ocmod.normalize_radius_settings(candidate, groups_state)
    except ocmod.OpenConnectError as exc:
        return back("/openconnect?tab=radius", err=str(exc))
    error = await _apply_ocserv_file("openconnect-radius.json", current, normalized)
    if error:
        return back("/openconnect?tab=radius", err=f"Zuordnung konnte nicht geloescht werden: {error}")
    return back("/openconnect?tab=radius", ok=f"RADIUS-Benutzerzuordnung {username} geloescht")


@app.post("/openconnect/totp/add")
async def openconnect_totp_add(request: Request):
    error_url = "/openconnect?tab=totp&dialog=totp-add#totp-add"
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    current, _ = ocserv_totp()
    try:
        username = ocmod.normalize_totp_username(form.get("username", ""))
    except ocmod.OpenConnectError as exc:
        return back(error_url, err=str(exc))
    if any(entry["username"].casefold() == username.casefold() for entry in current["entries"]):
        return back(
            error_url,
            err=f"TOTP-Eintrag fuer {username} existiert bereits (neu erzeugen oder loeschen)",
        )
    raw_secret = str(form.get("secret", "")).strip()
    try:
        secret = ocmod.normalize_totp_secret(raw_secret) if raw_secret else ocmod.generate_totp_secret()
    except ocmod.OpenConnectError as exc:
        return back(error_url, err=str(exc))
    candidate = {
        "entries": list(current["entries"])
        + [
            {
                "username": username,
                "secret": secret,
                "desc": str(form.get("desc", "")),
                "created_at": int(time.time()),
            }
        ]
    }
    try:
        normalized = ocmod.normalize_totp_state(candidate)
    except ocmod.OpenConnectError as exc:
        return back(error_url, err=str(exc))
    error = await _apply_ocserv_file("openconnect-totp.json", current, normalized)
    if error:
        return back(error_url, err=f"TOTP-Eintrag konnte nicht gespeichert werden: {error}")
    return back("/openconnect?tab=totp", ok=f"TOTP fuer {username} angelegt")


@app.post("/openconnect/totp/update")
async def openconnect_totp_update(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=totp", err="CSRF-Token ungueltig")
    current, _ = ocserv_totp()
    original_raw = str(form.get("original_username", "") or form.get("username", "")).strip()
    error_url = f"/openconnect?tab=totp&edit_totp={urllib.parse.quote(original_raw)}#edit-totp"
    try:
        original = ocmod.normalize_totp_username(original_raw)
        username = ocmod.normalize_totp_username(form.get("username", original))
    except ocmod.OpenConnectError as exc:
        return back(error_url, err=str(exc))
    existing = next(
        (
            entry
            for entry in current["entries"]
            if entry["username"].casefold() == original.casefold()
        ),
        None,
    )
    if existing is None:
        return back("/openconnect?tab=totp", err="TOTP-Eintrag nicht gefunden")
    if any(
        entry["username"].casefold() == username.casefold()
        and entry["username"].casefold() != original.casefold()
        for entry in current["entries"]
    ):
        return back(error_url, err=f"TOTP-Eintrag fuer {username} existiert bereits")
    raw_secret = str(form.get("secret", "")).strip()
    secret_changed = False
    if raw_secret:
        try:
            secret = ocmod.normalize_totp_secret(raw_secret)
        except ocmod.OpenConnectError as exc:
            return back(error_url, err=str(exc))
        secret_changed = secret != existing["secret"]
    else:
        secret = existing["secret"]
    desc = str(form.get("desc", ""))
    created_at = int(time.time()) if secret_changed else int(existing.get("created_at") or 0)
    entries = []
    for entry in current["entries"]:
        if entry["username"].casefold() == original.casefold():
            entries.append(
                {
                    "username": username,
                    "secret": secret,
                    "desc": desc,
                    "created_at": created_at,
                }
            )
        else:
            entries.append(entry)
    try:
        normalized = ocmod.normalize_totp_state({"entries": entries})
    except ocmod.OpenConnectError as exc:
        return back(error_url, err=str(exc))
    error = await _apply_ocserv_file("openconnect-totp.json", current, normalized)
    if error:
        return back(error_url, err=f"TOTP-Eintrag konnte nicht gespeichert werden: {error}")
    _audit_action(
        request,
        "openconnect.totp.update",
        f"original={original} username={username} secret={'changed' if secret_changed else 'kept'}",
    )
    msg = f"TOTP-Eintrag {username} gespeichert"
    if username != existing["username"]:
        msg = f"TOTP-Eintrag {existing['username']} in {username} umbenannt"
    return back("/openconnect?tab=totp", ok=msg)


@app.post("/openconnect/totp/regenerate")
async def openconnect_totp_regenerate(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=totp", err="CSRF-Token ungueltig")
    current, _ = ocserv_totp()
    username = str(form.get("username", "")).strip()
    found = False
    entries = []
    for entry in current["entries"]:
        if entry["username"].casefold() == username.casefold():
            found = True
            entries.append(
                {
                    **entry,
                    "secret": ocmod.generate_totp_secret(),
                    "created_at": int(time.time()),
                }
            )
        else:
            entries.append(entry)
    if not found:
        return back("/openconnect?tab=totp", err="TOTP-Eintrag nicht gefunden")
    try:
        normalized = ocmod.normalize_totp_state({"entries": entries})
    except ocmod.OpenConnectError as exc:
        return back("/openconnect?tab=totp", err=str(exc))
    error = await _apply_ocserv_file("openconnect-totp.json", current, normalized)
    if error:
        return back("/openconnect?tab=totp", err=f"TOTP-Secret konnte nicht erneuert werden: {error}")
    return back("/openconnect?tab=totp", ok=f"TOTP-Secret fuer {username} erneuert")


@app.post("/openconnect/totp/delete")
async def openconnect_totp_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openconnect?tab=totp", err="CSRF-Token ungueltig")
    current, _ = ocserv_totp()
    username = str(form.get("username", "")).strip()
    entries = [
        entry
        for entry in current["entries"]
        if entry["username"].casefold() != username.casefold()
    ]
    if len(entries) == len(current["entries"]):
        return back("/openconnect?tab=totp", err="TOTP-Eintrag nicht gefunden")
    try:
        normalized = ocmod.normalize_totp_state({"entries": entries})
    except ocmod.OpenConnectError as exc:
        return back("/openconnect?tab=totp", err=str(exc))
    error = await _apply_ocserv_file("openconnect-totp.json", current, normalized)
    if error:
        return back("/openconnect?tab=totp", err=f"TOTP-Eintrag konnte nicht geloescht werden: {error}")
    return back("/openconnect?tab=totp", ok=f"TOTP-Eintrag {username} geloescht")


# --------------------------------------------------------------------------
# legacy installer link
# --------------------------------------------------------------------------
@app.get("/installer")
def installer_page():
    """First-run wizard was moved into the console installer."""
    return RedirectResponse("/interfaces", status_code=303)


# --------------------------------------------------------------------------
# interfaces
# --------------------------------------------------------------------------
async def _net_post(request: Request, tab: str | None = None, error_url: str | None = None):
    """CSRF + pending guard for interface mutations.

    Returns (form, state) on success or (None, redirect_response) on error.
    """
    url = error_url or ("/interfaces" + (f"?tab={tab}" if tab else ""))
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return None, back(url, err="CSRF-Token ungueltig")
    guard = net_mutation_guard()
    if guard:
        return None, back(url, err=guard)
    state = net_state()
    if not state.get("adopted"):
        return None, back(url, err="Netzwerk wurde noch nicht uebernommen")
    return form, state


@app.get("/interfaces", response_class=HTMLResponse)
def interfaces_page(request: Request):
    # Legacy links from the former Interfaces "DHCP & DNS" tab.
    if request.query_params.get("edit_lease"):
        query = urllib.parse.urlencode(
            {"tab": "static", "edit_lease": request.query_params.get("edit_lease", "")}
        )
        return RedirectResponse(f"/dhcp?{query}", status_code=303)
    if request.query_params.get("edit_dns"):
        query = urllib.parse.urlencode(
            {"tab": "server", "edit_dns": request.query_params.get("edit_dns", "")}
        )
        return RedirectResponse(f"/dns?{query}", status_code=303)
    if request.query_params.get("tab") == "dns":
        return RedirectResponse("/dhcp", status_code=303)
    try:
        status = json_call("interfaces-status", timeout=60)
        status_error = ""
    except HelperError as exc:
        status = None
        status_error = str(exc)

    plan = None
    if status and status.get("adopted"):
        try:
            plan = json_call("interfaces-plan", timeout=60)
        except HelperError as exc:
            plan = {"ok": False, "error": str(exc)}

    active_tab = request.query_params.get("tab", "ifaces")
    if active_tab not in ("ifaces", "zones", "vrrp"):
        active_tab = "ifaces"
    open_dialog = request.query_params.get("dialog", "").strip()
    if open_dialog not in ("add-iface-panel", "vrrp-add", "zone-add"):
        open_dialog = ""
    edit_name = request.query_params.get("edit", "")
    edit_vrrp_name = request.query_params.get("edit_vrrp", "")
    if open_dialog == "add-iface-panel" and "tab" not in request.query_params:
        active_tab = "ifaces"
    if open_dialog == "vrrp-add" and "tab" not in request.query_params:
        active_tab = "vrrp"
    if open_dialog == "zone-add" and "tab" not in request.query_params:
        active_tab = "zones"
    if edit_vrrp_name and "tab" not in request.query_params:
        active_tab = "vrrp"

    edit_iface = None
    edit_vrrp = None
    inv_map = {}
    physicals = []
    parents = []
    vxlan_parents = []
    bridge_member_candidates = []
    edit_bridge_ports = []
    bridges = []
    physical_interfaces = []
    free_bond_slaves = []
    vrrp_interfaces = []
    vxlan_bridge_name = ""
    vxlan_bridge_pvid = "1"

    if status:
        interfaces_list = status.get("interfaces", [])
        memb = membership_context({"interfaces": interfaces_list})
        bridge_of = memb["bridge_of"]
        bond_of = memb["bond_of"]
        enslaved = memb["enslaved"]
        edit_iface = next(
            (i for i in interfaces_list if i.get("name") == edit_name), None
        )
        edit_vrrp = next(
            (entry for entry in status.get("vrrp", []) if entry.get("name") == edit_vrrp_name),
            None,
        )
        inv_map = {link.get("name"): link for link in status.get("inventory", [])}
        physicals = [
            link for link in status.get("inventory", []) if link.get("kind") == "physical"
        ]
        physical_interfaces = [i for i in interfaces_list if i.get("kind") == "physical"]
        free_bond_slaves = [
            i for i in physical_interfaces if i.get("name") not in enslaved
        ]
        bridges = [i for i in interfaces_list if i.get("kind") == "bridge"]
        parents = [
            i for i in interfaces_list
            if i.get("kind") in ("physical", "bridge", "bond", "vxlan")
            and i.get("name") not in enslaved
        ]
        vxlan_parents = [
            i for i in interfaces_list
            if i.get("kind") in ("physical", "bridge", "bond", "vlan")
            and i.get("name") not in enslaved
        ]
        bridge_member_candidates = [
            i for i in interfaces_list
            if i.get("kind") in ("physical", "vlan", "bond", "vxlan")
            and i.get("name") not in enslaved
            and i.get("name") not in bridge_of
        ]
        vrrp_interfaces = [
            i for i in interfaces_list if i.get("name") not in enslaved
        ]
        if edit_iface and edit_iface.get("kind") == "bridge":
            current_members = set(edit_iface.get("members") or [])
            port_config = edit_iface.get("port_vlans") if isinstance(edit_iface.get("port_vlans"), dict) else {}
            default_pvid = edit_iface.get("pvid", 1)
            for candidate in interfaces_list:
                if candidate.get("kind") not in ("physical", "vlan", "bond", "vxlan"):
                    continue
                cname = candidate.get("name")
                if cname in bond_of and cname not in current_members:
                    continue
                if cname in bridge_of and bridge_of[cname] != edit_iface.get("name") and cname not in current_members:
                    continue
                cfg = port_config.get(cname) if isinstance(port_config.get(cname), dict) else {}
                edit_bridge_ports.append(
                    {
                        "name": cname,
                        "kind": candidate.get("kind"),
                        "selected": cname in current_members,
                        "pvid": cfg.get("pvid", default_pvid),
                        "tagged": ", ".join(str(v) for v in (cfg.get("tagged") or [])),
                        "untagged": ", ".join(str(v) for v in (cfg.get("untagged") or [])),
                    }
                )
        if edit_iface and edit_iface.get("kind") == "vxlan":
            for bridge in bridges:
                if edit_iface.get("name") in (bridge.get("members") or []):
                    vxlan_bridge_name = bridge.get("name", "")
                    port_cfg = (bridge.get("port_vlans") or {}).get(edit_iface.get("name"), {})
                    vxlan_bridge_pvid = str(port_cfg.get("pvid", bridge.get("pvid", 1)))
                    break

    edit_extra4 = ""
    edit_extra6 = ""
    if edit_iface:
        _addrs = list(edit_iface.get("addresses") or [])
        _v4 = [item for item in _addrs if ":" not in item]
        _v6 = [item for item in _addrs if ":" in item]
        edit_extra4 = "\n".join(_v4[1:])
        edit_extra6 = "\n".join(_v6[1:])
    return page(
        request,
        "interfaces.html",
        "Interfaces",
        "interfaces",
        status=status,
        status_error=status_error,
        plan=plan,
        edit=edit_iface,
        edit_extra4=edit_extra4,
        edit_extra6=edit_extra6,
        edit_vrrp=edit_vrrp,
        open_dialog=open_dialog,
        edit_bridge_ports=edit_bridge_ports,
        bridges=bridges,
        vxlan_bridge_name=vxlan_bridge_name,
        vxlan_bridge_pvid=vxlan_bridge_pvid,
        active_tab=active_tab,
        inv_map=inv_map,
        physicals=physicals,
        physical_interfaces=physical_interfaces,
        free_bond_slaves=free_bond_slaves,
        parents=parents,
        vxlan_parents=vxlan_parents,
        bridge_member_candidates=bridge_member_candidates,
        vrrp_interfaces=vrrp_interfaces,
        arp_modes=ifaces.ARP_MODES,
        stp_modes=ifaces.STP_MODES,
        bond_modes=ifaces.BOND_MODES,
        bond_hash_policies=ifaces.BOND_HASH_POLICIES,
        bond_arp_validates=ifaces.BOND_ARP_VALIDATE,
        ethertypes=list(ifaces.ETHERTYPES.items()),
    )


@app.post("/interfaces/adopt")
async def interfaces_adopt(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/interfaces", err="CSRF-Token ungueltig")
    if net_pending():
        return back("/interfaces", err="Es laeuft noch eine Bestaetigung")
    try:
        result = await run_in_threadpool(json_call, "interfaces-adopt", timeout=240)
    except HelperError as exc:
        return back("/interfaces", err=f"Uebernahme fehlgeschlagen: {exc}")
    if result.get("pending"):
        return back("/interfaces", ok="Netzwerk uebernommen - Aenderung jetzt bestaetigen")
    return back("/interfaces", ok="Netzwerk uebernommen")


@app.post("/interfaces/apply")
async def interfaces_apply(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/interfaces", err="CSRF-Token ungueltig")
    if net_pending():
        return back("/interfaces", err="Es laeuft noch eine Bestaetigung")
    try:
        result = await run_in_threadpool(json_call, "interfaces-apply", timeout=240)
    except HelperError as exc:
        return back("/interfaces", err=f"Anwenden fehlgeschlagen: {exc}")
    if result.get("pending"):
        return back("/interfaces", ok="Aenderung angewendet - bitte jetzt bestaetigen")
    return back("/interfaces", ok="Aenderung angewendet")


@app.post("/interfaces/confirm")
async def interfaces_confirm(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/interfaces", err="CSRF-Token ungueltig")
    token = str(form.get("token", ""))
    try:
        await run_in_threadpool(json_call, "interfaces-confirm", token, timeout=60)
    except HelperError as exc:
        return back("/interfaces", err=str(exc))
    return back("/interfaces", ok="Netzwerk-Aenderung bestaetigt")


@app.post("/interfaces/rollback")
async def interfaces_rollback(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/interfaces", err="CSRF-Token ungueltig")
    try:
        await run_in_threadpool(json_call, "interfaces-rollback", timeout=180)
    except HelperError as exc:
        return back("/interfaces", err=str(exc))
    return back("/interfaces", ok="Netzwerk-Aenderung zurueckgerollt")


@app.post("/interfaces/zone/add")
async def interfaces_zone_add(request: Request):
    error_url = "/interfaces?tab=zones&dialog=zone-add#zone-add"
    form, state = await _net_post(request, error_url=error_url)
    if form is None:
        return state
    zid = str(form.get("id", "")).strip().lower()
    if not zid:
        return back(error_url, err="Zonen-ID fehlt")
    if zid in state["zones"]:
        return back(error_url, err=f"Zone {zid} existiert bereits")
    state["zones"][zid] = {
        "label": str(form.get("label", zid)),
        "color": str(form.get("color", "#94a3b8")),
        "outbound": form.get("outbound") == "on",
        "management": form.get("management") == "on",
        "fixed": False,
    }
    error = net_save(state)
    if error:
        return back(error_url, err=error)
    return back("/interfaces?tab=zones", ok=f"Zone {zid} gespeichert")


@app.post("/interfaces/zone/update")
async def interfaces_zone_update(request: Request):
    form, state = await _net_post(request, error_url="/interfaces?tab=zones")
    if form is None:
        return state
    zid = str(form.get("id", "")).strip().lower()
    zone = state["zones"].get(zid)
    if not zone:
        return back("/interfaces?tab=zones", err="Zone nicht gefunden")
    zone["label"] = str(form.get("label", zone.get("label", zid)))
    zone["color"] = str(form.get("color", zone.get("color", "#94a3b8")))
    zone["outbound"] = form.get("outbound") == "on"
    zone["management"] = form.get("management") == "on"
    error = net_save(state)
    if error:
        return back("/interfaces", err=error)
    return back("/interfaces", ok=f"Zone {zid} gespeichert")


@app.post("/interfaces/zone/delete")
async def interfaces_zone_delete(request: Request):
    form, state = await _net_post(request, error_url="/interfaces?tab=zones")
    if form is None:
        return state
    zid = str(form.get("id", "")).strip().lower()
    if zid in ifaces.FIXED_ZONES:
        return back("/interfaces?tab=zones", err="Feste Zonen koennen nicht geloescht werden")
    if any(i.get("zone") == zid for i in state.get("interfaces", [])):
        return back("/interfaces?tab=zones", err="Zone ist noch Interfaces zugeordnet")
    state["zones"].pop(zid, None)
    error = net_save(state)
    if error:
        return back("/interfaces?tab=zones", err=error)
    return back("/interfaces?tab=zones", ok=f"Zone {zid} geloescht")


@app.post("/interfaces/add")
async def interfaces_add(request: Request):
    error_url = "/interfaces?tab=ifaces&dialog=add-iface-panel#add-iface-panel"
    form, state = await _net_post(request, error_url=error_url)
    if form is None:
        return state
    kind = str(form.get("kind", "physical"))
    common = interface_common_from_form(form)
    extra: dict = {}

    if kind == "physical":
        nic = str(form.get("nic", ""))
        parts = nic.split("|", 1)
        name = str(form.get("name", "")).strip().lower()
        mac = parts[1] if len(parts) == 2 else ""
        if not name or not mac:
            return back(error_url, err="Physische NIC und Name sind erforderlich")
        extra = physical_l2_from_form(form)
        item = {
            "name": name,
            "kind": "physical",
            "mac": mac,
            **common,
            **interface_service_defaults(form),
            **extra,
        }
    elif kind == "vlan":
        link = str(form.get("link", ""))
        try:
            vlan_id = int(form.get("id", ""))
        except (TypeError, ValueError):
            return back(error_url, err="VLAN-ID fehlt")
        item = {
            "name": f"{link}.{vlan_id}",
            "kind": "vlan",
            "link": link,
            "id": vlan_id,
            "mac": str(form.get("mac", "")).strip(),
            **common,
            **interface_service_defaults(form),
        }
    elif kind == "bridge":
        name = str(form.get("name", "")).strip().lower()
        if not name:
            return back(error_url, err="Bridge-Name fehlt")
        bridge_fields, bridge_err = bridge_from_form(form)
        if bridge_err:
            return back(error_url, err=bridge_err)
        item = {
            "name": name,
            "kind": "bridge",
            **common,
            **interface_service_defaults(form),
            **(bridge_fields or {}),
        }
    elif kind == "bond":
        name = str(form.get("name", "")).strip().lower()
        if not name:
            return back(error_url, err="Bond-Name fehlt")
        item = {
            "name": name,
            "kind": "bond",
            **common,
            **interface_service_defaults(form),
            **bond_l2_from_form(form),
        }
    elif kind == "vxlan":
        link = str(form.get("link", ""))
        name = str(form.get("name", "")).strip().lower()
        try:
            vni = int(form.get("id", ""))
        except (TypeError, ValueError):
            return back(error_url, err="VXLAN-VNI fehlt")
        if not name:
            name = f"vxlan{vni}"
        item = {
            "name": name,
            "kind": "vxlan",
            "link": link,
            "id": vni,
            "family": str(form.get("family", "ipv4")).strip() or "ipv4",
            "local": str(form.get("local", "")).strip(),
            "remote": str(form.get("remote", "")).strip(),
            "port": str(form.get("port", "4789")).strip() or "4789",
            "df": form.get("df") == "on",
            "mac": str(form.get("mac", "")).strip(),
            **common,
            **interface_service_defaults(form),
        }
    else:
        return back(error_url, err="Unbekannter Interface-Typ")

    if any(i.get("name") == item["name"] for i in state.get("interfaces", [])):
        return back(error_url, err=f"Interface {item['name']} existiert bereits")
    state.setdefault("interfaces", []).append(item)
    if kind == "vxlan":
        bridge_name = str(form.get("bridge", "")).strip()
        if bridge_name:
            bridge_err = set_vxlan_bridge(
                state, item["name"], bridge_name, str(form.get("bridge_pvid", "")).strip()
            )
            if bridge_err:
                return back(error_url, err=bridge_err)
    error = net_save(state)
    if error:
        return back(error_url, err=error)
    return back("/interfaces", ok=f"Interface {item['name']} gespeichert - jetzt anwenden")


@app.post("/interfaces/update")
async def interfaces_update(request: Request):
    form, state = await _net_post(request)
    if form is None:
        return state
    name = str(form.get("name", ""))
    item = next((i for i in state.get("interfaces", []) if i.get("name") == name), None)
    if item is None:
        return back("/interfaces", err="Interface nicht gefunden")

    common = interface_common_from_form(form)
    item.update(common)
    kind = item.get("kind")
    if kind == "physical":
        item.update(physical_l2_from_form(form))
    elif kind == "vlan":
        item["mac"] = str(form.get("mac", "")).strip()
    elif kind == "bridge":
        fields, bridge_err = bridge_from_form(form, item)
        if bridge_err:
            return back("/interfaces", err=bridge_err)
        item.update(fields or {})
    elif kind == "bond":
        item.update(bond_l2_from_form(form))
    elif kind == "vxlan":
        item["family"] = str(form.get("family", "ipv4")).strip() or "ipv4"
        item["local"] = str(form.get("local", "")).strip()
        item["remote"] = str(form.get("remote", "")).strip()
        item["port"] = str(form.get("port", "4789")).strip() or "4789"
        item["df"] = form.get("df") == "on"
        item["mac"] = str(form.get("mac", "")).strip()
        if "bridge" in form.keys():
            bridge_err = set_vxlan_bridge(
                state, name, str(form.get("bridge", "")).strip(),
                str(form.get("bridge_pvid", "")).strip(),
            )
            if bridge_err:
                return back("/interfaces", err=bridge_err)
    error = net_save(state)
    if error:
        return back("/interfaces", err=error)
    return back("/interfaces", ok=f"Interface {name} gespeichert - jetzt anwenden")


@app.post("/interfaces/delete")
async def interfaces_delete(request: Request):
    form, state = await _net_post(request)
    if form is None:
        return state
    name = str(form.get("name", ""))
    before = len(state.get("interfaces", []))
    state["interfaces"] = [i for i in state["interfaces"] if i.get("name") != name]
    if len(state["interfaces"]) == before:
        return back("/interfaces", err="Interface nicht gefunden")
    error = net_save(state)
    if error:
        return back("/interfaces", err=error)
    return back("/interfaces", ok=f"Interface {name} entfernt - jetzt anwenden")


@app.post("/interfaces/vrrp/add")
async def interfaces_vrrp_add(request: Request):
    error_url = "/interfaces?tab=vrrp&dialog=vrrp-add#vrrp-add"
    form, state = await _net_post(request, error_url=error_url)
    if form is None:
        return state
    item = vrrp_from_form(form)
    state.setdefault("vrrp", []).append(item)
    error = net_save(state)
    if error:
        return back(error_url, err=error)
    return back(
        "/interfaces?tab=vrrp",
        ok=f"VRRP {item.get('name') or '?'} gespeichert - jetzt anwenden",
    )


@app.post("/interfaces/vrrp/update")
async def interfaces_vrrp_update(request: Request):
    form, state = await _net_post(request, "vrrp")
    if form is None:
        return state
    name = str(form.get("name", "")).strip()
    existing = next(
        (entry for entry in state.get("vrrp", []) if entry.get("name") == name), None
    )
    if existing is None:
        return back("/interfaces?tab=vrrp", err="VRRP-Instanz nicht gefunden")
    updated = vrrp_from_form(form, existing)
    updated["name"] = name
    state["vrrp"] = [
        updated if entry.get("name") == name else entry for entry in state.get("vrrp", [])
    ]
    error = net_save(state)
    if error:
        return back("/interfaces?tab=vrrp", err=error)
    return back("/interfaces?tab=vrrp", ok=f"VRRP {name} gespeichert - jetzt anwenden")


@app.post("/interfaces/vrrp/delete")
async def interfaces_vrrp_delete(request: Request):
    form, state = await _net_post(request, "vrrp")
    if form is None:
        return state
    name = str(form.get("name", "")).strip()
    before = len(state.get("vrrp", []))
    state["vrrp"] = [entry for entry in state.get("vrrp", []) if entry.get("name") != name]
    if len(state["vrrp"]) == before:
        return back("/interfaces?tab=vrrp", err="VRRP-Instanz nicht gefunden")
    error = net_save(state)
    if error:
        return back("/interfaces?tab=vrrp", err=error)
    return back("/interfaces?tab=vrrp", ok=f"VRRP {name} entfernt - jetzt anwenden")


@app.post("/dhcp/static/add")
@app.post("/interfaces/dhcp-static/add")
async def interfaces_dhcp_static_add(request: Request):
    add_target = "/dhcp?tab=static&dialog=dhcp-static-add#dhcp-static-add"
    form, state = await _net_post(request, error_url=add_target)
    if form is None:
        return state
    item = dhcp_static_from_form(form)
    state.setdefault("dhcp_static", []).append(item)
    error = net_save(state)
    if error:
        return back(add_target, err=error)
    return back(
        "/dhcp?tab=static",
        ok=f"Statische DHCP-Lease {item.get('ip') or ''} gespeichert - jetzt anwenden",
    )


@app.post("/dhcp/static/update")
@app.post("/interfaces/dhcp-static/update")
async def interfaces_dhcp_static_update(request: Request):
    pre_form = await request.form()
    ident_pre = str(pre_form.get("id", "")).strip()
    error_url = (
        f"/dhcp?tab=static&edit_lease={urllib.parse.quote(ident_pre)}#edit-lease"
        if ident_pre
        else "/dhcp?tab=static"
    )
    form, state = await _net_post(request, error_url=error_url)
    if form is None:
        return state
    ident = str(form.get("id", "")).strip()
    existing = next(
        (entry for entry in state.get("dhcp_static", []) if entry.get("id") == ident),
        None,
    )
    if existing is None:
        return back(error_url, err="Statische DHCP-Lease nicht gefunden")
    updated = dhcp_static_from_form(form, existing)
    updated["id"] = ident
    state["dhcp_static"] = [
        updated if entry.get("id") == ident else entry
        for entry in state.get("dhcp_static", [])
    ]
    error = net_save(state)
    if error:
        return back(error_url, err=error)
    return back(
        "/dhcp?tab=static",
        ok=f"Statische DHCP-Lease {updated.get('ip') or ''} gespeichert - jetzt anwenden",
    )


@app.post("/dhcp/static/delete")
@app.post("/interfaces/dhcp-static/delete")
async def interfaces_dhcp_static_delete(request: Request):
    form, state = await _net_post(request, error_url="/dhcp?tab=static")
    if form is None:
        return state
    ident = str(form.get("id", "")).strip()
    before = len(state.get("dhcp_static", []))
    state["dhcp_static"] = [
        entry for entry in state.get("dhcp_static", []) if entry.get("id") != ident
    ]
    if len(state["dhcp_static"]) == before:
        return back("/dhcp?tab=static", err="Statische DHCP-Lease nicht gefunden")
    error = net_save(state)
    if error:
        return back("/dhcp?tab=static", err=error)
    return back("/dhcp?tab=static", ok="Statische DHCP-Lease entfernt - jetzt anwenden")


@app.post("/interfaces/dns-static/add")
async def interfaces_dns_static_add(request: Request):
    add_target = "/dns?tab=server&dialog=dns-static-add#dns-static-add"
    form, state = await _net_post(request, "dns", add_target)
    if form is None:
        return state
    item = dns_static_from_form(form)
    state.setdefault("dns_static", []).append(item)
    error = net_save(state)
    if error:
        return back(add_target, err=error)
    return back(
        "/dns?tab=server",
        ok=f"Statischer DNS-Eintrag {item.get('name') or ''} gespeichert - jetzt anwenden",
    )


@app.post("/interfaces/dns-static/update")
async def interfaces_dns_static_update(request: Request):
    pre_form = await request.form()
    ident_pre = str(pre_form.get("id", "")).strip()
    error_url = (
        f"/dns?tab=server&edit_dns={urllib.parse.quote(ident_pre)}#edit-dns"
        if ident_pre
        else "/dns?tab=server"
    )
    form, state = await _net_post(request, "dns", error_url)
    if form is None:
        return state
    ident = str(form.get("id", "")).strip()
    existing = next(
        (entry for entry in state.get("dns_static", []) if entry.get("id") == ident),
        None,
    )
    if existing is None:
        return back(error_url, err="Statischer DNS-Eintrag nicht gefunden")
    updated = dns_static_from_form(form, existing)
    updated["id"] = ident
    state["dns_static"] = [
        updated if entry.get("id") == ident else entry
        for entry in state.get("dns_static", [])
    ]
    error = net_save(state)
    if error:
        return back(error_url, err=error)
    return back(
        "/dns?tab=server",
        ok=f"Statischer DNS-Eintrag {updated.get('name') or ''} gespeichert - jetzt anwenden",
    )


@app.post("/interfaces/dns-static/delete")
async def interfaces_dns_static_delete(request: Request):
    form, state = await _net_post(request, "dns", "/dns?tab=server")
    if form is None:
        return state
    ident = str(form.get("id", "")).strip()
    before = len(state.get("dns_static", []))
    state["dns_static"] = [
        entry for entry in state.get("dns_static", []) if entry.get("id") != ident
    ]
    if len(state["dns_static"]) == before:
        return back("/dns?tab=server", err="Statischer DNS-Eintrag nicht gefunden")
    error = net_save(state)
    if error:
        return back("/dns?tab=server", err=error)
    return back("/dns?tab=server", ok="Statischer DNS-Eintrag entfernt - jetzt anwenden")


@app.post("/interfaces/dns")
async def interfaces_dns(request: Request):
    form, state = await _net_post(request, error_url="/dns?tab=server")
    if form is None:
        return state
    state.setdefault("dns", {})["upstream"] = csv_list(form.get("upstream"))
    error = net_save(state)
    if error:
        return back("/dns?tab=server", err=error)
    return back("/dns?tab=server", ok="DNS-Upstreams gespeichert - jetzt anwenden")


# --------------------------------------------------------------------------
# own account (all authenticated roles)
# --------------------------------------------------------------------------
@app.get("/account", response_class=HTMLResponse)
def account_page(request: Request):
    return page(request, "account.html", "Konto", "account")


@app.post("/account/password")
async def account_password(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/account", err="CSRF-Token ungueltig")
    username = str(session.get("u", ""))
    current = str(form.get("current_password", ""))
    password = str(form.get("password", ""))
    confirm = str(form.get("password_confirm", ""))
    if password != confirm:
        return back("/account", err="Passwoerter stimmen nicht ueberein")
    record = security.load_users().get(username)
    if not isinstance(record, dict) or not security.verify_password(current, str(record.get("hash", ""))):
        return back("/account", err="Aktuelles Passwort ist falsch")
    try:
        security.set_user_password(username, password)
    except ValueError as exc:
        return back("/account", err=str(exc))
    security.audit_log(
        username,
        "account.password.change",
        "",
        ip=request.client.host if request.client else "",
    )
    return back("/account", ok="Eigenes Passwort geaendert")


# --------------------------------------------------------------------------
# system (Phase 1: GUI users/roles, NTP, certificate store, power, audit)
# --------------------------------------------------------------------------
def monitoring_load() -> tuple[dict, list[str]]:
    errors: list[str] = []
    try:
        raw = store.load(monmod.STATE_FILE, monmod.default_state())
        return monmod.normalize_state(copy.deepcopy(raw)), errors
    except (store.StateError, monmod.MonitoringError) as exc:
        errors.append(str(exc))
        return monmod.default_state(), errors


@app.get("/system", response_class=HTMLResponse)
def system_page(request: Request):
    tab = request.query_params.get("tab", "users")
    if tab == "audit":
        return RedirectResponse("/logs?tab=audit", status_code=303)
    if tab not in ("users", "gui", "design", "ssh", "cluster", "update", "ntp", "monitoring", "backup", "pki", "certs", "control"):
        tab = "users"
    open_dialog = request.query_params.get("dialog", "").strip()
    if open_dialog not in (
        "users-add",
        "pki-ca-add",
        "pki-issue-add",
        "add-cert-panel",
        "syslog-add",
    ):
        open_dialog = ""
    if open_dialog == "users-add":
        tab = "users"
    elif open_dialog in ("pki-ca-add", "pki-issue-add"):
        tab = "pki"
    elif open_dialog == "add-cert-panel":
        tab = "certs"
    elif open_dialog == "syslog-add":
        tab = "monitoring"
    update_info: dict = {
        "current": appconfig.PRODUCT_VERSION,
        "check": {},
        "status": {},
        "running": False,
        "update_available": False,
        "log_tail": "",
    }
    update_error = ""
    os_update_info: dict = {
        "os_name": "",
        "auto_upgrades": False,
        "reboot_required": False,
        "check": {},
        "status": {},
        "running": False,
        "update_available": False,
        "log_tail": "",
    }
    os_update_error = ""
    if tab == "update":
        try:
            update_info = json_call("update-status", timeout=20)
            update_error = ""
        except HelperError as exc:
            update_error = str(exc)
        try:
            os_update_info = json_call("os-update-status", timeout=20)
            os_update_error = ""
        except HelperError as exc:
            os_update_error = str(exc)
    ntp_errors: list[str] = []
    try:
        raw_ntp = store.load("ntp.json", systemconf.default_ntp())
        ntp_state = systemconf.normalize_ntp(raw_ntp)
    except (store.StateError, systemconf.SystemConfigError) as exc:
        ntp_errors.append(str(exc))
        ntp_state = systemconf.default_ntp()
    try:
        ntp_status_res = json_call("ntp-status", timeout=20)
        ntp_error = ""
    except HelperError as exc:
        ntp_status_res = None
        ntp_error = str(exc)
    try:
        cert_result = json_call("cert-list", timeout=20)
        certificates = cert_result.get("certificates", [])
        cert_error = ""
    except HelperError as exc:
        certificates = []
        cert_error = str(exc)
    monitoring_state, monitoring_errors = monitoring_load()
    edit_syslog_id = request.query_params.get("edit_syslog", "").strip()
    edit_syslog = next(
        (
            target
            for target in (monitoring_state.get("syslog") or {}).get("targets") or []
            if target.get("id") == edit_syslog_id
        ),
        None,
    )
    if edit_syslog:
        tab = "monitoring"
    try:
        monitoring_status = json_call("monitoring-status", timeout=20)
        monitoring_error = ""
    except HelperError as exc:
        monitoring_status = None
        monitoring_error = str(exc)
    try:
        backup_list_res = json_call("config-backup-list", timeout=30)
        backups = backup_list_res.get("backups") or []
        backup_error = ""
    except HelperError as exc:
        backups = []
        backup_error = str(exc)
    backup_schedule, backup_timer, backup_schedule_error = _backup_schedule_context()
    try:
        pki_status = json_call("pki-status", timeout=20)
        pki_error = ""
    except HelperError as exc:
        pki_status = {"ca_exists": False, "ca": None, "ca_info": {}, "certificates": [], "summary": {}}
        pki_error = str(exc)
    try:
        acme_status = json_call("acme-status", timeout=20)
        acme_error = ""
    except HelperError as exc:
        acme_status = {"summary": acmemod.summary(acmemod.default_state()), "cert_info": {}, "timer": ""}
        acme_error = str(exc)
    ssh_errors: list[str] = []
    try:
        raw_ssh = store.load(sshmod.STATE_FILE, sshmod.default_state())
        ssh_state = sshmod.normalize_state(copy.deepcopy(raw_ssh))
    except (store.StateError, sshmod.SshConfigError) as exc:
        ssh_errors.append(str(exc))
        ssh_state = sshmod.default_state()
    ssh_status_res = None
    ssh_status_error = ""
    if tab == "ssh":
        try:
            ssh_status_res = json_call("ssh-status", timeout=30)
        except HelperError as exc:
            ssh_status_error = str(exc)
    cluster_status_data = None
    cluster_error = ""
    if tab == "cluster":
        try:
            cluster_status_data = json_call("cluster-status", timeout=30)
        except HelperError as exc:
            cluster_error = str(exc)
    cluster_state = (
        cluster_status_data.get("config")
        if isinstance(cluster_status_data, dict) and isinstance(cluster_status_data.get("config"), dict)
        else clmod.default_state(str(load_config().get("hostname") or "fw01"))
    )
    return page(
        request,
        "system.html",
        "System",
        "system",
        active_tab=tab,
        users=security.public_users(),
        roles=security.ROLES,
        gui_access=giamod.load_settings(),
        ssh_state=ssh_state,
        ssh_errors=ssh_errors,
        ssh_status=ssh_status_res,
        ssh_status_error=ssh_status_error,
        cluster_status=cluster_status_data,
        cluster_error=cluster_error,
        cluster_state=cluster_state,
        cluster_roles=clmod.ROLE_LABELS,
        update_info=update_info,
        update_error=update_error,
        os_update_info=os_update_info,
        os_update_error=os_update_error,
        ntp_state=ntp_state,
        ntp_status=ntp_status_res,
        ntp_error=ntp_error,
        ntp_errors=ntp_errors,
        monitoring_state=monitoring_state,
        monitoring_errors=monitoring_errors,
        monitoring_status=monitoring_status,
        monitoring_error=monitoring_error,
        edit_syslog=edit_syslog,
        syslog_sources=monmod.SYSLOG_SOURCES,
        custos_sources=monmod.CUSTOS_SOURCES,
        syslog_kinds=monmod.SYSLOG_KINDS,
        webhook_events=monmod.WEBHOOK_EVENTS,
        backups=backups,
        backup_error=backup_error,
        backup_schedule=backup_schedule,
        backup_timer=backup_timer,
        backup_schedule_error=backup_schedule_error,
        pki_status=pki_status,
        pki_error=pki_error,
        acme_status=acme_status,
        acme_error=acme_error,
        acme_servers=acmemod.SERVERS,
        acme_key_types=acmemod.KEY_TYPES,
        pki_cert_types=pkimod.CERT_TYPES,
        certificates=certificates,
        cert_error=cert_error,
        open_dialog=open_dialog,
    )


@app.post("/system/gui-access")
async def system_gui_access(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/system?tab=gui", err="CSRF-Token ungueltig")
    enabled = form.get("enabled") == "on"
    try:
        ips = giamod.parse_ips(form.get("ips", ""), strict=True)
        if enabled and not ips:
            raise giamod.GuiAccessError(
                "Externer GUI-Zugriff aktiv: mindestens eine Quell-IP/CIDR angeben"
            )
    except giamod.GuiAccessError as exc:
        return back("/system?tab=gui", err=str(exc))
    try:
        raw_cfg = store.load("config.json", {})
        if not isinstance(raw_cfg, dict):
            raise store.StateError("config.json ist kein Objekt")
    except store.StateError as exc:
        return back("/system?tab=gui", err=str(exc))
    before = copy.deepcopy(raw_cfg)
    before_settings = giamod.load_settings(before)
    candidate = copy.deepcopy(raw_cfg)
    candidate["gui_access_enabled"] = enabled
    candidate["gui_access_ips"] = ips
    after_settings = giamod.load_settings(candidate)
    store.save("config.json", candidate)
    try:
        result = await run_in_threadpool(json_call, "firewall-apply", timeout=120)
        if not isinstance(result, dict) or not result.get("ok", True):
            raise HelperError(str((result or {}).get("error") or "Firewall-Apply fehlgeschlagen"))
    except HelperError as exc:
        store.save("config.json", before)
        try:
            await run_in_threadpool(json_call, "firewall-apply", timeout=120)
        except HelperError:
            pass
        return back("/system?tab=gui", err=f"GUI-Zugriff: {exc}")
    old_listener = bool(before_settings["enabled"] and before_settings["ips"])
    new_listener = bool(after_settings["enabled"] and after_settings["ips"])
    restart_note = ""
    if old_listener != new_listener:
        try:
            restart = await run_in_threadpool(json_call, "gui-restart", timeout=30)
            if not isinstance(restart, dict) or not restart.get("ok"):
                raise HelperError(
                    str((restart or {}).get("error") or "Neustart konnte nicht geplant werden")
                )
            restart_note = " - WebGUI startet in ca. 2 s neu"
        except HelperError as exc:
            _audit_action(request, "system.gui_access", f"restart_error={str(exc)[:160]}")
            return back(
                "/system?tab=gui",
                err=f"GUI-Zugriff gespeichert, aber WebGUI-Neustart fehlgeschlagen: {exc}",
            )
    _audit_action(
        request,
        "system.gui_access",
        f"enabled={int(enabled)} ips={','.join(ips)[:200]}",
    )
    label = f"aktiv ({len(ips)} Quell-IPs/CIDRs)" if enabled else "deaktiviert"
    return back("/system?tab=gui", ok=f"Externer GUI-Zugriff {label}{restart_note}")


@app.post("/system/update/check")
async def system_update_check(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/system?tab=update", err="CSRF-Token ungueltig")
    try:
        result = await run_in_threadpool(json_call, "update-check", timeout=40)
    except HelperError as exc:
        _audit_action(request, "system.update.check", f"error={str(exc)[:160]}")
        return back("/system?tab=update", err=f"Update-Pruefung: {exc}")
    if result.get("error"):
        detail = str(result.get("error") or "")[:200]
        _audit_action(request, "system.update.check", f"error={detail}")
        return back("/system?tab=update", err=f"Update-Pruefung: {detail}")
    _audit_action(
        request,
        "system.update.check",
        f"current={result.get('current', '')} latest={result.get('latest', '')} "
        f"available={int(bool(result.get('update_available')))}",
    )
    if result.get("update_available"):
        return back(
            "/system?tab=update",
            ok=(
                f"Neue Version verfuegbar: {result.get('latest')} "
                f"(installiert: {result.get('current')})"
            ),
        )
    return back(
        "/system?tab=update",
        ok=(
            f"Keine neuere Version verfuegbar (installiert: {result.get('current')}, "
            f"remote: {result.get('latest')})"
        ),
    )


@app.post("/system/update/install")
async def system_update_install(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/system?tab=update", err="CSRF-Token ungueltig")
    expected = str(form.get("version", "")).strip()
    try:
        result = await run_in_threadpool(
            json_call, "update-install", expected, timeout=240
        )
    except HelperError as exc:
        _audit_action(request, "system.update.install", f"error={str(exc)[:160]}")
        return back("/system?tab=update", err=f"Update: {exc}")
    if not isinstance(result, dict) or not result.get("ok"):
        detail = str((result or {}).get("error") or "Update konnte nicht gestartet werden")[:200]
        _audit_action(request, "system.update.install", f"error={detail}")
        return back("/system?tab=update", err=f"Update: {detail}")
    _audit_action(
        request,
        "system.update.install",
        f"from={result.get('from_version', '')} target={result.get('target_version', '')} "
        f"unit={result.get('unit', '')}",
    )
    return back(
        "/system?tab=update",
        ok=(
            f"Update auf {result.get('target_version')} wird im Hintergrund "
            f"installiert ({result.get('from_version')} -> {result.get('target_version')})"
        ),
    )


@app.post("/system/os-update/check")
async def system_os_update_check(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/system?tab=update", err="CSRF-Token ungueltig")
    try:
        result = await run_in_threadpool(json_call, "os-update-check", timeout=300)
    except HelperError as exc:
        _audit_action(request, "system.os_update.check", f"error={str(exc)[:160]}")
        return back("/system?tab=update", err=f"Ubuntu-Update-Pruefung: {exc}")
    if result.get("error"):
        detail = str(result.get("error") or "")[:200]
        _audit_action(request, "system.os_update.check", f"error={detail}")
        return back("/system?tab=update", err=f"Ubuntu-Update-Pruefung: {detail}")
    count = int(result.get("count") or 0)
    security = int(result.get("security_count") or 0)
    _audit_action(
        request,
        "system.os_update.check",
        f"count={count} security={security}",
    )
    if count:
        return back(
            "/system?tab=update",
            ok=(
                f"Ubuntu-Updates verfuegbar: {count} Pakete "
                f"({security} Sicherheitsupdates)"
            ),
        )
    return back(
        "/system?tab=update",
        ok="Ubuntu ist aktuell (0 Updates verfuegbar)",
    )


@app.post("/system/os-update/install")
async def system_os_update_install(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/system?tab=update", err="CSRF-Token ungueltig")
    try:
        result = await run_in_threadpool(json_call, "os-update-install", timeout=90)
    except HelperError as exc:
        _audit_action(request, "system.os_update.install", f"error={str(exc)[:160]}")
        return back("/system?tab=update", err=f"Ubuntu-Update: {exc}")
    if not isinstance(result, dict) or not result.get("ok"):
        detail = str((result or {}).get("error") or "Ubuntu-Update konnte nicht gestartet werden")[:200]
        _audit_action(request, "system.os_update.install", f"error={detail}")
        return back("/system?tab=update", err=f"Ubuntu-Update: {detail}")
    count = int(result.get("package_count") or 0)
    security = int(result.get("security_count") or 0)
    _audit_action(
        request,
        "system.os_update.install",
        f"packages={count} security={security} unit={result.get('unit', '')}",
    )
    return back(
        "/system?tab=update",
        ok=f"Ubuntu-Updates ({count} Pakete) werden im Hintergrund installiert",
    )


@app.post("/system/users/add")
async def system_user_add(request: Request):
    form = await request.form()
    session = request.state.session
    add_target = "/system?tab=users&dialog=users-add#users-add"
    if not check_csrf(session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    username = str(form.get("username", ""))
    role = str(form.get("role", "readonly"))
    password = str(form.get("password", ""))
    confirm = str(form.get("password_confirm", ""))
    if password != confirm:
        return back(add_target, err="Passwoerter stimmen nicht ueberein")
    try:
        security.create_user(username, password, role)
    except ValueError as exc:
        return back(add_target, err=str(exc))
    security.audit_log(session.get("u", "-"), "system.user.add", f"user={username} role={role}",
                       ip=request.client.host if request.client else "")
    return back("/system?tab=users", ok=f"Benutzer {username} angelegt ({role})")


@app.post("/system/users/role")
async def system_user_role(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/system?tab=users", err="CSRF-Token ungueltig")
    username = str(form.get("username", "")).strip()
    role = str(form.get("role", "")).strip().lower()
    try:
        security.normalize_role(role)
    except ValueError as exc:
        return back("/system?tab=users", err=str(exc))
    users = security.load_users()
    record = users.get(username)
    if not isinstance(record, dict):
        return back("/system?tab=users", err=f"Benutzer {username} nicht gefunden")
    if username == session.get("u") and role != "admin":
        return back("/system?tab=users", err="Eigenes Admin-Konto kann nicht herabgestuft werden")
    admins = [name for name, rec in users.items() if isinstance(rec, dict) and security.role_of(rec) == "admin"]
    if security.role_of(record) == "admin" and role != "admin" and len(admins) <= 1:
        return back("/system?tab=users", err="Mindestens ein Administrator muss erhalten bleiben")
    try:
        security.set_user_role(username, role)
    except ValueError as exc:
        return back("/system?tab=users", err=str(exc))
    security.audit_log(session.get("u", "-"), "system.user.role", f"user={username} role={role}",
                       ip=request.client.host if request.client else "")
    return back("/system?tab=users", ok=f"Rolle von {username} auf {role} gesetzt")


@app.post("/system/users/password")
async def system_user_password(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/system?tab=users", err="CSRF-Token ungueltig")
    username = str(form.get("username", "")).strip()
    password = str(form.get("password", ""))
    confirm = str(form.get("password_confirm", ""))
    if password != confirm:
        return back("/system?tab=users", err="Passwoerter stimmen nicht ueberein")
    try:
        security.set_user_password(username, password)
    except ValueError as exc:
        return back("/system?tab=users", err=str(exc))
    security.audit_log(session.get("u", "-"), "system.user.password", f"user={username}",
                       ip=request.client.host if request.client else "")
    return back("/system?tab=users", ok=f"Passwort von {username} zurueckgesetzt")


@app.post("/system/users/delete")
async def system_user_delete(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/system?tab=users", err="CSRF-Token ungueltig")
    username = str(form.get("username", "")).strip()
    if username == session.get("u"):
        return back("/system?tab=users", err="Eigenes Konto kann nicht geloescht werden")
    users = security.load_users()
    record = users.get(username)
    if not isinstance(record, dict):
        return back("/system?tab=users", err=f"Benutzer {username} nicht gefunden")
    admins = [name for name, rec in users.items() if isinstance(rec, dict) and security.role_of(rec) == "admin"]
    if security.role_of(record) == "admin" and len(admins) <= 1:
        return back("/system?tab=users", err="Mindestens ein Administrator muss erhalten bleiben")
    try:
        security.delete_user(username)
    except ValueError as exc:
        return back("/system?tab=users", err=str(exc))
    security.audit_log(session.get("u", "-"), "system.user.delete", f"user={username}",
                       ip=request.client.host if request.client else "")
    return back("/system?tab=users", ok=f"Benutzer {username} geloescht")


@app.post("/system/password")
async def system_self_password(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/system?tab=users", err="CSRF-Token ungueltig")
    username = str(session.get("u", ""))
    current = str(form.get("current_password", ""))
    password = str(form.get("password", ""))
    confirm = str(form.get("password_confirm", ""))
    if password != confirm:
        return back("/system?tab=users", err="Passwoerter stimmen nicht ueberein")
    record = security.load_users().get(username)
    if not isinstance(record, dict) or not security.verify_password(current, str(record.get("hash", ""))):
        return back("/system?tab=users", err="Aktuelles Passwort ist falsch")
    try:
        security.set_user_password(username, password)
    except ValueError as exc:
        return back("/system?tab=users", err=str(exc))
    security.audit_log(username, "system.password.change", "",
                       ip=request.client.host if request.client else "")
    return back("/system?tab=users", ok="Eigenes Passwort geaendert")


@app.post("/system/ntp")
async def system_ntp_apply(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/system?tab=ntp", err="CSRF-Token ungueltig")
    candidate = {
        "client_enabled": form.get("client_enabled") == "on",
        "servers": str(form.get("servers", "")),
        "pool_mode": form.get("pool_mode") == "on",
        "nts": form.get("nts") == "on",
        "server_enabled": form.get("server_enabled") == "on",
        "allow": str(form.get("allow", "")),
        "local_stratum": str(form.get("local_stratum", "0")),
    }
    try:
        ntp_state = systemconf.normalize_ntp(candidate)
    except systemconf.SystemConfigError as exc:
        return back("/system?tab=ntp", err=str(exc))
    try:
        before = store.load("ntp.json", systemconf.default_ntp())
    except store.StateError:
        before = systemconf.default_ntp()
    store.save("ntp.json", ntp_state)
    try:
        await run_in_threadpool(json_call, "ntp-apply", timeout=90)
    except HelperError as exc:
        store.save("ntp.json", before)
        return back("/system?tab=ntp", err=f"NTP-Uebernahme fehlgeschlagen: {exc}")
    security.audit_log(
        session.get("u", "-"),
        "system.ntp.apply",
        f"client={ntp_state['client_enabled']} server={ntp_state['server_enabled']} allow={','.join(ntp_state['allow'])}",
        ip=request.client.host if request.client else "",
    )
    return back("/system?tab=ntp", ok="NTP-Konfiguration gespeichert und angewendet")


@app.post("/system/ssh")
async def system_ssh_apply(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/system?tab=ssh", err="CSRF-Token ungueltig")
    mode = str(form.get("auth_mode") or "key").strip().lower()
    try:
        candidate = sshmod.normalize_state({"auth_mode": mode})
    except sshmod.SshConfigError as exc:
        return back("/system?tab=ssh", err=str(exc))
    try:
        before = store.load(sshmod.STATE_FILE, sshmod.default_state())
    except store.StateError:
        before = sshmod.default_state()
    store.save(sshmod.STATE_FILE, candidate)
    try:
        result = await run_in_threadpool(json_call, "ssh-apply", timeout=60)
        if not isinstance(result, dict) or not result.get("ok", True):
            raise HelperError(str((result or {}).get("error") or "SSH-Apply fehlgeschlagen"))
    except HelperError as exc:
        store.save(sshmod.STATE_FILE, before)
        try:
            await run_in_threadpool(json_call, "ssh-apply", timeout=60)
        except HelperError:
            pass
        return back("/system?tab=ssh", err=f"SSH-Konfiguration: {exc}")
    _audit_action(
        request,
        "system.ssh.apply",
        f"auth_mode={sshmod.auth_mode(candidate)} password_auth={int(candidate['password_auth'])}",
    )
    if candidate["password_auth"]:
        return back(
            "/system?tab=ssh",
            ok="SSH-Anmeldung gespeichert und angewendet: Passwort und Schlüssel erlaubt",
        )
    return back(
        "/system?tab=ssh",
        ok="SSH-Anmeldung gespeichert und angewendet: nur Schlüssel (Standard)",
    )


@app.post("/system/certificates/generate")
async def system_cert_generate(request: Request):
    form = await request.form()
    session = request.state.session
    add_target = "/system?tab=certs&dialog=add-cert-panel#add-cert-panel"
    if not check_csrf(session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    payload = {
        "name": str(form.get("name", "")),
        "cn": str(form.get("cn", "")),
        "sans": str(form.get("sans", "")),
        "days": str(form.get("days", "825")),
    }
    if len(payload["name"]) > 80 or len(payload["sans"]) > 1024:
        return back(add_target, err="Eingaben zu lang")
    try:
        result = await run_in_threadpool(
            json_call, "cert-generate", timeout=120, input_text=json.dumps(payload)
        )
    except HelperError as exc:
        return back(add_target, err=f"Zertifikat konnte nicht erzeugt werden: {exc}")
    security.audit_log(
        session.get("u", "-"),
        "system.cert.generate",
        f"name={payload['name']} id={result.get('id', '')}",
        ip=request.client.host if request.client else "",
    )
    return back("/system?tab=certs", ok=f"Zertifikat {payload['name']} erzeugt")


@app.post("/system/certificates/import")
async def system_cert_import(request: Request):
    form = await request.form()
    session = request.state.session
    add_target = "/system?tab=certs&dialog=add-cert-panel#add-cert-panel"
    if not check_csrf(session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    payload = {
        "name": str(form.get("name", "")),
        "csr_pem": str(form.get("csr_pem", "")),
        "key_pem": str(form.get("key_pem", "")),
        "cert_pem": str(form.get("cert_pem", "")),
        "chain_pem": str(form.get("chain_pem", "")),
    }
    if any(
        len(payload[key]) > 65536
        for key in ("cert_pem", "key_pem", "csr_pem", "chain_pem")
    ):
        return back(add_target, err="Zertifikat, Key, CSR oder Intermediate ist zu gross (max. 64 KiB)")
    if not payload["csr_pem"].strip():
        return back(add_target, err="CSR (PEM) fehlt")
    if not payload["chain_pem"].strip():
        return back(add_target, err="Intermediate-Zertifikat (PEM) fehlt")
    try:
        result = await run_in_threadpool(
            json_call, "cert-import", timeout=60, input_text=json.dumps(payload)
        )
    except HelperError as exc:
        return back(add_target, err=f"Import fehlgeschlagen: {exc}")
    security.audit_log(
        session.get("u", "-"),
        "system.cert.import",
        f"name={payload['name']} id={result.get('id', '')} has_csr=1 has_chain=1",
        ip=request.client.host if request.client else "",
    )
    return back("/system?tab=certs", ok=f"Eigenes Zertifikat {payload['name']} hinzugefügt")


@app.post("/system/certificates/delete")
async def system_cert_delete(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/system?tab=certs", err="CSRF-Token ungueltig")
    cert_id = str(form.get("id", "")).strip()
    try:
        await run_in_threadpool(json_call, "cert-delete", cert_id, timeout=30)
    except HelperError as exc:
        return back("/system?tab=certs", err=f"Loeschen fehlgeschlagen: {exc}")
    security.audit_log(
        session.get("u", "-"),
        "system.cert.delete",
        f"id={cert_id}",
        ip=request.client.host if request.client else "",
    )
    return back("/system?tab=certs", ok="Zertifikat geloescht")


@app.post("/system/power")
async def system_power(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/system?tab=control", err="CSRF-Token ungueltig")
    action = str(form.get("action", "")).strip()
    if action not in ("reboot", "poweroff"):
        return back("/system?tab=control", err="Unbekannte Energie-Aktion")
    try:
        result = await run_in_threadpool(json_call, "system-power", action, timeout=20)
    except HelperError as exc:
        return back("/system?tab=control", err=str(exc))
    security.audit_log(
        session.get("u", "-"),
        f"system.power.{action}",
        "",
        ip=request.client.host if request.client else "",
    )
    return back("/system?tab=control", ok=str(result.get("message", "Aktion geplant")))


# --------------------------------------------------------------------------
# ids / logs / services
# --------------------------------------------------------------------------
@app.get("/ids", response_class=HTMLResponse)
def ids(request: Request):
    sur_cfg, interfaces, sur_errors = suricata_load()
    edit_rule_id = request.query_params.get("edit_rule", "")
    edit_rule = next((r for r in sur_cfg["rules"] if r["id"] == edit_rule_id), None)
    sid_q = request.query_params.get("sid_q", "").strip()
    alert_action = request.query_params.get("alert_action", "").strip()
    alert_src = request.query_params.get("alert_src", "").strip()
    alert_dst = request.query_params.get("alert_dst", "").strip()
    eve_type = request.query_params.get("eve_type", "").strip().lower()
    eve_src = request.query_params.get("eve_src", "").strip()
    eve_dst = request.query_params.get("eve_dst", "").strip()
    eve_q = request.query_params.get("eve_q", "").strip()
    open_dialog = request.query_params.get("dialog", "").strip()
    if open_dialog not in ("rule-add",):
        open_dialog = ""
    tab_q = request.query_params.get("tab", "")
    if tab_q in ("status", "rules", "categories", "sids", "alerts", "eve"):
        active_tab = tab_q
    elif edit_rule_id:
        active_tab = "rules"
    elif sid_q:
        active_tab = "sids"
    elif alert_action or alert_src or alert_dst:
        active_tab = "alerts"
    elif eve_type or eve_src or eve_dst or eve_q:
        active_tab = "eve"
    else:
        active_tab = "status"
    try:
        all_alerts = json_call("suricata-alerts", "500", timeout=30)
        alerts_error = ""
    except HelperError as exc:
        all_alerts = []
        alerts_error = str(exc)
    alert_actions = sorted(
        {str(item.get("action") or "").strip() for item in all_alerts if item.get("action")}
    )
    if alert_action and alert_action not in alert_actions:
        alert_actions.append(alert_action)
    alerts = surmod.filter_alerts(all_alerts, alert_action, alert_src, alert_dst)
    eve_events: list[dict] = []
    eve_total = 0
    eve_error = ""
    eve_types = list(surmod.EVE_EVENT_TYPES)
    if active_tab == "eve":
        try:
            all_eve = json_call("suricata-eve", "300", eve_type, timeout=30)
            if not isinstance(all_eve, list):
                all_eve = []
            eve_total = len(all_eve)
            eve_events = surmod.filter_eve_events(
                all_eve, eve_type, eve_src, eve_dst, eve_q
            )
            observed = {
                str(item.get("event_type") or "")
                for item in all_eve
                if isinstance(item, dict) and item.get("event_type")
            }
            for etype in sorted(observed):
                if etype not in eve_types:
                    eve_types.append(etype)
        except HelperError as exc:
            eve_error = str(exc)
    if eve_type and eve_type not in eve_types:
        eve_types.append(eve_type)
    try:
        status = get_status()
    except HelperError as exc:
        status = None
        alerts_error = alerts_error or str(exc)
    disabled_entries = sur_cfg.get("disabled_sids") or []
    disabled_lookup: dict[int, dict] = {}
    if disabled_entries:
        try:
            lookup_resp = json_call("suricata-base-lookup", timeout=20)
            disabled_lookup = {
                int(key): value
                for key, value in (lookup_resp.get("rules") or {}).items()
            }
        except HelperError:
            disabled_lookup = {}
    disabled_view = [
        {
            **entry,
            "rule": disabled_lookup.get(entry["sid"]),
            "found": entry["sid"] in disabled_lookup,
            "currently_active": bool(
                disabled_lookup.get(entry["sid"], {}).get("active")
            ),
        }
        for entry in disabled_entries
    ]
    sid_results: list[dict] = []
    sid_search_error = ""
    if sid_q:
        try:
            search_resp = json_call("suricata-base-search", sid_q, "50", timeout=20)
            sid_results = search_resp.get("results") or []
        except HelperError as exc:
            sid_search_error = str(exc)
    disabled_set = {int(entry["sid"]) for entry in disabled_entries}
    for result in sid_results:
        result["managed_disabled"] = int(result["sid"]) in disabled_set
    iface_options = interface_choices(interfaces)
    try:
        cat_resp = json_call("suricata-categories", timeout=30)
        base_categories = cat_resp.get("categories") or []
        categories_error = ""
    except HelperError as exc:
        base_categories = []
        categories_error = str(exc)
    selected_categories = set(sur_cfg.get("drop_categories") or [])
    category_rows: list[dict] = []
    seen_categories: set[str] = set()
    for item in base_categories:
        name = str(item.get("name") or "")
        if not name or name in seen_categories:
            continue
        seen_categories.add(name)
        category_rows.append(
            {
                "name": name,
                "count": int(item.get("count") or 0),
                "dropped": int(item.get("dropped") or 0),
                "selected": name in selected_categories,
                "hint": surmod.category_hint(name),
            }
        )
    for name in sorted(selected_categories - seen_categories):
        category_rows.append(
            {
                "name": name,
                "count": 0,
                "dropped": 0,
                "selected": True,
                "hint": surmod.category_hint(name),
            }
        )
    return page(
        request,
        "ids.html",
        "IDS / IPS",
        "ids",
        active_tab=active_tab,
        alerts=alerts,
        alerts_total=len(all_alerts),
        alerts_error=alerts_error,
        alert_action=alert_action,
        alert_src=alert_src,
        alert_dst=alert_dst,
        alert_actions=alert_actions,
        eve_events=eve_events,
        eve_total=eve_total,
        eve_error=eve_error,
        eve_type=eve_type,
        eve_src=eve_src,
        eve_dst=eve_dst,
        eve_q=eve_q,
        eve_types=eve_types,
        categories=category_rows,
        categories_error=categories_error,
        selected_drop_count=len(selected_categories),
        status=status,
        sur_cfg=sur_cfg,
        sur_errors=sur_errors,
        interfaces=interfaces,
        interface_options=iface_options,
        interface_labels={entry["name"]: entry["label"] for entry in iface_options},
        edit_rule=edit_rule,
        open_dialog=open_dialog,
        edit_preview=surmod.render_rule_line(edit_rule) if edit_rule else "",
        suggested_sid=surmod.suggest_sid(sur_cfg),
        protos=surmod.PROTOS,
        disabled_view=disabled_view,
        sid_q=sid_q,
        sid_results=sid_results,
        sid_search_error=sid_search_error,
    )

def suricata_interface_names() -> list[str]:
    names = set(network_interface_names())
    cfg = load_config()
    for key in ("wan_if", "lan_if"):
        name = str(cfg.get(key) or "").strip().lower()
        if name and name != "lo" and re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,14}", name):
            names.add(name)
    try:
        for entry in Path("/sys/class/net").iterdir():
            name = entry.name.strip().lower()
            if name and name != "lo" and re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,14}", name):
                names.add(name)
    except OSError:
        pass
    return sorted(names)


def suricata_load() -> tuple[dict, list[str], list[str]]:
    names = suricata_interface_names()
    errors: list[str] = []
    try:
        raw = store.load("suricata.json", surmod.default_state())
        return surmod.normalize_state(copy.deepcopy(raw), names), names, errors
    except (store.StateError, surmod.SuricataError) as exc:
        errors.append(str(exc))
        fallback = surmod.default_state()
        if names and fallback["ids_interface"] not in names:
            fallback["ids_interface"] = "wan0" if "wan0" in names else names[0]
        try:
            return surmod.normalize_state(fallback, names), names, errors
        except surmod.SuricataError:
            return fallback, names, errors


def _suricata_rule_from_form(form, existing: dict | None = None) -> dict:
    return {
        "id": (existing or {}).get("id") or uuid.uuid4().hex[:12],
        "action": str(form.get("action", "alert")),
        "proto": str(form.get("proto", "ip")),
        "src": str(form.get("src", "any")),
        "sport": str(form.get("sport", "any")),
        "direction": str(form.get("direction", "->")),
        "dst": str(form.get("dst", "any")),
        "dport": str(form.get("dport", "any")),
        "msg": str(form.get("msg", "")),
        "options": str(form.get("options", "")),
        "sid": str(form.get("sid", "")),
        "rev": str(form.get("rev", "1") or "1"),
        "enabled": form.get("enabled") == "on",
    }


async def _suricata_commit(
    before: dict, candidate: dict, names: list[str], error_redirect: str
):
    try:
        normalized = surmod.normalize_state(candidate, names)
    except surmod.SuricataError as exc:
        return None, back(error_redirect, err=str(exc))
    store.save("suricata.json", normalized)
    try:
        ready_timeout = str(os.environ.get("SCUTARIUS_SURICATA_READY_TIMEOUT", "")).strip()
        try:
            ready_value = int(ready_timeout) if ready_timeout else 300
        except ValueError:
            ready_value = 300
        ready_value = max(30, min(ready_value, 1800))
        apply_args = (ready_timeout,) if ready_timeout else ()
        apply_timeout = max(900, ready_value + 300)
        await run_in_threadpool(json_call, "suricata-apply", *apply_args, timeout=apply_timeout)
    except HelperError as exc:
        store.save("suricata.json", before)
        return None, back(error_redirect, err=f"Suricata: {exc}")
    return normalized, None


@app.post("/ids/mode")
async def ids_mode(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/ids", err="CSRF-Token ungueltig")
    before, names, _ = suricata_load()
    candidate = copy.deepcopy(before)
    candidate["mode"] = str(form.get("mode", "ips"))
    candidate["ids_interface"] = str(form.get("ids_interface", before.get("ids_interface", "wan0")))
    normalized, error = await _suricata_commit(before, candidate, names, "/ids")
    if error:
        return error
    if normalized["mode"] == "ips":
        msg = "Suricata auf Inline-IPS (NFQUEUE 0) umgestellt"
    elif normalized["ids_interface"] == surmod.ALL_INTERFACES:
        msg = "Suricata auf IDS (AF_PACKET, alle Interfaces, alert-only) umgestellt"
    else:
        msg = f"Suricata auf IDS (AF_PACKET, {normalized['ids_interface']}, alert-only) umgestellt"
    return back("/ids", ok=msg)


@app.post("/ids/rules/add")
async def ids_rule_add(request: Request):
    add_target = "/ids?tab=rules&dialog=rule-add#rule-add"
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    before, names, _ = suricata_load()
    candidate = copy.deepcopy(before)
    rule = _suricata_rule_from_form(form)
    candidate["rules"].append(rule)
    normalized, error = await _suricata_commit(before, candidate, names, add_target)
    if error:
        return error
    created = next((r for r in normalized["rules"] if r["id"] == rule["id"]), None)
    sid = created["sid"] if created else rule.get("sid", "")
    return back("/ids?tab=rules", ok=f"Custom-Regel SID {sid} angelegt und geladen")


@app.post("/ids/rules/update")
async def ids_rule_update(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/ids?tab=rules", err="CSRF-Token ungueltig")
    before, names, _ = suricata_load()
    ident = str(form.get("id", "")).strip()
    existing = next((r for r in before["rules"] if r["id"] == ident), None)
    if existing is None:
        return back("/ids?tab=rules", err="Custom-Regel nicht gefunden")
    candidate = copy.deepcopy(before)
    updated = _suricata_rule_from_form(form, existing)
    updated["id"] = ident
    candidate["rules"] = [updated if r["id"] == ident else r for r in candidate["rules"]]
    edit_url = f"/ids?tab=rules&edit_rule={urllib.parse.quote(ident)}"
    _, error = await _suricata_commit(before, candidate, names, edit_url)
    if error:
        return error
    return back("/ids?tab=rules", ok=f"Custom-Regel SID {updated.get('sid', '')} gespeichert und geladen")


@app.post("/ids/rules/delete")
async def ids_rule_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/ids?tab=rules", err="CSRF-Token ungueltig")
    before, names, _ = suricata_load()
    ident = str(form.get("id", "")).strip()
    rules = [r for r in before["rules"] if r["id"] != ident]
    if len(rules) == len(before["rules"]):
        return back("/ids?tab=rules", err="Custom-Regel nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["rules"] = rules
    _, error = await _suricata_commit(before, candidate, names, "/ids?tab=rules")
    if error:
        return error
    return back("/ids?tab=rules", ok="Custom-Regel geloescht und Regelwerk neu geladen")


@app.post("/ids/rules/toggle")
async def ids_rule_toggle(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/ids?tab=rules", err="CSRF-Token ungueltig")
    before, names, _ = suricata_load()
    ident = str(form.get("id", "")).strip()
    existing = next((r for r in before["rules"] if r["id"] == ident), None)
    if existing is None:
        return back("/ids?tab=rules", err="Custom-Regel nicht gefunden")
    candidate = copy.deepcopy(before)
    for rule in candidate["rules"]:
        if rule["id"] == ident:
            rule["enabled"] = not bool(rule.get("enabled", True))
            new_enabled = rule["enabled"]
            break
    _, error = await _suricata_commit(before, candidate, names, "/ids?tab=rules")
    if error:
        return error
    return back(
        "/ids?tab=rules",
        ok=f"Custom-Regel SID {existing['sid']} {'aktiviert' if new_enabled else 'deaktiviert'}",
    )


@app.post("/ids/sids/disable")
async def ids_sid_disable(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/ids?tab=sids", err="CSRF-Token ungueltig")
    before, names, _ = suricata_load()
    raw_sid = str(form.get("sid", "")).strip()
    note = str(form.get("note", ""))
    if not raw_sid.isdigit():
        return back("/ids?tab=sids", err="SID muss eine positive Zahl sein")
    sid = int(raw_sid)
    if sid < 1 or sid > 4294967295:
        return back("/ids?tab=sids", err="SID ausserhalb 1-4294967295")
    if any(rule["sid"] == sid for rule in before["rules"]):
        return back(
            "/ids?tab=sids",
            err=f"SID {sid} ist eine Custom-Regel und wird ueber deren Aktiv-Schalter gesteuert",
        )
    if any(int(entry["sid"]) == sid for entry in before["disabled_sids"]):
        return back("/ids?tab=sids", err=f"SID {sid} ist bereits deaktiviert")
    found = False
    try:
        lookup_resp = await run_in_threadpool(
            json_call, "suricata-base-search", str(sid), "5", timeout=20
        )
        found = any(int(item["sid"]) == sid for item in lookup_resp.get("results") or [])
    except HelperError as exc:
        return back("/ids?tab=sids", err=f"Basissatz-Suche fehlgeschlagen: {exc}")
    if not found:
        return back("/ids?tab=sids", err=f"SID {sid} wurde im Basissatz nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["disabled_sids"].append(
        {"sid": sid, "note": note, "created_at": int(time.time())}
    )
    normalized, error = await _suricata_commit(before, candidate, names, "/ids?tab=sids")
    if error:
        return error
    return back("/ids?tab=sids", ok=f"SID {sid} deaktiviert und Regelwerk neu geladen")


@app.post("/ids/sids/enable")
async def ids_sid_enable(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/ids?tab=sids", err="CSRF-Token ungueltig")
    before, names, _ = suricata_load()
    raw_sid = str(form.get("sid", "")).strip()
    if not raw_sid.isdigit():
        return back("/ids?tab=sids", err="SID muss eine positive Zahl sein")
    sid = int(raw_sid)
    entries = [
        entry for entry in before["disabled_sids"] if int(entry["sid"]) != sid
    ]
    if len(entries) == len(before["disabled_sids"]):
        return back("/ids?tab=sids", err=f"SID {sid} ist nicht deaktiviert")
    candidate = copy.deepcopy(before)
    candidate["disabled_sids"] = entries
    normalized, error = await _suricata_commit(before, candidate, names, "/ids?tab=sids")
    if error:
        return error
    return back("/ids?tab=sids", ok=f"SID {sid} wieder aktiviert und Regelwerk neu geladen")


@app.post("/ids/categories")
async def ids_categories(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/ids?tab=categories", err="CSRF-Token ungueltig")
    before, names, _ = suricata_load()
    selected = sorted(
        {
            str(value).strip()
            for value in form.getlist("drop_categories")
            if str(value).strip()
        }
    )
    candidate = copy.deepcopy(before)
    candidate["drop_categories"] = selected
    normalized, error = await _suricata_commit(
        before, candidate, names, "/ids?tab=categories"
    )
    if error:
        return error
    values = normalized.get("drop_categories") or []
    _audit_action(
        request,
        "ids.drop_categories",
        f"count={len(values)} categories={','.join(values)[:160]}",
    )
    return back(
        "/ids?tab=categories",
        ok=(
            f"{len(values)} Drop-Kategorie(n) gespeichert - "
            "Basissatz neu erzeugt und Suricata angewendet"
        ),
    )


@app.post("/ids/update")
async def ids_update(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/ids", err="CSRF-Token ungueltig")
    try:
        # long running - keep the event loop free
        await run_in_threadpool(json_call, "suricata-update", timeout=1560)
    except HelperError as exc:
        return back("/ids", err=f"Regelupdate fehlgeschlagen: {exc}")
    return back("/ids", ok="Suricata-Regeln aktualisiert")


def _logs_params(request: Request) -> dict:
    tab = request.query_params.get("tab", "services")
    if tab not in ("services", "blocks", "audit", "vpn"):
        tab = "services"
    source = request.query_params.get("source", "unit")
    if source not in ("unit", "journal", "syslog"):
        source = "unit"
    unit = request.query_params.get("unit", "suricata")
    if unit not in UNITS:
        unit = "suricata"
    try:
        lines = int(request.query_params.get("lines", "200"))
    except ValueError:
        lines = 200
    lines = max(10, min(lines, 2000))
    query = str(request.query_params.get("q", ""))[:300].strip()
    follow = str(request.query_params.get("follow", "")).strip().lower() in (
        "1", "on", "true", "yes",
    )
    return {
        "tab": tab,
        "source": source,
        "unit": unit,
        "lines": lines,
        "query": query,
        "follow": follow,
    }


@app.get("/logs", response_class=HTMLResponse)
def logs(request: Request):
    params = _logs_params(request)
    tab = params["tab"]
    source = params["source"]
    unit = params["unit"]
    lines = params["lines"]
    query = params["query"]
    follow = params["follow"]
    output = ""
    logs_error = ""
    block_entries: list[dict] = []
    block_error = ""
    audit_entries: list[dict] = []
    vpn_entries: list[dict] = []
    if tab == "blocks":
        try:
            result = json_call("block-log", "1000", timeout=30)
            raw_entries = result.get("entries") if isinstance(result, dict) else []
            entries = [e for e in raw_entries if isinstance(e, dict)]
            block_entries = [
                entry
                for entry in entries
                if blocklogmod.matches_query(entry, query)
            ][:lines]
        except HelperError as exc:
            block_error = str(exc)
    elif tab == "audit":
        audit_entries = security.read_audit_entries(limit=min(lines, 1000), query=query)
    elif tab == "vpn":
        vpn_entries = vpnlogmod.search_events(
            vpn_log_load(), query, limit=min(lines, vpnlogmod.MAX_EVENTS)
        )
    else:
        try:
            output = text_call(
                "logs", unit, str(lines), query, source, timeout=40
            )
        except HelperError as exc:
            logs_error = str(exc)
    return page(
        request,
        "logs.html",
        "Logs",
        "logs",
        units=SERVICES,
        unit=unit,
        lines=lines,
        source=source,
        output=output,
        logs_error=logs_error,
        tab=tab,
        logs_query=query,
        follow=follow,
        block_entries=block_entries,
        block_error=block_error,
        block_query=query,
        audit_entries=audit_entries,
        audit_query=query,
        vpn_entries=vpn_entries,
        vpn_query=query,
    )


@app.get("/api/logs")
def api_logs(request: Request):
    params = _logs_params(request)
    source = params["source"]
    unit = params["unit"]
    lines = params["lines"]
    query = params["query"]
    try:
        output = text_call("logs", unit, str(lines), query, source, timeout=40)
    except HelperError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=503)
    return JSONResponse(
        {
            "ok": True,
            "output": output,
            "source": source,
            "unit": unit,
            "lines": lines,
            "query": query,
            "time": time.time(),
        }
    )


@app.post("/service")
async def service_action(request: Request):
    form = await request.form()
    session = request.state.session
    if not check_csrf(session, form):
        return back("/", err="CSRF-Token ungueltig")

    unit = str(form.get("unit", ""))
    action = str(form.get("action", ""))
    target = safe_next(str(form.get("next", "/")))
    if unit not in UNITS or action not in SERVICE_ACTIONS:
        return back(target, err="Ungueltige Service-Aktion")
    try:
        json_call("service", unit, action, timeout=120)
    except HelperError as exc:
        return back(target, err=str(exc))
    return back(target, ok=f"{SERVICES.get(unit, unit)}: {action} ausgefuehrt")


# --------------------------------------------------------------------------
# Phase 7: diagnostics, scripts/cron, netwatch
# --------------------------------------------------------------------------
def _audit_action(request: Request, action: str, detail: str = "") -> None:
    session = getattr(request.state, "session", {}) or {}
    security.audit_log(
        str(session.get("u", "-")),
        action,
        str(detail)[:300],
        ip=request.client.host if request.client else "",
    )


def scripts_load() -> tuple[dict, list[str]]:
    errors: list[str] = []
    try:
        raw = store.load("scripts.json", autmod.default_scripts_state())
        return autmod.normalize_scripts_state(copy.deepcopy(raw)), errors
    except (store.StateError, autmod.AutomationError) as exc:
        errors.append(str(exc))
        return autmod.default_scripts_state(), errors


def netwatch_load(script_ids: set[str] | None = None) -> tuple[dict, list[str]]:
    errors: list[str] = []
    try:
        raw = store.load("netwatch.json", autmod.default_netwatch_state())
        return autmod.normalize_netwatch_state(copy.deepcopy(raw), script_ids), errors
    except (store.StateError, autmod.AutomationError) as exc:
        errors.append(str(exc))
        return autmod.default_netwatch_state(), errors


def diagnostics_interfaces() -> list[str]:
    try:
        names = set(suricata_interface_names())
    except Exception:  # noqa: BLE001
        names = set(network_interface_names())
    names.add("lo")
    return sorted(
        name
        for name in names
        if name and re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,14}", name)
    )


def _diagnose_context() -> dict:
    scripts_state, script_errors = scripts_load()
    script_ids = {item["id"] for item in scripts_state["scripts"]}
    net_state, net_errors = netwatch_load(script_ids)
    try:
        runtime_resp = json_call("netwatch-status", timeout=15)
        runtime = runtime_resp.get("runtime") or {}
        runtime_error = ""
    except HelperError as exc:
        runtime = {"monitors": {}}
        runtime_error = str(exc)
    return {
        "scripts": scripts_state["scripts"],
        "monitors": net_state["monitors"],
        "netwatch_runtime": runtime,
        "netwatch_errors": net_errors + ([runtime_error] if runtime_error else []),
        "script_errors": script_errors,
    }


def _render_diagnose(request: Request, active_tab: str = "terminal", **extra):
    ctx = _diagnose_context()
    edit_monitor_id = request.query_params.get("edit_monitor", "")
    edit_monitor = next(
        (m for m in ctx["monitors"] if m["id"] == edit_monitor_id), None
    )
    open_dialog = request.query_params.get("dialog", "").strip()
    if open_dialog not in ("netwatch-add",):
        open_dialog = ""
    if edit_monitor or open_dialog == "netwatch-add":
        active_tab = "netwatch"
    script_names = {item["id"]: item["name"] for item in ctx["scripts"]}
    return page(
        request,
        "diagnose.html",
        "Diagnose",
        "diagnose",
        active_tab=active_tab,
        open_dialog=open_dialog,
        interfaces=diagnostics_interfaces(),
        terminal_commands=diagmod.TERMINAL_COMMANDS,
        journal_units=diagmod.JOURNAL_UNITS,
        dns_types=diagmod.DNS_TYPES,
        scan_profiles=diagmod.SCAN_PROFILES,
        capture_protos=diagmod.CAPTURE_PROTOS,
        scripts=ctx["scripts"],
        script_names=script_names,
        monitors=ctx["monitors"],
        netwatch_runtime=ctx["netwatch_runtime"],
        netwatch_errors=ctx["netwatch_errors"],
        script_errors=ctx["script_errors"],
        edit_monitor=edit_monitor,
        **extra,
    )


@app.get("/diagnose", response_class=HTMLResponse)
def diagnose_page(request: Request):
    tab = request.query_params.get("tab", "terminal")
    if tab not in ("terminal", "active", "torch", "netwatch"):
        tab = "terminal"
    return _render_diagnose(request, tab)


def _terminal_values(form) -> dict:
    keys = (
        "kind",
        "target",
        "count",
        "family",
        "record",
        "unit",
        "lines",
        "sockets_mode",
        "conntrack_mode",
    )
    return {key: str(form.get(key, "")) for key in keys}


@app.post("/diagnose/terminal")
async def diagnose_terminal(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/diagnose?tab=terminal", err="CSRF-Token ungueltig")
    values = _terminal_values(form)
    try:
        result = await run_in_threadpool(
            json_call,
            "terminal-run",
            timeout=60,
            input_text=json.dumps(values),
        )
    except HelperError as exc:
        _audit_action(
            request, "diagnose.terminal",
            f"kind={values.get('kind', '')} error={str(exc)[:160]}",
        )
        return back("/diagnose?tab=terminal", err=str(exc))
    _audit_action(
        request,
        "diagnose.terminal",
        f"kind={values.get('kind', '')} target={values.get('target', '')[:80]} "
        f"unit={values.get('unit', '')[:40]}",
    )
    return _render_diagnose(
        request, "terminal", term_result=result, term_values=values
    )


@app.post("/diagnose/scan")
async def diagnose_scan(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/diagnose?tab=active", err="CSRF-Token ungueltig")
    values = {
        "target": str(form.get("target", "")),
        "profile": str(form.get("profile", "discovery")),
        "ports": str(form.get("ports", "")),
    }
    try:
        result = await run_in_threadpool(
            json_call,
            "scan-run",
            timeout=100,
            input_text=json.dumps(values),
        )
    except HelperError as exc:
        _audit_action(
            request, "diagnose.scan",
            f"target={values['target'][:80]} error={str(exc)[:160]}",
        )
        return back("/diagnose?tab=active", err=str(exc))
    _audit_action(
        request,
        "diagnose.scan",
        f"target={values['target'][:80]} profile={values['profile']}",
    )
    return _render_diagnose(
        request, "active", scan_result=result, scan_values=values
    )


@app.post("/diagnose/capture")
async def diagnose_capture(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/diagnose?tab=active", err="CSRF-Token ungueltig")
    values = {
        "iface": str(form.get("iface", "")),
        "proto": str(form.get("proto", "any")),
        "host": str(form.get("host", "")),
        "port": str(form.get("port", "")),
        "count": str(form.get("count", "10")),
        "timeout_s": str(form.get("timeout_s", "8")),
    }
    try:
        result = await run_in_threadpool(
            json_call,
            "capture-run",
            timeout=35,
            input_text=json.dumps(values),
        )
    except HelperError as exc:
        _audit_action(
            request, "diagnose.capture",
            f"iface={values['iface'][:40]} error={str(exc)[:160]}",
        )
        return back("/diagnose?tab=active", err=str(exc))
    _audit_action(
        request,
        "diagnose.capture",
        f"iface={values['iface'][:40]} proto={values['proto']} "
        f"host={values['host'][:60]} port={values['port'][:10]}",
    )
    return _render_diagnose(
        request, "active", capture_result=result, capture_values=values
    )


@app.get("/api/torch")
def api_torch(request: Request):
    iface = str(request.query_params.get("iface", ""))[:16]
    ip_filter = str(request.query_params.get("ip", ""))[:64]
    port_filter = str(request.query_params.get("port", ""))[:128]
    proto_filter = str(request.query_params.get("proto", ""))[:16]
    limit = str(request.query_params.get("limit", "100"))[:8]
    try:
        data = json_call(
            "torch-data",
            iface,
            ip_filter,
            port_filter,
            proto_filter,
            limit,
            timeout=30,
        )
    except HelperError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=503)
    return JSONResponse(data)


def _monitor_from_form(form, existing: dict | None = None) -> dict:
    return {
        "id": (existing or {}).get("id") or uuid.uuid4().hex[:12],
        "name": str(form.get("name", "")),
        "description": str(form.get("description", "")),
        "host": str(form.get("host", "")),
        "probe": str(form.get("probe", "icmp")),
        "port": str(form.get("port", "0") or "0"),
        "interval_s": str(form.get("interval_s", "30") or "30"),
        "timeout_ms": str(form.get("timeout_ms", "1000") or "1000"),
        "enabled": form.get("enabled") == "on",
        "up_script_id": str(form.get("up_script_id", "")),
        "down_script_id": str(form.get("down_script_id", "")),
    }


async def _netwatch_commit(
    before: dict, candidate: dict, script_ids: set[str], error_url: str
):
    try:
        normalized = autmod.normalize_netwatch_state(candidate, script_ids)
    except autmod.AutomationError as exc:
        return None, back(error_url, err=str(exc))
    store.save("netwatch.json", normalized)
    try:
        await run_in_threadpool(json_call, "netwatch-apply", timeout=40)
    except HelperError as exc:
        store.save("netwatch.json", before)
        return None, back(error_url, err=f"Netwatch: {exc}")
    return normalized, None


@app.post("/diagnose/netwatch/add")
async def diagnose_netwatch_add(request: Request):
    form = await request.form()
    add_target = "/diagnose?tab=netwatch&dialog=netwatch-add#netwatch-add"
    if not check_csrf(request.state.session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    scripts_state, _ = scripts_load()
    script_ids = {item["id"] for item in scripts_state["scripts"]}
    before, _ = netwatch_load(script_ids)
    candidate = copy.deepcopy(before)
    monitor = _monitor_from_form(form)
    candidate["monitors"].append(monitor)
    normalized, error = await _netwatch_commit(
        before, candidate, script_ids, add_target
    )
    if error:
        return error
    _audit_action(
        request, "diagnose.netwatch.add",
        f"name={monitor.get('name', '')[:60]} host={monitor.get('host', '')[:60]} "
        f"probe={monitor.get('probe', '')}",
    )
    return back("/diagnose?tab=netwatch", ok=f"Netwatch-Monitor {monitor.get('name', '')} angelegt")


@app.post("/diagnose/netwatch/update")
async def diagnose_netwatch_update(request: Request):
    form = await request.form()
    ident = str(form.get("id", "")).strip()
    error_url = (
        f"/diagnose?tab=netwatch&edit_monitor={urllib.parse.quote(ident)}#edit-monitor"
        if ident
        else "/diagnose?tab=netwatch"
    )
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    scripts_state, _ = scripts_load()
    script_ids = {item["id"] for item in scripts_state["scripts"]}
    before, _ = netwatch_load(script_ids)
    existing = next((m for m in before["monitors"] if m["id"] == ident), None)
    if existing is None:
        return back(error_url, err="Netwatch-Monitor nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["monitors"] = [
        _monitor_from_form(form, existing) if m["id"] == ident else m
        for m in candidate["monitors"]
    ]
    normalized, error = await _netwatch_commit(before, candidate, script_ids, error_url)
    if error:
        return error
    _audit_action(request, "diagnose.netwatch.update", f"id={ident}")
    return back("/diagnose?tab=netwatch", ok="Netwatch-Monitor gespeichert")


@app.post("/diagnose/netwatch/delete")
async def diagnose_netwatch_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/diagnose?tab=netwatch", err="CSRF-Token ungueltig")
    scripts_state, _ = scripts_load()
    script_ids = {item["id"] for item in scripts_state["scripts"]}
    before, _ = netwatch_load(script_ids)
    ident = str(form.get("id", "")).strip()
    monitors = [m for m in before["monitors"] if m["id"] != ident]
    if len(monitors) == len(before["monitors"]):
        return back("/diagnose?tab=netwatch", err="Netwatch-Monitor nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["monitors"] = monitors
    normalized, error = await _netwatch_commit(
        before, candidate, script_ids, "/diagnose?tab=netwatch"
    )
    if error:
        return error
    _audit_action(request, "diagnose.netwatch.delete", f"id={ident}")
    return back("/diagnose?tab=netwatch", ok="Netwatch-Monitor geloescht")


@app.post("/diagnose/netwatch/toggle")
async def diagnose_netwatch_toggle(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/diagnose?tab=netwatch", err="CSRF-Token ungueltig")
    scripts_state, _ = scripts_load()
    script_ids = {item["id"] for item in scripts_state["scripts"]}
    before, _ = netwatch_load(script_ids)
    ident = str(form.get("id", "")).strip()
    existing = next((m for m in before["monitors"] if m["id"] == ident), None)
    if existing is None:
        return back("/diagnose?tab=netwatch", err="Netwatch-Monitor nicht gefunden")
    candidate = copy.deepcopy(before)
    for monitor in candidate["monitors"]:
        if monitor["id"] == ident:
            monitor["enabled"] = not monitor.get("enabled", True)
            new_enabled = monitor["enabled"]
            break
    normalized, error = await _netwatch_commit(
        before, candidate, script_ids, "/diagnose?tab=netwatch"
    )
    if error:
        return error
    _audit_action(
        request, "diagnose.netwatch.toggle",
        f"id={ident} enabled={new_enabled}",
    )
    return back(
        "/diagnose?tab=netwatch",
        ok=f"Netwatch-Monitor {'aktiviert' if new_enabled else 'deaktiviert'}",
    )


@app.post("/diagnose/netwatch/check")
async def diagnose_netwatch_check(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/diagnose?tab=netwatch", err="CSRF-Token ungueltig")
    try:
        result = await run_in_threadpool(json_call, "netwatch-check", timeout=900)
    except HelperError as exc:
        _audit_action(request, "diagnose.netwatch.check", f"error={str(exc)[:160]}")
        return back("/diagnose?tab=netwatch", err=f"Netwatch-Pruefung: {exc}")
    _audit_action(
        request, "diagnose.netwatch.check",
        f"checked={result.get('checked', 0)} up={result.get('up', 0)} down={result.get('down', 0)}",
    )
    return back(
        "/diagnose?tab=netwatch",
        ok=f"Netwatch geprueft: {result.get('checked', 0)} Monitor(e), "
        f"{result.get('up', 0)} up, {result.get('down', 0)} down",
    )


# --------------------------------------------------------------------------
# scripts & cron (admin only via middleware)
# --------------------------------------------------------------------------
def _render_scripts(request: Request, **extra):
    state, errors = scripts_load()
    try:
        runtime_resp = json_call("scripts-runtime", timeout=15)
        runtimes = runtime_resp.get("runtime") or {}
        log_lines = runtime_resp.get("log") or []
        runtime_error = ""
    except HelperError as exc:
        runtimes = {}
        log_lines = []
        runtime_error = str(exc)
    edit_script_id = request.query_params.get("edit_script", "")
    edit_job_id = request.query_params.get("edit_job", "")
    edit_script = next((s for s in state["scripts"] if s["id"] == edit_script_id), None)
    edit_job = next((j for j in state["jobs"] if j["id"] == edit_job_id), None)
    open_dialog = request.query_params.get("dialog", "").strip()
    if open_dialog not in ("script-add", "job-add"):
        open_dialog = ""
    active_tab = request.query_params.get("tab", "scripts")
    if active_tab not in ("scripts", "jobs", "log"):
        active_tab = "scripts"
    if edit_script or open_dialog == "script-add":
        active_tab = "scripts"
    if edit_job or open_dialog == "job-add":
        active_tab = "jobs"
    return page(
        request,
        "scripts.html",
        "Skripte & Cron",
        "scripts",
        active_tab=active_tab,
        scripts=state["scripts"],
        script_names={item["id"]: item["name"] for item in state["scripts"]},
        jobs=state["jobs"],
        runtimes=runtimes,
        script_log=log_lines,
        scripts_errors=errors + ([runtime_error] if runtime_error else []),
        edit_script=edit_script,
        edit_job=edit_job,
        open_dialog=open_dialog,
        **extra,
    )


@app.get("/scripts", response_class=HTMLResponse)
def scripts_page(request: Request):
    return _render_scripts(request)


async def _scripts_commit(before: dict, candidate: dict, error_url: str):
    try:
        normalized = autmod.normalize_scripts_state(candidate)
    except autmod.AutomationError as exc:
        return None, back(error_url, err=str(exc))
    store.save("scripts.json", normalized)
    try:
        await run_in_threadpool(json_call, "scripts-apply", timeout=60)
    except HelperError as exc:
        store.save("scripts.json", before)
        return None, back(error_url, err=f"Skripte/Cron: {exc}")
    return normalized, None


@app.post("/scripts/script/add")
async def scripts_script_add(request: Request):
    form = await request.form()
    add_target = "/scripts?dialog=script-add#script-add"
    if not check_csrf(request.state.session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    before, _ = scripts_load()
    now = int(time.time())
    script = {
        "id": uuid.uuid4().hex[:12],
        "name": str(form.get("name", "")),
        "description": str(form.get("description", "")),
        "body": str(form.get("body", "")),
        "timeout_s": str(form.get("timeout_s", "30") or "30"),
        "created_at": now,
        "updated_at": now,
    }
    candidate = copy.deepcopy(before)
    candidate["scripts"].append(script)
    normalized, error = await _scripts_commit(before, candidate, add_target)
    if error:
        return error
    _audit_action(
        request, "scripts.script.add",
        f"id={script['id']} name={script['name'][:60]}",
    )
    return back("/scripts", ok=f"Skript {script['name']} angelegt und syntaktisch geprueft")


@app.post("/scripts/script/update")
async def scripts_script_update(request: Request):
    form = await request.form()
    ident = str(form.get("id", "")).strip()
    error_url = (
        f"/scripts?edit_script={urllib.parse.quote(ident)}#edit-script"
        if ident
        else "/scripts"
    )
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    before, _ = scripts_load()
    existing = next((s for s in before["scripts"] if s["id"] == ident), None)
    if existing is None:
        return back(error_url, err="Skript nicht gefunden")
    candidate = copy.deepcopy(before)
    updated = {
        **existing,
        "name": str(form.get("name", "")),
        "description": str(form.get("description", "")),
        "body": str(form.get("body", "")),
        "timeout_s": str(form.get("timeout_s", "30") or "30"),
        "updated_at": int(time.time()),
    }
    candidate["scripts"] = [
        updated if item["id"] == ident else item for item in candidate["scripts"]
    ]
    normalized, error = await _scripts_commit(before, candidate, error_url)
    if error:
        return error
    _audit_action(request, "scripts.script.update", f"id={ident}")
    return back("/scripts", ok="Skript gespeichert und syntaktisch geprueft")


@app.post("/scripts/script/delete")
async def scripts_script_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/scripts", err="CSRF-Token ungueltig")
    before, _ = scripts_load()
    ident = str(form.get("id", "")).strip()
    existing = next((s for s in before["scripts"] if s["id"] == ident), None)
    if existing is None:
        return back("/scripts", err="Skript nicht gefunden")
    if any(job.get("script_id") == ident for job in before["jobs"]):
        return back("/scripts", err="Skript wird noch von einem Cron-Job verwendet")
    raw_net = store.load("netwatch.json", autmod.default_netwatch_state())
    if isinstance(raw_net, dict):
        for monitor in raw_net.get("monitors") or []:
            if not isinstance(monitor, dict):
                continue
            if ident in (
                str(monitor.get("up_script_id") or ""),
                str(monitor.get("down_script_id") or ""),
            ):
                return back("/scripts", err="Skript wird noch von einem Netwatch-Monitor verwendet")
    candidate = copy.deepcopy(before)
    candidate["scripts"] = [s for s in candidate["scripts"] if s["id"] != ident]
    normalized, error = await _scripts_commit(before, candidate, "/scripts")
    if error:
        return error
    _audit_action(request, "scripts.script.delete", f"id={ident} name={existing['name'][:60]}")
    return back("/scripts", ok="Skript geloescht")


@app.post("/scripts/job/add")
async def scripts_job_add(request: Request):
    form = await request.form()
    add_target = "/scripts?tab=jobs&dialog=job-add#job-add"
    if not check_csrf(request.state.session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    before, _ = scripts_load()
    job = {
        "id": uuid.uuid4().hex[:12],
        "name": str(form.get("name", "")),
        "description": str(form.get("description", "")),
        "script_id": str(form.get("script_id", "")),
        "schedule": str(form.get("schedule", "")),
        "enabled": form.get("enabled") == "on",
    }
    candidate = copy.deepcopy(before)
    candidate["jobs"].append(job)
    normalized, error = await _scripts_commit(before, candidate, add_target)
    if error:
        return error
    _audit_action(
        request, "scripts.job.add",
        f"id={job['id']} name={job['name'][:50]} schedule={job['schedule'][:60]}",
    )
    return back("/scripts?tab=jobs", ok=f"Cron-Job {job['name']} angelegt")


@app.post("/scripts/job/update")
async def scripts_job_update(request: Request):
    form = await request.form()
    ident = str(form.get("id", "")).strip()
    error_url = (
        f"/scripts?tab=jobs&edit_job={urllib.parse.quote(ident)}#edit-job"
        if ident
        else "/scripts"
    )
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    before, _ = scripts_load()
    existing = next((j for j in before["jobs"] if j["id"] == ident), None)
    if existing is None:
        return back(error_url, err="Cron-Job nicht gefunden")
    candidate = copy.deepcopy(before)
    updated = {
        **existing,
        "name": str(form.get("name", "")),
        "description": str(form.get("description", "")),
        "script_id": str(form.get("script_id", "")),
        "schedule": str(form.get("schedule", "")),
        "enabled": form.get("enabled") == "on",
    }
    candidate["jobs"] = [
        updated if item["id"] == ident else item for item in candidate["jobs"]
    ]
    normalized, error = await _scripts_commit(before, candidate, error_url)
    if error:
        return error
    _audit_action(request, "scripts.job.update", f"id={ident}")
    return back("/scripts?tab=jobs", ok="Cron-Job gespeichert")


@app.post("/scripts/job/delete")
async def scripts_job_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/scripts?tab=jobs", err="CSRF-Token ungueltig")
    before, _ = scripts_load()
    ident = str(form.get("id", "")).strip()
    jobs = [j for j in before["jobs"] if j["id"] != ident]
    if len(jobs) == len(before["jobs"]):
        return back("/scripts?tab=jobs", err="Cron-Job nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["jobs"] = jobs
    normalized, error = await _scripts_commit(before, candidate, "/scripts?tab=jobs")
    if error:
        return error
    _audit_action(request, "scripts.job.delete", f"id={ident}")
    return back("/scripts?tab=jobs", ok="Cron-Job geloescht")


@app.post("/scripts/job/toggle")
async def scripts_job_toggle(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/scripts?tab=jobs", err="CSRF-Token ungueltig")
    before, _ = scripts_load()
    ident = str(form.get("id", "")).strip()
    existing = next((j for j in before["jobs"] if j["id"] == ident), None)
    if existing is None:
        return back("/scripts?tab=jobs", err="Cron-Job nicht gefunden")
    candidate = copy.deepcopy(before)
    for job in candidate["jobs"]:
        if job["id"] == ident:
            job["enabled"] = not bool(job.get("enabled", True))
            new_enabled = job["enabled"]
            break
    normalized, error = await _scripts_commit(before, candidate, "/scripts?tab=jobs")
    if error:
        return error
    _audit_action(request, "scripts.job.toggle", f"id={ident} enabled={new_enabled}")
    return back("/scripts?tab=jobs", ok=f"Cron-Job {'aktiviert' if new_enabled else 'deaktiviert'}")


@app.post("/scripts/run")
async def scripts_run(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/scripts", err="CSRF-Token ungueltig")
    state, _ = scripts_load()
    ident = str(form.get("id", "")).strip()
    script = next((s for s in state["scripts"] if s["id"] == ident), None)
    if script is None:
        return back("/scripts", err="Skript nicht gefunden")
    _audit_action(request, "scripts.run", f"id={ident} name={script['name'][:60]} source=manual")
    try:
        result = await run_in_threadpool(
            json_call,
            "script-run",
            ident,
            "manual",
            timeout=int(script["timeout_s"]) + 25,
        )
    except HelperError as exc:
        return back(f"/scripts?edit_script={urllib.parse.quote(ident)}", err=f"Skript: {exc}")
    return _render_scripts(
        request, run_result=result, run_script_id=ident
    )


# --------------------------------------------------------------------------
# Phase 8: DNS-Filter (Blocklisten, Allowlist, Custom-Regeln)
# --------------------------------------------------------------------------
def _dnsfilter_load() -> tuple[dict, list[str]]:
    errors: list[str] = []
    try:
        raw = store.load(dnsfmod.STATE_FILE, dnsfmod.default_state())
        return dnsfmod.normalize_state(copy.deepcopy(raw)), errors
    except (store.StateError, dnsfmod.DnsFilterError) as exc:
        errors.append(str(exc))
        return dnsfmod.default_state(), errors


def _render_dnsfilter(request: Request, **extra):
    dns_state, dns_errors = _dnsfilter_load()
    try:
        dns_status = json_call("dns-filter-status", timeout=20)
    except HelperError as exc:
        dns_status = {"ok": False, "error": str(exc)}
    return page(
        request,
        "dnsfilter.html",
        "DNS-Filter",
        "dnsfilter",
        dns_state=dns_state,
        dns_errors=dns_errors,
        dns_summary=dnsfmod.summary(dns_state),
        dns_status=dns_status,
        modes=dnsfmod.MODES,
        **extra,
    )


@app.get("/dnsfilter")
def dnsfilter_page(request: Request):
    return RedirectResponse("/dns?tab=filter", status_code=303)


@app.get("/dns", response_class=HTMLResponse)
def dns_page(request: Request):
    active_tab = request.query_params.get("tab", "server")
    if active_tab not in ("server", "filter", "ddns"):
        active_tab = "server"
    edit_dns_id = request.query_params.get("edit_dns", "")
    if edit_dns_id and "tab" not in request.query_params:
        active_tab = "server"
    try:
        status = json_call("interfaces-status", timeout=60)
        server_error = ""
    except HelperError as exc:
        status = None
        server_error = str(exc)
    dns_static = list(status.get("dns_static", [])) if isinstance(status, dict) else []
    edit_dns = next((entry for entry in dns_static if entry.get("id") == edit_dns_id), None)
    dns_interfaces: list[dict] = []
    if isinstance(status, dict):
        interfaces_list = status.get("interfaces", [])
        enslaved = membership_context({"interfaces": interfaces_list})["enslaved"]
        dns_interfaces = [
            item
            for item in interfaces_list
            if item.get("name") not in enslaved
            and item.get("zone") != "wan"
            and item.get("addresses")
        ]
    dns_state, dns_errors = _dnsfilter_load()
    try:
        dns_status = json_call("dns-filter-status", timeout=20)
    except HelperError as exc:
        dns_status = {"ok": False, "error": str(exc)}
    open_dialog = request.query_params.get("dialog", "").strip()
    if open_dialog not in (
        "dns-static-add",
        "dnsfilter-block-add",
        "dnsfilter-allow-add",
        "dnsfilter-source-add",
        "ddns-add",
    ):
        open_dialog = ""
    if open_dialog == "dns-static-add":
        active_tab = "server"
    if open_dialog in ("dnsfilter-block-add", "dnsfilter-allow-add", "dnsfilter-source-add"):
        active_tab = "filter"
    if open_dialog == "ddns-add":
        active_tab = "ddns"
    ddns_ctx = _ddns_context(request)
    return page(
        request,
        "dns.html",
        "DNS",
        "dns",
        active_tab=active_tab,
        open_dialog=open_dialog,
        status=status,
        server_error=server_error,
        dns_static=dns_static,
        edit_dns=edit_dns,
        dns_interfaces=dns_interfaces,
        dns_state=dns_state,
        dns_errors=dns_errors,
        dns_summary=dnsfmod.summary(dns_state),
        dns_status=dns_status,
        modes=dnsfmod.MODES,
        **ddns_ctx,
    )


@app.post("/dns/interface")
async def dns_interface_update(request: Request):
    form, state = await _net_post(request, error_url="/dns?tab=server")
    if form is None:
        return state
    name = str(form.get("iface", "")).strip().lower()
    item = next(
        (entry for entry in state.get("interfaces", []) if entry.get("name") == name),
        None,
    )
    if item is None:
        return back("/dns?tab=server", err=f"Interface {name} nicht gefunden")
    enabled = form.get("dns_enabled") == "on"
    item["dns"] = {"enabled": enabled}
    error = net_save(state)
    if error:
        return back("/dns?tab=server", err=error)
    state_text = "aktiviert" if enabled else "deaktiviert"
    return back(
        "/dns?tab=server",
        ok=f"DNS-Server auf {name} {state_text} - jetzt anwenden",
    )


@app.get("/dhcp", response_class=HTMLResponse)
def dhcp_page(request: Request):
    active_tab = request.query_params.get("tab", "v4")
    if active_tab not in ("v4", "ipv6", "static", "leases"):
        active_tab = "v4"
    edit_lease_id = request.query_params.get("edit_lease", "")
    if edit_lease_id and "tab" not in request.query_params:
        active_tab = "static"
    edit_dhcp = request.query_params.get("edit_dhcp", "").strip().lower()
    edit_dhcp6 = request.query_params.get("edit_dhcp6", "").strip().lower()
    if edit_dhcp and "tab" not in request.query_params:
        active_tab = "v4"
    if edit_dhcp6 and "tab" not in request.query_params:
        active_tab = "ipv6"
    open_dialog = request.query_params.get("dialog", "").strip()
    if open_dialog not in ("dhcp-static-add",):
        open_dialog = ""
    if open_dialog == "dhcp-static-add":
        active_tab = "static"
    try:
        status = json_call("interfaces-status", timeout=60)
        status_error = ""
    except HelperError as exc:
        status = None
        status_error = str(exc)
    try:
        leases_status = json_call("dhcp-leases", timeout=30)
        leases_error = ""
    except HelperError as exc:
        leases_status = None
        leases_error = str(exc)
    dhcp_static: list[dict] = []
    edit_lease = None
    dhcp_config_interfaces: list[dict] = []
    dhcp_server_interfaces: list[dict] = []
    ipv6_server_interfaces: list[dict] = []
    wan_interfaces: list[dict] = []
    if isinstance(status, dict):
        interfaces_list = status.get("interfaces", [])
        enslaved = membership_context({"interfaces": interfaces_list})["enslaved"]
        wan_interfaces = [
            item
            for item in interfaces_list
            if item.get("zone") == "wan" and item.get("name") not in enslaved
        ]
        dhcp_static = list(status.get("dhcp_static", []))
        edit_lease = next(
            (entry for entry in dhcp_static if entry.get("id") == edit_lease_id), None
        )
        dhcp_config_interfaces = [
            item
            for item in interfaces_list
            if item.get("name") not in enslaved
            and item.get("zone") != "wan"
            and any(":" not in value for value in (item.get("addresses") or []))
        ]
        dhcp_server_interfaces = [
            item
            for item in dhcp_config_interfaces
            if (item.get("dhcp_server") or {}).get("enabled")
        ]
        ipv6_server_interfaces = [
            item
            for item in interfaces_list
            if item.get("name") not in enslaved
            and any(":" in value for value in (item.get("addresses") or []))
        ]
    return page(
        request,
        "dhcp.html",
        "DHCP",
        "dhcp",
        active_tab=active_tab,
        status=status,
        status_error=status_error,
        dhcp_static=dhcp_static,
        edit_lease=edit_lease,
        dhcp_config_interfaces=dhcp_config_interfaces,
        dhcp_server_interfaces=dhcp_server_interfaces,
        ipv6_server_interfaces=ipv6_server_interfaces,
        wan_interfaces=wan_interfaces,
        leases_status=leases_status,
        leases_error=leases_error,
        edit_dhcp=edit_dhcp,
        edit_dhcp6=edit_dhcp6,
        open_dialog=open_dialog,
    )


@app.post("/dhcp/interface")
async def dhcp_interface_update(request: Request):
    pre_form = await request.form()
    name_pre = str(pre_form.get("iface", "")).strip().lower()
    error_url = (
        f"/dhcp?tab=v4&edit_dhcp={urllib.parse.quote(name_pre)}#edit-dhcp-{name_pre.replace('.', '-')}"
        if name_pre
        else "/dhcp?tab=v4"
    )
    form, state = await _net_post(request, error_url=error_url)
    if form is None:
        return state
    name = str(form.get("iface", "")).strip().lower()
    item = next(
        (entry for entry in state.get("interfaces", []) if entry.get("name") == name),
        None,
    )
    if item is None:
        return back(error_url, err=f"Interface {name} nicht gefunden")
    item["dhcp_server"] = dhcp_from_form(form)
    error = net_save(state)
    if error:
        return back(error_url, err=error)
    return back(
        "/dhcp?tab=v4",
        ok=f"DHCP-Server für {name} gespeichert - jetzt anwenden",
    )


# --------------------------------------------------------------------------
# Phase 40: IP blocklists (fetched feeds -> nftables drop sets)
# --------------------------------------------------------------------------
def _blocklists_load() -> tuple[dict, list[str]]:
    errors: list[str] = []
    try:
        raw = store.load(blmod.STATE_FILE, blmod.default_state())
        return blmod.normalize_state(copy.deepcopy(raw)), errors
    except (store.StateError, blmod.BlocklistError) as exc:
        errors.append(str(exc))
        return blmod.default_state(), errors


async def _blocklists_commit(
    before: dict, candidate: dict, error_url: str = "/blocklists"
):
    try:
        normalized = blmod.normalize_state(candidate)
    except blmod.BlocklistError as exc:
        return None, back(error_url, err=str(exc))
    store.save(blmod.STATE_FILE, normalized)
    try:
        result = await run_in_threadpool(json_call, "firewall-apply", timeout=120)
        if not isinstance(result, dict) or not result.get("ok", True):
            raise HelperError(str((result or {}).get("error") or "Firewall-Apply fehlgeschlagen"))
    except HelperError as exc:
        store.save(blmod.STATE_FILE, before)
        try:
            await run_in_threadpool(json_call, "firewall-apply", timeout=120)
        except HelperError:
            pass
        return None, back(error_url, err=f"Blocklisten: {exc}")
    return normalized, None


@app.get("/blocklists", response_class=HTMLResponse)
def blocklists_page(request: Request):
    bl_state, bl_errors = _blocklists_load()
    configured_urls = {entry.get("url") for entry in bl_state.get("lists", [])}
    available_presets = [p for p in blmod.PRESETS if p["url"] not in configured_urls]
    open_dialog = request.query_params.get("dialog", "").strip()
    if open_dialog not in ("bl-add",):
        open_dialog = ""
    return page(
        request,
        "blocklists.html",
        "Blocklisten",
        "blocklists",
        bl_state=bl_state,
        bl_errors=bl_errors,
        bl_summary=blmod.summary(bl_state),
        presets=available_presets,
        open_dialog=open_dialog,
    )


@app.post("/blocklists/add")
async def blocklists_add(request: Request):
    form = await request.form()
    add_target = "/blocklists?dialog=bl-add#bl-add"
    if not check_csrf(request.state.session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    before, errors = _blocklists_load()
    if errors:
        return back(add_target, err=f"Blocklisten-State ungueltig: {errors[0]}")
    source = {
        "id": uuid.uuid4().hex[:12],
        "name": str(form.get("name", "")),
        "description": str(form.get("description", "")),
        "url": str(form.get("url", "")),
        "family": str(form.get("family", "ipv4")),
        "enabled": form.get("enabled") == "on",
        "updated_at": 0,
        "error": "",
        "skipped": 0,
        "truncated": False,
        "entries": [],
    }
    candidate = copy.deepcopy(before)
    candidate.setdefault("lists", []).append(source)
    normalized, error = await _blocklists_commit(before, candidate, add_target)
    if error:
        return error
    item = next((entry for entry in normalized["lists"] if entry["id"] == source["id"]), source)
    _audit_action(
        request,
        "blocklists.add",
        f"id={item['id']} name={item['name'][:60]} family={item['family']}",
    )
    return back(
        "/blocklists",
        ok=f"Blockliste {item['name']} angelegt - mit 'Quellen aktualisieren' laden",
    )


@app.post("/blocklists/toggle")
async def blocklists_toggle(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/blocklists", err="CSRF-Token ungueltig")
    ident = str(form.get("id", "")).strip()
    before, errors = _blocklists_load()
    if errors:
        return back("/blocklists", err=f"Blocklisten-State ungueltig: {errors[0]}")
    existing = next((entry for entry in before.get("lists", []) if entry.get("id") == ident), None)
    if existing is None:
        return back("/blocklists", err="Blockliste nicht gefunden")
    candidate = copy.deepcopy(before)
    for entry in candidate["lists"]:
        if entry.get("id") == ident:
            entry["enabled"] = not entry.get("enabled", True)
            new_enabled = entry["enabled"]
            break
    normalized, error = await _blocklists_commit(before, candidate)
    if error:
        return error
    _audit_action(request, "blocklists.toggle", f"id={ident} enabled={int(new_enabled)}")
    return back(
        "/blocklists",
        ok=f"Blockliste {'aktiviert' if new_enabled else 'deaktiviert'}",
    )


@app.post("/blocklists/delete")
async def blocklists_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/blocklists", err="CSRF-Token ungueltig")
    ident = str(form.get("id", "")).strip()
    before, errors = _blocklists_load()
    if errors:
        return back("/blocklists", err=f"Blocklisten-State ungueltig: {errors[0]}")
    remaining = [entry for entry in before.get("lists", []) if entry.get("id") != ident]
    if len(remaining) == len(before.get("lists", [])):
        return back("/blocklists", err="Blockliste nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["lists"] = remaining
    normalized, error = await _blocklists_commit(before, candidate)
    if error:
        return error
    _audit_action(request, "blocklists.delete", f"id={ident}")
    return back("/blocklists", ok="Blockliste geloescht")


@app.post("/blocklists/update")
async def blocklists_update(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/blocklists", err="CSRF-Token ungueltig")
    before, errors = _blocklists_load()
    if errors:
        return back("/blocklists", err=f"Blocklisten-State ungueltig: {errors[0]}")
    targets = [entry for entry in before.get("lists", []) if entry.get("enabled", True)]
    if not targets:
        return back("/blocklists", err="Keine aktiven Blocklisten zum Aktualisieren")
    try:
        result = await run_in_threadpool(json_call, "blocklist-update", timeout=600)
    except HelperError as exc:
        return back("/blocklists", err=f"Blocklisten aktualisieren: {exc}")
    if not isinstance(result, dict) or not result.get("ok"):
        detail = str((result or {}).get("error") or "fehlgeschlagen")[:200]
        return back("/blocklists", err=f"Blocklisten aktualisieren: {detail}")
    _audit_action(
        request,
        "blocklists.update",
        f"updated={result.get('updated', 0)} failed={result.get('failed', 0)}",
    )
    return back(
        "/blocklists",
        ok=(
            f"Blocklisten aktualisiert: {result.get('updated', 0)} Quelle(n) geladen, "
            f"{result.get('failed', 0)} Fehler"
        ),
    )


# --------------------------------------------------------------------------
# Geo-IP country filter
# --------------------------------------------------------------------------
def _geoip_load() -> tuple[dict, list[str]]:
    errors: list[str] = []
    try:
        raw = store.load(geomod.STATE_FILE, geomod.default_state())
        return geomod.normalize_state(copy.deepcopy(raw)), errors
    except (store.StateError, geomod.GeoIpError) as exc:
        errors.append(str(exc))
        return geomod.default_state(), errors


async def _geoip_commit(before: dict, candidate: dict):
    try:
        normalized = geomod.normalize_state(candidate)
    except geomod.GeoIpError as exc:
        return None, back("/geoip", err=str(exc))
    store.save(geomod.STATE_FILE, normalized)
    try:
        result = await run_in_threadpool(json_call, "firewall-apply", timeout=120)
        if not isinstance(result, dict) or not result.get("ok", True):
            raise HelperError(str((result or {}).get("error") or "Firewall-Apply fehlgeschlagen"))
    except HelperError as exc:
        store.save(geomod.STATE_FILE, before)
        try:
            await run_in_threadpool(json_call, "firewall-apply", timeout=120)
        except HelperError:
            pass
        return None, back("/geoip", err=f"Geo-IP: {exc}")
    return normalized, None


@app.get("/geoip", response_class=HTMLResponse)
def geoip_page(request: Request):
    geo_state, geo_errors = _geoip_load()
    selected = set(geo_state.get("countries") or [])
    geo_summary = geomod.summary(geo_state)
    geo_warnings: list[str] = []
    if geo_state.get("countries") and not geo_state.get("enabled"):
        geo_warnings.append(
            "Geo-IP ist deaktiviert: Häkchen 'Geo-IP-Filter aktiv' setzen und speichern, damit die Regeln wirken."
        )
    if geo_state.get("enabled") and not geo_state.get("countries"):
        geo_warnings.append("Geo-IP ist aktiv, aber es sind keine Länder ausgewählt.")
    if (
        geo_state.get("enabled")
        and geo_state.get("countries")
        and geo_summary.get("entries_ipv4", 0) + geo_summary.get("entries_ipv6", 0) == 0
    ):
        geo_warnings.append(
            "Für die ausgewählten Länder sind noch keine Netze geladen - bitte 'Geo-IP aktualisieren' ausführen."
        )
    elif (
        geo_state.get("enabled")
        and geo_state.get("countries")
        and geo_state.get("mode") == "allow"
    ):
        missing_families = [
            family
            for family, key in (("IPv4", "entries_ipv4"), ("IPv6", "entries_ipv6"))
            if geo_summary.get(key, 0) == 0
        ]
        if missing_families:
            geo_warnings.append(
                "Allowlist: Für "
                + " und ".join(missing_families)
                + " sind noch keine Netze geladen - diese IP-Familie bleibt bis 'Geo-IP aktualisieren' ungefiltert."
            )
    choices = geomod.country_choices(i18n.get_request_language(request))
    known = {item["code"] for item in choices}
    for code in sorted(selected - known):
        choices.append(
            {"code": code, "name": code.upper(), "search": f"{code.upper()} {code}"}
        )
    choices.sort(key=lambda item: item["name"].casefold())
    return page(
        request,
        "geoip.html",
        "Geo-IP",
        "geoip",
        geo_state=geo_state,
        geo_summary=geo_summary,
        geo_errors=geo_errors,
        geo_warnings=geo_warnings,
        countries=[
            {
                "code": item["code"],
                "name": item["name"],
                "search": item.get("search") or f"{item['name']} {item['code']}",
                "selected": item["code"] in selected,
            }
            for item in choices
        ],
        selected_countries=selected,
    )


@app.post("/geoip/settings")
async def geoip_settings(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/geoip", err="CSRF-Token ungueltig")
    before, errors = _geoip_load()
    if errors:
        return back("/geoip", err=f"Geo-IP-State ungueltig: {errors[0]}")
    selected: list[str] = []
    for value in form.getlist("countries"):
        try:
            code = geomod.normalize_country(value)
        except geomod.GeoIpError as exc:
            return back("/geoip", err=str(exc))
        if code not in selected:
            selected.append(code)
    try:
        mode = geomod.normalize_mode(
            form.get("mode", before.get("mode", geomod.DEFAULT_MODE))
        )
        if "whitelist" in form:
            whitelist = geomod.parse_whitelist(form.get("whitelist", ""))
        else:
            whitelist = list(before.get("whitelist") or [])
    except geomod.GeoIpError as exc:
        return back("/geoip", err=str(exc))
    candidate = copy.deepcopy(before)
    candidate["enabled"] = form.get("enabled") == "on"
    candidate["mode"] = mode
    candidate["whitelist"] = whitelist
    candidate["countries"] = sorted(selected)
    if candidate["enabled"] and mode == "allow" and not candidate["countries"]:
        return back("/geoip", err="Allowlist-Modus benoetigt mindestens ein ausgewaehltes Land")
    feeds = candidate.get("feeds") if isinstance(candidate.get("feeds"), dict) else {}
    candidate["feeds"] = {
        code: feeds.get(code, geomod.new_country_feed()) for code in candidate["countries"]
    }
    normalized, error = await _geoip_commit(before, candidate)
    if error:
        return error
    _audit_action(
        request,
        "geoip.settings",
        f"enabled={int(normalized['enabled'])} mode={normalized['mode']} "
        f"whitelist={len(normalized.get('whitelist') or [])} "
        f"countries={','.join(normalized['countries'])[:160]}",
    )
    mode_label = "Allowlist" if normalized["mode"] == "allow" else "Blocklist"
    message = (
        f"Geo-IP-Einstellungen gespeichert ({len(normalized['countries'])} Laender, "
        f"Whitelist {len(normalized.get('whitelist') or [])}, "
        f"{mode_label}, {'aktiv' if normalized['enabled'] else 'deaktiviert'})"
    )
    if normalized["enabled"] and normalized["countries"]:
        feeds = normalized.get("feeds") if isinstance(normalized.get("feeds"), dict) else {}
        missing = [
            code
            for code in normalized["countries"]
            if not ((feeds.get(code) or {}).get("ipv4") or (feeds.get(code) or {}).get("ipv6"))
        ]
        if missing:
            try:
                result = await run_in_threadpool(
                    json_call, "geoip-update", timeout=600, input_text="missing"
                )
            except HelperError as exc:
                return back(
                    "/geoip",
                    err=f"Geo-IP-Einstellungen gespeichert, aber Feed-Aktualisierung fehlgeschlagen: {exc}",
                )
            if not isinstance(result, dict) or not result.get("ok"):
                detail = str((result or {}).get("error") or "fehlgeschlagen")[:200]
                return back(
                    "/geoip",
                    err=f"Geo-IP-Einstellungen gespeichert, aber Feed-Aktualisierung fehlgeschlagen: {detail}",
                )
            _audit_action(
                request,
                "geoip.update",
                f"mode=missing updated={result.get('updated', 0)} failed={result.get('failed', 0)}",
            )
            message = (
                f"Geo-IP-Einstellungen gespeichert und {result.get('updated', 0)} Feed(s) geladen"
            )
            if result.get("failed"):
                message += f", {result.get('failed', 0)} Fehler"
            if not result.get("updated") and result.get("failed"):
                return back("/geoip", err=message)
            return back("/geoip", ok=message)
    return back("/geoip", ok=message)


@app.post("/geoip/update")
async def geoip_update(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/geoip", err="CSRF-Token ungueltig")
    before, errors = _geoip_load()
    if errors:
        return back("/geoip", err=f"Geo-IP-State ungueltig: {errors[0]}")
    if not before.get("countries"):
        return back("/geoip", err="Keine Laender fuer den Geo-IP-Filter ausgewaehlt")
    try:
        result = await run_in_threadpool(json_call, "geoip-update", timeout=600)
    except HelperError as exc:
        return back("/geoip", err=f"Geo-IP aktualisieren: {exc}")
    if not isinstance(result, dict) or not result.get("ok"):
        detail = str((result or {}).get("error") or "fehlgeschlagen")[:200]
        return back("/geoip", err=f"Geo-IP aktualisieren: {detail}")
    _audit_action(
        request,
        "geoip.update",
        f"updated={result.get('updated', 0)} failed={result.get('failed', 0)}",
    )
    return back(
        "/geoip",
        ok=(
            f"Geo-IP aktualisiert: {result.get('updated', 0)} Feed(s) geladen, "
            f"{result.get('failed', 0)} Fehler"
        ),
    )


async def _dnsfilter_commit(
    before: dict, candidate: dict, error_url: str = "/dns?tab=filter"
):
    try:
        normalized = dnsfmod.normalize_state(candidate)
    except dnsfmod.DnsFilterError as exc:
        return None, back(error_url, err=str(exc))
    store.save(dnsfmod.STATE_FILE, normalized)
    try:
        await run_in_threadpool(json_call, "dns-filter-apply", timeout=1800)
    except HelperError as exc:
        store.save(dnsfmod.STATE_FILE, before)
        return None, back(error_url, err=f"DNS-Filter: {exc}")
    return normalized, None


@app.post("/dnsfilter/settings")
async def dnsfilter_settings(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/dns?tab=filter", err="CSRF-Token ungueltig")
    before, _ = _dnsfilter_load()
    mode = str(form.get("mode", "nullip")).strip().lower()
    enabled = form.get("enabled") == "on"
    candidate = copy.deepcopy(before)
    candidate["mode"] = mode
    candidate["enabled"] = enabled
    normalized, error = await _dnsfilter_commit(before, candidate)
    if error:
        return error
    _audit_action(
        request,
        "dnsfilter.settings",
        f"enabled={int(normalized['enabled'])} mode={normalized['mode']}",
    )
    return back(
        "/dns?tab=filter",
        ok=f"DNS-Filter gespeichert ({'aktiv' if normalized['enabled'] else 'deaktiviert'}, "
        f"Modus {normalized['mode']})",
    )


@app.post("/dnsfilter/custom/add")
async def dnsfilter_custom_add(request: Request):
    form = await request.form()
    kind = str(form.get("kind", "block")).strip().lower()
    if kind not in ("block", "allow"):
        return back("/dns?tab=filter", err="Listentyp muss block oder allow sein")
    add_target = (
        "/dns?tab=filter&dialog=dnsfilter-block-add#dnsfilter-block-add"
        if kind == "block"
        else "/dns?tab=filter&dialog=dnsfilter-allow-add#dnsfilter-allow-add"
    )
    if not check_csrf(request.state.session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    try:
        domains = dnsfmod.parse_domain_input(
            form.get("domains", ""),
            "Blockdomain" if kind == "block" else "Allow-Domain",
        )
    except dnsfmod.DnsFilterError as exc:
        return back(add_target, err=str(exc))
    before, _ = _dnsfilter_load()
    key = "custom_block" if kind == "block" else "custom_allow"
    candidate = copy.deepcopy(before)
    candidate[key] = sorted(set(candidate[key]) | set(domains))
    normalized, error = await _dnsfilter_commit(before, candidate, add_target)
    if error:
        return error
    _audit_action(
        request,
        "dnsfilter.custom.add",
        f"kind={kind} count={len(domains)} first={domains[0][:80]}",
    )
    label = "Blockliste" if kind == "block" else "Allowlist"
    return back("/dns?tab=filter", ok=f"{len(domains)} Domain(s) zur {label} hinzugefuegt")


@app.post("/dnsfilter/custom/delete")
async def dnsfilter_custom_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/dns?tab=filter", err="CSRF-Token ungueltig")
    kind = str(form.get("kind", "block")).strip().lower()
    if kind not in ("block", "allow"):
        return back("/dns?tab=filter", err="Listentyp muss block oder allow sein")
    try:
        domain = dnsfmod.normalize_domain(form.get("domain", ""), "Domain")
    except dnsfmod.DnsFilterError as exc:
        return back("/dns?tab=filter", err=str(exc))
    before, _ = _dnsfilter_load()
    key = "custom_block" if kind == "block" else "custom_allow"
    if domain not in before[key]:
        return back("/dns?tab=filter", err=f"Domain {domain} ist nicht in der Liste")
    candidate = copy.deepcopy(before)
    candidate[key] = [item for item in candidate[key] if item != domain]
    normalized, error = await _dnsfilter_commit(before, candidate)
    if error:
        return error
    _audit_action(request, "dnsfilter.custom.delete", f"kind={kind} domain={domain[:100]}")
    return back("/dns?tab=filter", ok=f"Domain {domain} entfernt")


@app.post("/dnsfilter/source/add")
async def dnsfilter_source_add(request: Request):
    form = await request.form()
    add_target = "/dns?tab=filter&dialog=dnsfilter-source-add#dnsfilter-source-add"
    if not check_csrf(request.state.session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    before, _ = _dnsfilter_load()
    source = {
        "id": uuid.uuid4().hex[:12],
        "name": str(form.get("name", "")),
        "description": str(form.get("description", "")),
        "url": str(form.get("url", "")),
        "enabled": form.get("enabled") == "on",
        "updated_at": 0,
        "error": "",
        "domains": [],
        "domains_file": "",
        "domain_count": 0,
    }
    candidate = copy.deepcopy(before)
    candidate["sources"].append(source)
    normalized, error = await _dnsfilter_commit(before, candidate, add_target)
    if error:
        return error
    _audit_action(
        request,
        "dnsfilter.source.add",
        f"id={source['id']} name={source['name'][:60]}",
    )
    return back(
        "/dns?tab=filter",
        ok=f"Quelle {source['name']} angelegt - mit 'Quellen aktualisieren' laden",
    )


@app.post("/dnsfilter/source/delete")
async def dnsfilter_source_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/dns?tab=filter", err="CSRF-Token ungueltig")
    ident = str(form.get("id", "")).strip()
    before, _ = _dnsfilter_load()
    remaining = [s for s in before["sources"] if s["id"] != ident]
    if len(remaining) == len(before["sources"]):
        return back("/dns?tab=filter", err="Quelle nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["sources"] = remaining
    normalized, error = await _dnsfilter_commit(before, candidate)
    if error:
        return error
    _audit_action(request, "dnsfilter.source.delete", f"id={ident}")
    return back("/dns?tab=filter", ok="Quelle geloescht")


@app.post("/dnsfilter/source/toggle")
async def dnsfilter_source_toggle(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/dns?tab=filter", err="CSRF-Token ungueltig")
    ident = str(form.get("id", "")).strip()
    before, _ = _dnsfilter_load()
    existing = next((s for s in before["sources"] if s["id"] == ident), None)
    if existing is None:
        return back("/dns?tab=filter", err="Quelle nicht gefunden")
    candidate = copy.deepcopy(before)
    for source in candidate["sources"]:
        if source["id"] == ident:
            source["enabled"] = not source.get("enabled", True)
            new_enabled = source["enabled"]
            break
    normalized, error = await _dnsfilter_commit(before, candidate)
    if error:
        return error
    _audit_action(
        request,
        "dnsfilter.source.toggle",
        f"id={ident} enabled={int(new_enabled)}",
    )
    return back(
        "/dns?tab=filter",
        ok=f"Quelle {'aktiviert' if new_enabled else 'deaktiviert'}",
    )


@app.post("/dnsfilter/update")
async def dnsfilter_update(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/dns?tab=filter", err="CSRF-Token ungueltig")
    try:
        start_result = await run_in_threadpool(
            json_call, "dns-filter-update-start", timeout=30
        )
    except HelperError as exc:
        _audit_action(request, "dnsfilter.update.start", f"error={str(exc)[:160]}")
        return back(
            "/dns?tab=filter",
            err=f"Quellen-Update konnte nicht gestartet werden: {exc}",
        )
    job = start_result.get("job") if isinstance(start_result, dict) else None
    if not isinstance(job, dict):
        job = {}
    job_id = str(job.get("id") or "")
    if not start_result.get("started", False):
        _audit_action(request, "dnsfilter.update.start", f"already_running job={job_id}")
        return back(
            "/dns?tab=filter",
            ok="Quellen-Update läuft bereits im Hintergrund",
        )
    _audit_action(
        request,
        "dnsfilter.update.start",
        f"job={job_id} sources={int(job.get('sources_total') or 0)}",
    )
    return back(
        "/dns?tab=filter",
        ok="Quellen-Update im Hintergrund gestartet – Status wird automatisch aktualisiert",
    )


@app.get("/dnsfilter/update/status")
async def dnsfilter_update_status(request: Request):
    try:
        result = await run_in_threadpool(
            json_call, "dns-filter-update-status", timeout=20
        )
    except HelperError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=503)
    job = result.get("job") if isinstance(result, dict) else None
    return JSONResponse({"ok": True, "job": job, "now": int(time.time())})


# --------------------------------------------------------------------------
# Phase 9: Ueberwachung (SNMP, Remote-Syslog, Webhook-Alarme)
# --------------------------------------------------------------------------
async def _monitoring_commit(
    request: Request,
    before: dict,
    candidate: dict,
    audit_action: str,
    audit_detail: str,
    error_url: str = "/system?tab=monitoring",
):
    try:
        normalized = monmod.normalize_state(candidate)
    except monmod.MonitoringError as exc:
        return None, back(error_url, err=str(exc))
    store.save(monmod.STATE_FILE, normalized)
    try:
        await run_in_threadpool(
            json_call,
            "monitoring-apply",
            timeout=480,
            input_text=json.dumps({"previous": before}),
        )
    except HelperError as exc:
        store.save(monmod.STATE_FILE, before)
        return None, back(error_url, err=f"Ueberwachung: {exc}")
    _audit_action(request, audit_action, audit_detail)
    return normalized, None


@app.post("/system/monitoring/snmp")
async def system_monitoring_snmp(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=monitoring", err="CSRF-Token ungueltig")
    before, _ = monitoring_load()
    try:
        networks = monmod.parse_networks_input(form.get("allowed", ""))
    except monmod.MonitoringError as exc:
        return back("/system?tab=monitoring", err=str(exc))
    candidate = copy.deepcopy(before)
    candidate["snmp"] = {
        "enabled": form.get("enabled") == "on",
        "community": str(form.get("community", "")),
        "allowed_networks": networks,
        "contact": str(form.get("contact", "")),
        "location": str(form.get("location", "")),
    }
    normalized, error = await _monitoring_commit(
        request,
        before,
        candidate,
        "system.monitoring.snmp",
        f"enabled={int(candidate['snmp']['enabled'])} networks={len(networks)}",
    )
    if error:
        return error
    return back(
        "/system?tab=monitoring",
        ok=f"SNMP gespeichert ({'aktiv' if normalized['snmp']['enabled'] else 'deaktiviert'}, "
        f"{len(normalized['snmp']['allowed_networks'])} erlaubte Netze)",
    )


def _form_values(form, name: str) -> list:
    if hasattr(form, "getlist"):
        return list(form.getlist(name))
    raw = form.get(name)
    if isinstance(raw, list):
        return list(raw)
    return [raw] if raw else []


def _syslog_target_from_form(form, existing: dict | None = None) -> dict:
    kind = str(form.get("kind") or "syslog").strip().lower()
    if kind in ("default", "standard"):
        kind = "syslog"
    elif kind in ("scutarius-custos", "scutarius_custos"):
        kind = "custos"
    source_field = "custos_sources" if kind == "custos" else "sources"
    sources = _form_values(form, source_field)
    if kind == "custos" and not sources:
        # Allow API/legacy callers that still send the generic sources field.
        sources = _form_values(form, "sources")
    default_proto = "tcp" if kind == "custos" else "udp"
    return {
        "id": str(form.get("id") or (existing or {}).get("id") or uuid.uuid4().hex[:12]),
        "name": str(form.get("name", "")),
        "kind": kind,
        "enabled": form.get("enabled") == "on",
        "host": str(form.get("host", "")),
        "port": str(form.get("port", "514") or "514"),
        "proto": str(form.get("proto") or default_proto),
        "sources": sources,
    }


def _syslog_target_label(target: dict) -> str:
    return f"{target.get('name') or target.get('host')} ({target.get('host')}:{target.get('port')}/{target.get('proto')})"


@app.post("/system/monitoring/syslog")
async def system_monitoring_syslog(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=monitoring", err="CSRF-Token ungueltig")
    before, _ = monitoring_load()
    candidate = copy.deepcopy(before)
    target = _syslog_target_from_form(form)
    candidate["syslog"] = {"targets": [target]}
    normalized, error = await _monitoring_commit(
        request,
        before,
        candidate,
        "system.monitoring.syslog",
        f"enabled={int(target['enabled'])} kind={target.get('kind', 'syslog')} "
        f"host={target['host'][:80]} "
        f"port={target['port']} proto={target['proto']} sources={','.join(target['sources'])}",
    )
    if error:
        return error
    syslog = normalized["syslog"]
    active = monmod.syslog_enabled(normalized)
    return back(
        "/system?tab=monitoring",
        ok=f"Remote-Syslog gespeichert ({'aktiv: ' + _syslog_target_label(target) if active else 'deaktiviert'})",
    )


@app.post("/system/monitoring/syslog/add")
async def system_monitoring_syslog_add(request: Request):
    error_url = "/system?tab=monitoring&dialog=syslog-add#syslog-add"
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    before, _ = monitoring_load()
    candidate = copy.deepcopy(before)
    target = _syslog_target_from_form(form)
    candidate["syslog"]["targets"].append(target)
    normalized, error = await _monitoring_commit(
        request,
        before,
        candidate,
        "system.monitoring.syslog.add",
        f"id={target['id']} kind={target.get('kind', 'syslog')} host={target['host'][:80]} "
        f"port={target['port']} proto={target['proto']} "
        f"sources={','.join(target['sources'])}",
        error_url=error_url,
    )
    if error:
        return error
    saved = next(
        (t for t in normalized["syslog"]["targets"] if t.get("id") == target["id"]), target
    )
    return back(
        "/system?tab=monitoring",
        ok=f"Remote-Syslog-Ziel {_syslog_target_label(saved)} gespeichert",
    )


@app.post("/system/monitoring/syslog/update")
async def system_monitoring_syslog_update(request: Request):
    form = await request.form()
    target_id = str(form.get("id", "")).strip()
    error_url = (
        f"/system?tab=monitoring&edit_syslog={urllib.parse.quote(target_id)}#edit-syslog"
        if target_id
        else "/system?tab=monitoring"
    )
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    before, _ = monitoring_load()
    targets = before["syslog"]["targets"]
    existing = next((t for t in targets if t.get("id") == target_id), None)
    if existing is None:
        return back("/system?tab=monitoring", err="Remote-Syslog-Ziel nicht gefunden")
    candidate = copy.deepcopy(before)
    updated = _syslog_target_from_form(form, existing)
    updated["id"] = target_id
    candidate["syslog"]["targets"] = [
        updated if t.get("id") == target_id else t for t in targets
    ]
    normalized, error = await _monitoring_commit(
        request,
        before,
        candidate,
        "system.monitoring.syslog.update",
        f"id={target_id} kind={updated.get('kind', 'syslog')} host={updated['host'][:80]} "
        f"port={updated['port']} proto={updated['proto']} "
        f"sources={','.join(updated['sources'])}",
        error_url=error_url,
    )
    if error:
        return error
    saved = next(
        (t for t in normalized["syslog"]["targets"] if t.get("id") == target_id), updated
    )
    return back(
        "/system?tab=monitoring",
        ok=f"Remote-Syslog-Ziel {_syslog_target_label(saved)} gespeichert",
    )


@app.post("/system/monitoring/syslog/delete")
async def system_monitoring_syslog_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=monitoring", err="CSRF-Token ungueltig")
    target_id = str(form.get("id", "")).strip()
    before, _ = monitoring_load()
    existing = next(
        (t for t in before["syslog"]["targets"] if t.get("id") == target_id), None
    )
    if existing is None:
        return back("/system?tab=monitoring", err="Remote-Syslog-Ziel nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["syslog"]["targets"] = [
        t for t in before["syslog"]["targets"] if t.get("id") != target_id
    ]
    _normalized, error = await _monitoring_commit(
        request,
        before,
        candidate,
        "system.monitoring.syslog.delete",
        f"id={target_id} host={existing['host'][:80]}",
    )
    if error:
        return error
    return back(
        "/system?tab=monitoring",
        ok=f"Remote-Syslog-Ziel {_syslog_target_label(existing)} entfernt",
    )


@app.post("/system/monitoring/syslog/toggle")
async def system_monitoring_syslog_toggle(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=monitoring", err="CSRF-Token ungueltig")
    target_id = str(form.get("id", "")).strip()
    before, _ = monitoring_load()
    existing = next(
        (t for t in before["syslog"]["targets"] if t.get("id") == target_id), None
    )
    if existing is None:
        return back("/system?tab=monitoring", err="Remote-Syslog-Ziel nicht gefunden")
    candidate = copy.deepcopy(before)
    new_enabled = not bool(existing.get("enabled", True))
    for target in candidate["syslog"]["targets"]:
        if target.get("id") == target_id:
            target["enabled"] = new_enabled
    _normalized, error = await _monitoring_commit(
        request,
        before,
        candidate,
        "system.monitoring.syslog.toggle",
        f"id={target_id} enabled={int(new_enabled)}",
    )
    if error:
        return error
    return back(
        "/system?tab=monitoring",
        ok=f"Remote-Syslog-Ziel {_syslog_target_label(existing)} {'aktiviert' if new_enabled else 'deaktiviert'}",
    )


@app.post("/system/monitoring/webhook")
async def system_monitoring_webhook(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=monitoring", err="CSRF-Token ungueltig")
    before, _ = monitoring_load()
    if form.get("clear_secret") == "on":
        secret = ""
    else:
        supplied = str(form.get("secret", ""))
        secret = supplied if supplied else before["webhook"]["secret"]
    candidate = copy.deepcopy(before)
    candidate["webhook"] = {
        "enabled": form.get("enabled") == "on",
        "url": str(form.get("url", "")),
        "secret": secret,
        "events": {
            name: form.get(f"event_{name}") == "on"
            for name in monmod.WEBHOOK_EVENTS
        },
    }
    normalized, error = await _monitoring_commit(
        request,
        before,
        candidate,
        "system.monitoring.webhook",
        f"enabled={int(candidate['webhook']['enabled'])} events="
        + ",".join(name for name, on in candidate["webhook"]["events"].items() if on),
    )
    if error:
        return error
    webhook = normalized["webhook"]
    return back(
        "/system?tab=monitoring",
        ok=f"Webhook gespeichert ({'aktiv' if webhook['enabled'] else 'deaktiviert'})",
    )


@app.post("/system/monitoring/webhook/test")
async def system_monitoring_webhook_test(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=monitoring", err="CSRF-Token ungueltig")
    try:
        result = await run_in_threadpool(json_call, "webhook-test", timeout=20)
    except HelperError as exc:
        _audit_action(request, "system.monitoring.webhook.test", f"error={str(exc)[:160]}")
        return back("/system?tab=monitoring", err=str(exc))
    _audit_action(
        request,
        "system.monitoring.webhook.test",
        f"status={result.get('status', '-')}",
    )
    return back(
        "/system?tab=monitoring",
        ok=f"Webhook-Test erfolgreich (HTTP {result.get('status', '?')})",
    )


# --------------------------------------------------------------------------
# Phase 95: Cluster (VRRP, Config-/Lease-/Fail2ban-Sync, conntrackd)
# --------------------------------------------------------------------------
@app.post("/system/cluster")
async def system_cluster_save(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=cluster", err="CSRF-Token ungueltig")
    candidate = {
        "enabled": form.get("enabled") == "on",
        "node_id": str(form.get("node_id", "")).strip(),
        "role": str(form.get("role", "primary")).strip(),
        "peer_host": str(form.get("peer_host", "")).strip(),
        "peer_port": str(form.get("peer_port", "22") or "22"),
        "sync_interface": str(form.get("sync_interface", "lan0")).strip(),
        "sync_local_ip": str(form.get("sync_local_ip", "")).strip(),
        "sync_peer_ip": str(form.get("sync_peer_ip", "")).strip(),
        "peer_public_key": str(form.get("peer_public_key", "")).strip(),
        "peer_host_key": str(form.get("peer_host_key", "")).strip(),
        "sync_on_apply": form.get("sync_on_apply") == "on",
        "sync_interval_seconds": str(form.get("sync_interval_seconds", "60") or "60"),
        "history_keep": str(form.get("history_keep", "5") or "5"),
        "lease_sync": form.get("lease_sync") == "on",
        "fail2ban_sync": form.get("fail2ban_sync") == "on",
        "conntrackd": form.get("conntrackd") == "on",
        "conntrackd_port": str(form.get("conntrackd_port", "3780") or "3780"),
    }
    try:
        result = await run_in_threadpool(
            json_call,
            "cluster-apply",
            timeout=180,
            input_text=json.dumps(candidate),
        )
    except HelperError as exc:
        return back("/system?tab=cluster", err=f"Cluster: {exc}")
    if not result.get("ok"):
        return back("/system?tab=cluster", err=f"Cluster: {result.get('error') or 'unbekannter Fehler'}")
    _audit_action(
        request,
        "system.cluster.save",
        f"enabled={int(candidate['enabled'])} node={candidate['node_id'][:40]} "
        f"role={candidate['role']} peer={candidate['peer_host'][:80]}",
    )
    return back("/system?tab=cluster", ok="Cluster-Konfiguration gespeichert und angewendet")


@app.post("/system/cluster/scan-hostkey")
async def system_cluster_scan_hostkey(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=cluster", err="CSRF-Token ungueltig")
    payload = {
        "peer_host": str(form.get("peer_host", "")).strip(),
        "peer_port": str(form.get("peer_port", "22") or "22"),
    }
    try:
        result = await run_in_threadpool(
            json_call,
            "cluster-scan-hostkey",
            timeout=40,
            input_text=json.dumps(payload),
        )
    except HelperError as exc:
        return back("/system?tab=cluster", err=f"Host-Key: {exc}")
    if not result.get("ok"):
        return back("/system?tab=cluster", err=f"Host-Key: {result.get('error') or 'Scan fehlgeschlagen'}")
    _audit_action(request, "system.cluster.scan_hostkey", f"peer={payload['peer_host'][:80]}")
    return back("/system?tab=cluster", ok="SSH-Host-Key des Peers gescannt und gespeichert")


@app.post("/system/cluster/sync")
async def system_cluster_sync(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=cluster", err="CSRF-Token ungueltig")
    try:
        result = await run_in_threadpool(
            json_call,
            "cluster-sync",
            timeout=300,
            input_text=json.dumps({"force": True}),
        )
    except HelperError as exc:
        return back("/system?tab=cluster", err=f"Cluster-Sync: {exc}")
    if not result.get("ok"):
        _audit_action(request, "system.cluster.sync", f"error={str(result.get('error') or '')[:160]}")
        return back("/system?tab=cluster", err=f"Cluster-Sync: {result.get('error') or 'fehlgeschlagen'}")
    if result.get("skipped"):
        return back("/system?tab=cluster", ok=f"Cluster-Sync uebersprungen: {result.get('reason', '')}")
    _audit_action(request, "system.cluster.sync", f"hash={str(result.get('config_hash') or '')[:16]}")
    return back(
        "/system?tab=cluster",
        ok=f"Cluster-Sync erfolgreich ({result.get('files', 0)} Dateien, Stand {str(result.get('config_hash') or '')[:12]})",
    )


@app.post("/system/cluster/switch")
async def system_cluster_switch(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=cluster", err="CSRF-Token ungueltig")
    try:
        result = await run_in_threadpool(
            json_call,
            "cluster-switch",
            timeout=120,
            input_text=json.dumps({}),
        )
    except HelperError as exc:
        return back("/system?tab=cluster", err=f"Master-Wechsel: {exc}")
    if not result.get("ok"):
        return back("/system?tab=cluster", err=f"Master-Wechsel: {result.get('error') or 'fehlgeschlagen'}")
    _audit_action(request, "system.cluster.switch", "manual-master-switch")
    return back("/system?tab=cluster", ok="Master-Wechsel eingeleitet (Peer wird Master)")


@app.post("/system/cluster/rolling-update")
async def system_cluster_rolling_update(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=cluster", err="CSRF-Token ungueltig")
    try:
        result = await run_in_threadpool(json_call, "cluster-rolling-update", timeout=1200)
    except HelperError as exc:
        return back("/system?tab=cluster", err=f"Rollierendes Update: {exc}")
    if not result.get("ok"):
        _audit_action(
            request,
            "system.cluster.rolling_update",
            f"error={str(result.get('error') or '')[:160]}",
        )
        return back(
            "/system?tab=cluster",
            err=f"Rollierendes Update: {result.get('error') or 'fehlgeschlagen'}",
        )
    _audit_action(
        request,
        "system.cluster.rolling_update",
        f"target={result.get('target_version', '')}",
    )
    return back(
        "/system?tab=cluster",
        ok=(
            f"Rollierendes Update gestartet: Standby auf {result.get('target_version')} aktualisiert, "
            "Master gewechselt, Update des alten Masters gestartet"
        ),
    )


@app.post("/system/cluster/rollback")
async def system_cluster_rollback(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=cluster", err="CSRF-Token ungueltig")
    ident = str(form.get("id", "")).strip()
    try:
        result = await run_in_threadpool(
            json_call,
            "cluster-rollback",
            timeout=300,
            input_text=json.dumps({"id": ident}),
        )
    except HelperError as exc:
        return back("/system?tab=cluster", err=f"Cluster-Rollback: {exc}")
    if not result.get("ok"):
        return back("/system?tab=cluster", err=f"Cluster-Rollback: {result.get('error') or 'fehlgeschlagen'}")
    _audit_action(request, "system.cluster.rollback", f"id={ident[:80]}")
    return back("/system?tab=cluster", ok=f"Cluster-Stand {ident} wiederhergestellt")


# --------------------------------------------------------------------------
# Phase 10: Konfigurations-Backups (Erstellen, Download, Restore)
# --------------------------------------------------------------------------
def _backup_schedule_context() -> tuple[dict, dict, str]:
    fallback_timer = {
        "timer": cfgmod.SCHEDULE_TIMER_NAME,
        "active": False,
        "enabled_state": "unknown",
        "service_installed": False,
        "timer_installed": False,
    }
    try:
        result = json_call("config-backup-status", timeout=30)
        schedule = cfgmod.normalize_schedule(result.get("schedule") or {})
        timer = {
            "timer": str(result.get("timer") or cfgmod.SCHEDULE_TIMER_NAME),
            "active": bool(result.get("active")),
            "enabled_state": str(result.get("enabled_state") or "unknown"),
            "service_installed": bool(result.get("service_installed")),
            "timer_installed": bool(result.get("timer_installed")),
        }
        return schedule, timer, str(result.get("schedule_error") or "")
    except (HelperError, cfgmod.BackupError) as exc:
        return cfgmod.default_schedule(), fallback_timer, str(exc)


def _render_system_backup(request: Request, **extra):
    tab = request.query_params.get("tab", "backup")
    if tab != "backup":
        tab = "backup"
    backup_schedule, backup_timer, backup_schedule_error = _backup_schedule_context()
    try:
        pki_status = json_call("pki-status", timeout=20)
        pki_error = ""
    except HelperError as exc:
        pki_status = {
            "ca_exists": False,
            "ca": None,
            "ca_info": {},
            "certificates": [],
            "summary": {},
        }
        pki_error = str(exc)
    try:
        acme_status = json_call("acme-status", timeout=20)
        acme_error = ""
    except HelperError as exc:
        acme_status = {
            "summary": acmemod.summary(acmemod.default_state()),
            "cert_info": {},
            "timer": "",
        }
        acme_error = str(exc)
    return page(
        request,
        "system.html",
        "System",
        "system",
        active_tab="backup",
        users=security.public_users(),
        roles=security.ROLES,
        ntp_state=systemconf.default_ntp(),
        ntp_status=None,
        ntp_error="",
        ntp_errors=[],
        monitoring_state=monitoring_load()[0],
        monitoring_errors=monitoring_load()[1],
        monitoring_status=None,
        monitoring_error="",
        webhook_events=monmod.WEBHOOK_EVENTS,
        backups=(extra.pop("backups", None) or _system_backups()),
        backup_error=extra.pop("backup_error", ""),
        backup_schedule=extra.pop("backup_schedule", backup_schedule),
        backup_timer=extra.pop("backup_timer", backup_timer),
        backup_schedule_error=extra.pop("backup_schedule_error", backup_schedule_error),
        pki_status=pki_status,
        pki_error=pki_error,
        acme_status=acme_status,
        acme_error=acme_error,
        acme_servers=acmemod.SERVERS,
        acme_key_types=acmemod.KEY_TYPES,
        pki_cert_types=pkimod.CERT_TYPES,
        certificates=[],
        cert_error="",
        **extra,
    )


def _system_backups() -> list[dict]:
    try:
        return json_call("config-backup-list", timeout=30).get("backups") or []
    except HelperError:
        return []


@app.post("/system/backup/create")
async def system_backup_create(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=backup", err="CSRF-Token ungueltig")
    payload = json.dumps(
        {
            "include_system": form.get("include_system") == "on",
            "include_secrets": form.get("include_secrets") == "on",
        }
    )
    try:
        result = await run_in_threadpool(
            json_call, "config-backup-create", timeout=90, input_text=payload
        )
    except HelperError as exc:
        _audit_action(request, "system.backup.create", f"error={str(exc)[:160]}")
        return back("/system?tab=backup", err=f"Backup erstellen: {exc}")
    summary = result.get("summary") or {}
    _audit_action(
        request,
        "system.backup.create",
        f"id={result.get('id', '')} files={summary.get('files', 0)} "
        f"sensitive={summary.get('sensitive_files', 0)}",
    )
    return back(
        "/system?tab=backup",
        ok=f"Backup erstellt: {result.get('filename', '')} "
        f"({summary.get('files', 0)} Dateien, {result.get('size', 0)} Bytes)",
    )


@app.get("/system/backup/download")
def system_backup_download(request: Request, id: str = ""):
    backup_id = request.query_params.get("id", id)
    if not cfgmod.is_backup_id(backup_id):
        return back("/system?tab=backup", err="Ungueltige Backup-ID")
    try:
        result = json_call("config-backup-read", backup_id, timeout=60)
    except HelperError as exc:
        return back("/system?tab=backup", err=f"Backup laden: {exc}")
    try:
        data = base64.b64decode(str(result.get("content_b64") or "").encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        return back("/system?tab=backup", err="Backup-Daten sind korrupt")
    _audit_action(request, "system.backup.download", f"id={backup_id} size={len(data)}")
    return Response(
        content=data,
        media_type="application/gzip",
        headers={
            "Content-Disposition": f'attachment; filename="{backup_id}"',
            "Content-Length": str(len(data)),
        },
    )


@app.post("/system/backup/delete")
async def system_backup_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=backup", err="CSRF-Token ungueltig")
    backup_id = str(form.get("id", "")).strip()
    if not cfgmod.is_backup_id(backup_id):
        return back("/system?tab=backup", err="Ungueltige Backup-ID")
    try:
        await run_in_threadpool(json_call, "config-backup-delete", backup_id, timeout=30)
    except HelperError as exc:
        return back("/system?tab=backup", err=f"Backup löschen: {exc}")
    _audit_action(request, "system.backup.delete", f"id={backup_id}")
    return back("/system?tab=backup", ok=f"Backup gelöscht: {backup_id}")


@app.post("/system/backup/prune")
async def system_backup_prune(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=backup", err="CSRF-Token ungueltig")
    keep_raw = str(form.get("keep", "10") or "10").strip()
    try:
        keep = int(keep_raw)
    except ValueError:
        return back("/system?tab=backup", err="Anzahl zu behaltender Backups ist ungültig")
    try:
        result = await run_in_threadpool(
            json_call,
            "config-backup-prune",
            timeout=60,
            input_text=json.dumps({"keep": keep}),
        )
    except HelperError as exc:
        return back("/system?tab=backup", err=f"Aufräumen: {exc}")
    _audit_action(request, "system.backup.prune", f"keep={keep} deleted={result.get('count', 0)}")
    return back(
        "/system?tab=backup",
        ok=f"Aufräumen abgeschlossen: {result.get('count', 0)} alte(s) Backup(s) gelöscht, {keep} behalten",
    )


@app.post("/system/backup/schedule")
async def system_backup_schedule(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=backup", err="CSRF-Token ungueltig")
    payload = {
        "enabled": form.get("enabled") == "on",
        "interval_hours": str(form.get("interval_hours", "24")).strip(),
        "retention_keep": str(form.get("retention_keep", "10")).strip(),
        "include_system": form.get("include_system") == "on",
        "include_secrets": form.get("include_secrets") == "on",
    }
    try:
        result = await run_in_threadpool(
            json_call,
            "config-backup-apply",
            timeout=90,
            input_text=json.dumps(payload),
        )
    except HelperError as exc:
        _audit_action(request, "system.backup.schedule", f"error={str(exc)[:160]}")
        return back("/system?tab=backup", err=f"Backup-Zeitplan: {exc}")
    schedule = result.get("schedule") or {}
    _audit_action(
        request,
        "system.backup.schedule",
        f"enabled={int(bool(schedule.get('enabled')))} "
        f"interval_hours={schedule.get('interval_hours', '')} "
        f"retention_keep={schedule.get('retention_keep', '')} "
        f"include_system={int(bool(schedule.get('include_system')))} "
        f"include_secrets={int(bool(schedule.get('include_secrets')))}",
    )
    if schedule.get("enabled"):
        message = (
            f"Zeitgesteuerte Backups aktiviert: alle {schedule.get('interval_hours')} Stunden, "
            f"die neuesten {schedule.get('retention_keep')} Backups werden behalten"
        )
    else:
        message = (
            f"Zeitgesteuerte Backups deaktiviert (Aufbewahrung: neueste "
            f"{schedule.get('retention_keep')} Backups)"
        )
    return back("/system?tab=backup", ok=message)


@app.post("/system/backup/schedule/run")
async def system_backup_schedule_run(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=backup", err="CSRF-Token ungueltig")
    try:
        result = await run_in_threadpool(json_call, "config-backup-run", timeout=300)
    except HelperError as exc:
        _audit_action(request, "system.backup.schedule_run", f"error={str(exc)[:160]}")
        return back("/system?tab=backup", err=f"Geplantes Backup: {exc}")
    if result.get("skipped"):
        _audit_action(request, "system.backup.schedule_run", "skipped=disabled")
        return back(
            "/system?tab=backup",
            ok="Zeitgesteuerte Backups sind deaktiviert - kein Lauf ausgefuehrt",
        )
    _audit_action(
        request,
        "system.backup.schedule_run",
        f"id={result.get('id', '')} deleted={len(result.get('deleted') or [])}",
    )
    summary = result.get("summary") or {}
    deleted_count = len(result.get("deleted") or [])
    return back(
        "/system?tab=backup",
        ok=f"Geplantes Backup erstellt: {result.get('filename', '')} "
        f"({summary.get('files', 0)} Dateien), {deleted_count} alte(s) entfernt",
    )


async def _read_upload(request: Request) -> bytes | None:
    form = await request.form()
    upload = form.get("archive")
    if not isinstance(upload, UploadFile):
        return None
    data = await upload.read()
    return data or None


@app.post("/system/backup/inspect")
async def system_backup_inspect(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=backup", err="CSRF-Token ungueltig")
    upload = form.get("archive")
    if not (hasattr(upload, "read") and hasattr(upload, "filename")):
        return back("/system?tab=backup", err="Keine Archivdatei ausgewählt")
    data = await upload.read()
    if not data:
        return back("/system?tab=backup", err="Archivdatei ist leer")
    if len(data) > cfgmod.MAX_ARCHIVE_BYTES:
        return back("/system?tab=backup", err="Archiv zu groß (max. 12 MB)")
    payload = json.dumps({"content_b64": base64.b64encode(data).decode("ascii")})
    try:
        result = await run_in_threadpool(
            json_call, "config-backup-inspect", timeout=60, input_text=payload
        )
    except HelperError as exc:
        _audit_action(request, "system.backup.inspect", f"error={str(exc)[:160]}")
        return back("/system?tab=backup", err=f"Archivprüfung: {exc}")
    _audit_action(
        request,
        "system.backup.inspect",
        f"sha256={result.get('sha256', '')[:16]} files={(result.get('summary') or {}).get('files', 0)}",
    )
    return _render_system_backup(request, inspect_result=result)


@app.post("/system/backup/restore")
async def system_backup_restore(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=backup", err="CSRF-Token ungueltig")
    if form.get("confirm") != "on":
        return back("/system?tab=backup", err="Wiederherstellung wurde nicht bestätigt")
    upload = form.get("archive")
    if not (hasattr(upload, "read") and hasattr(upload, "filename")):
        return back("/system?tab=backup", err="Keine Archivdatei ausgewählt")
    data = await upload.read()
    if not data:
        return back("/system?tab=backup", err="Archivdatei ist leer")
    if len(data) > cfgmod.MAX_ARCHIVE_BYTES:
        return back("/system?tab=backup", err="Archiv zu groß (max. 12 MB)")
    payload = json.dumps(
        {
            "content_b64": base64.b64encode(data).decode("ascii"),
            "confirm": True,
            "restore_secrets": form.get("restore_secrets") == "on",
        }
    )
    try:
        result = await run_in_threadpool(
            json_call, "config-backup-restore", timeout=600, input_text=payload
        )
    except HelperError as exc:
        _audit_action(request, "system.backup.restore", f"error={str(exc)[:160]}")
        return back("/system?tab=backup", err=f"Wiederherstellen: {exc}")
    _audit_action(
        request,
        "system.backup.restore",
        f"pre_backup={result.get('pre_backup', '')} "
        f"restored={result.get('restored_files', 0)} "
        f"skipped_sensitive={len(result.get('skipped_sensitive') or [])}",
    )
    warnings = "; ".join(str(item) for item in (result.get("warnings") or []))
    message = (
        f"Wiederherstellung abgeschlossen: {result.get('restored_files', 0)} Dateien "
        f"wiederhergestellt, Pre-Backup {result.get('pre_backup', '')}"
    )
    if warnings:
        message += f" — Hinweise: {warnings[:240]}"
    return back("/system?tab=backup", ok=message[:290])


# --------------------------------------------------------------------------
# Phase 13: PKI (CA / Zertifikate) + IPsec Site-to-Site
# --------------------------------------------------------------------------
def _pki_certs_for_forms() -> list[dict]:
    try:
        raw = store.load(pkimod.STATE_FILE, pkimod.default_state())
        return pkimod.normalize_state(copy.deepcopy(raw))["certificates"]
    except Exception:  # noqa: BLE001
        return []


@app.post("/system/pki/ca")
async def system_pki_ca_create(request: Request):
    form = await request.form()
    add_target = "/system?tab=pki&dialog=pki-ca-add#pki-ca-add"
    if not check_csrf(request.state.session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    payload = json.dumps(
        {
            "common_name": str(form.get("common_name", "")),
            "days": str(form.get("days", "3650") or "3650"),
            "key_bits": str(form.get("key_bits", "4096") or "4096"),
        }
    )
    try:
        result = await run_in_threadpool(json_call, "pki-ca-create", timeout=240, input_text=payload)
    except HelperError as exc:
        _audit_action(request, "system.pki.ca.create", f"error={str(exc)[:160]}")
        return back(add_target, err=f"CA erstellen: {exc}")
    _audit_action(request, "system.pki.ca.create", f"cn={(result.get('ca') or {}).get('common_name', '')[:80]}")
    return back("/system?tab=pki", ok="CA erstellt (Zertifikat und Schlüssel unter /etc/scutarius/pki/ca)")


@app.post("/system/pki/issue")
async def system_pki_issue(request: Request):
    form = await request.form()
    existing_id = str(form.get("id", "")).strip()
    error_url = (
        "/system?tab=pki"
        if existing_id
        else "/system?tab=pki&dialog=pki-issue-add#pki-issue-add"
    )
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    mode = str(form.get("mode", "direct")).strip().lower()
    if mode not in ("direct", "csr-create", "csr-sign"):
        return back(error_url, err="Ungültiger Ausstellungsmodus")
    payload_data: dict = {
        "mode": mode,
        "name": str(form.get("name", "")),
        "cn": str(form.get("cn", "")),
        "sans": str(form.get("sans", "")),
        "type": str(form.get("type", "server")),
        "days": str(form.get("days", "825") or "825"),
        "key_bits": str(form.get("key_bits", "2048") or "2048"),
    }
    if mode == "csr-sign":
        if existing_id:
            payload_data["id"] = existing_id
        else:
            payload_data["csr_pem"] = str(form.get("csr_pem", ""))
    try:
        result = await run_in_threadpool(
            json_call, "pki-issue", timeout=300, input_text=json.dumps(payload_data)
        )
    except HelperError as exc:
        _audit_action(request, "system.pki.issue", f"mode={mode} error={str(exc)[:160]}")
        return back(error_url, err=f"Ausstellen: {exc}")
    record = result.get("certificate") or {}
    _audit_action(
        request,
        "system.pki.issue",
        f"mode={mode} id={record.get('id', '')} name={str(record.get('name', ''))[:60]} type={record.get('type', '')}",
    )
    labels = {
        "direct": "Zertifikat ausgestellt",
        "csr-create": "CSR erstellt (noch nicht signiert)",
        "csr-sign": "CSR signiert",
    }
    return back("/system?tab=pki", ok=f"{labels.get(mode, 'OK')}: {record.get('name', '')}")


@app.post("/system/pki/revoke")
async def system_pki_revoke(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=pki", err="CSRF-Token ungueltig")
    cert_id = str(form.get("id", "")).strip()
    try:
        result = await run_in_threadpool(
            json_call,
            "pki-revoke",
            timeout=120,
            input_text=json.dumps({"id": cert_id, "reason": str(form.get("reason", "keyCompromise"))}),
        )
    except HelperError as exc:
        return back("/system?tab=pki", err=f"Widerrufen: {exc}")
    _audit_action(request, "system.pki.revoke", f"id={cert_id}")
    return back("/system?tab=pki", ok=f"Zertifikat widerrufen (CRL aktualisiert): {cert_id}")


@app.get("/system/pki/download")
def system_pki_download(request: Request):
    kind = str(request.query_params.get("kind", "cert")).strip().lower()
    cert_id = str(request.query_params.get("id", "")).strip()
    if kind not in ("cert", "key", "csr", "ca", "ca-key"):
        return back("/system?tab=pki", err="Ungültige Download-Art")
    try:
        result = json_call(
            "pki-read", timeout=30, input_text=json.dumps({"kind": kind, "id": cert_id})
        )
    except HelperError as exc:
        return back("/system?tab=pki", err=f"Download: {exc}")
    _audit_action(request, "system.pki.download", f"kind={kind} id={cert_id}")
    filename = str(result.get("filename") or "cert.pem")
    return Response(
        content=str(result.get("content") or ""),
        media_type="application/x-pem-file",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/system/pki/assign")
async def system_pki_assign(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=pki", err="CSRF-Token ungueltig")
    cert_id = str(form.get("id", "")).strip()
    target = str(form.get("target", "")).strip().lower()
    if target not in ("gui", "ocserv"):
        return back("/system?tab=pki", err="Ziel muss gui oder ocserv sein")
    try:
        result = await run_in_threadpool(
            json_call,
            "pki-assign",
            timeout=180,
            input_text=json.dumps({"id": cert_id, "target": target}),
        )
    except HelperError as exc:
        _audit_action(request, "system.pki.assign", f"target={target} error={str(exc)[:160]}")
        return back("/system?tab=pki", err=f"Zuweisung: {exc}")
    _audit_action(request, "system.pki.assign", f"target={target} id={cert_id}")
    if target == "gui":
        return back("/system?tab=pki", ok="Zertifikat der WebGUI zugewiesen (Neustart in ~2 s – ggf. kurz neu verbinden)")
    return back("/system?tab=pki", ok="Zertifikat OpenConnect zugewiesen und ocserv neu gestartet")


def _s2s_from_form(form, existing: dict | None = None) -> dict:
    vti_raw = form.get("vti_if") if hasattr(form, "get") else None
    if vti_raw is None:
        vti_raw = (existing or {}).get("vti_if", "")
    mark_raw = form.get("mark") if hasattr(form, "get") else None
    if mark_raw is None:
        mark_raw = (existing or {}).get("mark", "")
    return {
        "id": (existing or {}).get("id") or uuid.uuid4().hex[:12],
        "name": str(form.get("name", "")),
        "enabled": form.get("enabled") == "on",
        "profile_id": str(
            form.get("profile_id", (existing or {}).get("profile_id", ""))
        ).strip(),
        "mode": str(form.get("mode", (existing or {}).get("mode", "vti")) or "vti"),
        "vti_if": str(vti_raw),
        "mark": str(mark_raw),
        "dynamic_remote": form.get("dynamic_remote") == "on",
        "remote_host": str(form.get("remote_host", "")),
        "local_id": str(form.get("local_id", "")),
        "remote_id": str(form.get("remote_id", "")),
        "version": str(form.get("version", "2") or "2"),
        "auth": str(form.get("auth", "psk")),
        "psk": s2smod.merge_psk(
            form.get("psk", ""),
            (existing or {}).get("psk", ""),
            form.get("psk_clear") == "on",
        ),
        "local_cert_id": str(form.get("local_cert_id", "")),
        "remote_cert_id": str(form.get("remote_cert_id", "")),
        "proposals": str(form.get("proposals", "")),
        "esp_proposals": str(form.get("esp_proposals", "")),
        "local_ts": str(form.get("local_ts", "")),
        "remote_ts": str(form.get("remote_ts", "")),
        "dpd_delay": str(form.get("dpd_delay", "30s") or "30s"),
        "dpd_action": str(form.get("dpd_action", "restart")),
        "start_action": str(form.get("start_action", "trap")),
        "mobike": form.get("mobike") == "on",
    }


async def _s2s_commit(before: dict, candidate: dict, error_url: str = "/ipsec"):
    cert_ids = {str(c["id"]) for c in _pki_certs_for_forms()}
    try:
        raw_profiles = store.load(ipsecprofmod.STATE_FILE, ipsecprofmod.default_state())
        profiles_state = ipsecprofmod.normalize_state(copy.deepcopy(raw_profiles))
    except (store.StateError, ipsecprofmod.IpsecProfilesError) as exc:
        return None, back(error_url, err=f"IPsec-Profile ungueltig: {exc}")
    try:
        resolved_connections = ipsecprofmod.resolve_connections(
            candidate.get("connections") or [], profiles_state
        )
    except ipsecprofmod.IpsecProfilesError as exc:
        return None, back(error_url, err=str(exc))
    candidate = {**candidate, "connections": resolved_connections}
    try:
        normalized = s2smod.normalize_state(candidate, cert_ids)
    except s2smod.S2sError as exc:
        return None, back(error_url, err=str(exc))
    store.save(s2smod.STATE_FILE, normalized)
    try:
        await run_in_threadpool(json_call, "ipsec-s2s-apply", timeout=120)
    except HelperError as exc:
        store.save(s2smod.STATE_FILE, before)
        try:
            await run_in_threadpool(json_call, "ipsec-s2s-apply", timeout=120)
        except HelperError:
            pass
        return None, back(error_url, err=f"Site-to-Site: {exc}")
    return normalized, None


def _s2s_load() -> tuple[dict, dict]:
    raw = store.load(s2smod.STATE_FILE, s2smod.default_state())
    cert_ids = {str(c["id"]) for c in _pki_certs_for_forms()}
    try:
        return s2smod.normalize_state(copy.deepcopy(raw), cert_ids), raw if isinstance(raw, dict) else {}
    except s2smod.S2sError:
        return s2smod.default_state(), raw if isinstance(raw, dict) else {}


@app.post("/ipsec/s2s/add")
async def ipsec_s2s_add(request: Request):
    form = await request.form()
    add_target = "/ipsec?dialog=s2s-add#s2s-add"
    if not check_csrf(request.state.session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    before, _raw = _s2s_load()
    conn = _s2s_from_form(form)
    candidate = copy.deepcopy(before)
    candidate["connections"].append(conn)
    normalized, error = await _s2s_commit(before, candidate, add_target)
    if error:
        return error
    remote_detail = "dynamic" if conn.get("dynamic_remote") else str(conn.get("remote_host") or "")[:80]
    _audit_action(request, "ipsec.s2s.add", f"id={conn['id']} name={conn['name'][:60]} remote={remote_detail}")
    return back("/ipsec", ok=f"Site-to-Site-Verbindung {conn['name']} angelegt und geladen")


@app.post("/ipsec/s2s/update")
async def ipsec_s2s_update(request: Request):
    form = await request.form()
    ident = str(form.get("id", "")).strip()
    error_url = (
        f"/ipsec?edit_conn={urllib.parse.quote(ident)}#edit-s2s"
        if ident
        else "/ipsec"
    )
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    before, _raw = _s2s_load()
    existing = next((c for c in before["connections"] if c["id"] == ident), None)
    if existing is None:
        return back(error_url, err="Verbindung nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["connections"] = [
        _s2s_from_form(form, existing) if c["id"] == ident else c
        for c in candidate["connections"]
    ]
    normalized, error = await _s2s_commit(before, candidate, error_url)
    if error:
        return error
    _audit_action(request, "ipsec.s2s.update", f"id={ident}")
    return back("/ipsec", ok="Site-to-Site-Verbindung gespeichert und geladen")


@app.post("/ipsec/s2s/delete")
async def ipsec_s2s_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/ipsec", err="CSRF-Token ungueltig")
    before, _raw = _s2s_load()
    ident = str(form.get("id", "")).strip()
    remaining = [c for c in before["connections"] if c["id"] != ident]
    if len(remaining) == len(before["connections"]):
        return back("/ipsec", err="Verbindung nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["connections"] = remaining
    normalized, error = await _s2s_commit(before, candidate)
    if error:
        return error
    _audit_action(request, "ipsec.s2s.delete", f"id={ident}")
    return back("/ipsec", ok="Site-to-Site-Verbindung gelöscht")


@app.post("/ipsec/s2s/toggle")
async def ipsec_s2s_toggle(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/ipsec", err="CSRF-Token ungueltig")
    before, _raw = _s2s_load()
    ident = str(form.get("id", "")).strip()
    existing = next((c for c in before["connections"] if c["id"] == ident), None)
    if existing is None:
        return back("/ipsec", err="Verbindung nicht gefunden")
    candidate = copy.deepcopy(before)
    for conn in candidate["connections"]:
        if conn["id"] == ident:
            conn["enabled"] = not conn.get("enabled", True)
            new_enabled = conn["enabled"]
            break
    normalized, error = await _s2s_commit(before, candidate)
    if error:
        return error
    _audit_action(request, "ipsec.s2s.toggle", f"id={ident} enabled={int(new_enabled)}")
    return back("/ipsec", ok=f"Site-to-Site-Verbindung {'aktiviert' if new_enabled else 'deaktiviert'}")


# --------------------------------------------------------------------------
# Phase 17: IPsec proposals + profiles (used by Site-to-Site)
# --------------------------------------------------------------------------
def _profiles_state_load() -> dict:
    raw = store.load(ipsecprofmod.STATE_FILE, ipsecprofmod.default_state())
    return ipsecprofmod.normalize_state(copy.deepcopy(raw))


def _proposal_from_form(form, existing: dict | None = None) -> dict:
    return {
        "id": (existing or {}).get("id") or uuid.uuid4().hex[:12],
        "name": str(form.get("name", "")),
        "kind": str(form.get("kind", "ike")),
        "value": str(form.get("value", "")),
        "description": str(form.get("description", "")),
    }


def _profile_from_form(form, existing: dict | None = None) -> dict:
    return {
        "id": (existing or {}).get("id") or uuid.uuid4().hex[:12],
        "name": str(form.get("name", "")),
        "description": str(form.get("description", "")),
        "version": str(form.get("version", "2") or "2"),
        "ike_proposal_id": str(form.get("ike_proposal_id", "")),
        "esp_proposal_id": str(form.get("esp_proposal_id", "")),
        "dpd_delay": str(form.get("dpd_delay", "30s") or "30s"),
        "dpd_action": str(form.get("dpd_action", "restart") or "restart"),
        "start_action": str(form.get("start_action", "trap") or "trap"),
        "mobike": form.get("mobike") == "on",
    }


async def _profiles_commit(
    request: Request,
    before_profiles: dict,
    new_profiles: dict,
    error_url: str,
    success_url: str,
    ok_message: str,
    audit_action: str,
    detail: str,
):
    try:
        cert_ids = {str(c["id"]) for c in _pki_certs_for_forms()}
        s2s_before = s2smod.normalize_state(
            copy.deepcopy(store.load(s2smod.STATE_FILE, s2smod.default_state())),
            cert_ids,
        )
        resolved = ipsecprofmod.resolve_connections(s2s_before["connections"], new_profiles)
        s2s_after = s2smod.normalize_state(
            {**s2s_before, "connections": resolved}, cert_ids
        )
    except (store.StateError, ipsecprofmod.IpsecProfilesError, s2smod.S2sError) as exc:
        return back(error_url, err=f"IPsec-Profile: {exc}")
    connections_changed = resolved != s2s_before["connections"]
    store.save(ipsecprofmod.STATE_FILE, new_profiles)
    if connections_changed:
        store.save(s2smod.STATE_FILE, s2s_after)
        try:
            await run_in_threadpool(json_call, "ipsec-s2s-apply", timeout=120)
        except HelperError as exc:
            store.save(ipsecprofmod.STATE_FILE, before_profiles)
            store.save(s2smod.STATE_FILE, s2s_before)
            try:
                await run_in_threadpool(json_call, "ipsec-s2s-apply", timeout=120)
            except HelperError:
                pass
            return back(error_url, err=f"IPsec-Apply: {exc}")
    _audit_action(request, audit_action, detail)
    return back(success_url, ok=ok_message)


@app.post("/ipsec/proposals/add")
async def ipsec_proposal_add(request: Request):
    form = await request.form()
    add_target = "/ipsec?tab=profiles&dialog=proposal-add#proposal-add"
    if not check_csrf(request.state.session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    try:
        before = _profiles_state_load()
    except (store.StateError, ipsecprofmod.IpsecProfilesError) as exc:
        return back(add_target, err=f"IPsec-Profile: {exc}")
    candidate = copy.deepcopy(before)
    raw_new = _proposal_from_form(form)
    candidate["proposals"].append(raw_new)
    try:
        normalized = ipsecprofmod.normalize_state(candidate)
    except ipsecprofmod.IpsecProfilesError as exc:
        return back(add_target, err=f"Proposal: {exc}")
    added = ipsecprofmod.find_proposal(normalized, raw_new["id"]) or raw_new
    return await _profiles_commit(
        request,
        before,
        normalized,
        add_target,
        "/ipsec?tab=profiles",
        f"Proposal {added['name']} ({added['kind']}) angelegt",
        "ipsec.proposal.add",
        f"id={added['id']} kind={added['kind']} name={added['name'][:50]}",
    )


@app.post("/ipsec/proposals/update")
async def ipsec_proposal_update(request: Request):
    form = await request.form()
    ident = str(form.get("id", "")).strip().lower()
    error_url = (
        f"/ipsec?tab=profiles&edit_proposal={urllib.parse.quote(ident)}#edit-proposal"
        if ident
        else "/ipsec?tab=profiles"
    )
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    try:
        before = _profiles_state_load()
    except (store.StateError, ipsecprofmod.IpsecProfilesError) as exc:
        return back(error_url, err=f"IPsec-Profile: {exc}")
    existing = ipsecprofmod.find_proposal(before, ident)
    if existing is None:
        return back(error_url, err="Proposal nicht gefunden")
    updated = _proposal_from_form(form, existing)
    candidate = copy.deepcopy(before)
    candidate["proposals"] = [
        updated if p["id"] == ident else p for p in candidate["proposals"]
    ]
    try:
        normalized = ipsecprofmod.normalize_state(candidate)
    except ipsecprofmod.IpsecProfilesError as exc:
        return back(error_url, err=f"Proposal: {exc}")
    record = ipsecprofmod.find_proposal(normalized, ident) or updated
    return await _profiles_commit(
        request,
        before,
        normalized,
        error_url,
        "/ipsec?tab=profiles",
        f"Proposal {record['name']} gespeichert",
        "ipsec.proposal.update",
        f"id={ident} kind={record['kind']} name={record['name'][:50]}",
    )


@app.post("/ipsec/proposals/delete")
async def ipsec_proposal_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/ipsec?tab=profiles", err="CSRF-Token ungueltig")
    ident = str(form.get("id", "")).strip().lower()
    try:
        before = _profiles_state_load()
    except (store.StateError, ipsecprofmod.IpsecProfilesError) as exc:
        return back("/ipsec?tab=profiles", err=f"IPsec-Profile: {exc}")
    existing = ipsecprofmod.find_proposal(before, ident)
    if existing is None:
        return back("/ipsec?tab=profiles", err="Proposal nicht gefunden")
    used = sum(
        1
        for profile in before["profiles"]
        if ident in (profile["ike_proposal_id"], profile["esp_proposal_id"])
    )
    if used:
        return back(
            "/ipsec?tab=profiles",
            err=f"Proposal wird noch von {used} Profil(en) verwendet",
        )
    candidate = copy.deepcopy(before)
    candidate["proposals"] = [p for p in candidate["proposals"] if p["id"] != ident]
    try:
        normalized = ipsecprofmod.normalize_state(candidate)
    except ipsecprofmod.IpsecProfilesError as exc:
        return back("/ipsec?tab=profiles", err=f"Proposal: {exc}")
    return await _profiles_commit(
        request,
        before,
        normalized,
        "/ipsec?tab=profiles",
        "/ipsec?tab=profiles",
        f"Proposal {existing['name']} geloescht",
        "ipsec.proposal.delete",
        f"id={ident} name={existing['name'][:50]}",
    )


@app.post("/ipsec/profiles/add")
async def ipsec_profile_add(request: Request):
    form = await request.form()
    add_target = "/ipsec?tab=profiles&dialog=profile-add#profile-add"
    if not check_csrf(request.state.session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    try:
        before = _profiles_state_load()
    except (store.StateError, ipsecprofmod.IpsecProfilesError) as exc:
        return back(add_target, err=f"IPsec-Profile: {exc}")
    candidate = copy.deepcopy(before)
    raw_new = _profile_from_form(form)
    candidate["profiles"].append(raw_new)
    try:
        normalized = ipsecprofmod.normalize_state(candidate)
    except ipsecprofmod.IpsecProfilesError as exc:
        return back(add_target, err=f"Profil: {exc}")
    added = ipsecprofmod.find_profile(normalized, raw_new["id"]) or raw_new
    return await _profiles_commit(
        request,
        before,
        normalized,
        add_target,
        "/ipsec?tab=profiles",
        f"Profil {added.get('name', '')} angelegt",
        "ipsec.profile.add",
        f"id={added.get('id', '')} name={str(added.get('name', ''))[:50]}",
    )


@app.post("/ipsec/profiles/update")
async def ipsec_profile_update(request: Request):
    form = await request.form()
    ident = str(form.get("id", "")).strip().lower()
    error_url = (
        f"/ipsec?tab=profiles&edit_profile={urllib.parse.quote(ident)}#edit-profile"
        if ident
        else "/ipsec?tab=profiles"
    )
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    try:
        before = _profiles_state_load()
    except (store.StateError, ipsecprofmod.IpsecProfilesError) as exc:
        return back(error_url, err=f"IPsec-Profile: {exc}")
    existing = ipsecprofmod.find_profile(before, ident)
    if existing is None:
        return back(error_url, err="Profil nicht gefunden")
    updated = _profile_from_form(form, existing)
    candidate = copy.deepcopy(before)
    candidate["profiles"] = [
        updated if p["id"] == ident else p for p in candidate["profiles"]
    ]
    try:
        normalized = ipsecprofmod.normalize_state(candidate)
    except ipsecprofmod.IpsecProfilesError as exc:
        return back(error_url, err=f"Profil: {exc}")
    record = ipsecprofmod.find_profile(normalized, ident) or updated
    return await _profiles_commit(
        request,
        before,
        normalized,
        error_url,
        "/ipsec?tab=profiles",
        f"Profil {record.get('name', '')} gespeichert",
        "ipsec.profile.update",
        f"id={ident} name={str(record.get('name', ''))[:50]}",
    )


@app.post("/ipsec/profiles/delete")
async def ipsec_profile_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/ipsec?tab=profiles", err="CSRF-Token ungueltig")
    ident = str(form.get("id", "")).strip().lower()
    try:
        before = _profiles_state_load()
    except (store.StateError, ipsecprofmod.IpsecProfilesError) as exc:
        return back("/ipsec?tab=profiles", err=f"IPsec-Profile: {exc}")
    existing = ipsecprofmod.find_profile(before, ident)
    if existing is None:
        return back("/ipsec?tab=profiles", err="Profil nicht gefunden")
    try:
        cert_ids = {str(c["id"]) for c in _pki_certs_for_forms()}
        s2s_state = s2smod.normalize_state(
            copy.deepcopy(store.load(s2smod.STATE_FILE, s2smod.default_state())),
            cert_ids,
        )
    except (store.StateError, s2smod.S2sError) as exc:
        return back("/ipsec?tab=profiles", err=f"IPsec-Profile: {exc}")
    used = sum(
        1 for conn in s2s_state["connections"] if conn.get("profile_id") == ident
    )
    if used:
        return back(
            "/ipsec?tab=profiles",
            err=f"Profil wird noch von {used} Site-to-Site-Verbindung(en) verwendet",
        )
    candidate = copy.deepcopy(before)
    candidate["profiles"] = [p for p in candidate["profiles"] if p["id"] != ident]
    try:
        normalized = ipsecprofmod.normalize_state(candidate)
    except ipsecprofmod.IpsecProfilesError as exc:
        return back("/ipsec?tab=profiles", err=f"Profil: {exc}")
    return await _profiles_commit(
        request,
        before,
        normalized,
        "/ipsec?tab=profiles",
        "/ipsec?tab=profiles",
        f"Profil {existing['name']} geloescht",
        "ipsec.profile.delete",
        f"id={ident} name={existing['name'][:50]}",
    )


# --------------------------------------------------------------------------
# OpenVPN User-VPN and Site-to-Site
# --------------------------------------------------------------------------
def _openvpn_status() -> tuple[dict, str]:
    try:
        status = json_call("openvpn-status", timeout=30)
        return status, ""
    except HelperError as exc:
        return {
            "settings": ovpnmod.default_settings(),
            "users": [],
            "s2s": ovpnmod.default_s2s_state(),
            "sessions": [],
            "s2s_sessions": [],
            "auth": {"events": [], "lockouts": []},
            "service": {"state": "unknown", "version": ""},
            "s2s_service": {"state": "unknown"},
        }, str(exc)


@app.get("/openvpn", response_class=HTMLResponse)
def openvpn_page(request: Request):
    active_tab = request.query_params.get("tab", "user")
    if active_tab not in ("user", "users", "s2s", "log"):
        active_tab = "user"
    edit_user = request.query_params.get("edit_user", "").strip()
    edit_peer = request.query_params.get("edit_peer", "").strip()
    edit_client = request.query_params.get("edit_client", "").strip()
    open_dialog = request.query_params.get("dialog", "").strip()
    if open_dialog not in ("user-add", "peer-add", "client-add"):
        open_dialog = ""
    status, status_error = _openvpn_status()
    users = status.get("users") or []
    s2s = status.get("s2s") or ovpnmod.default_s2s_state()
    edit_user_obj = next((u for u in users if u.get("username") == edit_user), None)
    edit_peer_obj = next((p for p in s2s.get("peers") or [] if p.get("id") == edit_peer), None)
    edit_client_obj = next((c for c in s2s.get("clients") or [] if c.get("id") == edit_client), None)
    if edit_user_obj:
        active_tab = "users"
    if edit_peer_obj or edit_client_obj:
        active_tab = "s2s"
    if open_dialog == "user-add":
        active_tab = "users"
    elif open_dialog in ("peer-add", "client-add"):
        active_tab = "s2s"
    totp_view = None
    totp_user = request.query_params.get("totp_user", "").strip()
    if totp_user:
        try:
            info = json_call("openvpn-user-totp", totp_user, timeout=20)
        except HelperError:
            info = {}
        secret = str(info.get("secret") or "")
        if secret:
            try:
                uri = ocmod.build_otpauth_uri(totp_user, secret, issuer=ocmod.default_totp_issuer(load_config()))
            except Exception:  # noqa: BLE001
                uri = ""
            totp_view = {"username": totp_user, "secret": secret, "uri": uri, "qr": wg_qr_data_uri(uri) if uri else ""}
            active_tab = "users"
    return page(
        request,
        "openvpn.html",
        "OpenVPN",
        "openvpn",
        active_tab=active_tab,
        openvpn_status=status,
        openvpn_error=status_error,
        users=users,
        s2s=s2s,
        sessions=status.get("sessions") or [],
        s2s_sessions=status.get("s2s_sessions") or [],
        auth=status.get("auth") or {"events": [], "lockouts": []},
        edit_user=edit_user_obj,
        edit_peer=edit_peer_obj,
        edit_client=edit_client_obj,
        open_dialog=open_dialog,
        totp_view=totp_view,
    )


@app.post("/openvpn/settings")
async def openvpn_settings(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openvpn?tab=user", err="CSRF-Token ungueltig")
    section = str(form.get("section") or "").strip().lower()
    if section not in ("", "user", "s2s"):
        return back("/openvpn?tab=user", err="Ungueltiger Einstellungsbereich")
    target_tab = "s2s" if section == "s2s" else "user"
    target_url = f"/openvpn?tab={target_tab}"
    before = store.load(ovpnmod.SETTINGS_FILE, ovpnmod.default_settings())
    try:
        current = ovpnmod.normalize_settings(copy.deepcopy(before))
    except ovpnmod.OpenVpnError as exc:
        return back(target_url, err=f"OpenVPN: {exc}")
    candidate = copy.deepcopy(current)
    if section in ("", "user"):
        candidate["user_vpn"].update(
            {
                "enabled": form.get("uv_enabled") == "on",
                "port": form.get("uv_port", "1194"),
                "proto": form.get("uv_proto", "udp"),
                "network": form.get("uv_network", ""),
                "ipv6_network": form.get("uv_ipv6_network", ""),
                "public_host": form.get("uv_public_host", ""),
                "dns": str(form.get("uv_dns", "")),
                "full_tunnel": form.get("uv_full_tunnel") == "on",
                "routes": str(form.get("uv_routes", "")),
                "max_clients": form.get("uv_max_clients", "64"),
                "lockout_enabled": form.get("uv_lockout_enabled") == "on",
                "lockout_attempts": form.get("uv_lockout_attempts", "5"),
                "lockout_minutes": form.get("uv_lockout_minutes", "15"),
            }
        )
    if section in ("", "s2s"):
        candidate["s2s"].update(
            {
                "enabled": form.get("s2s_enabled") == "on",
                "port": form.get("s2s_port", "1195"),
                "proto": form.get("s2s_proto", "udp"),
                "network": form.get("s2s_network", ""),
                "ipv6_network": form.get("s2s_ipv6_network", ""),
                "public_host": form.get("s2s_public_host", ""),
                "local_networks": str(form.get("s2s_local_networks", "")),
            }
        )
    try:
        normalized = ovpnmod.normalize_settings(candidate)
    except ovpnmod.OpenVpnError as exc:
        return back(target_url, err=str(exc))
    store.save(ovpnmod.SETTINGS_FILE, normalized)
    try:
        await run_in_threadpool(json_call, "openvpn-apply", timeout=180)
    except HelperError as exc:
        store.save(ovpnmod.SETTINGS_FILE, before)
        try:
            await run_in_threadpool(json_call, "openvpn-apply", timeout=180)
        except HelperError:
            pass
        return back(target_url, err=f"OpenVPN: {exc}")
    _audit_action(
        request,
        "openvpn.settings",
        f"section={section or 'all'} user_vpn={int(normalized['user_vpn']['enabled'])} "
        f"s2s={int(normalized['s2s']['enabled'])}",
    )
    return back(target_url, ok="OpenVPN-Einstellungen gespeichert und angewendet")


@app.get("/openvpn/user-vpn/config")
async def openvpn_user_config_download(request: Request):
    try:
        result = await run_in_threadpool(json_call, "openvpn-user-config", timeout=30, input_text="{}")
    except HelperError as exc:
        return back("/openvpn?tab=user", err=f"Konfiguration: {exc}")
    _audit_action(request, "openvpn.config.download", "kind=user-vpn")
    return Response(
        content=result.get("config", ""),
        media_type="application/x-openvpn-profile",
        headers={"Content-Disposition": f'attachment; filename="{result.get("filename") or "scutarius-user.ovpn"}"'},
    )


@app.post("/openvpn/users/save")
async def openvpn_user_save(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openvpn?tab=users", err="CSRF-Token ungueltig")
    username = str(form.get("username", "")).strip()
    password = str(form.get("password", ""))
    confirm = str(form.get("password_confirm", ""))
    if password != confirm:
        return back("/openvpn?tab=users", err="Passwoerter stimmen nicht ueberein")
    payload = {
        "username": username,
        "password": password,
        "desc": str(form.get("desc", "")),
        "static_ip4": str(form.get("static_ip4", "")),
        "static_ip6": str(form.get("static_ip6", "")),
        "enabled": form.get("enabled") == "on",
        "totp_mode": str(form.get("totp_mode", "keep")),
    }
    try:
        result = await run_in_threadpool(json_call, "openvpn-user-set", timeout=30, input_text=json.dumps(payload))
    except HelperError as exc:
        return back("/openvpn?tab=users", err=f"Benutzer: {exc}")
    user_info = result.get("user") if isinstance(result, dict) else {}
    totp_enabled = bool((user_info or {}).get("totp_enabled"))
    _audit_action(
        request,
        "openvpn.user.save",
        f"username={username[:64]} totp={totp_enabled} totp_mode={payload.get('totp_mode')}",
    )
    target = "/openvpn?tab=users"
    if totp_enabled and payload.get("totp_mode") in ("enable", "regenerate"):
        target = (
            "/openvpn?tab=users&totp_user="
            + urllib.parse.quote(username, safe="")
        )
    return back(target, ok=f"OpenVPN-Benutzer {username} gespeichert")


@app.post("/openvpn/users/delete")
async def openvpn_user_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openvpn?tab=users", err="CSRF-Token ungueltig")
    username = str(form.get("username", "")).strip()
    try:
        await run_in_threadpool(json_call, "openvpn-user-delete", username, timeout=30)
    except HelperError as exc:
        return back("/openvpn?tab=users", err=f"Benutzer: {exc}")
    _audit_action(request, "openvpn.user.delete", f"username={username[:64]}")
    return back("/openvpn?tab=users", ok=f"OpenVPN-Benutzer {username} geloescht")


@app.post("/openvpn/s2s/peer/save")
async def openvpn_peer_save(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openvpn?tab=s2s", err="CSRF-Token ungueltig")
    payload = {
        "id": str(form.get("id", "")).strip(),
        "name": str(form.get("name", "")),
        "enabled": form.get("enabled") == "on",
        "remote_networks": str(form.get("remote_networks", "")),
    }
    try:
        await run_in_threadpool(json_call, "openvpn-peer-set", timeout=180, input_text=json.dumps(payload))
    except HelperError as exc:
        return back("/openvpn?tab=s2s", err=f"Peer: {exc}")
    _audit_action(request, "openvpn.peer.save", f"name={payload['name'][:48]}")
    return back("/openvpn?tab=s2s", ok=f"OpenVPN-Peer {payload['name']} gespeichert")


@app.post("/openvpn/s2s/peer/delete")
async def openvpn_peer_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openvpn?tab=s2s", err="CSRF-Token ungueltig")
    ident = str(form.get("id", "")).strip()
    try:
        await run_in_threadpool(json_call, "openvpn-peer-delete", ident, timeout=180)
    except HelperError as exc:
        return back("/openvpn?tab=s2s", err=f"Peer: {exc}")
    _audit_action(request, "openvpn.peer.delete", f"id={ident}")
    return back("/openvpn?tab=s2s", ok="OpenVPN-Peer geloescht")


@app.get("/openvpn/s2s/peer/config")
async def openvpn_peer_config_download(request: Request):
    ident = request.query_params.get("id", "").strip()
    try:
        result = await run_in_threadpool(json_call, "openvpn-peer-config", ident, timeout=30)
    except HelperError as exc:
        return back("/openvpn?tab=s2s", err=f"Konfiguration: {exc}")
    _audit_action(request, "openvpn.config.download", f"kind=s2s peer={ident}")
    return Response(
        content=result.get("config", ""),
        media_type="application/x-openvpn-profile",
        headers={"Content-Disposition": f'attachment; filename="{result.get("filename") or "scutarius-s2s.ovpn"}"'},
    )


@app.post("/openvpn/s2s/client/save")
async def openvpn_client_save(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openvpn?tab=s2s", err="CSRF-Token ungueltig")
    payload = {
        "id": str(form.get("id", "")).strip(),
        "name": str(form.get("name", "")),
        "enabled": form.get("enabled") == "on",
        "remote_host": str(form.get("remote_host", "")),
        "remote_port": form.get("remote_port", "1194"),
        "proto": str(form.get("proto", "udp")),
        "ca_cert": str(form.get("ca_cert", "")),
        "client_cert": str(form.get("client_cert", "")),
        "client_key": str(form.get("client_key", "")),
        "tls_crypt": str(form.get("tls_crypt", "")),
        "remote_networks": str(form.get("remote_networks", "")),
    }
    try:
        await run_in_threadpool(json_call, "openvpn-client-set", timeout=180, input_text=json.dumps(payload))
    except HelperError as exc:
        return back("/openvpn?tab=s2s", err=f"Client: {exc}")
    _audit_action(request, "openvpn.client.save", f"name={payload['name'][:48]}")
    return back("/openvpn?tab=s2s", ok=f"OpenVPN-Client {payload['name']} gespeichert")


@app.post("/openvpn/s2s/client/delete")
async def openvpn_client_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openvpn?tab=s2s", err="CSRF-Token ungueltig")
    ident = str(form.get("id", "")).strip()
    try:
        await run_in_threadpool(json_call, "openvpn-client-delete", ident, timeout=180)
    except HelperError as exc:
        return back("/openvpn?tab=s2s", err=f"Client: {exc}")
    _audit_action(request, "openvpn.client.delete", f"id={ident}")
    return back("/openvpn?tab=s2s", ok="OpenVPN-Client geloescht")


@app.post("/openvpn/sessions/disconnect")
async def openvpn_session_disconnect(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/openvpn?tab=log", err="CSRF-Token ungueltig")
    username = str(form.get("username", "")).strip()
    try:
        await run_in_threadpool(json_call, "openvpn-disconnect", username, timeout=20)
    except HelperError as exc:
        return back("/openvpn?tab=log", err=f"Trennen: {exc}")
    _audit_action(request, "openvpn.session.disconnect", f"user={username[:64]}")
    return back("/openvpn?tab=log", ok=f"OpenVPN-Sitzung {username} getrennt")


# --------------------------------------------------------------------------
# Phase 14: Let's Encrypt (ACME)
# --------------------------------------------------------------------------
def _acme_from_form(form) -> dict:
    try:
        raw = store.load(acmemod.STATE_FILE, acmemod.default_state())
        before = acmemod.normalize_state(copy.deepcopy(raw))
    except Exception:  # noqa: BLE001
        before = acmemod.default_state()
    candidate = {
        **before,
        "email": str(form.get("email", "")),
        "domains": str(form.get("domains", "")),
        "key_type": str(form.get("key_type", "rsa2048")),
        "server": str(form.get("server", "production")),
        "agree_tos": form.get("agree_tos") == "on",
        "targets": {
            "gui": form.get("target_gui") == "on",
            "ocserv": form.get("target_ocserv") == "on",
        },
    }
    return acmemod.normalize_state(candidate)


@app.post("/system/acme/save")
async def system_acme_save(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=pki", err="CSRF-Token ungueltig")
    try:
        normalized = _acme_from_form(form)
    except acmemod.AcmeError as exc:
        return back("/system?tab=pki", err=f"Let's Encrypt: {exc}")
    store.save(acmemod.STATE_FILE, normalized)
    _audit_action(
        request,
        "system.acme.save",
        f"domains={','.join(normalized['domains'])[:120]} server={normalized['server']}",
    )
    return back("/system?tab=pki", ok="Let's-Encrypt-Einstellungen gespeichert")


@app.post("/system/acme/issue")
async def system_acme_issue(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=pki", err="CSRF-Token ungueltig")
    try:
        normalized = _acme_from_form(form)
        acmemod.validate_issue_ready(normalized)
    except acmemod.AcmeError as exc:
        return back("/system?tab=pki", err=f"Let's Encrypt: {exc}")
    before = store.load(acmemod.STATE_FILE, acmemod.default_state())
    store.save(acmemod.STATE_FILE, normalized)
    try:
        result = await run_in_threadpool(json_call, "acme-issue", timeout=900)
    except HelperError as exc:
        # Keep the saved configuration; the helper recorded last_error in the state.
        _audit_action(request, "system.acme.issue", f"error={str(exc)[:160]}")
        return back("/system?tab=pki", err=f"Ausstellung: {exc}")
    _audit_action(request, "system.acme.issue", f"domains={','.join(normalized['domains'])[:120]}")
    deployed = result.get("deployed") or []
    note = f" (bereitgestellt: {', '.join(str(item) for item in deployed)})" if deployed else ""
    suspended = int(result.get("port80_suspended") or 0)
    if suspended:
        note += f" ({suspended} Port-80-NAT-Regel(n) temporär pausiert und wiederhergestellt)"
    return back("/system?tab=pki", ok=f"Let's-Encrypt-Zertifikat ausgestellt{note}")


@app.post("/system/acme/renew")
async def system_acme_renew(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=pki", err="CSRF-Token ungueltig")
    dry_run = form.get("dry_run") == "on"
    try:
        result = await run_in_threadpool(
            json_call,
            "acme-renew",
            timeout=900,
            input_text=json.dumps({"dry_run": dry_run}),
        )
    except HelperError as exc:
        _audit_action(request, "system.acme.renew", f"dry_run={int(dry_run)} error={str(exc)[:160]}")
        return back("/system?tab=pki", err=f"Erneuerung: {exc}")
    _audit_action(request, "system.acme.renew", f"dry_run={int(dry_run)}")
    label = "Trockenlauf erfolgreich" if dry_run else "Erneuerung erfolgreich"
    suspended = int(result.get("port80_suspended") or 0)
    if suspended:
        label += f" ({suspended} Port-80-NAT-Regel(n) temporär pausiert und wiederhergestellt)"
    return back("/system?tab=pki", ok=label)


@app.post("/system/acme/deploy")
async def system_acme_deploy(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/system?tab=pki", err="CSRF-Token ungueltig")
    try:
        result = await run_in_threadpool(json_call, "acme-deploy", timeout=180)
    except HelperError as exc:
        _audit_action(request, "system.acme.deploy", f"error={str(exc)[:160]}")
        return back("/system?tab=pki", err=f"Bereitstellen: {exc}")
    _audit_action(request, "system.acme.deploy", f"deployed={','.join(result.get('deployed') or [])}")
    deployed = result.get("deployed") or []
    skipped = result.get("skipped") or []
    parts = []
    if deployed:
        parts.append("bereitgestellt: " + ", ".join(str(item) for item in deployed))
    if skipped:
        parts.append("bereits aktuell: " + ", ".join(str(item) for item in skipped))
    return back("/system?tab=pki", ok="Let's-Encrypt-Zertifikat " + ("; ".join(parts) or "geprüft"))


# --------------------------------------------------------------------------
# Phase 15: Policy-Based Routing (Regeln unter Routing)
# --------------------------------------------------------------------------
def _pbr_load() -> tuple[dict, dict, list[str]]:
    names = network_interface_names()
    try:
        mw_raw = store.load(mwmod.STATE_FILE, mwmod.default_state())
        mw_state = mwmod.normalize_state(copy.deepcopy(mw_raw), names)
    except Exception:  # noqa: BLE001
        mw_state = mwmod.default_state()
    errors: list[str] = []
    try:
        raw = store.load(pbrmod.STATE_FILE, pbrmod.default_state())
        state = pbrmod.normalize_state(
            copy.deepcopy(raw),
            {str(p["id"]) for p in mw_state.get("providers") or []},
            names,
        )
        return state, mw_state, errors
    except Exception as exc:  # noqa: BLE001
        errors.append(str(exc))
        return pbrmod.default_state(), mw_state, errors


async def _pbr_commit(
    request: Request,
    candidate: dict,
    audit_action: str,
    audit_detail: str,
    error_url: str = "/routing?tab=policy",
):
    before, mw_state, _errors = _pbr_load()
    names = network_interface_names()
    provider_ids = {str(p["id"]) for p in mw_state.get("providers") or []}
    try:
        normalized = pbrmod.normalize_state(candidate, provider_ids, names)
    except pbrmod.PbrError as exc:
        return None, back(error_url, err=str(exc))
    store.save(pbrmod.STATE_FILE, normalized)
    try:
        await run_in_threadpool(json_call, "pbr-apply", timeout=300)
    except HelperError as exc:
        store.save(pbrmod.STATE_FILE, before)
        return None, back(error_url, err=f"Policy-Routing: {exc}")
    _audit_action(request, audit_action, audit_detail)
    return normalized, None


def _pbr_rule_from_form(form, existing: dict | None = None, index: int = 0) -> dict:
    return {
        "id": (existing or {}).get("id") or uuid.uuid4().hex[:12],
        "name": str(form.get("name", "")),
        "description": str(form.get("description", "")),
        "enabled": form.get("enabled") == "on",
        "priority": str(form.get("priority", str(index + 1)) or str(index + 1)),
        "source": str(form.get("source", "")),
        "dest": str(form.get("dest", "")),
        "iface": str(form.get("iface", "")),
        "proto": str(form.get("proto", "any")),
        "dport": str(form.get("dport", "") or ""),
        "target_type": str(form.get("target_type", "provider")),
        "provider_id": str(form.get("provider_id", "")),
        "gateway": str(form.get("gateway", "")),
        "gateway_iface": str(form.get("gateway_iface", "")),
        "table_id": (existing or {}).get("table_id", 200 + index),
    }


@app.post("/routing/policy/add")
async def routing_policy_add(request: Request):
    error_url = "/routing?tab=policy&dialog=pbr-add#edit-pbr"
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    before, _mw, _errs = _pbr_load()
    rule = _pbr_rule_from_form(form, None, len(before["rules"]))
    candidate = copy.deepcopy(before)
    candidate["rules"].append(rule)
    normalized, error = await _pbr_commit(
        request,
        candidate,
        "routing.policy.add",
        f"id={rule['id']} name={rule['name'][:60]}",
        error_url=error_url,
    )
    if error:
        return error
    return back("/routing?tab=policy", ok=f"PBR-Regel {rule['name']} angelegt und angewendet")


@app.post("/routing/policy/update")
async def routing_policy_update(request: Request):
    form = await request.form()
    ident = str(form.get("id", "")).strip()
    error_url = (
        _routing_edit_url("policy", "edit_pbr", ident, "edit-pbr")
        if ident
        else "/routing?tab=policy&dialog=pbr-add#edit-pbr"
    )
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    before, _mw, _errs = _pbr_load()
    existing = next((r for r in before["rules"] if r["id"] == ident), None)
    if existing is None:
        return back(error_url, err="PBR-Regel nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["rules"] = [
        _pbr_rule_from_form(form, existing, index) if r["id"] == ident else r
        for index, r in enumerate(candidate["rules"])
    ]
    normalized, error = await _pbr_commit(
        request,
        candidate,
        "routing.policy.update",
        f"id={ident}",
        error_url=error_url,
    )
    if error:
        return error
    return back("/routing?tab=policy", ok="PBR-Regel gespeichert und angewendet")


@app.post("/routing/policy/delete")
async def routing_policy_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/routing?tab=policy", err="CSRF-Token ungueltig")
    before, _mw, _errs = _pbr_load()
    ident = str(form.get("id", "")).strip()
    remaining = [r for r in before["rules"] if r["id"] != ident]
    if len(remaining) == len(before["rules"]):
        return back("/routing?tab=policy", err="PBR-Regel nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["rules"] = remaining
    normalized, error = await _pbr_commit(request, candidate, "routing.policy.delete", f"id={ident}")
    if error:
        return error
    return back("/routing?tab=policy", ok="PBR-Regel gelöscht")


@app.post("/routing/policy/toggle")
async def routing_policy_toggle(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/routing?tab=policy", err="CSRF-Token ungueltig")
    before, _mw, _errs = _pbr_load()
    ident = str(form.get("id", "")).strip()
    existing = next((r for r in before["rules"] if r["id"] == ident), None)
    if existing is None:
        return back("/routing?tab=policy", err="PBR-Regel nicht gefunden")
    candidate = copy.deepcopy(before)
    for rule in candidate["rules"]:
        if rule["id"] == ident:
            rule["enabled"] = not rule.get("enabled", True)
            new_enabled = rule["enabled"]
            break
    normalized, error = await _pbr_commit(
        request, candidate, "routing.policy.toggle", f"id={ident} enabled={int(new_enabled)}"
    )
    if error:
        return error
    return back("/routing?tab=policy", ok=f"PBR-Regel {'aktiviert' if new_enabled else 'deaktiviert'}")


# --------------------------------------------------------------------------
# Phase 11: Multi-WAN (Failover / Balance)
# --------------------------------------------------------------------------
def _multiwan_load() -> tuple[dict, list[str]]:
    errors: list[str] = []
    try:
        raw = store.load(mwmod.STATE_FILE, mwmod.default_state())
        return mwmod.normalize_state(copy.deepcopy(raw), network_interface_names()), errors
    except (store.StateError, mwmod.MultiwanError) as exc:
        errors.append(str(exc))
        return mwmod.default_state(), errors


def _render_multiwan(request: Request, **extra):
    state, errors = _multiwan_load()
    try:
        status = json_call("multiwan-status", timeout=20)
        runtime = status.get("runtime") or {}
        services = status.get("services") or {}
        status_error = ""
    except HelperError as exc:
        runtime = {"providers": {}}
        services = {}
        status_error = str(exc)
    edit_id = request.query_params.get("edit_provider", "")
    edit_provider = next((p for p in state["providers"] if p["id"] == edit_id), None)
    open_dialog = request.query_params.get("dialog", "").strip()
    if open_dialog not in ("provider-add",):
        open_dialog = ""
    health = {"up": 0, "down": 0, "unknown": 0}
    runtime_providers = runtime.get("providers") if isinstance(runtime.get("providers"), dict) else {}
    for provider in state["providers"]:
        if not provider.get("enabled"):
            continue
        status = str((runtime_providers.get(provider.get("id")) or {}).get("status") or "unknown")
        health[status if status in ("up", "down") else "unknown"] += 1
    return page(
        request,
        "multiwan.html",
        "Multi-WAN",
        "multiwan",
        mw_state=state,
        mw_errors=errors,
        mw_runtime=runtime,
        mw_services=services,
        mw_health=health,
        mw_status_error=status_error,
        interfaces=network_interface_names(),
        edit_provider=edit_provider,
        open_dialog=open_dialog,
        probe_types=mwmod.PROBE_TYPES,
        **extra,
    )


@app.get("/multiwan", response_class=HTMLResponse)
def multiwan_page(request: Request):
    return _render_multiwan(request)


async def _multiwan_commit(before: dict, candidate: dict, error_url: str = "/multiwan"):
    try:
        normalized = mwmod.normalize_state(candidate, network_interface_names())
    except mwmod.MultiwanError as exc:
        return None, back(error_url, err=str(exc))
    store.save(mwmod.STATE_FILE, normalized)
    try:
        await run_in_threadpool(json_call, "multiwan-apply", timeout=180)
    except HelperError as exc:
        store.save(mwmod.STATE_FILE, before)
        return None, back(error_url, err=f"Multi-WAN: {exc}")
    return normalized, None


def _provider_from_form(form, existing: dict | None = None, index: int = 0) -> dict:
    return {
        "id": (existing or {}).get("id") or uuid.uuid4().hex[:12],
        "name": str(form.get("name", "")),
        "iface": str(form.get("iface", "")),
        "enabled": form.get("enabled") == "on",
        "priority": str(form.get("priority", str(index + 1)) or str(index + 1)),
        "weight": str(form.get("weight", "1") or "1"),
        "gateway": str(form.get("gateway", "")),
        "probe_type": str(form.get("probe_type", "ping")),
        "probe_host": str(form.get("probe_host", "")),
        "probe_port": str(form.get("probe_port", "53") or "53"),
        "probe_interval_s": str(form.get("probe_interval_s", "30") or "30"),
        "probe_timeout_ms": str(form.get("probe_timeout_ms", "1000") or "1000"),
        "table_id": (existing or {}).get("table_id", 100 + index),
    }


@app.post("/multiwan/settings")
async def multiwan_settings(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/multiwan", err="CSRF-Token ungueltig")
    before, _ = _multiwan_load()
    candidate = copy.deepcopy(before)
    candidate["mode"] = str(form.get("mode", "failover"))
    normalized, error = await _multiwan_commit(before, candidate)
    if error:
        return error
    _audit_action(request, "multiwan.settings", f"mode={normalized['mode']}")
    return back("/multiwan", ok=f"Multi-WAN-Modus gespeichert: {normalized['mode']}")


@app.post("/multiwan/provider/add")
async def multiwan_provider_add(request: Request):
    form = await request.form()
    add_target = "/multiwan?dialog=provider-add#provider-add"
    if not check_csrf(request.state.session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    before, _ = _multiwan_load()
    provider = _provider_from_form(form, None, len(before["providers"]))
    candidate = copy.deepcopy(before)
    candidate["providers"].append(provider)
    normalized, error = await _multiwan_commit(before, candidate, add_target)
    if error:
        return error
    _audit_action(
        request,
        "multiwan.provider.add",
        f"id={provider['id']} name={provider['name'][:60]} iface={provider['iface'][:20]}",
    )
    return back("/multiwan", ok=f"Provider {provider['name']} angelegt und angewendet")


@app.post("/multiwan/provider/update")
async def multiwan_provider_update(request: Request):
    form = await request.form()
    ident = str(form.get("id", "")).strip()
    error_url = (
        f"/multiwan?edit_provider={urllib.parse.quote(ident)}#edit-provider"
        if ident
        else "/multiwan"
    )
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    before, _ = _multiwan_load()
    existing = next((p for p in before["providers"] if p["id"] == ident), None)
    if existing is None:
        return back(error_url, err="Provider nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["providers"] = [
        _provider_from_form(form, existing, index) if p["id"] == ident else p
        for index, p in enumerate(candidate["providers"])
    ]
    normalized, error = await _multiwan_commit(before, candidate, error_url)
    if error:
        return error
    _audit_action(request, "multiwan.provider.update", f"id={ident}")
    return back("/multiwan", ok="Provider gespeichert und angewendet")


@app.post("/multiwan/provider/delete")
async def multiwan_provider_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/multiwan", err="CSRF-Token ungueltig")
    before, _ = _multiwan_load()
    ident = str(form.get("id", "")).strip()
    remaining = [p for p in before["providers"] if p["id"] != ident]
    if len(remaining) == len(before["providers"]):
        return back("/multiwan", err="Provider nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["providers"] = remaining
    normalized, error = await _multiwan_commit(before, candidate)
    if error:
        return error
    _audit_action(request, "multiwan.provider.delete", f"id={ident}")
    return back("/multiwan", ok="Provider gelöscht")


@app.post("/multiwan/provider/toggle")
async def multiwan_provider_toggle(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/multiwan", err="CSRF-Token ungueltig")
    before, _ = _multiwan_load()
    ident = str(form.get("id", "")).strip()
    existing = next((p for p in before["providers"] if p["id"] == ident), None)
    if existing is None:
        return back("/multiwan", err="Provider nicht gefunden")
    candidate = copy.deepcopy(before)
    for provider in candidate["providers"]:
        if provider["id"] == ident:
            provider["enabled"] = not provider.get("enabled", True)
            new_enabled = provider["enabled"]
            break
    normalized, error = await _multiwan_commit(before, candidate)
    if error:
        return error
    _audit_action(request, "multiwan.provider.toggle", f"id={ident} enabled={int(new_enabled)}")
    return back("/multiwan", ok=f"Provider {'aktiviert' if new_enabled else 'deaktiviert'}")


@app.post("/multiwan/check")
async def multiwan_check(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/multiwan", err="CSRF-Token ungueltig")
    try:
        result = await run_in_threadpool(json_call, "multiwan-check", timeout=180)
    except HelperError as exc:
        _audit_action(request, "multiwan.check", f"error={str(exc)[:160]}")
        return back("/multiwan", err=f"Multi-WAN-Prüfung: {exc}")
    _audit_action(
        request,
        "multiwan.check",
        f"checked={result.get('checked', 0)} healthy={result.get('healthy', 0)} active={','.join(result.get('active') or [])}",
    )
    return back(
        "/multiwan",
        ok=f"Multi-WAN geprüft: {result.get('checked', 0)} Provider, {result.get('healthy', 0)} gesund, aktiv: "
        + (", ".join(result.get("active") or []) or "keiner"),
    )


@app.post("/dhcp/ipv6-server")
@app.post("/interfaces/ipv6-server")
async def interfaces_ipv6_server(request: Request):
    form = await request.form()
    session = request.state.session
    name = str(form.get("iface", "")).strip().lower()
    error_url = (
        f"/dhcp?tab=ipv6&edit_dhcp6={urllib.parse.quote(name)}#edit-dhcp6-{name.replace('.', '-')}"
        if name
        else "/dhcp?tab=ipv6"
    )
    if not check_csrf(session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    guard = net_mutation_guard()
    if guard:
        return back(error_url, err=guard)
    before = net_state()
    candidate = copy.deepcopy(before)
    item = next((i for i in candidate.get("interfaces", []) if i.get("name") == name), None)
    if item is None:
        return back(error_url, err=f"Interface {name} nicht gefunden")
    item["ipv6_server"] = {
        "enabled": form.get("enabled") == "on",
        "mode": str(form.get("mode", "slaac")),
        "dns_servers": csv_list(form.get("dns_servers", "")),
        "lease_time_s": str(form.get("lease_time_s", "3600") or "3600"),
        "ra_interval_s": str(form.get("ra_interval_s", "30") or "30"),
        "router_lifetime_s": str(form.get("router_lifetime_s", "1800") or "1800"),
        "pool_start": str(form.get("pool_start", "")),
        "pool_end": str(form.get("pool_end", "")),
        "ndp_proxy": form.get("ndp_proxy") == "on",
        "ndp_upstream": str(form.get("ndp_upstream", "") or "").strip(),
    }
    error = net_save(candidate)
    if error:
        return back(error_url, err=f"IPv6-Server: {error}")
    try:
        result = await run_in_threadpool(json_call, "interfaces-apply", timeout=300)
    except HelperError as exc:
        store.save("interfaces.json", before)
        return back(error_url, err=f"IPv6-Server anwenden: {exc}")
    security.audit_log(
        str(session.get("u", "-")),
        "interfaces.ipv6_server",
        f"iface={name} enabled={int(form.get('enabled') == 'on')} mode={form.get('mode', 'slaac')} ndp_proxy={int(form.get('ndp_proxy') == 'on')} ndp_upstream={form.get('ndp_upstream', '')}",
        ip=request.client.host if request.client else "",
    )
    pending = result.get("pending") or {}
    return back(
        "/dhcp?tab=ipv6",
        ok=("IPv6-Server gespeichert - Änderung wartet auf Bestätigung"
            if pending else "IPv6-Server angewendet"),
    )


# --------------------------------------------------------------------------
# Phase 18: Dynamic DNS (DuckDNS, DynDNS2/No-IP, Custom URL)
# --------------------------------------------------------------------------
def _ddns_load_state(interfaces: list[str] | None = None) -> tuple[dict, list[str]]:
    errors: list[str] = []
    try:
        raw = store.load(ddnsmod.STATE_FILE, ddnsmod.default_state())
        return ddnsmod.normalize_state(copy.deepcopy(raw), interfaces), errors
    except (store.StateError, ddnsmod.DdnsError) as exc:
        errors.append(str(exc))
        return ddnsmod.default_state(), errors


def _ddns_from_form(form, existing: dict | None = None) -> dict:
    provider = str(form.get("provider", "duckdns")).strip().lower()
    username = str(form.get("username", "")).strip()
    password = str(form.get("password", ""))
    token = str(form.get("token", ""))
    if existing and existing.get("provider") == provider:
        if not password and existing.get("username") == username:
            password = str(existing.get("password") or "")
        if not token:
            token = str(existing.get("token") or "")
    return {
        "id": (existing or {}).get("id") or uuid.uuid4().hex[:12],
        "name": str(form.get("name", "")),
        "enabled": form.get("enabled") == "on",
        "provider": provider,
        "hostname": str(form.get("hostname", "")),
        "domain": str(form.get("domain", "")),
        "username": username,
        "password": password,
        "token": token,
        "url": str(form.get("url", "")),
        "interface": str(form.get("interface", "")),
        "ip_url": str(form.get("ip_url", "") or ddnsmod.DEFAULT_IP_URL),
    }


async def _ddns_apply_or_rollback(before: dict, normalized: dict) -> str | None:
    store.save(ddnsmod.STATE_FILE, normalized)
    try:
        await run_in_threadpool(json_call, "ddns-apply", timeout=60)
    except HelperError as exc:
        store.save(ddnsmod.STATE_FILE, before)
        return str(exc)
    return None


def _ddns_context(request: Request) -> dict:
    interfaces = network_interface_names()
    ddns_state, ddns_errors = _ddns_load_state(interfaces)
    try:
        ddns_status = json_call("ddns-status", timeout=20)
        ddns_status_error = ""
    except HelperError as exc:
        ddns_status = {"summary": ddnsmod.summary(ddns_state), "runtime": {}, "timer": ""}
        ddns_status_error = str(exc)
    runtime = ddns_status.get("runtime") if isinstance(ddns_status, dict) else {}
    runtime = runtime if isinstance(runtime, dict) else {}
    runtime_entries = runtime.get("entries") if isinstance(runtime.get("entries"), dict) else {}
    entries_view: list[dict] = []
    for entry in ddns_state["entries"]:
        rec = runtime_entries.get(entry["id"])
        rec = rec if isinstance(rec, dict) else {}
        safe = {k: v for k, v in entry.items() if k not in ("password", "token")}
        safe["has_password"] = bool(entry.get("password"))
        safe["has_token"] = bool(entry.get("token"))
        url_text = str(entry.get("url") or "")
        if url_text:
            try:
                parsed_url = urllib.parse.urlsplit(url_text)
                safe["url_display"] = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
            except ValueError:
                safe["url_display"] = ""
        else:
            safe["url_display"] = ""
        safe["runtime"] = rec
        entries_view.append(safe)
    edit_id = request.query_params.get("edit", "")
    edit_entry = next((e for e in entries_view if e["id"] == edit_id), None)
    return {
        "ddns_state": ddns_state,
        "entries": entries_view,
        "ddns_errors": ddns_errors,
        "ddns_status": ddns_status,
        "ddns_status_error": ddns_status_error,
        "ddns_runtime": runtime,
        "interfaces": interfaces,
        "edit_entry": edit_entry,
        "providers": ddnsmod.PROVIDERS,
        "provider_labels": ddnsmod.PROVIDER_LABELS,
        "default_ip_url": ddnsmod.DEFAULT_IP_URL,
        "default_dyndns2_url": ddnsmod.DEFAULT_DYNDNS2_URL,
        "default_ipv64_url": ddnsmod.IPV64_UPDATE_URL,
    }


@app.get("/ddns")
def ddns_page(request: Request):
    qs = request.url.query
    target = "/dns?tab=ddns" + (f"&{qs}" if qs else "")
    return RedirectResponse(target, status_code=303)


@app.post("/ddns/add")
async def ddns_add(request: Request):
    form = await request.form()
    add_target = "/dns?tab=ddns&dialog=ddns-add#ddns-add"
    if not check_csrf(request.state.session, form):
        return back(add_target, err="CSRF-Token ungueltig")
    interfaces = network_interface_names()
    before, errors = _ddns_load_state(interfaces)
    if errors:
        return back(add_target, err=f"DDNS-State: {errors[0]}")
    candidate = copy.deepcopy(before)
    raw_new = _ddns_from_form(form)
    candidate["entries"].append(raw_new)
    try:
        normalized = ddnsmod.normalize_state(candidate, interfaces)
    except ddnsmod.DdnsError as exc:
        return back(add_target, err=f"DDNS: {exc}")
    apply_error = await _ddns_apply_or_rollback(before, normalized)
    if apply_error:
        return back(add_target, err=f"DDNS anwenden: {apply_error}")
    entry = ddnsmod.find_entry(normalized, raw_new["id"]) or raw_new
    _audit_action(
        request,
        "ddns.add",
        f"id={entry.get('id', '')} name={str(entry.get('name', ''))[:50]} provider={entry.get('provider', '')}",
    )
    return back("/dns?tab=ddns", ok=f"DDNS-Eintrag {entry.get('name', '')} angelegt")


@app.post("/ddns/update")
async def ddns_update(request: Request):
    form = await request.form()
    ident = str(form.get("id", "")).strip().lower()
    error_url = (
        f"/dns?tab=ddns&edit={urllib.parse.quote(ident)}#edit-ddns"
        if ident
        else "/dns?tab=ddns"
    )
    if not check_csrf(request.state.session, form):
        return back(error_url, err="CSRF-Token ungueltig")
    interfaces = network_interface_names()
    before, errors = _ddns_load_state(interfaces)
    if errors:
        return back(error_url, err=f"DDNS-State: {errors[0]}")
    existing = ddnsmod.find_entry(before, ident)
    if existing is None:
        return back(error_url, err="DDNS-Eintrag nicht gefunden")
    candidate = copy.deepcopy(before)
    updated = _ddns_from_form(form, existing)
    candidate["entries"] = [
        updated if entry["id"] == ident else entry for entry in candidate["entries"]
    ]
    try:
        normalized = ddnsmod.normalize_state(candidate, interfaces)
    except ddnsmod.DdnsError as exc:
        return back(error_url, err=f"DDNS: {exc}")
    apply_error = await _ddns_apply_or_rollback(before, normalized)
    if apply_error:
        return back(error_url, err=f"DDNS anwenden: {apply_error}")
    entry = ddnsmod.find_entry(normalized, ident) or updated
    _audit_action(
        request,
        "ddns.update",
        f"id={ident} name={str(entry.get('name', ''))[:50]} provider={entry.get('provider', '')}",
    )
    return back("/dns?tab=ddns", ok=f"DDNS-Eintrag {entry.get('name', '')} gespeichert")


@app.post("/ddns/delete")
async def ddns_delete(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/dns?tab=ddns", err="CSRF-Token ungueltig")
    ident = str(form.get("id", "")).strip().lower()
    interfaces = network_interface_names()
    before, errors = _ddns_load_state(interfaces)
    if errors:
        return back("/dns?tab=ddns", err=f"DDNS-State: {errors[0]}")
    existing = ddnsmod.find_entry(before, ident)
    if existing is None:
        return back("/dns?tab=ddns", err="DDNS-Eintrag nicht gefunden")
    candidate = copy.deepcopy(before)
    candidate["entries"] = [e for e in candidate["entries"] if e["id"] != ident]
    try:
        normalized = ddnsmod.normalize_state(candidate, interfaces)
    except ddnsmod.DdnsError as exc:
        return back("/dns?tab=ddns", err=f"DDNS: {exc}")
    apply_error = await _ddns_apply_or_rollback(before, normalized)
    if apply_error:
        return back("/dns?tab=ddns", err=f"DDNS anwenden: {apply_error}")
    _audit_action(request, "ddns.delete", f"id={ident} name={str(existing.get('name', ''))[:50]}")
    return back("/dns?tab=ddns", ok=f"DDNS-Eintrag {existing.get('name', '')} geloescht")


@app.post("/ddns/toggle")
async def ddns_toggle(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/dns?tab=ddns", err="CSRF-Token ungueltig")
    ident = str(form.get("id", "")).strip().lower()
    interfaces = network_interface_names()
    before, errors = _ddns_load_state(interfaces)
    if errors:
        return back("/dns?tab=ddns", err=f"DDNS-State: {errors[0]}")
    existing = ddnsmod.find_entry(before, ident)
    if existing is None:
        return back("/dns?tab=ddns", err="DDNS-Eintrag nicht gefunden")
    candidate = copy.deepcopy(before)
    new_enabled = False
    for entry in candidate["entries"]:
        if entry["id"] == ident:
            entry["enabled"] = not entry.get("enabled", True)
            new_enabled = entry["enabled"]
            break
    try:
        normalized = ddnsmod.normalize_state(candidate, interfaces)
    except ddnsmod.DdnsError as exc:
        return back("/dns?tab=ddns", err=f"DDNS: {exc}")
    apply_error = await _ddns_apply_or_rollback(before, normalized)
    if apply_error:
        return back("/dns?tab=ddns", err=f"DDNS anwenden: {apply_error}")
    _audit_action(request, "ddns.toggle", f"id={ident} enabled={int(new_enabled)}")
    return back("/dns?tab=ddns", ok=f"DDNS-Eintrag {'aktiviert' if new_enabled else 'deaktiviert'}")


@app.post("/ddns/run")
async def ddns_run(request: Request):
    form = await request.form()
    if not check_csrf(request.state.session, form):
        return back("/dns?tab=ddns", err="CSRF-Token ungueltig")
    ident = str(form.get("id", "")).strip().lower()
    payload: dict = {"force": True}
    if ident:
        payload["id"] = ident
    try:
        result = await run_in_threadpool(
            json_call, "ddns-run", timeout=120, input_text=json.dumps(payload)
        )
    except HelperError as exc:
        _audit_action(request, "ddns.run", f"id={ident or 'all'} error={str(exc)[:160]}")
        return back("/dns?tab=ddns", err=f"DDNS-Update: {exc}")
    failed = int(result.get("failed") or 0)
    updated = int(result.get("updated") or 0)
    skipped = int(result.get("skipped") or 0)
    checked = int(result.get("checked") or 0)
    errs = [str(e) for e in (result.get("errors") or [])]
    _audit_action(
        request,
        "ddns.run",
        f"id={ident or 'all'} checked={checked} updated={updated} skipped={skipped} failed={failed}",
    )
    if failed:
        message = f"DDNS-Update: {updated} aktualisiert, {failed} fehlgeschlagen"
        if errs:
            message += " - " + "; ".join(errs)
        return back("/dns?tab=ddns", err=message[:290])
    return back(
        "/dns?tab=ddns",
        ok=f"DDNS-Update: {updated} aktualisiert, {skipped} unveraendert, {checked} geprueft",
    )
