"""IPsec proposals and connection profiles for fw01 (Phase 17).

State lives in /etc/scutarius/ipsec-profiles.json version 1:

    {"version": 1,
     "proposals": [{"id", "name", "kind": "ike"|"esp", "value", "description"}],
     "profiles": [{"id", "name", "description", "version", "ike_proposal_id",
                   "esp_proposal_id", "dpd_delay", "dpd_action",
                   "start_action", "mobike"}]}

Profiles bundle one IKE proposal, one ESP proposal and connection defaults.
The Site-to-Site form can select a profile; the resolved values are stored in
ipsec.json (s2s connection fields) so strongSwan rendering needs no lookup.
"""

from __future__ import annotations

import re
import uuid

STATE_FILE = "ipsec-profiles.json"
MAX_PROPOSALS = 50
MAX_PROFILES = 50
PROPOSAL_KINDS = ("ike", "esp")
DPD_ACTIONS = ("clear", "restart", "trap")
START_ACTIONS = ("none", "trap", "start")
START_ACTION_LABELS = {"trap": "Auto", "start": "Always-On", "none": "Receiver"}
BUILDER_ENCRYPTIONS = (
    "aes256gcm16",
    "aes128gcm16",
    "aes256",
    "aes192",
    "aes128",
    "chacha20poly1305",
)
BUILDER_AEAD_ENCRYPTIONS = ("aes256gcm16", "aes128gcm16", "chacha20poly1305")
BUILDER_INTEGRITIES = ("sha256", "sha384", "sha512", "sha1")
BUILDER_PRFS = ("prfsha256", "prfsha384", "prfsha512", "prfsha1")
BUILDER_DH_GROUPS = (
    "ecp384",
    "ecp256",
    "ecp521",
    "curve25519",
    "modp2048",
    "modp3072",
    "modp4096",
    "modp1024",
)
ID_RE = re.compile(r"^[a-f0-9]{12}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()-]{1,47}$")
PROPOSAL_RE = re.compile(r"^[A-Za-z0-9_.,:+-]{1,200}$")
DPD_DELAY_RE = re.compile(r"^\d+[smh]?$")


class IpsecProfilesError(ValueError):
    pass


def _bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "on", "yes", "ja")


def _text(value: object, what: str, max_len: int, required: bool = False) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if required and not text:
        raise IpsecProfilesError(f"{what} fehlt")
    if len(text) > max_len:
        raise IpsecProfilesError(f"{what} darf hoechstens {max_len} Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise IpsecProfilesError(f"{what} enthaelt Steuerzeichen")
    return text


def _ident(value: object, what: str) -> str:
    ident = str(value or "").strip().lower() or uuid.uuid4().hex[:12]
    if not ID_RE.fullmatch(ident):
        raise IpsecProfilesError(f"Ungueltige {what}-ID {value!r}")
    return ident


def _name(value: object, what: str) -> str:
    name = _text(value, what, 48, required=True)
    if not NAME_RE.fullmatch(name):
        raise IpsecProfilesError(
            f"Ungueltiger {what} (2-48 Zeichen: Buchstaben, Ziffern, Leerzeichen, . _ ( ) -)"
        )
    return name


def _proposal_value(value: object) -> str:
    text = re.sub(r"\s+", "", str(value or "")).strip()
    if not text:
        raise IpsecProfilesError("Proposal fehlt")
    if len(text) > 200 or not PROPOSAL_RE.fullmatch(text):
        raise IpsecProfilesError("Proposal enthaelt ungueltige Zeichen")
    if text.startswith(",") or text.endswith(",") or ",," in text:
        raise IpsecProfilesError("Proposal enthaelt leere Alternativen")
    return text


def normalize_proposal(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise IpsecProfilesError("Proposal ist korrupt")
    ident = _ident(raw.get("id"), "Proposal")
    name = _name(raw.get("name"), "Proposal-Name")
    kind = str(raw.get("kind") or "").strip().lower()
    if kind not in PROPOSAL_KINDS:
        raise IpsecProfilesError("Proposal-Typ muss ike oder esp sein")
    return {
        "id": ident,
        "name": name,
        "kind": kind,
        "value": _proposal_value(raw.get("value")),
        "description": _text(raw.get("description"), "Beschreibung", 200),
    }


def normalize_profile(raw: object, proposals_by_id: dict[str, dict] | None = None) -> dict:
    if not isinstance(raw, dict):
        raise IpsecProfilesError("Profil ist korrupt")
    ident = _ident(raw.get("id"), "Profil")
    name = _name(raw.get("name"), "Profil-Name")
    version_text = str(raw.get("version") if raw.get("version") is not None else "2").strip()
    if version_text not in ("1", "2"):
        raise IpsecProfilesError("IKE-Version muss 1 oder 2 sein")
    ike_id = str(raw.get("ike_proposal_id") or "").strip().lower()
    esp_id = str(raw.get("esp_proposal_id") or "").strip().lower()
    if not ike_id:
        raise IpsecProfilesError("IKE-Proposal fehlt")
    if not esp_id:
        raise IpsecProfilesError("ESP-Proposal fehlt")
    if not ID_RE.fullmatch(ike_id) or not ID_RE.fullmatch(esp_id):
        raise IpsecProfilesError("Ungueltige Proposal-ID im Profil")
    if proposals_by_id is not None:
        ike = proposals_by_id.get(ike_id)
        esp = proposals_by_id.get(esp_id)
        if ike is None or ike.get("kind") != "ike":
            raise IpsecProfilesError("IKE-Proposal existiert nicht")
        if esp is None or esp.get("kind") != "esp":
            raise IpsecProfilesError("ESP-Proposal existiert nicht")
    dpd_delay = str(raw.get("dpd_delay") or "30s").strip()
    if len(dpd_delay) > 8 or not DPD_DELAY_RE.fullmatch(dpd_delay):
        raise IpsecProfilesError("DPD-Verzoegerung muss z. B. 30s sein")
    dpd_action = str(raw.get("dpd_action") or "restart").strip().lower()
    if dpd_action not in DPD_ACTIONS:
        raise IpsecProfilesError("DPD-Aktion muss clear, restart oder trap sein")
    start_action = str(raw.get("start_action") or "trap").strip().lower()
    if start_action not in START_ACTIONS:
        raise IpsecProfilesError("Start-Aktion muss none, trap oder start sein")
    return {
        "id": ident,
        "name": name,
        "description": _text(raw.get("description"), "Beschreibung", 200),
        "version": int(version_text),
        "ike_proposal_id": ike_id,
        "esp_proposal_id": esp_id,
        "dpd_delay": dpd_delay,
        "dpd_action": dpd_action,
        "start_action": start_action,
        "mobike": _bool(raw.get("mobike"), True),
    }


def _preset_proposals() -> list[dict]:
    return [
        {
            "id": "100000000001",
            "name": "IKEv2 Modern (AES-GCM)",
            "kind": "ike",
            "value": "aes256gcm16-prfsha384-ecp384,aes256gcm16-prfsha256-ecp256,aes256gcm16-prfsha256-modp2048",
            "description": "IKEv2 mit AES-256-GCM, ECP384/ECP256 und MODP2048-Fallback",
        },
        {
            "id": "100000000002",
            "name": "IKEv2 Standard (AES-CBC)",
            "kind": "ike",
            "value": "aes256-sha256-prfsha256-modp2048,aes256-sha512-prfsha512-modp3072,aes256-sha256-prfsha256-ecp256",
            "description": "IKEv2 mit AES-256-CBC/SHA-2 und verbreiteten DH-Gruppen",
        },
        {
            "id": "100000000003",
            "name": "IKEv1 Kompatibel (Legacy)",
            "kind": "ike",
            "value": "aes256-sha256-modp2048,aes128-sha256-modp1024",
            "description": "IKEv1-Fallback fuer aeltere Geraete (AES-256/128, SHA-256)",
        },
        {
            "id": "200000000001",
            "name": "ESP Modern (AES-GCM)",
            "kind": "esp",
            "value": "aes256gcm16-ecp384,aes256gcm16-ecp256",
            "description": "ESP mit AES-256-GCM und ECP384/ECP256",
        },
        {
            "id": "200000000002",
            "name": "ESP Standard (AES-CBC)",
            "kind": "esp",
            "value": "aes256-sha256-modp2048,aes256-sha512-modp3072,aes256-sha256-ecp256",
            "description": "ESP mit AES-256-CBC/SHA-2 und verbreiteten DH-Gruppen",
        },
        {
            "id": "200000000003",
            "name": "ESP Legacy (AES-CBC)",
            "kind": "esp",
            "value": "aes256-sha256-modp2048,aes128-sha256-modp1024",
            "description": "ESP-Fallback fuer aeltere Geraete (AES-256/128, SHA-256)",
        },
    ]


def _preset_profiles() -> list[dict]:
    return [
        {
            "id": "300000000001",
            "name": "IKEv2 Modern (AES-GCM)",
            "description": "Empfohlen fuer aktuelle Clients und Site-to-Site-Gegenstellen",
            "version": "2",
            "ike_proposal_id": "100000000001",
            "esp_proposal_id": "200000000001",
            "dpd_delay": "30s",
            "dpd_action": "restart",
            "start_action": "trap",
            "mobike": "on",
        },
        {
            "id": "300000000002",
            "name": "IKEv2 Standard (AES-CBC)",
            "description": "Kompatibel mit vielen Routern/Firewalls (AES-256-CBC)",
            "version": "2",
            "ike_proposal_id": "100000000002",
            "esp_proposal_id": "200000000002",
            "dpd_delay": "30s",
            "dpd_action": "restart",
            "start_action": "trap",
            "mobike": "on",
        },
        {
            "id": "300000000003",
            "name": "IKEv1 Kompatibel (Legacy)",
            "description": "Nur fuer alte IKEv1-Gegenstellen; MOBIKE ist deaktiviert",
            "version": "1",
            "ike_proposal_id": "100000000003",
            "esp_proposal_id": "200000000003",
            "dpd_delay": "30s",
            "dpd_action": "restart",
            "start_action": "trap",
            "mobike": "off",
        },
    ]


def preset_state() -> dict:
    return normalize_state({"proposals": _preset_proposals(), "profiles": _preset_profiles()})


def default_state() -> dict:
    return preset_state()


def normalize_state(raw: object) -> dict:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise IpsecProfilesError("IPsec-Profil-State ist korrupt")
    raw_proposals = raw.get("proposals")
    if raw_proposals is None:
        raw_proposals = []
    if not isinstance(raw_proposals, list):
        raise IpsecProfilesError("proposals muss eine Liste sein")
    if len(raw_proposals) > MAX_PROPOSALS:
        raise IpsecProfilesError(f"Hoechstens {MAX_PROPOSALS} Proposals erlaubt")
    proposals: list[dict] = []
    ids: set[str] = set()
    names: set[tuple[str, str]] = set()
    for item in raw_proposals:
        proposal = normalize_proposal(item)
        if proposal["id"] in ids:
            raise IpsecProfilesError(f"Doppelte Proposal-ID {proposal['id']}")
        key = (proposal["kind"], proposal["name"].casefold())
        if key in names:
            raise IpsecProfilesError(
                f"Doppelter Proposal-Name {proposal['name']!r} fuer Typ {proposal['kind']}"
            )
        ids.add(proposal["id"])
        names.add(key)
        proposals.append(proposal)
    kind_order = {"ike": 0, "esp": 1}
    proposals.sort(key=lambda p: (kind_order.get(p["kind"], 9), p["name"].casefold(), p["id"]))
    by_id = {p["id"]: p for p in proposals}

    raw_profiles = raw.get("profiles")
    if raw_profiles is None:
        raw_profiles = []
    if not isinstance(raw_profiles, list):
        raise IpsecProfilesError("profiles muss eine Liste sein")
    if len(raw_profiles) > MAX_PROFILES:
        raise IpsecProfilesError(f"Hoechstens {MAX_PROFILES} Profile erlaubt")
    profiles: list[dict] = []
    pids: set[str] = set()
    pnames: set[str] = set()
    for item in raw_profiles:
        profile = normalize_profile(item, by_id)
        if profile["id"] in pids:
            raise IpsecProfilesError(f"Doppelte Profil-ID {profile['id']}")
        if profile["name"].casefold() in pnames:
            raise IpsecProfilesError(f"Doppelter Profil-Name {profile['name']!r}")
        pids.add(profile["id"])
        pnames.add(profile["name"].casefold())
        profiles.append(profile)
    profiles.sort(key=lambda p: (p["version"], p["name"].casefold(), p["id"]))
    return {"version": 1, "proposals": proposals, "profiles": profiles}


def find_proposal(state: dict, proposal_id: str) -> dict | None:
    ident = str(proposal_id or "").strip().lower()
    return next((p for p in state.get("proposals") or [] if p.get("id") == ident), None)


def find_profile(state: dict, profile_id: str) -> dict | None:
    ident = str(profile_id or "").strip().lower()
    return next((p for p in state.get("profiles") or [] if p.get("id") == ident), None)


def profile_settings(state: dict, profile_id: str) -> dict:
    ident = str(profile_id or "").strip().lower()
    profile = find_profile(state, ident)
    if profile is None:
        raise IpsecProfilesError("Profil nicht gefunden")
    ike = find_proposal(state, profile["ike_proposal_id"])
    esp = find_proposal(state, profile["esp_proposal_id"])
    if ike is None or ike.get("kind") != "ike":
        raise IpsecProfilesError(f"Profil {profile['name']}: IKE-Proposal fehlt")
    if esp is None or esp.get("kind") != "esp":
        raise IpsecProfilesError(f"Profil {profile['name']}: ESP-Proposal fehlt")
    return {
        "profile_id": profile["id"],
        "version": profile["version"],
        "proposals": ike["value"],
        "esp_proposals": esp["value"],
        "dpd_delay": profile["dpd_delay"],
        "dpd_action": profile["dpd_action"],
        "start_action": profile["start_action"],
        "mobike": profile["mobike"],
    }


def resolve_connection(raw: object, state: dict) -> dict:
    if not isinstance(raw, dict):
        return raw
    profile_id = str(raw.get("profile_id") or "").strip().lower()
    if not profile_id:
        return {**raw, "profile_id": ""}
    settings = profile_settings(state, profile_id)
    resolved = {**raw, **settings}
    if _bool(raw.get("dynamic_remote"), False):
        # Dynamic (%any) peers are responder-only: IKEv2, policy mode, receiver.
        resolved["version"] = 2
        resolved["mobike"] = True
        resolved["start_action"] = "none"
    return resolved


def resolve_connections(connections: list, state: dict) -> list[dict]:
    resolved: list[dict] = []
    for item in connections or []:
        try:
            resolved.append(resolve_connection(item, state))
        except IpsecProfilesError as exc:
            name = item.get("name") if isinstance(item, dict) else "?"
            raise IpsecProfilesError(f"Verbindung {name}: {exc}") from exc
    return resolved


def summary(state: dict) -> dict:
    proposals = state.get("proposals") or []
    return {
        "proposals": len(proposals),
        "ike_proposals": sum(1 for p in proposals if p.get("kind") == "ike"),
        "esp_proposals": sum(1 for p in proposals if p.get("kind") == "esp"),
        "profiles": len(state.get("profiles") or []),
    }
