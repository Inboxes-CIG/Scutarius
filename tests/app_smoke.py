"""Local smoke test for the scutarius app (no root helper available).

Run:  py -m venv .venv && .venv\\Scripts\\pip install -r webgui\\requirements.txt httpx
      .venv\\Scripts\\python tests\\app_smoke.py
"""

import json
import os
import secrets
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
state = Path(tempfile.mkdtemp(prefix="scutarius-state-"))
os.environ["SCUTARIUS_STATE_DIR"] = str(state)

sys.path.insert(0, str(repo / "webgui" / "app"))
import security  # noqa: E402

TEST_PASSWORD = secrets.token_urlsafe(18)
(state / "users.json").write_text(
    json.dumps({"admin": {"hash": security.hash_password(TEST_PASSWORD)}}), encoding="utf-8"
)
(state / "config.json").write_text(
    json.dumps(
        {
            "site_name": "fw01",
            "wan_if": "wan0",
            "lan_if": "lan0",
            "lan_ip": "192.168.56.10",
            "lan_net": "192.168.56.0/24",
            "wg_net": "10.10.0.0/24",
            "wg_port": 51820,
            "ipsec_pool": "10.20.0.0/24",
        }
    ),
    encoding="utf-8",
)
(state / "secret.key").write_text("test-secret", encoding="utf-8")
(state / "interfaces.json").write_text(
    json.dumps(
        {
            "version": 5,
            "adopted": True,
            "zones": {},
            "interfaces": [],
            "vrrp": [],
            "dhcp_static": [],
            "dns_static": [],
            "dns": {"upstream": ["1.1.1.1", "9.9.9.9"]},
            "management": {"interface": "lan0", "ip": "192.168.56.10"},
        }
    ),
    encoding="utf-8",
)

import main  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

client = TestClient(main.app, base_url="https://testserver")
failures = []


def check(name, condition, detail=""):
    if condition:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


response = client.get("/healthz")
check("healthz", response.status_code == 200, response.text)

response = client.get("/", follow_redirects=False)
check("index redirects to login", response.status_code == 303 and response.headers["location"] == "/login")

response = client.get("/login")
check("login page", response.status_code == 200 and "Anmelden" in response.text, response.text[:200])

response = client.post("/login", data={"username": "admin", "password": "wrong"}, follow_redirects=False)
check("login rejects wrong password", response.status_code == 401)

response = client.post(
    "/login", data={"username": "admin", "password": TEST_PASSWORD}, follow_redirects=False
)
check("login accepts correct password", response.status_code == 303, response.text[:200])
check("session cookie set", "scutarius_session" in response.cookies)

expected = {
    "/": "Dienste",
    "/firewall": "Filterregeln",
    "/interfaces": "Interfaces",
    "/dhcp": "DHCPv4-Server pro Interface",
    "/blocklists": "IP-Blocklisten",
    "/dns": "DNS-Server (dnsmasq)",
    "/routing": "BGP (FRR)",
    "/qos": "QoS pro Interface",
    "/wireguard": "Peers",
    "/openconnect": "Lokale Benutzer",
    "/ipsec": "Authentifizierung",
    "/ids": "Letzte Alerts",
    "/diagnose": "Diagnose-Terminal",
    "/dnsfilter": "DNS-Filter (dnsmasq)",
    "/scripts": "Skript-Ausführungsprotokoll",
    "/logs": "Dienst",
    "/system": "GUI-Benutzer",
}
for path, marker in expected.items():
    response = client.get(path)
    check(
        f"page {path}",
        response.status_code == 200 and marker in response.text and "Anmelden" not in response.text,
        f"{response.status_code} {response.text[:150]}",
    )

response = client.get("/api/status")
check("api status fails cleanly without helper", response.status_code == 503, response.text[:150])

response = client.post("/logout", data={"csrf": ""}, follow_redirects=False)
check("logout requires csrf", response.status_code == 303 and "err=" in response.headers.get("location", ""))

print()
if failures:
    print("FAILURES:", ", ".join(failures))
    raise SystemExit(1)
print("All local smoke tests passed.")
