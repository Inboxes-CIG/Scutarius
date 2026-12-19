import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "webgui" / "app"))
import rules  # noqa: E402

cfg = {
    "wan_if": "wan0",
    "lan_if": "lan0",
    "lan_net": "192.168.56.0/24",
    "wg_net": "10.10.0.0/24",
    "ipsec_pool": "10.20.0.0/24",
    "wg_port": 51820,
}
inputs = [
    {"id": "1", "proto": "tcp", "port": "8080", "source": "192.168.56.0/24", "desc": "Admin Tool"},
    {"id": "2", "proto": "udp", "port": "500-600", "source": "10.0.0.0/8", "desc": "x"},
]
forwards = [
    {"id": "f1", "proto": "tcp", "ext_port": "443", "int_ip": "192.168.56.50", "int_port": "8443", "desc": "Web"},
]
text = rules.render_firewall(cfg, inputs, forwards)
Path("vm/cache/test-nftables.conf").write_text(text, encoding="utf-8")
print(text)
