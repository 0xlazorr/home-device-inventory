"""Tests for Home Device Inventory."""

import http.server
import ipaddress
import json
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import cli
from alert import DeviceAlerter
from db import DeviceState, InventoryDB
from oui import is_randomized_mac, load_oui_file, lookup_vendor, normalize_mac
from scanner import _select_subnet_from_ip_json, arp_sweep, detect_local_subnet, parse_proc_arp


def test_oui_normalization_empty_map_file_loader_and_randomized_mac(tmp_path: Path):
    assert normalize_mac("b8-27-eb-11-22-33") == "B8:27:EB:11:22:33"
    assert is_randomized_mac("02:11:22:33:44:55") is True
    assert is_randomized_mac("B8:27:EB:11:22:33") is False
    # Broadcast/multicast MACs have bit 0 == 1 and must NOT be misflagged as randomized unicast
    assert is_randomized_mac("FF:FF:FF:FF:FF:FF") is False
    assert lookup_vendor("B8:27:EB:11:22:33") == "Raspberry Pi Foundation"

    # Explicit empty oui_map must NOT silently fall back to BUILTIN_OUI
    assert lookup_vendor("B8:27:EB:11:22:33", oui_map={}) == "Unknown"

    # Optional IEEE OUI file loader
    oui_file = tmp_path / "oui.txt"
    oui_file.write_text(
        "AA-BB-CC   (hex)\t\tTest Vendor Labs\n"
        "112233     (base 16)\t\tBase16 Corp\n"
        "44:55:66,CSV Networking\n",
        encoding="utf-8",
    )
    loaded = load_oui_file(oui_file)
    assert lookup_vendor("aa:bb:cc:01:02:03", oui_map=loaded) == "Test Vendor Labs"
    assert lookup_vendor("11:22:33:01:02:03", oui_map=loaded) == "Base16 Corp"
    assert lookup_vendor("44:55:66:01:02:03", oui_map=loaded) == "CSV Networking"

    with pytest.raises(ValueError):
        normalize_mac("not-a-mac")
    with pytest.raises(ValueError):
        normalize_mac("B8:27:EB:11:22:GG")


def test_subnet_detection_proc_arp_parser_and_arp_sweep(tmp_path: Path):
    subnet = detect_local_subnet()
    assert isinstance(subnet, ipaddress.IPv4Network)

    # Default route preference & virtual/down interface filtering
    routes = [{"dst": "default", "dev": "enp3s0"}]
    ifaces = [
        {"ifname": "lo", "operstate": "UNKNOWN", "flags": ["UP", "LOOPBACK"], "addr_info": [{"local": "127.0.0.1", "prefixlen": 8}]},
        {"ifname": "docker0", "operstate": "UP", "flags": ["UP"], "addr_info": [{"local": "172.17.0.1", "prefixlen": 16}]},
        {"ifname": "virbr0", "operstate": "UP", "flags": ["UP"], "addr_info": [{"local": "192.168.122.1", "prefixlen": 24}]},
        {"ifname": "veth1234", "operstate": "UP", "flags": ["UP"], "addr_info": [{"local": "10.99.0.1", "prefixlen": 24}]},
        {"ifname": "eth1", "operstate": "DOWN", "flags": [], "addr_info": [{"local": "10.0.0.5", "prefixlen": 24}]},
        {"ifname": "enp3s0", "operstate": "UP", "flags": ["UP"], "addr_info": [{"local": "192.168.50.12", "prefixlen": 24}]},
    ]
    assert _select_subnet_from_ip_json(routes, ifaces) == ipaddress.IPv4Network("192.168.50.0/24")
    # Fallback without default routes skips docker0/virbr0/veth/DOWN
    assert _select_subnet_from_ip_json([], ifaces) == ipaddress.IPv4Network("192.168.50.0/24")

    # /proc/net/arp parsing: ATF_COM (0x2, 0x6) accepted; incomplete (0x0), zero, broadcast, IPv6 rejected
    sample_arp = (
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.1.1      0x1         0x2         b8:27:eb:00:11:22     *        eth0\n"
        "192.168.1.2      0x1         0x6         dc:a6:32:aa:bb:cc     *        eth0\n"
        "192.168.1.3      0x1         0x4         18:fe:34:11:22:33     *        eth0\n"
        "192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0\n"
        "192.168.1.255    0x1         0x2         ff:ff:ff:ff:ff:ff     *        eth0\n"
        "fe80::1          0x1         0x2         3c:22:fb:11:22:33     *        eth0\n"
    )
    parsed = parse_proc_arp(sample_arp)
    assert parsed == [
        ("192.168.1.1", "B8:27:EB:00:11:22"),
        ("192.168.1.2", "DC:A6:32:AA:BB:CC"),
    ]

    # arp_sweep filters by subnet using /proc/net/arp file
    arp_file = tmp_path / "arp"
    arp_file.write_text(
        sample_arp + "10.0.0.5         0x1         0x2         3c:22:fb:44:55:66     *        eth0\n",
        encoding="utf-8",
    )
    swept = arp_sweep("192.168.1.0/24", proc_arp_path=arp_file)
    assert swept == [
        ("192.168.1.1", "B8:27:EB:00:11:22"),
        ("192.168.1.2", "DC:A6:32:AA:BB:CC"),
    ]


def test_inventory_fsm_upsert_max_last_seen_and_set_label_false():
    db = InventoryDB()
    try:
        alerts: list[str] = []
        alerter = DeviceAlerter(sink=alerts.append)

        assert db.record_seen("b8:27:eb:11:22:33", ip="192.168.1.10", now=100.0) is True
        alerter.notify_new_device("b8:27:eb:11:22:33", ip="192.168.1.10")
        assert db.record_seen("02:aa:bb:cc:dd:ee", ip="192.168.1.55", now=1_000_000.0) is True
        alerter.notify_new_device("02:aa:bb:cc:dd:ee", ip="192.168.1.55")

        assert len(alerts) == 2
        assert "[RANDOMIZED MAC]" in alerts[1]

        # Second sighting updates time with MAX(last_seen, ts); older ts must not regress last_seen
        assert db.record_seen("02:aa:bb:cc:dd:ee", ip="192.168.1.56", now=1_000_100.0) is False
        assert db.record_seen("02:aa:bb:cc:dd:ee", ip="192.168.1.56", now=500.0) is False
        devices = {d["mac"]: d for d in db.list_devices()}
        assert devices["02:AA:BB:CC:DD:EE"]["last_seen"] == 1_000_100.0
        assert devices["B8:27:EB:11:22:33"]["state"] == DeviceState.NEW.value

        # Labeling unknown MAC returns False
        assert db.set_label("AA:BB:CC:DD:EE:FF", "Ghost", known=True) is False
        # Labeling existing MAC transitions NEW -> KNOWN
        assert db.set_label("b8:27:eb:11:22:33", "Pi-hole", known=True) is True
        devices = {d["mac"]: d for d in db.list_devices()}
        assert devices["B8:27:EB:11:22:33"]["state"] == DeviceState.KNOWN.value

        # Weekly absence transitions KNOWN -> ABSENT
        absent = db.absent_devices(older_than_seconds=7 * 86400.0, now=1_000_100.0)
        assert len(absent) == 1
        assert absent[0]["label"] == "Pi-hole"
        assert absent[0]["state"] == DeviceState.ABSENT.value

        # Sighting an ABSENT device again restores KNOWN
        assert db.record_seen("b8:27:eb:11:22:33", ip="192.168.1.10", now=1_000_200.0) is False
        devices = {d["mac"]: d for d in db.list_devices()}
        assert devices["B8:27:EB:11:22:33"]["state"] == DeviceState.KNOWN.value
    finally:
        db.close()


def test_webhook_post_ssrf_rejection_and_delivery_resilience():
    # Reject non-http(s) webhook schemes (SSRF defense)
    with pytest.raises(ValueError, match="http:// or https://"):
        DeviceAlerter(webhook_url="file:///etc/passwd")
    with pytest.raises(ValueError, match="http:// or https://"):
        DeviceAlerter(webhook_url="ftp://example.com/hook")

    received: list[dict] = []

    class HookHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            received.append(json.loads(self.rfile.read(length).decode("utf-8")))
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args) -> None:
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), HookHandler)
    t = threading.Thread(target=srv.handle_request, daemon=True)
    t.start()
    try:
        alerter = DeviceAlerter(webhook_url=f"http://127.0.0.1:{srv.server_port}/hook", sink=lambda _: None)
        msg = alerter.notify_new_device("b8:27:eb:11:22:33", ip="192.168.1.10")
        t.join(timeout=3)
        assert len(received) == 1
        assert received[0]["content"] == msg
        assert alerter.failed_deliveries == 0
    finally:
        srv.server_close()

    # Unreachable webhook does not abort notification/scan loop
    broken = DeviceAlerter(webhook_url="http://127.0.0.1:1/unreachable", sink=lambda _: None)
    msg = broken.notify_new_device("b8:27:eb:11:22:33", ip="192.168.1.10")
    assert "B8:27:EB:11:22:33" in msg
    assert broken.failed_deliveries == 1


def test_cli_subcommands_and_error_exit_codes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    db_path = tmp_path / "cli.db"

    assert cli.main(["--db", str(db_path), "subnet"]) == 0
    assert "/" in capsys.readouterr().out

    # Scan with mocked arp_sweep
    monkeypatch.setattr(cli, "arp_sweep", lambda subnet=None: [("192.168.1.10", "B8:27:EB:11:22:33")])
    assert cli.main(["--db", str(db_path), "scan"]) == 0
    out = capsys.readouterr().out
    assert "NEW DEVICE: B8:27:EB:11:22:33" in out

    # List displays discovered device
    assert cli.main(["--db", str(db_path), "list"]) == 0
    assert "B8:27:EB:11:22:33" in capsys.readouterr().out

    # Label known MAC succeeds; unknown or invalid MAC returns non-zero
    assert cli.main(["--db", str(db_path), "label", "b8:27:eb:11:22:33", "Gateway"]) == 0
    assert cli.main(["--db", str(db_path), "label", "AA:BB:CC:DD:EE:FF", "Missing"]) == 1
    assert cli.main(["--db", str(db_path), "label", "not-a-mac", "Bad"]) == 1
    assert cli.main(["--db", str(db_path), "scan", "--webhook", "file:///etc/passwd"]) == 2

    # Summary succeeds
    assert cli.main(["--db", str(db_path), "summary"]) == 0
    assert "Devices absent > 7 days:" in capsys.readouterr().out
