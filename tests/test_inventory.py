"""Tests for Home Device Inventory."""

import ipaddress
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from alert import DeviceAlerter
from db import InventoryDB
from oui import is_randomized_mac, lookup_vendor, normalize_mac
from scanner import detect_local_subnet, parse_proc_arp


def test_oui_normalization_and_randomized_mac():
    assert normalize_mac("b8-27-eb-11-22-33") == "B8:27:EB:11:22:33"
    assert is_randomized_mac("02:11:22:33:44:55") is True
    assert is_randomized_mac("B8:27:EB:11:22:33") is False
    # Broadcast/multicast MACs have bit 0 == 1 and must NOT be misflagged as randomized unicast
    assert is_randomized_mac("FF:FF:FF:FF:FF:FF") is False
    assert lookup_vendor("B8:27:EB:11:22:33") == "Raspberry Pi Foundation"

    with pytest.raises(ValueError):
        normalize_mac("not-a-mac")


def test_subnet_detection_and_proc_arp_parser():
    subnet = detect_local_subnet()
    assert isinstance(subnet, ipaddress.IPv4Network)

    sample_arp = (
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.1.1      0x1         0x2         b8:27:eb:00:11:22     *        eth0\n"
        "192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0\n"
    )
    parsed = parse_proc_arp(sample_arp)
    assert parsed == [("192.168.1.1", "B8:27:EB:00:11:22")]


def test_inventory_upsert_alert_and_weekly_absent_summary():
    db = InventoryDB()
    alerts: list[str] = []
    alerter = DeviceAlerter(sink=alerts.append)

    if db.record_seen("b8:27:eb:11:22:33", ip="192.168.1.10", now=100.0):
        alerter.notify_new_device("b8:27:eb:11:22:33", ip="192.168.1.10")
    if db.record_seen("02:aa:bb:cc:dd:ee", ip="192.168.1.55", now=1_000_000.0):
        alerter.notify_new_device("02:aa:bb:cc:dd:ee", ip="192.168.1.55")

    assert len(alerts) == 2
    assert "[RANDOMIZED MAC]" in alerts[1]

    # Second sighting updates time & IP without triggering new-device alert
    assert db.record_seen("02:aa:bb:cc:dd:ee", ip="192.168.1.56", now=1_000_100.0) is False
    db.set_label("b8:27:eb:11:22:33", "Pi-hole", known=True)

    absent = db.absent_devices(older_than_seconds=7 * 86400.0, now=1_000_100.0)
    assert len(absent) == 1
    assert absent[0]["label"] == "Pi-hole"
