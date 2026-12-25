"""CLI for Home Device Inventory."""

import argparse
import sys

from alert import DeviceAlerter
from db import InventoryDB
from oui import is_randomized_mac, lookup_vendor
from scanner import arp_sweep, detect_local_subnet


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Home Device Inventory")
    parser.add_argument("--db", default="inventory.db", help="SQLite DB path")
    parser.add_argument("--webhook", default=None, help="Optional http(s) webhook URL for new-device alerts")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("subnet", help="Print detected local IPv4 subnet")

    p_scan = sub.add_parser("scan", help="Run ARP scan and alert on new devices")
    p_scan.add_argument("--subnet", default=None)
    p_scan.add_argument("--webhook", dest="scan_webhook", default=None, help="Optional http(s) webhook URL")

    sub.add_parser("list", help="List known and discovered devices")

    p_lbl = sub.add_parser("label", help="Assign friendly label to a MAC address")
    p_lbl.add_argument("mac")
    p_lbl.add_argument("label")

    sub.add_parser("summary", help="Print weekly absent-device summary")

    args = parser.parse_args(argv)
    if args.cmd == "subnet":
        print(detect_local_subnet())
        return 0

    webhook_url = getattr(args, "scan_webhook", None) or args.webhook
    try:
        alerter = DeviceAlerter(webhook_url=webhook_url)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    db = InventoryDB(args.db)
    try:
        if args.cmd == "scan":
            for ip, mac in arp_sweep(args.subnet):
                if db.record_seen(mac, ip=ip):
                    alerter.notify_new_device(mac, ip=ip)
        elif args.cmd == "list":
            for d in db.list_devices():
                name = d["label"] or lookup_vendor(d["mac"])
                rand = " [randomized]" if is_randomized_mac(d["mac"]) else ""
                print(f"{d['mac']} | {d['last_ip'] or '-':15s} | {d['state']:6s} | {name}{rand}")
        elif args.cmd == "label":
            try:
                updated = db.set_label(args.mac, args.label, known=True)
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 1
            if not updated:
                print(f"Error: unknown device MAC {args.mac}", file=sys.stderr)
                return 1
        elif args.cmd == "summary":
            absent = db.absent_devices()
            print(f"Devices absent > 7 days: {len(absent)}")
            for d in absent:
                print(f"  {d['mac']} ({d['label'] or lookup_vendor(d['mac'])})")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
