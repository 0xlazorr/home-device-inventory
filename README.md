# home-device-inventory

LAN ARP device tracker with OUI lookup, randomized-MAC detection, and absence alerts.

## Architecture

Detects the active IPv4 LAN subnet, sweeps ARP neighbors, maps IEEE OUI vendor prefixes while flagging unicast locally-administered randomized MACs, tracks device sightings and labels in SQLite, alerts on newly joined MACs, and reports devices absent for over 7 days.

## Usage & Verification

```bash
python cli.py subnet
python cli.py summary
pytest -q tests/test_inventory.py
```
