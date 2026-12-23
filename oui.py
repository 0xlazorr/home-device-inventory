"""OUI vendor lookup, MAC normalization, and randomized (locally administered) MAC detection."""

import re

MAC_RE = re.compile(r"^[0-9A-F]{2}(?::[0-9A-F]{2}){5}$")

BUILTIN_OUI = {
    "00:1A:2B": "Ayecom Technology",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading",
    "3C:22:FB": "Apple, Inc.",
    "00:50:56": "VMware, Inc.",
    "52:54:00": "QEMU/KVM Virtual NIC",
}


def normalize_mac(mac: str) -> str:
    """Validate and canonicalize a MAC address into uppercase AA:BB:CC:DD:EE:FF."""
    cleaned = mac.strip().upper().replace("-", ":")
    if not MAC_RE.match(cleaned):
        raise ValueError(f"Invalid MAC address: {mac}")
    return cleaned


def is_randomized_mac(mac: str) -> bool:
    """Return True if MAC is unicast (bit 0 == 0) and locally administered (bit 1 == 1)."""
    norm = normalize_mac(mac)
    first_octet = int(norm.split(":")[0], 16)
    is_multicast = bool(first_octet & 0x01)
    is_locally_administered = bool(first_octet & 0x02)
    return (not is_multicast) and is_locally_administered


def lookup_vendor(mac: str, oui_map: dict[str, str] | None = None) -> str:
    norm = normalize_mac(mac)
    prefix = ":".join(norm.split(":")[:3])
    table = oui_map or BUILTIN_OUI
    return table.get(prefix, "Unknown")
