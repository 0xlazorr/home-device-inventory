"""OUI vendor lookup, IEEE OUI file loader, MAC normalization, and randomized MAC detection."""

import re
from pathlib import Path

MAC_RE = re.compile(r"\A[0-9A-F]{2}(?::[0-9A-F]{2}){5}\Z")
_IEEE_HEX_RE = re.compile(r"^\s*([0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2})\s+\(hex\)\s+(.+?)\s*$")
_IEEE_B16_RE = re.compile(r"^\s*([0-9A-Fa-f]{6})\s+\(base 16\)\s+(.+?)\s*$")

BUILTIN_OUI: dict[str, str] = {
    "00:1A:2B": "Ayecom Technology",
    "00:0C:29": "VMware, Inc.",
    "00:50:56": "VMware, Inc.",
    "00:15:5D": "Microsoft Corporation",
    "00:1B:21": "Intel Corporate",
    "00:1C:B3": "Apple, Inc.",
    "00:25:90": "Super Micro Computer, Inc.",
    "04:D9:F5": "ASUSTek COMPUTER INC.",
    "08:00:27": "Oracle VirtualBox",
    "18:FE:34": "Espressif Inc.",
    "24:0A:C4": "Espressif Inc.",
    "28:CF:E9": "Apple, Inc.",
    "3C:22:FB": "Apple, Inc.",
    "44:D9:E7": "Ubiquiti Inc.",
    "50:C7:BF": "TP-Link Corporation",
    "52:54:00": "QEMU/KVM Virtual NIC",
    "60:01:94": "Espressif Inc.",
    "70:85:C2": "ASRock Incorporation",
    "74:AC:B9": "Ubiquiti Inc.",
    "88:71:B1": "ARRIS Group, Inc.",
    "9C:B6:D0": "Rivet Networks",
    "A4:83:E7": "Apple, Inc.",
    "B8:27:EB": "Raspberry Pi Foundation",
    "B8:E9:37": "Sonos, Inc.",
    "BC:5F:F4": "ASRock Incorporation",
    "C8:69:CD": "Apple, Inc.",
    "D8:3A:DD": "Raspberry Pi Trading",
    "DC:A6:32": "Raspberry Pi Trading",
    "E4:5F:01": "Raspberry Pi Trading",
    "F0:9F:C2": "Ubiquiti Inc.",
    "FC:EC:DA": "Ubiquiti Inc.",
}


def normalize_mac(mac: str) -> str:
    """Validate and canonicalize a MAC address into uppercase AA:BB:CC:DD:EE:FF."""
    if not isinstance(mac, str):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    cleaned = mac.strip().upper().replace("-", ":")
    if not MAC_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid MAC address: {mac}")
    return cleaned


def is_randomized_mac(mac: str) -> bool:
    """Return True if MAC is unicast (bit 0 == 0) and locally administered (bit 1 == 1)."""
    norm = normalize_mac(mac)
    first_octet = int(norm.split(":")[0], 16)
    is_multicast = bool(first_octet & 0x01)
    is_locally_administered = bool(first_octet & 0x02)
    return (not is_multicast) and is_locally_administered


def load_oui_file(path: str | Path) -> dict[str, str]:
    """Load an IEEE OUI registry file (oui.txt) or colon/CSV prefix table into {AA:BB:CC: Vendor}."""
    table: dict[str, str] = {}
    for line in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
        m_hex = _IEEE_HEX_RE.match(line)
        if m_hex:
            prefix = m_hex.group(1).upper().replace("-", ":")
            table[prefix] = m_hex.group(2).strip()
            continue
        m_b16 = _IEEE_B16_RE.match(line)
        if m_b16:
            raw = m_b16.group(1).upper()
            prefix = f"{raw[0:2]}:{raw[2:4]}:{raw[4:6]}"
            table[prefix] = m_b16.group(2).strip()
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "," in stripped:
            left, right = stripped.split(",", 1)
            cand = left.strip().upper().replace("-", ":")
            if re.fullmatch(r"[0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2}", cand) and right.strip():
                table[cand] = right.strip()
    return table


def lookup_vendor(mac: str, oui_map: dict[str, str] | None = None) -> str:
    norm = normalize_mac(mac)
    prefix = ":".join(norm.split(":")[:3])
    table = BUILTIN_OUI if oui_map is None else oui_map
    return table.get(prefix, "Unknown")
