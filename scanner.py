"""Subnet auto-detection and ARP discovery (scapy when privileged, /proc/net/arp fallback)."""

import ipaddress
import json
import os
import subprocess
from pathlib import Path

from oui import normalize_mac


def detect_local_subnet() -> ipaddress.IPv4Network:
    """Detect active IPv4 LAN interface subnet using `ip -j -4 addr` or fallback."""
    try:
        res = subprocess.run(
            ["ip", "-j", "-4", "addr", "show"],
            capture_output=True,
            text=True,
            check=True,
            timeout=3,
        )
        for iface in json.loads(res.stdout):
            if iface.get("ifname") == "lo":
                continue
            for addr in iface.get("addr_info", []):
                local = addr.get("local")
                prefix = addr.get("prefixlen")
                if local and prefix is not None:
                    ip = ipaddress.IPv4Address(local)
                    if not ip.is_loopback:
                        return ipaddress.IPv4Network(f"{local}/{prefix}", strict=False)
    except Exception:
        pass
    return ipaddress.IPv4Network("192.168.1.0/24")


def parse_proc_arp(content: str) -> list[tuple[str, str]]:
    """Parse /proc/net/arp text into [(ip, normalized_mac), ...], ignoring incomplete entries."""
    found: list[tuple[str, str]] = []
    for line in content.splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 4:
            ip_str, flags, mac_str = cols[0], cols[2], cols[3]
            if flags == "0x0" or mac_str == "00:00:00:00:00:00":
                continue
            try:
                ipaddress.ip_address(ip_str)
                mac = normalize_mac(mac_str)
                if mac != "FF:FF:FF:FF:FF:FF":
                    found.append((ip_str, mac))
            except ValueError:
                continue
    return found


def arp_sweep(subnet: str | ipaddress.IPv4Network | None = None, timeout: float = 2.0) -> list[tuple[str, str]]:
    """Sweep subnet with Scapy ARP if available and root; otherwise read OS ARP cache."""
    net = ipaddress.IPv4Network(subnet, strict=False) if subnet else detect_local_subnet()
    if os.geteuid() == 0:
        try:
            from scapy.all import ARP, Ether, srp  # type: ignore

            ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(net)), timeout=timeout, verbose=0)
            return [(rcv.psrc, normalize_mac(rcv.hwsrc)) for _, rcv in ans]
        except Exception:
            pass

    proc_arp = Path("/proc/net/arp")
    if proc_arp.exists():
        entries = parse_proc_arp(proc_arp.read_text(encoding="utf-8", errors="ignore"))
        return [(ip, mac) for ip, mac in entries if ipaddress.IPv4Address(ip) in net]
    return []
