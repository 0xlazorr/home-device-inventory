"""Subnet auto-detection and ARP discovery (scapy when privileged, /proc/net/arp fallback)."""

import ipaddress
import json
import os
import subprocess
from pathlib import Path

from oui import normalize_mac

_ATF_COM = 0x02
_VIRTUAL_IFACE_PREFIXES = (
    "lo",
    "docker",
    "virbr",
    "veth",
    "br-",
    "cni",
    "flannel",
    "tun",
    "tap",
    "wg",
    "tailscale",
    "kube-",
)
_IGNORED_MACS = frozenset({"00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"})


def _is_virtual_or_loopback(ifname: str) -> bool:
    return any(ifname == p or ifname.startswith(p) for p in _VIRTUAL_IFACE_PREFIXES)


def _is_interface_up(iface: dict) -> bool:
    operstate = str(iface.get("operstate", "")).upper()
    if operstate == "DOWN":
        return False
    flags = iface.get("flags")
    if isinstance(flags, list) and "UP" not in flags:
        return False
    return True


def _extract_iface_subnet(iface: dict) -> ipaddress.IPv4Network | None:
    for addr in iface.get("addr_info", []):
        local = addr.get("local")
        prefix = addr.get("prefixlen")
        if local and prefix is not None:
            try:
                ip = ipaddress.IPv4Address(local)
            except ValueError:
                continue
            if not ip.is_loopback and not ip.is_link_local:
                return ipaddress.IPv4Network(f"{local}/{prefix}", strict=False)
    return None


def _select_subnet_from_ip_json(
    default_routes: list[dict],
    interfaces: list[dict],
) -> ipaddress.IPv4Network | None:
    """Prefer the default-route interface; otherwise pick first UP non-virtual IPv4 interface."""
    iface_by_name = {str(i.get("ifname", "")): i for i in interfaces if isinstance(i, dict)}

    for route in default_routes:
        if not isinstance(route, dict):
            continue
        dev = str(route.get("dev", ""))
        if not dev or _is_virtual_or_loopback(dev):
            continue
        iface = iface_by_name.get(dev)
        if iface is not None and _is_interface_up(iface):
            net = _extract_iface_subnet(iface)
            if net is not None:
                return net

    for iface in interfaces:
        if not isinstance(iface, dict):
            continue
        ifname = str(iface.get("ifname", ""))
        if not ifname or _is_virtual_or_loopback(ifname) or not _is_interface_up(iface):
            continue
        net = _extract_iface_subnet(iface)
        if net is not None:
            return net

    return None


def detect_local_subnet() -> ipaddress.IPv4Network:
    """Detect active IPv4 LAN subnet preferring the default-route interface and skipping down/virtual NICs."""
    default_routes: list[dict] = []
    try:
        route_res = subprocess.run(
            ["ip", "-j", "-4", "route", "show", "default"],
            capture_output=True,
            text=True,
            check=True,
            timeout=3,
        )
        parsed_routes = json.loads(route_res.stdout)
        if isinstance(parsed_routes, list):
            default_routes = parsed_routes
    except Exception:
        pass

    try:
        addr_res = subprocess.run(
            ["ip", "-j", "-4", "addr", "show"],
            capture_output=True,
            text=True,
            check=True,
            timeout=3,
        )
        interfaces = json.loads(addr_res.stdout)
        if isinstance(interfaces, list):
            selected = _select_subnet_from_ip_json(default_routes, interfaces)
            if selected is not None:
                return selected
    except Exception:
        pass

    return ipaddress.IPv4Network("192.168.1.0/24")


def parse_proc_arp(content: str) -> list[tuple[str, str]]:
    """Parse /proc/net/arp text into [(ipv4, normalized_mac), ...], requiring ATF_COM (0x2) and valid unicast MAC."""
    found: list[tuple[str, str]] = []
    for line in content.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 4:
            continue
        ip_str, flags_str, mac_str = cols[0], cols[2], cols[3]
        try:
            flags_val = int(flags_str, 16)
        except ValueError:
            continue
        if (flags_val & _ATF_COM) == 0:
            continue
        try:
            ipaddress.IPv4Address(ip_str)
            mac = normalize_mac(mac_str)
        except ValueError:
            continue
        if mac in _IGNORED_MACS:
            continue
        found.append((ip_str, mac))
    return found


def arp_sweep(
    subnet: str | ipaddress.IPv4Network | None = None,
    timeout: float = 2.0,
    *,
    proc_arp_path: str | Path = "/proc/net/arp",
) -> list[tuple[str, str]]:
    """Sweep subnet with Scapy ARP if available and root; otherwise read OS ARP cache."""
    net = ipaddress.IPv4Network(subnet, strict=False) if subnet else detect_local_subnet()
    if os.geteuid() == 0:
        try:
            from scapy.all import ARP, Ether, srp  # type: ignore

            ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(net)), timeout=timeout, verbose=0)
            results: list[tuple[str, str]] = []
            for _, rcv in ans:
                mac = normalize_mac(rcv.hwsrc)
                if mac not in _IGNORED_MACS:
                    results.append((str(ipaddress.IPv4Address(rcv.psrc)), mac))
            return results
        except Exception:
            pass

    proc_arp = Path(proc_arp_path)
    if proc_arp.exists():
        entries = parse_proc_arp(proc_arp.read_text(encoding="utf-8", errors="ignore"))
        return [(ip, mac) for ip, mac in entries if ipaddress.IPv4Address(ip) in net]
    return []
