"""LAN device discovery for ORVEX.

Discovery methods:
- ARP scan (active, IPv4) - sends ARP requests on the local broadcast domain.
- Passive observation is handled separately by the capture engine.

Only run active discovery on networks you own or are explicitly authorized to assess.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, asdict
from typing import Any

import psutil


@dataclass
class Device:
    ip: str
    mac: str = "unknown"
    hostname: str = "unknown"
    discovery_method: str = "arp"
    interface: str = ""
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def get_interface_network(interface: str) -> str | None:
    """Return the IPv4 network CIDR for an interface, if available."""
    addrs = psutil.net_if_addrs().get(interface, [])
    for entry in addrs:
        try:
            import socket as _socket
            if entry.family == _socket.AF_INET and entry.address and entry.netmask:
                net = ipaddress.IPv4Network((entry.address, entry.netmask), strict=False)
                return str(net)
        except Exception:
            continue
    return None


def _resolve_hostname(ip: str) -> str:
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name or "unknown"
    except Exception:
        return "unknown"


def discover_arp(interface: str, network_cidr: str | None = None, timeout: float = 2.0) -> list[Device]:
    """Discover live IPv4 hosts on the local network using ARP requests.

    This is an active scan (sends ARP packets). Use only on authorized networks.
    """
    try:
        from scapy.all import ARP, Ether, srp, conf  # type: ignore
    except Exception as e:
        raise RuntimeError(
            f"Scapy is required for ARP discovery: {e}. Install scapy and the capture driver."
        ) from e

    net = network_cidr or get_interface_network(interface)
    if not net:
        raise ValueError(
            f"Could not determine IPv4 network for interface '{interface}'. "
            f"Provide --network (e.g. 192.168.1.0/24)."
        )

    # Basic sanity: don't scan huge networks by accident in the MVP
    network = ipaddress.ip_network(net, strict=False)
    if network.num_addresses > 4096:
        raise ValueError(
            f"Network {net} is too large for the MVP ARP scan ({network.num_addresses} addresses). "
            f"Use a /24 or smaller network."
        )

    conf.verb = 0
    pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network))
    answered, _unanswered = srp(pkt, iface=interface, timeout=timeout, retry=1, verbose=False)

    devices: list[Device] = []
    seen: set[str] = set()
    for _sent, recv in answered:
        ip = str(getattr(recv, "psrc", "") or "")
        mac = str(getattr(recv, "hwsrc", "") or "unknown")
        if not ip or ip in seen:
            continue
        seen.add(ip)
        hostname = _resolve_hostname(ip)
        devices.append(Device(
            ip=ip,
            mac=mac.lower(),
            hostname=hostname,
            discovery_method="arp",
            interface=interface,
            notes="Responded to ARP request (active discovery)",
        ))

    # Sort by IP
    def ip_key(d: Device):
        try:
            return ipaddress.ip_address(d.ip)
        except Exception:
            return ipaddress.ip_address("255.255.255.255")
    devices.sort(key=ip_key)
    return devices
