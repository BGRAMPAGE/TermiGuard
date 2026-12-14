"""Packet parsing/normalization for ORVEX."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass
class PacketInfo:
    timestamp: str
    src_ip: str
    dst_ip: str
    proto: str
    dst_port: int | None
    src_port: int | None
    tcp_flags: str
    size: int
    ip_version: int
    raw_summary: str = ""
    # Extra metadata for intrusion detection
    icmp_type: int | None = None
    icmp_code: int | None = None
    payload_preview: str = ""
    http_method: str = ""
    http_host: str = ""
    http_user_agent: str = ""
    service_hint: str = ""

    def to_row(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "proto": self.proto,
            "dst_port": self.dst_port,
            "src_port": self.src_port,
            "tcp_flags": self.tcp_flags,
            "size": self.size,
            "ip_version": self.ip_version,
            "icmp_type": self.icmp_type,
            "http_method": self.http_method,
            "http_host": self.http_host,
            "http_user_agent": self.http_user_agent,
            "service_hint": self.service_hint,
        }


def _tcp_flags_to_str(flags: Any) -> str:
    if flags is None:
        return ""
    try:
        return str(flags)
    except Exception:
        return ""


def _safe_text(data: bytes, limit: int = 300) -> str:
    if not data:
        return ""
    text = data[:limit].decode("utf-8", errors="replace")
    # keep it single-line-ish for logs/dashboard
    text = text.replace("\r", " ").replace("\n", " ").strip()
    return text


def _parse_http_payload(payload: bytes) -> dict[str, str]:
    """Extract basic HTTP request/response metadata from cleartext payload."""
    out = {"method": "", "host": "", "user_agent": "", "path": ""}
    if not payload:
        return out
    try:
        head = payload[:2048].decode("utf-8", errors="ignore")
    except Exception:
        return out
    lines = head.splitlines()
    if not lines:
        return out
    first = lines[0].strip()
    methods = ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ")
    if first.startswith(methods):
        parts = first.split()
        if len(parts) >= 2:
            out["method"] = parts[0]
            out["path"] = parts[1][:120]
    elif first.startswith("HTTP/"):
        out["method"] = "HTTP-RESPONSE"

    for line in lines[1:20]:
        low = line.lower()
        if low.startswith("host:") and not out["host"]:
            out["host"] = line.split(":", 1)[1].strip()[:120]
        elif low.startswith("user-agent:") and not out["user_agent"]:
            out["user_agent"] = line.split(":", 1)[1].strip()[:180]
    return out


def _guess_service(proto: str, dst_port: int | None, payload: bytes) -> str:
    if dst_port is None:
        return ""
    common = {
        20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
        80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb", 3389: "rdp",
        3306: "mysql", 5432: "postgresql", 6379: "redis", 8080: "http-alt", 8443: "https-alt",
        5900: "vnc", 139: "netbios", 161: "snmp",
    }
    svc = common.get(dst_port, "")
    if payload:
        txt = payload[:64]
        if txt.startswith(b"SSH-"):
            return "ssh"
        if txt.startswith(b"GET ") or txt.startswith(b"POST ") or txt.startswith(b"HTTP/"):
            return "http"
    return svc


def analyze_packet(packet: Any) -> PacketInfo | None:
    """Extract normalized info from a scapy packet. Returns None if not IP."""
    try:
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.inet6 import (
            IPv6, ICMPv6Unknown, ICMPv6EchoRequest, ICMPv6EchoReply,
            ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6ND_RA, ICMPv6ND_RS,
        )
        from scapy.packet import Raw
    except Exception:
        return None

    ts = datetime.now().astimezone().strftime("%H:%M:%S")
    size = len(packet) if hasattr(packet, "__len__") else 0
    src_ip = ""
    dst_ip = ""
    proto = "OTHER"
    dst_port: int | None = None
    src_port: int | None = None
    tcp_flags = ""
    ip_version = 0
    icmp_type: int | None = None
    icmp_code: int | None = None
    payload_preview = ""
    http_method = ""
    http_host = ""
    http_user_agent = ""
    service_hint = ""

    if packet.haslayer(IP):
        ip = packet[IP]
        ip_version = 4
        src_ip = str(ip.src)
        dst_ip = str(ip.dst)
        proto_num = int(ip.proto)
        proto = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto_num, f"IP/{proto_num}")
    elif packet.haslayer(IPv6):
        ip6 = packet[IPv6]
        ip_version = 6
        src_ip = str(ip6.src)
        dst_ip = str(ip6.dst)
        nh = int(ip6.nh)
        proto = {6: "TCP", 17: "UDP", 58: "ICMPv6"}.get(nh, f"IPv6/{nh}")
    else:
        return None

    raw_payload = b""
    if packet.haslayer(Raw):
        try:
            raw_payload = bytes(packet[Raw].load or b"")
        except Exception:
            raw_payload = b""

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        proto = "TCP"
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        tcp_flags = _tcp_flags_to_str(tcp.flags)
        # Parse HTTP metadata from cleartext payloads
        http = _parse_http_payload(raw_payload)
        http_method = http.get("method", "")
        http_host = http.get("host", "")
        http_user_agent = http.get("user_agent", "")
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        proto = "UDP"
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
    elif packet.haslayer(ICMP):
        icmp = packet[ICMP]
        proto = "ICMP"
        try:
            icmp_type = int(icmp.type)
            icmp_code = int(icmp.code)
        except Exception:
            icmp_type = None
            icmp_code = None
    else:
        if ip_version == 6:
            # ICMPv6 echo request/reply detection
            if packet.haslayer(ICMPv6EchoRequest):
                proto = "ICMPv6"
                icmp_type = 128
                icmp_code = 0
            elif packet.haslayer(ICMPv6EchoReply):
                proto = "ICMPv6"
                icmp_type = 129
                icmp_code = 0
            else:
                icmpv6_layers = [ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6ND_RA, ICMPv6ND_RS, ICMPv6Unknown]
                for layer in icmpv6_layers:
                    if packet.haslayer(layer):
                        proto = "ICMPv6"
                        try:
                            layer_obj = packet[layer]
                            icmp_type = int(getattr(layer_obj, "type", None)) if getattr(layer_obj, "type", None) is not None else None
                            icmp_code = int(getattr(layer_obj, "code", None)) if getattr(layer_obj, "code", None) is not None else None
                        except Exception:
                            pass
                        break

    service_hint = _guess_service(proto, dst_port, raw_payload)
    payload_preview = _safe_text(raw_payload, limit=240)

    summary = ""
    try:
        summary = packet.summary()
    except Exception:
        summary = ""

    return PacketInfo(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        proto=proto,
        dst_port=dst_port,
        src_port=src_port,
        tcp_flags=tcp_flags,
        size=size,
        ip_version=ip_version,
        raw_summary=summary,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        payload_preview=payload_preview,
        http_method=http_method,
        http_host=http_host,
        http_user_agent=http_user_agent,
        service_hint=service_hint,
    )
