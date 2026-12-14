"""Heuristic detection engine for ORVEX.

These are demonstration heuristics, not proof of an attack.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field

from config import (
    WINDOW_SECONDS,
    PORT_SCAN_PORT_THRESHOLD,
    PACKET_RATE_THRESHOLD,
    SYN_RATE_THRESHOLD,
    TRACKING_TTL_SECONDS,
)
from core.analyzer import PacketInfo
from security.alerts import AlertManager


SENSITIVE_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "RPC",
    139: "NETBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    1521: "ORACLE",
    2049: "NFS",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRES",
    5900: "VNC",
    6379: "REDIS",
    8080: "HTTP-ALT",
    8443: "HTTPS-ALT",
}

# Common tools/commands visible in cleartext HTTP User-Agent or payloads
SUSPICIOUS_UA_MARKERS = [
    "curl/", "wget/", "python-requests", "python-urllib", "sqlmap", "nikto",
    "nmap", "masscan", "gobuster", "dirbuster", "wpscan", "httpie", "libwww-perl",
    "powershell", "go-http-client", "scanner",
]


@dataclass
class SourceState:
    packet_times: deque = field(default_factory=deque)
    port_events: deque = field(default_factory=deque)  # (timestamp, dst_port)
    syn_times: deque = field(default_factory=deque)
    icmp_times: deque = field(default_factory=deque)
    http_times: deque = field(default_factory=deque)
    last_seen: float = 0.0


class Detector:
    def __init__(self, alert_manager: AlertManager) -> None:
        self.alerts = alert_manager
        self._lock = threading.Lock()
        self._sources: dict[str, SourceState] = defaultdict(SourceState)

    def process(self, pkt: PacketInfo) -> None:
        """Evaluate a packet against heuristics and emit alerts as needed."""
        now = time.monotonic()
        src = pkt.src_ip
        if not src:
            return

        flags = (pkt.tcp_flags or "").upper()
        is_syn = pkt.proto == "TCP" and "S" in flags and "A" not in flags
        is_http_request = bool(pkt.http_method and pkt.http_method != "HTTP-RESPONSE")
        is_ping = (
            (pkt.proto == "ICMP" and pkt.icmp_type == 8) or
            (pkt.proto == "ICMPv6" and pkt.icmp_type == 128)
        )

        with self._lock:
            state = self._sources[src]
            state.last_seen = now
            state.packet_times.append(now)
            if pkt.dst_port is not None:
                state.port_events.append((now, pkt.dst_port))
            if is_syn:
                state.syn_times.append(now)
            if is_ping:
                state.icmp_times.append(now)
            if is_http_request:
                state.http_times.append(now)

            self._prune_state(state, now)
            packet_count = len(state.packet_times)
            distinct_ports = {p for _, p in state.port_events}
            syn_count = len(state.syn_times)
            icmp_count = len(state.icmp_times)
            http_count = len(state.http_times)

        # --- Specific intrusion/command detections ---

        # Ping / ICMP echo request
        if is_ping:
            self.alerts.emit(
                source_ip=src,
                alert_type="PING",
                severity="LOW",
                description=f"Ping/ICMP echo request detected from {src} to {pkt.dst_ip}",
                details=f"proto={pkt.proto} icmp_type={pkt.icmp_type} icmp_code={pkt.icmp_code} size={pkt.size}",
            )
            if icmp_count >= 10:
                self.alerts.emit(
                    source_ip=src,
                    alert_type="PING_FLOOD",
                    severity="MEDIUM",
                    description=f"Excessive ping activity: {icmp_count} ICMP echo requests within {WINDOW_SECONDS}s",
                    details=f"icmp_count={icmp_count} window={WINDOW_SECONDS}s",
                )

        # HTTP request detection (catches curl/wget/browsers on cleartext HTTP)
        if is_http_request:
            ua = (pkt.http_user_agent or "").strip()
            ua_lower = ua.lower()
            tool_match = next((m for m in SUSPICIOUS_UA_MARKERS if m in ua_lower), "")
            host = pkt.http_host or pkt.dst_ip
            path = ""
            # Try to extract path from payload preview (best-effort)
            if pkt.payload_preview:
                first = pkt.payload_preview.split(" ")
                if len(first) >= 2 and first[0] in {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"}:
                    path = first[1][:120]

            severity = "MEDIUM" if tool_match else "LOW"
            desc = f"HTTP request detected: {pkt.http_method} {host}{path} from {src}"
            details = (
                f"method={pkt.http_method} host={pkt.http_host} path={path} "
                f"ua={ua[:160]} dst={pkt.dst_ip}:{pkt.dst_port} tool={tool_match or 'unknown'}"
            )
            alert_type = "HTTP_TOOL" if tool_match else "HTTP_REQUEST"
            if tool_match:
                desc = f"HTTP tool/command detected ({tool_match}): {pkt.http_method} {host}{path} from {src}"
            self.alerts.emit(
                source_ip=src,
                alert_type=alert_type,
                severity=severity,
                description=desc,
                details=details,
            )

            if http_count >= 30:
                self.alerts.emit(
                    source_ip=src,
                    alert_type="HTTP_FLOOD",
                    severity="MEDIUM",
                    description=f"High HTTP request rate: {http_count} requests within {WINDOW_SECONDS}s from {src}",
                    details=f"http_count={http_count} window={WINDOW_SECONDS}s",
                )

        # Sensitive port connection attempts (SYN)
        if is_syn and pkt.dst_port is not None:
            service = SENSITIVE_PORTS.get(pkt.dst_port)
            if service:
                self.alerts.emit(
                    source_ip=src,
                    alert_type="PORT_PROBE",
                    severity="MEDIUM" if pkt.dst_port in (22, 23, 3389, 445, 3306, 6379, 5900) else "LOW",
                    description=f"Connection attempt to sensitive service {service} (port {pkt.dst_port}) from {src}",
                    details=f"dst={pkt.dst_ip}:{pkt.dst_port} flags={pkt.tcp_flags} proto=TCP",
                )
            else:
                # Generic inbound SYN to non-common port (still useful visibility)
                self.alerts.emit(
                    source_ip=src,
                    alert_type="SYN_ATTEMPT",
                    severity="LOW",
                    description=f"Incoming TCP SYN to port {pkt.dst_port} from {src}",
                    details=f"dst={pkt.dst_ip}:{pkt.dst_port} flags={pkt.tcp_flags}",
                )

        # SSH banner / cleartext service payload hints
        if pkt.proto == "TCP" and pkt.payload_preview:
            preview = pkt.payload_preview
            if preview.startswith("SSH-") and pkt.src_port == 22:
                # response from local ssh server (outgoing direction in payload terms) - ignore
                pass
            elif preview.startswith("SSH-"):
                self.alerts.emit(
                    source_ip=src,
                    alert_type="SSH_TRAFFIC",
                    severity="LOW",
                    description=f"SSH protocol traffic observed from {src}",
                    details=f"payload={preview[:120]}",
                )

        # --- Existing rate/scan heuristics ---
        if len(distinct_ports) >= PORT_SCAN_PORT_THRESHOLD:
            port_list = sorted(distinct_ports)
            preview = ", ".join(str(p) for p in port_list[:15])
            more = f" (+{len(port_list) - 15} more)" if len(port_list) > 15 else ""
            self.alerts.emit(
                source_ip=src,
                alert_type="PORT_SCAN",
                severity="HIGH",
                description=(
                    f"Suspected port scan: {len(distinct_ports)} distinct destination ports "
                    f"targeted within {WINDOW_SECONDS}s"
                ),
                details=f"ports=[{preview}{more}] window={WINDOW_SECONDS}s threshold={PORT_SCAN_PORT_THRESHOLD}",
            )

        if packet_count >= PACKET_RATE_THRESHOLD:
            self.alerts.emit(
                source_ip=src,
                alert_type="HIGH_RATE",
                severity="MEDIUM",
                description=(
                    f"High packet rate: {packet_count} packets within {WINDOW_SECONDS}s "
                    f"(threshold {PACKET_RATE_THRESHOLD})"
                ),
                details=f"packet_count={packet_count} window={WINDOW_SECONDS}s",
            )

        if syn_count >= SYN_RATE_THRESHOLD:
            self.alerts.emit(
                source_ip=src,
                alert_type="SYN_BURST",
                severity="HIGH",
                description=(
                    f"Excessive TCP SYN packets: {syn_count} SYN-without-ACK packets within {WINDOW_SECONDS}s "
                    f"(threshold {SYN_RATE_THRESHOLD})"
                ),
                details=f"syn_count={syn_count} window={WINDOW_SECONDS}s",
            )

    def _prune_state(self, state: SourceState, now: float) -> None:
        cutoff = now - WINDOW_SECONDS
        self._trim_deque(state.packet_times, cutoff)
        self._trim_port_events(state.port_events, cutoff)
        self._trim_deque(state.syn_times, cutoff)
        self._trim_deque(state.icmp_times, cutoff)
        self._trim_deque(state.http_times, cutoff)

    @staticmethod
    def _trim_deque(dq: deque, cutoff: float) -> None:
        while dq and dq[0] < cutoff:
            dq.popleft()

    @staticmethod
    def _trim_port_events(dq: deque, cutoff: float) -> None:
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def prune_sources(self, ttl_seconds: int = TRACKING_TTL_SECONDS) -> None:
        """Remove source tracking state that hasn't been seen recently."""
        now = time.monotonic()
        cutoff = now - ttl_seconds
        with self._lock:
            stale = [ip for ip, st in self._sources.items() if st.last_seen < cutoff]
            for ip in stale:
                del self._sources[ip]
