"""Port scanning and passive port observation for ORVEX.

Active scanning is OPT-IN only. Run only against systems/networks you own or
have explicit authorization to assess.
"""
from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict, field
from typing import Any, Iterable

from config import SCAN_TIMEOUT_SECONDS, SCAN_RATE_LIMIT_DELAY, SCAN_MAX_WORKERS


COMMON_PORT_SERVICES: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    80: "http",
    110: "pop3",
    123: "ntp",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    465: "smtps",
    514: "syslog",
    587: "smtp-submission",
    631: "ipp",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
}


@dataclass
class PortResult:
    ip: str
    port: int
    state: str  # open | closed | filtered | unknown
    service: str = "unknown"
    version: str = "unknown"
    banner: str = ""
    method: str = "tcp-connect"
    confidence: str = "medium"
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_ports(spec: str) -> list[int]:
    """Parse a port spec like '22,80,443,8000-8010' into a sorted unique list."""
    ports: set[int] = set()
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            start = int(a.strip())
            end = int(b.strip())
            if start > end:
                start, end = end, start
            for p in range(start, end + 1):
                if 1 <= p <= 65535:
                    ports.add(p)
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


def _guess_service(port: int) -> str:
    return COMMON_PORT_SERVICES.get(port, "unknown")


def _grab_banner(ip: str, port: int, timeout: float) -> str:
    """Best-effort banner grab. Returns empty string on failure."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            # Some services send banner immediately (SSH/FTP/SMTP). For HTTP, send a request.
            if port in (80, 8080, 8000, 8443, 443):
                try:
                    s.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                except Exception:
                    pass
            try:
                data = s.recv(256)
            except socket.timeout:
                data = b""
            return data.decode("utf-8", errors="replace").strip().replace("\r", " ").replace("\n", " ")[:200]
    except Exception:
        return ""


def _extract_version(service: str, banner: str) -> str:
    """Very small heuristic version extractor from banners."""
    if not banner:
        return "unknown"
    b = banner.strip()
    # SSH example: SSH-2.0-OpenSSH_8.4p1 Ubuntu-6ubuntu2
    if b.startswith("SSH-") and "OpenSSH_" in b:
        try:
            after = b.split("OpenSSH_", 1)[1]
            ver = after.split()[0].split("-")[0]
            return ver
        except Exception:
            return "unknown"
    # FTP example: 220 (vsFTPd 2.3.4)
    low = b.lower()
    if "vsftpd" in low:
        try:
            after = low.split("vsftpd", 1)[1].strip()
            ver = after.strip().split()[0].strip("()")
            return ver
        except Exception:
            return "unknown"
    if "proftpd" in low:
        try:
            after = low.split("proftpd", 1)[1].strip()
            ver = after.split()[0].strip("()")
            return ver
        except Exception:
            return "unknown"
    # HTTP Server header: Server: Apache/2.4.49 (Unix)
    if "apache/" in low:
        try:
            after = b.lower().split("apache/", 1)[1]
            # find original case? use lower
            ver = after.split()[0].split(" ")[0].strip()
            return ver
        except Exception:
            return "unknown"
    return "unknown"


def scan_tcp_connect(
    ip: str,
    ports: Iterable[int],
    timeout: float = SCAN_TIMEOUT_SECONDS,
    rate_limit_delay: float = SCAN_RATE_LIMIT_DELAY,
    max_workers: int = SCAN_MAX_WORKERS,
    grab_banners: bool = True,
) -> list[PortResult]:
    """Active TCP connect scan. Returns one PortResult per scanned port.

    This is opt-in and should only be used on authorized targets.
    """
    port_list = list(ports)
    results: list[PortResult] = []

    def _scan_one(port: int) -> PortResult:
        service = _guess_service(port)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                rc = s.connect_ex((ip, port))
                if rc == 0:
                    banner = _grab_banner(ip, port, timeout) if grab_banners else ""
                    version = _extract_version(service, banner)
                    # Refine service from banner if obvious
                    if banner.startswith("SSH-"):
                        service = "ssh"
                    elif "ftp" in banner.lower():
                        service = "ftp"
                    elif "smtp" in banner.lower():
                        service = "smtp"
                    elif "http" in banner.lower() or banner.startswith("HTTP/"):
                        service = "http" if port != 443 else "https"
                    return PortResult(
                        ip=ip, port=port, state="open", service=service,
                        version=version, banner=banner, method="tcp-connect",
                        confidence="high" if banner else "medium",
                        notes="TCP connect succeeded (port is open).",
                    )
                # Connection refused is common for closed ports
                # On Linux ECONNREFUSED=111, Windows WSAECONNREFUSED=10061
                if rc in (111, 10061, 61):
                    return PortResult(ip=ip, port=port, state="closed", service=service,
                                      method="tcp-connect", confidence="high",
                                      notes="Connection refused (port closed).")
                # Timeout-like / filtered codes vary
                if rc in (110, 10060, 35, 115):
                    return PortResult(ip=ip, port=port, state="filtered", service=service,
                                      method="tcp-connect", confidence="medium",
                                      notes="Connection timed out (port may be filtered).")
                return PortResult(ip=ip, port=port, state="unknown", service=service,
                                  method="tcp-connect", confidence="low",
                                  notes=f"connect_ex returned code {rc}.")
        except socket.timeout:
            return PortResult(ip=ip, port=port, state="filtered", service=service,
                              method="tcp-connect", confidence="medium",
                              notes="Connection timed out (port may be filtered).")
        except ConnectionRefusedError:
            return PortResult(ip=ip, port=port, state="closed", service=service,
                              method="tcp-connect", confidence="high",
                              notes="Connection refused (port closed).")
        except OSError as e:
            return PortResult(ip=ip, port=port, state="unknown", service=service,
                              method="tcp-connect", confidence="low",
                              notes=f"OS error: {e}")
        except Exception as e:
            return PortResult(ip=ip, port=port, state="unknown", service=service,
                              method="tcp-connect", confidence="low",
                              notes=f"Error: {e}")

    # Simple rate-limited threaded scan
    workers = max(1, min(int(max_workers), 500))
    # For very small scans, don't over-thread
    workers = min(workers, len(port_list)) if port_list else 1

    if rate_limit_delay <= 0:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = {ex.submit(_scan_one, p): p for p in port_list}
            for fut in as_completed(futures):
                results.append(fut.result())
    else:
        # Rate limit submission
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = []
            for p in port_list:
                futures.append(ex.submit(_scan_one, p))
                time.sleep(rate_limit_delay)
            for fut in as_completed(futures):
                results.append(fut.result())

    results.sort(key=lambda r: r.port)
    return results


@dataclass
class PassiveObservation:
    """A port/service observed from captured traffic (not a full port inventory)."""
    ip: str
    port: int
    proto: str
    service: str = "unknown"
    first_seen: str = ""
    last_seen: str = ""
    count: int = 0
    notes: str = "Observed in captured traffic only (not a complete port inventory)."

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PassivePortObserver:
    """Collects passive port observations from analyzed packets."""

    def __init__(self) -> None:
        self._seen: dict[tuple[str, int, str], PassiveObservation] = {}

    def observe(self, src_ip: str, dst_ip: str, dst_port: int | None, proto: str, timestamp: str) -> None:
        # We record the destination port seen on the local host as an observed service/port.
        # This is passive observation only.
        if dst_port is None:
            return
        key = (dst_ip, dst_port, proto)
        existing = self._seen.get(key)
        service = _guess_service(dst_port)
        if existing:
            existing.last_seen = timestamp
            existing.count += 1
        else:
            self._seen[key] = PassiveObservation(
                ip=dst_ip,
                port=dst_port,
                proto=proto,
                service=service,
                first_seen=timestamp,
                last_seen=timestamp,
                count=1,
            )

    def observations(self) -> list[PassiveObservation]:
        obs = list(self._seen.values())
        obs.sort(key=lambda x: (x.ip, x.port, x.proto))
        return obs

    def observations_for_ip(self, ip: str) -> list[PassiveObservation]:
        return [o for o in self.observations() if o.ip == ip]
