"""Packet capture for ORVEX using Scapy."""
from __future__ import annotations

import ipaddress
import threading
import time
from typing import Callable, Optional

import psutil

from config import BPF_FILTER
from core.analyzer import PacketInfo, analyze_packet


def normalize_ip(ip: str) -> str:
    """Normalize an IP address string for comparison.

    Handles IPv6 scoped addresses like 'fe80::1%eth0' by stripping the scope id.
    """
    if not ip:
        return ""
    # Strip IPv6 zone/scope id (e.g. fe80::1%eth0)
    if "%" in ip:
        ip = ip.split("%", 1)[0]
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return ip.strip().lower()


def get_local_ips() -> set[str]:
    """Return the set of local IP addresses (normalized) for this host."""
    ips: set[str] = set()
    try:
        addrs = psutil.net_if_addrs()
        for _iface, entries in addrs.items():
            for entry in entries:
                try:
                    import socket
                    if entry.family in (socket.AF_INET, socket.AF_INET6):
                        ip = normalize_ip(entry.address)
                        if ip:
                            ips.add(ip)
                        # Add IPv4 broadcast address for this interface
                        if entry.family == socket.AF_INET and getattr(entry, "broadcast", None):
                            b = normalize_ip(entry.broadcast)
                            if b:
                                ips.add(b)
                except Exception:
                    # Fallback by family name
                    family_name = getattr(entry.family, "name", str(entry.family))
                    if family_name in ("AF_INET", "AF_INET6", "2", "10", "23"):
                        ip = normalize_ip(entry.address)
                        if ip:
                            ips.add(ip)
    except Exception:
        pass
    # Also include common broadcast/loopback addresses
    ips.update({"127.0.0.1", "::1", "255.255.255.255"})
    ips.discard("")
    return ips


def is_local_destination(ip: str, local_ips: set[str]) -> bool:
    """Check if a destination IP should be treated as incoming to this host/network segment."""
    norm = normalize_ip(ip)
    if not norm:
        return False
    if norm in local_ips:
        return True
    try:
        addr = ipaddress.ip_address(norm)
    except ValueError:
        return False
    # Accept broadcast/multicast as incoming traffic visible to this host
    if addr.is_multicast or (hasattr(addr, "is_multicast") and addr.is_multicast):
        return True
    # IPv4 broadcast
    if norm == "255.255.255.255":
        return True
    # IPv6 all-nodes/all-routers multicast already covered by is_multicast
    return False


def list_interfaces() -> list[dict[str, str]]:
    """List available network interfaces with their IPs."""
    result: list[dict[str, str]] = []
    try:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
    except Exception:
        addrs = {}
        stats = {}

    for name, entries in addrs.items():
        ip_list: list[str] = []
        for entry in entries:
            try:
                import socket
                if entry.family in (socket.AF_INET, socket.AF_INET6):
                    ip_list.append(entry.address)
            except Exception:
                continue
        stat = stats.get(name)
        is_up = "up" if (stat and stat.isup) else "down"
        result.append({
            "name": name,
            "ips": ", ".join(ip_list) if ip_list else "-",
            "status": is_up,
        })

    # Also try to include scapy interface names if available (helpful on Windows)
    try:
        from scapy.interfaces import get_working_ifaces
        scapy_names = {str(i.name): str(i) for i in get_working_ifaces()}
        # Add any scapy-only interfaces not already present
        known = {r["name"] for r in result}
        for sname, desc in scapy_names.items():
            if sname not in known:
                result.append({"name": sname, "ips": "-", "status": f"scapy: {desc}"})
    except Exception:
        # scapy may not be installed or may fail on this system
        pass

    return result


class CaptureEngine:
    """Background packet capture engine."""

    def __init__(
        self,
        interface: str,
        on_packet: Callable[[PacketInfo], None],
        bpf_filter: str = BPF_FILTER,
        local_ips: set[str] | None = None,
    ) -> None:
        self.interface = interface
        self.on_packet = on_packet
        self.bpf_filter = bpf_filter
        self.local_ips = local_ips or get_local_ips()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._running = False
        self._error: str | None = None
        self._packets_captured = 0
        self._packets_incoming = 0
        self._started_at: float | None = None

    @property
    def error(self) -> str | None:
        with self._lock:
            return self._error

    @property
    def running(self) -> bool:
        with self._lock:
            return self._running

    @property
    def packets_captured(self) -> int:
        with self._lock:
            return self._packets_captured

    @property
    def packets_incoming(self) -> int:
        with self._lock:
            return self._packets_incoming

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        with self._lock:
            self._error = None
            self._running = True
            self._started_at = time.time()
        self._thread = threading.Thread(target=self._run, name="orvex-capture", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        # scapy sniff doesn't stop immediately without a stopper; we rely on timeout.
        with self._lock:
            self._running = False

    def _set_error(self, msg: str) -> None:
        with self._lock:
            self._error = msg
            self._running = False

    def _run(self) -> None:
        try:
            from scapy.all import sniff  # type: ignore
        except Exception as e:
            self._set_error(
                f"Failed to import scapy: {e}. Install scapy and the platform capture driver (Npcap/libpcap)."
            )
            return

        def _should_stop(_pkt: object) -> bool:
            return self._stop_event.is_set()

        try:
            # Use stop_filter + timeout loop so we can respond to stop requests.
            while not self._stop_event.is_set():
                sniff(
                    iface=self.interface,
                    filter=self.bpf_filter,
                    prn=self._handle_packet,
                    store=False,
                    timeout=1,
                    stop_filter=_should_stop,
                )
        except PermissionError as e:
            self._set_error(
                f"Permission denied capturing on '{self.interface}': {e}. "
                f"Run as Administrator/root."
            )
        except OSError as e:
            self._set_error(
                f"Capture error on '{self.interface}': {e}. "
                f"Check the interface name and that the capture driver is installed."
            )
        except Exception as e:
            self._set_error(f"Unexpected capture error: {e}")
        finally:
            with self._lock:
                self._running = False

    def _handle_packet(self, packet: object) -> None:
        with self._lock:
            self._packets_captured += 1

        info = analyze_packet(packet)
        if info is None:
            return

        # Show traffic seen on this host interface.
        # Keep packets addressed to local host/broadcast/multicast, and also
        # keep other observed packets for visibility (common on Wi-Fi/monitoring).
        # This ensures the dashboard shows live traffic instead of appearing empty.
        _dst_norm = normalize_ip(info.dst_ip)
        _is_local = is_local_destination(info.dst_ip, self.local_ips)
        # Mark non-local-dest packets as observed but still display them.
        # (No drop here; on host interfaces this is usually incoming/local-segment traffic.)

        with self._lock:
            self._packets_incoming += 1

        try:
            self.on_packet(info)
        except Exception:
            # Never let callback errors kill the capture thread.
            pass
