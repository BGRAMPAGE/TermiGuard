"""Rich terminal dashboard for ORVEX."""
from __future__ import annotations

from collections import deque
from datetime import datetime
from typing import Deque

from rich.console import Console
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from config import MAX_RECENT_PACKETS
from core.analyzer import PacketInfo
from security.alerts import Alert


def _severity_style(severity: str) -> str:
    s = (severity or "").upper()
    if s == "HIGH":
        return "bold red"
    if s == "MEDIUM":
        return "bold yellow"
    if s == "LOW":
        return "bold cyan"
    return "white"


class DashboardState:
    """Thread-safe-ish state container for the dashboard (simple locking by GIL for small ops).

    For this MVP we rely on CPython's GIL for simple assignments and deque operations
    from a single capture thread plus the render thread. Counters come from locked sources.
    """

    def __init__(self) -> None:
        self.recent_packets: Deque[PacketInfo] = deque(maxlen=MAX_RECENT_PACKETS)

    def add_packet(self, pkt: PacketInfo) -> None:
        self.recent_packets.appendleft(pkt)

    def get_packets(self) -> list[PacketInfo]:
        return list(self.recent_packets)


class TerminalDashboard:
    def __init__(self, interface: str, local_ips: set[str]) -> None:
        self.console = Console()
        self.interface = interface
        self.local_ips = local_ips
        self.state = DashboardState()

    def build_renderable(
        self,
        *,
        capture_running: bool,
        capture_error: str | None,
        packets_captured: int,
        packets_incoming: int,
        alerts: list[Alert],
        total_alerts: int,
    ) -> Layout:
        layout = Layout()
        layout.split_column(
            Layout(name="header", size=7),
            Layout(name="body"),
            Layout(name="footer", size=3),
        )
        layout["body"].split_row(
            Layout(name="packets", ratio=3),
            Layout(name="alerts", ratio=2),
        )

        layout["header"].update(self._header(capture_running, capture_error, packets_captured, packets_incoming, total_alerts))
        layout["packets"].update(self._packets_table())
        layout["alerts"].update(self._alerts_table(alerts))
        layout["footer"].update(self._footer())
        return layout

    def _header(self, running: bool, error: str | None, captured: int, incoming: int, total_alerts: int) -> Panel:
        status = Text()
        status.append("ORVEX", style="bold cyan")
        status.append(" — Observe Real-time Vulnerabilities, Events & eXploits\n", style="cyan")
        status.append(f"Time: {datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S')}  ", style="dim")
        status.append(f"Interface: {self.interface}  ", style="bold")
        ips = ", ".join(sorted(self.local_ips)) if self.local_ips else "(none detected)"
        status.append(f"Local IPs: {ips}\n", style="dim")

        if error:
            status.append("CAPTURE ERROR: ", style="bold red")
            status.append(error, style="red")
        elif running:
            status.append("● CAPTURING", style="bold green")
            status.append(" (incoming packets only)", style="dim")
        else:
            status.append("■ STOPPED", style="bold yellow")

        status.append(f"    Captured: {captured}", style="white")
        status.append(f"  Incoming: {incoming}", style="white")
        status.append(f"  Alerts: {total_alerts}", style="white")

        border = "red" if error else ("green" if running else "yellow")
        return Panel(status, title="Status", border_style=border)

    def _packets_table(self) -> Panel:
        table = Table(expand=True, show_lines=False, pad_edge=False)
        table.add_column("Time", style="dim", width=8, no_wrap=True)
        table.add_column("Src IP", style="white", no_wrap=True, overflow="fold")
        table.add_column("Dst IP", style="dim", no_wrap=True, overflow="fold")
        table.add_column("Proto", width=7, no_wrap=True)
        table.add_column("Port", justify="right", width=6, no_wrap=True)
        table.add_column("Flags", width=8, no_wrap=True)
        table.add_column("Size", justify="right", width=6, no_wrap=True)

        for pkt in self.state.get_packets():
            proto_style = {
                "TCP": "green",
                "UDP": "blue",
                "ICMP": "magenta",
                "ICMPv6": "magenta",
            }.get(pkt.proto, "white")
            flags = pkt.tcp_flags or "-"
            port = str(pkt.dst_port) if pkt.dst_port is not None else "-"
            table.add_row(
                pkt.timestamp,
                pkt.src_ip,
                pkt.dst_ip,
                f"[{proto_style}]{pkt.proto}[/{proto_style}]",
                port,
                flags,
                str(pkt.size),
            )

        return Panel(table, title=f"Recent Incoming Traffic (last {MAX_RECENT_PACKETS})", border_style="blue")

    def _alerts_table(self, alerts: list[Alert]) -> Panel:
        table = Table(expand=True, show_lines=False, pad_edge=False)
        table.add_column("Time", style="dim", width=8, no_wrap=True)
        table.add_column("Sev", width=6, no_wrap=True)
        table.add_column("Type", width=10, no_wrap=True)
        table.add_column("Source", no_wrap=True, overflow="fold")
        table.add_column("Description", overflow="fold")

        for a in alerts:
            sev_style = _severity_style(a.severity)
            table.add_row(
                a.timestamp.split(" ")[-1] if " " in a.timestamp else a.timestamp,
                f"[{sev_style}]{a.severity}[/{sev_style}]",
                a.alert_type,
                a.source_ip,
                a.description,
            )

        if not alerts:
            table.add_row("-", "-", "-", "-", "No alerts yet. Suspicious activity will appear here.")

        return Panel(table, title="Security Alerts", border_style="red")

    def _footer(self) -> Panel:
        text = Text()
        text.append("Ctrl+C", style="bold")
        text.append(" to stop. ", style="dim")
        text.append("Alerts are stored in SQLite. ", style="dim")
        text.append("Manual blocking only", style="bold yellow")
        text.append(" (use --block <IP> to print a firewall command).", style="dim")
        return Panel(text, border_style="dim")
