#!/usr/bin/env python3
"""ORVEX - Observe Real-time Vulnerabilities, Events & eXploits.

Host-level network monitoring and intrusion-detection prototype.
Monitors incoming traffic, detects suspicious patterns, stores alerts in SQLite,
and provides MANUAL firewall response guidance (no automatic blocking).

Use only on systems/networks you own or have explicit permission to assess.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import time
from typing import Any

from config import (
    DB_PATH,
    DEFAULT_SCAN_PORTS,
    SCAN_TIMEOUT_SECONDS,
    SCAN_RATE_LIMIT_DELAY,
    SCAN_MAX_WORKERS,
    CVE_DATA_SOURCE,
)
from core.capture import get_local_ips, list_interfaces, normalize_ip, CaptureEngine
from core.detector import Detector
from lan.discovery import discover_arp, get_interface_network
from lan.scanner import parse_ports, scan_tcp_connect, PassivePortObserver
from lan.cve import load_cve_db, assess_ports
from security.alerts import AlertManager
from security.firewall import format_block_command
from storage.database import AlertDatabase


BANNER = r"""
  ___  _______     _______  __  __
 / _ \|  _ \ \   / / ____| \ \/ /
| | | | |_) \ \ / /|  _|    \  /
| |_| |  _ < \ V / | |___   /  \
 \___/|_| \_\ \_/  |_____| /_/\_\
 Observe Real-time Vulnerabilities, Events & eXploits
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="orvex",
        description=(
            "ORVEX - host-level network monitoring and intrusion detection prototype. "
            "Manual response only; no automatic blocking."
        ),
    )
    p.add_argument("--list-ifaces", action="store_true", help="List available network interfaces and exit.")
    p.add_argument("--iface", metavar="IFACE", help="Network interface to monitor (e.g. eth0, Wi-Fi).")
    p.add_argument("--block", metavar="IP", help="Print a manual firewall command for an IP (does NOT apply it).")

    # LAN assessment (section 16)
    p.add_argument("--discover", action="store_true",
                   help="Discover devices on the local network (active ARP scan). Requires --iface and --yes.")
    p.add_argument("--network", metavar="CIDR", help="Target network CIDR for discovery (e.g. 192.168.1.0/24).")
    p.add_argument("--scan", metavar="IP", help="Actively scan ports on an authorized target IP. Requires --yes.")
    p.add_argument("--ports", default=DEFAULT_SCAN_PORTS,
                   help=f"Ports to scan (default: {DEFAULT_SCAN_PORTS}). Examples: 22,80,443 or 1-1024.")
    p.add_argument("--timeout", type=float, default=SCAN_TIMEOUT_SECONDS, help="Scan/connect timeout in seconds.")
    p.add_argument("--rate-delay", type=float, default=SCAN_RATE_LIMIT_DELAY,
                   help="Delay between scan probe submissions (seconds).")
    p.add_argument("--max-workers", type=int, default=SCAN_MAX_WORKERS, help="Max concurrent scan workers.")
    p.add_argument("--no-banner", action="store_true", help="Disable banner grabbing during active scan.")
    p.add_argument("--cve-db", metavar="PATH", default=CVE_DATA_SOURCE, help="Path to local CVE JSON data source.")
    p.add_argument("--no-cve", action="store_true", help="Skip CVE correlation after scan.")
    p.add_argument("--passive-observe", metavar="SECONDS", type=int,
                   help="Capture incoming traffic for N seconds and report passive port observations. Requires --iface.")
    p.add_argument("--yes", action="store_true",
                   help="Confirm you own/are authorized to assess the target scope (required for active discovery/scan).")
    p.add_argument("--json", action="store_true", help="Output discovery/scan results as JSON.")
    p.add_argument("--info", action="store_true", help="Show severity levels (LOW/MEDIUM/HIGH/CRITICAL) and when alerts trigger.")
    return p


def cmd_list_ifaces() -> int:
    ifaces = list_interfaces()
    if not ifaces:
        print("No interfaces found. Ensure psutil is installed and you have permission to enumerate interfaces.")
        return 1
    print("Available interfaces:\n")
    print(f"{'NAME':<35} {'STATUS':<10} ADDRESSES")
    print("-" * 90)
    for i in ifaces:
        print(f"{i['name']:<35} {i['status']:<10} {i['ips']}")
    print("\nUse --iface <NAME> to start monitoring. On Linux, capture usually requires sudo/root.")
    return 0


def cmd_block(ip: str) -> int:
    print(format_block_command(ip))
    return 0


def cmd_info() -> int:
    print("""
ORVEX Severity Guide (Live Monitor Alerts)
==========================================

LOW
- PING            : ICMP echo request detected (ping).
- HTTP_REQUEST    : Cleartext HTTP request detected (normal/unknown User-Agent).
- PORT_PROBE      : TCP SYN to sensitive/common port (21 FTP, 25 SMTP, 53 DNS, 80 HTTP,
                    110 POP3, 135 RPC, 139 NetBIOS, 143 IMAP, 443 HTTPS, 1433 MSSQL,
                    1521 Oracle, 2049 NFS, 5432 Postgres, 8080/8443 HTTP(S)-ALT).
- SYN_ATTEMPT     : TCP SYN to a non-listed port.
- SSH_TRAFFIC     : SSH protocol payload observed.

MEDIUM
- PING_FLOOD      : 10+ ICMP echo requests from same source within 10 seconds.
- HTTP_TOOL       : Cleartext HTTP request with tool/command User-Agent
                    (curl, wget, python-requests, sqlmap, nmap, nikto, etc.).
- HTTP_FLOOD      : 30+ HTTP requests from same source within 10 seconds.
- PORT_PROBE      : TCP SYN to higher-risk ports (22 SSH, 23 Telnet, 3389 RDP,
                    445 SMB, 3306 MySQL, 6379 Redis, 5900 VNC).
- HIGH_RATE       : 100+ packets from same source within 10 seconds.

HIGH
- PORT_SCAN       : Same source targets 12+ different destination ports within 10 seconds.
- SYN_BURST       : 40+ TCP SYN-without-ACK packets from same source within 10 seconds.

CRITICAL
- Not emitted by live monitor alerts currently.
- CRITICAL is used in CVE scan reports when a matched CVE is rated critical.

Notes:
- Rate/scan detections use a 10-second sliding window (configurable in config.py).
- All events are saved to logs/orvex.db.
- Dashboard alerts are cooldown-limited (10s) to reduce spam; DB still logs events.
""".strip())
    return 0


def _require_confirmation(args: argparse.Namespace, action: str, target: str) -> bool:
    if args.yes:
        return True
    print(f"Refusing to run {action} without confirmation.")
    print(f"Target scope: {target}")
    print("Active scanning/discovery must only be used on systems and networks you own or are explicitly authorized to assess.")
    print("Re-run with --yes to confirm you are authorized.")
    return False


def cmd_discover(args: argparse.Namespace) -> int:
    if not args.iface:
        print("Error: --discover requires --iface.")
        return 2
    network = args.network or get_interface_network(args.iface)
    if not network:
        print(f"Error: could not determine IPv4 network for interface '{args.iface}'. Provide --network CIDR.")
        return 2
    if not _require_confirmation(args, "active ARP discovery", f"interface={args.iface} network={network}"):
        return 2

    print(f"[ORVEX] Active ARP discovery on {network} via '{args.iface}' (authorized).")
    try:
        devices = discover_arp(args.iface, network_cidr=network, timeout=2.0)
    except Exception as e:
        print(f"[ERROR] Discovery failed: {e}")
        return 1

    if args.json:
        print(json.dumps([d.to_dict() for d in devices], indent=2))
        return 0

    if not devices:
        print("No devices discovered. This can happen due to isolation, firewalling, VLANs, or no active hosts.")
        return 0

    print(f"\nDiscovered {len(devices)} device(s):\n")
    print(f"{'IP':<18} {'MAC':<20} {'HOSTNAME':<35} {'METHOD'}")
    print("-" * 95)
    for d in devices:
        print(f"{d.ip:<18} {d.mac:<20} {d.hostname:<35} {d.discovery_method}")
    print("\nNote: Discovery is best-effort. Some devices may be missed (VLANs, isolation, firewalls, sleep).")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    target = args.scan
    try:
        ipaddress.ip_address(target)
    except ValueError:
        print(f"Error: invalid target IP: {target!r}")
        return 2

    try:
        ports = parse_ports(args.ports)
    except ValueError as e:
        print(f"Error: invalid port spec {args.ports!r}: {e}")
        return 2
    if not ports:
        print("Error: no valid ports to scan.")
        return 2

    if not _require_confirmation(args, "active TCP port scan", f"target={target} ports={args.ports} ({len(ports)} ports)"):
        return 2

    print(f"[ORVEX] Active TCP connect scan (authorized)")
    print(f"Target : {target}")
    print(f"Ports  : {args.ports} ({len(ports)} ports)")
    print(f"Timeout: {args.timeout}s  Rate delay: {args.rate_delay}s  Workers: {args.max_workers}")
    print("Method : tcp-connect (reports open/closed/filtered/unknown; no exploitation)")
    print("")

    results = scan_tcp_connect(
        ip=target,
        ports=ports,
        timeout=args.timeout,
        rate_limit_delay=args.rate_delay,
        max_workers=args.max_workers,
        grab_banners=not args.no_banner,
    )

    open_ports = [r for r in results if r.state == "open"]
    closed = [r for r in results if r.state == "closed"]
    filtered = [r for r in results if r.state == "filtered"]
    unknown = [r for r in results if r.state == "unknown"]

    findings: list[dict[str, Any]] = []
    cve_error = None
    if not args.no_cve:
        try:
            db = load_cve_db(args.cve_db)
            findings_objs = assess_ports(results, db=db)
            findings = [f.to_dict() for f in findings_objs]
        except Exception as e:
            cve_error = str(e)

    if args.json:
        payload = {
            "target": target,
            "ports_scanned": len(ports),
            "results": [r.to_dict() for r in results],
            "summary": {
                "open": len(open_ports),
                "closed": len(closed),
                "filtered": len(filtered),
                "unknown": len(unknown),
            },
            "cve_findings": findings,
            "cve_error": cve_error,
        }
        print(json.dumps(payload, indent=2))
        return 0

    # Human-readable output
    print("Scan results (open/filtered/unknown shown; closed omitted for brevity unless none open):")
    print(f"{'PORT':<8} {'STATE':<10} {'SERVICE':<15} {'VERSION':<15} NOTES")
    print("-" * 100)
    shown = [r for r in results if r.state != "closed"] or results
    for r in shown:
        ver = r.version if r.version != "unknown" else "-"
        note = r.notes
        if r.banner:
            note = (note + f" | banner: {r.banner[:80]}").strip()
        print(f"{r.port:<8} {r.state:<10} {r.service:<15} {ver:<15} {note}")

    print("")
    print(f"Summary: {len(open_ports)} open, {len(closed)} closed, {len(filtered)} filtered, {len(unknown)} unknown")
    print("Note: Filtered/unknown results are inconclusive, not proof of being open or closed.")

    print("")
    if args.no_cve:
        print("CVE correlation: skipped (--no-cve).")
    elif cve_error:
        print(f"CVE correlation: error loading/using CVE data source: {cve_error}")
    else:
        print(f"CVE correlation (local data source: {args.cve_db}):")
        if not findings:
            print("  No potential CVE matches found in the local demo database.")
            print("  Limitation: absence of a match does NOT mean the service is secure.")
        else:
            for f in findings:
                refs = ", ".join(f.get("references", [])) or "-"
                print(f"  - [{f['severity']}] {f['cve_id']} ({f['status']}, confidence={f['confidence']})")
                print(f"    target: {f['ip']}:{f['port']} service={f['service']} detected_version={f['detected_version']}")
                print(f"    evidence: {f['evidence']}")
                print(f"    summary: {f['summary']}")
                print(f"    remediation: {f['remediation']}")
                print(f"    references: {refs}")
        print("  IMPORTANT: CVE matches are potential findings based on available evidence. No exploits were run.")

    return 0


def cmd_passive_observe(args: argparse.Namespace) -> int:
    if not args.iface:
        print("Error: --passive-observe requires --iface.")
        return 2
    seconds = args.passive_observe
    if seconds is None or seconds <= 0:
        print("Error: --passive-observe requires a positive number of seconds.")
        return 2

    local_ips = get_local_ips()
    observer = PassivePortObserver()
    packets_seen = {"captured": 0, "incoming": 0}

    def on_packet(pkt):
        packets_seen["incoming"] += 1
        observer.observe(pkt.src_ip, pkt.dst_ip, pkt.dst_port, pkt.proto, pkt.timestamp)

    engine = CaptureEngine(interface=args.iface, on_packet=on_packet, local_ips=local_ips)
    print(f"[ORVEX] Passive observation on '{args.iface}' for {seconds}s (no active probes sent).")
    print(f"Local IPs: {', '.join(sorted(local_ips))}")
    engine.start()
    try:
        end = time.time() + seconds
        while time.time() < end:
            time.sleep(0.5)
            err = engine.error
            if err:
                print(f"[ERROR] Capture failed: {err}")
                break
    except KeyboardInterrupt:
        print("\n[ORVEX] Stopped by user.")
    finally:
        engine.stop()
        time.sleep(0.2)

    obs = observer.observations()
    if args.json:
        print(json.dumps({
            "interface": args.iface,
            "duration_seconds": seconds,
            "captured_packets": engine.packets_captured,
            "incoming_packets": engine.packets_incoming,
            "observations": [o.to_dict() for o in obs],
            "note": "Passive observations only; not a complete port inventory."
        }, indent=2))
        return 0

    print(f"\nCaptured: {engine.packets_captured} packets, Incoming to host: {engine.packets_incoming}")
    if not obs:
        print("No passive port observations recorded.")
        return 0
    print("\nPassive port observations (observed traffic only, NOT a complete port inventory):")
    print(f"{'HOST IP':<18} {'PORT':<8} {'PROTO':<8} {'SERVICE':<15} {'COUNT':<8} LAST SEEN")
    print("-" * 90)
    for o in obs:
        print(f"{o.ip:<18} {o.port:<8} {o.proto:<8} {o.service:<15} {o.count:<8} {o.last_seen}")
    return 0


def cmd_monitor(args: argparse.Namespace) -> int:
    # Lazy imports so non-monitor commands don't require rich live UI.
    try:
        from rich.live import Live
    except Exception as e:
        print(f"Error: rich is required for the dashboard: {e}")
        print("Install dependencies: pip install -r requirements.txt")
        return 1

    iface = args.iface
    local_ips = get_local_ips()
    if not local_ips:
        print("Warning: no local IPs detected; incoming filter may not match anything.")

    print(BANNER)
    print(f"[ORVEX] Starting monitor on interface: {iface}")
    print(f"[ORVEX] Local IPs: {', '.join(sorted(local_ips))}")
    print(f"[ORVEX] Alerts DB: {DB_PATH}")
    print("[ORVEX] Manual blocking only. No automatic firewall changes will be made.")
    print("")

    db = AlertDatabase()
    alert_manager = AlertManager(db=db)
    detector = Detector(alert_manager)

    # Dashboard state
    from dashboard.terminal import TerminalDashboard
    dashboard = TerminalDashboard(interface=iface, local_ips=local_ips)

    def on_packet(pkt):
        # Add to dashboard (incoming only reaches here)
        dashboard.state.add_packet(pkt)
        detector.process(pkt)

    engine = CaptureEngine(interface=iface, on_packet=on_packet, local_ips=local_ips)

    # Check scapy availability early for a clear error
    try:
        import scapy.all  # noqa: F401
    except Exception as e:
        print(f"[ERROR] Scapy/capture backend not available: {e}")
        print("Install scapy and the platform capture driver (Npcap on Windows, libpcap on Linux).")
        return 1

    engine.start()

    last_prune = time.time()
    try:
        with Live(dashboard.build_renderable(
            capture_running=engine.running,
            capture_error=engine.error,
            packets_captured=engine.packets_captured,
            packets_incoming=engine.packets_incoming,
            alerts=alert_manager.recent(),
            total_alerts=alert_manager.total,
        ), console=dashboard.console, refresh_per_second=4, screen=True) as live:
            while True:
                # Periodic prune to bound memory
                now = time.time()
                if now - last_prune > 15:
                    detector.prune_sources()
                    alert_manager.prune_cooldowns()
                    last_prune = now

                live.update(dashboard.build_renderable(
                    capture_running=engine.running,
                    capture_error=engine.error,
                    packets_captured=engine.packets_captured,
                    packets_incoming=engine.packets_incoming,
                    alerts=alert_manager.recent(),
                    total_alerts=alert_manager.total,
                ))

                # If capture thread died with an error, keep showing it but don't loop forever silently.
                # We continue rendering so the user can see the error; Ctrl+C exits.
                time.sleep(0.25)
    except KeyboardInterrupt:
        print("\n[ORVEX] Stopping monitor...")
    finally:
        engine.stop()
        # give capture thread a moment
        time.sleep(0.5)
        db.close()
        print("[ORVEX] Stopped. Alerts saved to:", DB_PATH)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    # Commands that don't require capture
    if args.info:
        return cmd_info()
    if args.list_ifaces:
        return cmd_list_ifaces()
    if args.block:
        return cmd_block(args.block)
    if args.discover:
        return cmd_discover(args)
    if args.scan:
        return cmd_scan(args)
    if args.passive_observe is not None:
        return cmd_passive_observe(args)

    # Default: monitor mode requires --iface
    if not args.iface:
        parser.print_help()
        print("\nExamples:")
        print("  python main.py --list-ifaces")
        print("  python main.py --iface eth0")
        print("  python main.py --block 192.168.1.50")
        print("  python main.py --iface eth0 --discover --network 192.168.1.0/24 --yes")
        print("  python main.py --scan 192.168.1.10 --ports 1-1024 --yes")
        print("  python main.py --iface eth0 --passive-observe 30")
        return 2

    return cmd_monitor(args)


if __name__ == "__main__":
    raise SystemExit(main())
