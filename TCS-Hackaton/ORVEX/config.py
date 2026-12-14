"""ORVEX configuration.

Thresholds are demonstration defaults. Tune them for your environment.
"""
from __future__ import annotations

import os
from pathlib import Path

# --- Paths ---
BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "logs"
DB_PATH = LOG_DIR / "orvex.db"
CVE_DB_PATH = BASE_DIR / "data" / "cve_db.json"

# --- Detection thresholds (demo defaults) ---
WINDOW_SECONDS = 10          # sliding window for rate-based heuristics
PORT_SCAN_PORT_THRESHOLD = 12  # distinct destination ports within window
PACKET_RATE_THRESHOLD = 100    # packets from one source within window
SYN_RATE_THRESHOLD = 40        # SYN-without-ACK packets from one source within window

# Alert cooldown per (source_ip, alert_type) to avoid alert spam (seconds)
ALERT_COOLDOWN_SECONDS = 10

# Prune tracking entries older than this (seconds)
TRACKING_TTL_SECONDS = 60

# --- Dashboard ---
DASHBOARD_REFRESH_PER_SECOND = 4
MAX_RECENT_PACKETS = 25
MAX_RECENT_ALERTS = 20

# --- Capture ---
# BPF filter for scapy sniff. "ip or ip6" captures both IPv4 and IPv6.
BPF_FILTER = "ip or ip6"

# --- Active scanning (opt-in only) ---
DEFAULT_SCAN_PORTS = "1-1024"
SCAN_TIMEOUT_SECONDS = 1.0
SCAN_RATE_LIMIT_DELAY = 0.01  # seconds between probes per host
SCAN_MAX_WORKERS = 100

# --- CVE / vulnerability assessment ---
# Local CVE data source is used by default (offline). You can point this to a
# custom JSON file with the same schema as data/cve_db.json.
CVE_DATA_SOURCE = os.environ.get("ORVEX_CVE_DB", str(CVE_DB_PATH))
CVE_DATA_SOURCE_NAME = "local-cve-db"
