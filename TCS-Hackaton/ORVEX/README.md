# ORVEX

**Observe Real-time Vulnerabilities, Events & eXploits**

A portable, terminal-based host network monitoring and intrusion-detection prototype (hackathon MVP).

## What it does

- Monitors incoming IPv4/IPv6 traffic addressed to this host (Scapy)
- Detects suspicious patterns (port scan, high packet rate, TCP SYN burst)
- Shows live traffic and alerts in a Rich terminal dashboard
- Stores alerts in SQLite (`logs/orvex.db`)
- Generates **manual** firewall commands (never applies them automatically)
- LAN assessment (authorized only): ARP device discovery, active TCP port scan, passive port observation, local CVE correlation

## Setup

### Linux (Ubuntu/Kali)

```bash
sudo apt update
sudo apt install libpcap-dev
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Windows

1. Install Python 3.11+
2. Install [Npcap](https://npcap.com/) (enable WinPcap API-compatible mode if offered)
3. Run PowerShell as Administrator

```powershell
py -3.11 -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Usage

List interfaces:

```bash
python3 orvex.py --list-ifaces
```

Start monitoring (use the interface name from your system):

```bash
# Linux (capture usually requires root)
sudo python3 orvex.py --iface eth0

# Windows (run as Administrator)
python3 orvex.py --iface "Wi-Fi"
```

Print a manual firewall block command (does NOT apply it):

```bash
python3 orvex.py --block 192.168.1.50
```

### LAN assessment (authorized networks only)

Active discovery/scan commands require `--yes` to confirm authorization.

```bash
# Discover devices on local network (ARP, active)
sudo python3 orvex.py --iface eth0 --discover --network 192.168.1.0/24 --yes

# Active TCP port scan + local CVE correlation
python3 orvex.py --scan 192.168.1.10 --ports 1-1024 --yes

# Passive port observation from captured traffic (no probes sent)
sudo python3 orvex.py --iface eth0 --passive-observe 30
```

## Notes / limitations

- Host-level monitor: sees traffic visible to the selected interface only.
- Detection heuristics are demos, not proof of attack.
- Encrypted payloads (HTTPS/SSH) are not decrypted.
- CVE matches are **potential** findings based on local demo data and detected versions; verify manually.
- No automatic blocking, no exploitation, no automatic fixes.

See `../ORVEX_SPEC.md` for the full specification.
