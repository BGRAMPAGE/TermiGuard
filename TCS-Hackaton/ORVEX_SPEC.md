# ORVEX — Observe Real-time Vulnerabilities, Events & eXploits

> **Purpose:** A portable, terminal-based host network monitoring and
> intrusion-detection prototype for a 2-hour hackathon.

## 1. Project summary

**ORVEX** (Observe Real-time Vulnerabilities, Events & eXploits) monitors incoming IP
traffic on the machine where it runs, identifies suspicious network behaviour,
records alerts, and provides firewall commands for an administrator to review and
apply manually.

**Target platforms:** Windows 10/11 and Linux (Ubuntu/Kali)  
**Implementation:** Python  
**Response model:** Alert + manual blocking (no automatic blocking)  
**Monitoring scope:** Incoming IPv4 and IPv6 traffic addressed to the local host  
**Project level:** Hackathon MVP / educational prototype

### Project pitch

ORVEX is a cross-platform host-level network intrusion detection prototype that
monitors incoming network traffic, identifies suspicious connection patterns and
scanning behaviour, and gives administrators actionable terminal alerts with manual
firewall response guidance.

## 2. Scope and requirements

### MVP features

- [ ] Capture incoming IPv4 packets.
- [ ] Capture incoming IPv6 packets.
- [ ] Identify source IP, destination IP, protocol, destination port, TCP flags, and packet size.
- [ ] Display TCP, UDP, ICMP, and other IP traffic.
- [ ] Detect port-scanning-like behaviour.
- [ ] Detect unusually high packet rates.
- [ ] Detect excessive TCP SYN packets.
- [ ] Display live traffic and security alerts in a terminal dashboard.
- [ ] Store alerts in SQLite.
- [ ] Generate OS-specific manual firewall commands.
- [ ] Validate on Linux.
- [ ] Validate on Windows with Npcap.

### Explicitly out of scope for the 2-hour MVP

- Automatic firewall blocking.
- Guaranteed detection of every attack.
- Deep inspection of encrypted HTTPS/SSH traffic.
- Reliable SSH/FTP login-failure detection without reading service authentication logs.
- Machine-learning detection.
- Monitoring traffic for every other device on the LAN (this is host-level monitoring, not a network-wide IDS).

## 3. Technology choices

| Component | Technology | Role |
|---|---|---|
| Language | Python 3.11+ | Application |
| Packet capture | Scapy | Capture and parse packets |
| Capture backend | Npcap (Windows), libpcap (Linux) | OS packet capture |
| Local IP discovery | psutil | Identify host IP addresses |
| Terminal UI | Rich | Live dashboard |
| Event storage | SQLite | Alert history |
| IP validation | ipaddress | Validate IPs |

No paid API, cloud service, or model is required.

## 4. Architecture

```text
Network interface(s)
        |
        v
Scapy packet capture
        |
        v
Incoming-packet filter
(destination IP belongs to this host)
        |
        v
Packet analyzer
(source, destination, protocol, port, flags, size)
        |
        v
Detection engine
  - Port scan heuristic
  - Packet-rate heuristic
  - TCP SYN-rate heuristic
        |
        v
Alert manager --------> SQLite event database
        |
        v
Rich terminal dashboard
        |
        v
Administrator reviews alert
        |
        v
Manual firewall command (Windows/Linux)
```

## 5. Repository structure

Planned structure:

```text
ORVEX/
├── main.py
├── requirements.txt
├── config.py
├── core/
│   ├── __init__.py
│   ├── capture.py
│   ├── analyzer.py
│   └── detector.py
├── dashboard/
│   ├── __init__.py
│   └── terminal.py
├── security/
│   ├── __init__.py
│   ├── alerts.py
│   └── firewall.py
├── storage/
│   ├── __init__.py
│   └── database.py
└── logs/
    └── orvex.db
```

**Hackathon shortcut:** Start with a single working `main.py`; split it into modules
only after packet capture and detection work. Do not spend time refactoring before the
demo works.

## 6. Current implementation status

A first-pass `main.py` implementation was drafted containing:

- Scapy packet capture.
- Local IP discovery with psutil.
- Incoming destination-IP filtering.
- TCP/UDP/ICMP parsing for IPv4 and basic IPv6 parsing.
- Port-scan, packet-rate, and SYN-rate heuristics.
- Rich dashboard.
- SQLite alert logging.
- A function that prints a manual firewall command.

**Important: this code has been drafted but has NOT yet been confirmed running on
either OS.** Treat it as an initial prototype, not a validated release.

### Known items to verify/fix

- [ ] Verify Scapy capture works on the chosen interface and OS.
- [ ] Verify the BPF filter `ip or ip6` works with the installed capture backend.
- [ ] Verify interface names on Windows and Linux.
- [ ] Verify local IPv6 address handling, including scoped/link-local addresses.
- [ ] Handle capture errors clearly; a background capture thread failing should stop or update the dashboard rather than leave it appearing healthy.
- [ ] Avoid repeated alerts and bound/prune per-source tracking dictionaries to prevent unbounded memory growth.
- [ ] Check that the dashboard's packet and alert counters are read safely.
- [ ] Add a safe CLI path for displaying firewall commands; never apply rules automatically.
- [ ] Validate firewall commands for the actual firewall configuration. The Linux example assumes UFW is installed and active.
- [ ] Add tests for normal traffic and controlled scan/rate simulations.

## 7. Setup

### Windows

1. Install Python 3.11 or newer.
2. Install [Npcap](https://npcap.com/). Enable WinPcap API-compatible mode if offered.
3. Open PowerShell as Administrator for packet capture.
4. Create and activate a virtual environment:

```powershell
py -3.11 -m venv venv
.\venv\Scripts\Activate.ps1
```

### Linux (Ubuntu/Kali)

1. Install Python 3.11 or newer.
2. Install libpcap development support:

```bash
sudo apt update
sudo apt install libpcap-dev
```

3. Create and activate a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

### Python dependencies

`requirements.txt`:

```text
scapy
rich
psutil
```

Install:

```bash
pip install -r requirements.txt
```

## 8. Run commands

List interfaces:

```bash
python main.py --list-ifaces
```

Start monitoring (replace the interface with the actual interface name):

```bash
python main.py --iface "Wi-Fi"
```

Linux example:

```bash
sudo python main.py --iface eth0
```

Ask the application to print a manual block command:

```bash
python main.py --block 192.168.1.50
```

The `--block` argument and its handling must be added to `main.py` as described in the
implementation notes before this command will work.

## 9. Detection logic (initial heuristics)

| Detection | Initial rule | Caveat |
|---|---|---|
| Port scan | One source contacts 12+ distinct destination ports within 10 seconds | Can flag legitimate service discovery |
| High packet rate | One source sends 100+ packets within 10 seconds | Not a reliable DDoS detector |
| SYN burst | One source sends 40+ SYN packets without ACK within 10 seconds | Can flag legitimate connection bursts |

These are demonstration thresholds, not universal security rules. Make thresholds
configurable and tune them during testing.

## 10. Test plan

Only test against systems and networks you own or have explicit permission to assess.

- [ ] Start ORVEX on the target host.
- [ ] Confirm a normal connection from a second test device appears.
- [ ] Confirm source IP, protocol, destination port, and packet size are sensible.
- [ ] Send a few ICMP echo requests and verify ICMP visibility.
- [ ] Run a limited port scan against the test host and verify the scan heuristic.
- [ ] Generate a controlled burst of traffic and verify rate alerts.
- [ ] Confirm alerts are written to `logs/orvex.db`.
- [ ] Print the manual firewall command for a test source IP.
- [ ] Apply the rule manually only in a controlled test environment.
- [ ] Verify the rule and test removal/rollback.
- [ ] Repeat basic smoke tests on Windows and Linux.

**Testing note:** Traffic to `localhost` is not a substitute for traffic arriving on a
physical network interface. Use a second device or an isolated test VM/network for
realistic incoming-traffic tests.

## 11. Two-hour execution plan

| Time | Task | Completion evidence |
|---|---|---|
| 0–20 min | Environment, dependencies, capture backend | Scapy captures packets |
| 20–40 min | Incoming packet parsing | Correct source/protocol/port displayed |
| 40–65 min | Detection heuristics | Scan and rate alerts trigger |
| 65–85 min | Terminal dashboard | Live traffic and alerts visible |
| 85–100 min | SQLite and manual firewall guidance | Alerts persist; command prints |
| 100–120 min | Cross-platform smoke test and demo | Repeatable demonstration |

## 12. Demo script

1. Start ORVEX and show the monitored interface/local IPs.
2. Generate normal traffic from a second device and show it in the dashboard.
3. Run a permitted, limited scan against the test host.
4. Show the port-scanning alert and source IP.
5. Generate a controlled packet burst and show the rate alert.
6. Show the event stored in SQLite.
7. Ask ORVEX to print the firewall command.
8. Review and apply the command manually, then demonstrate how to remove it.

## 13. Important technical limitations

- Packet capture sees only traffic visible to the selected host interface. It does not automatically see all traffic on a switched network.
- HTTPS and encrypted SSH payloads cannot be read as plaintext from ordinary packet capture.
- FTP command visibility depends on the FTP mode and whether the control connection is encrypted (for example, FTPS).
- Detecting failed SSH or FTP logins generally requires reading the relevant service authentication logs.
- IPv6, VLANs, VPNs, loopback, interface offload, and platform-specific capture behaviour need separate validation.
- A packet-rate threshold is not proof of an attack. Alerts should be described as suspicious behaviour or suspected scanning/flooding.
- Manual blocking must be reviewed by an administrator. Blocking shared, NAT, or trusted infrastructure IPs can disrupt legitimate users.

## 14. Backlog after the hackathon

- [ ] Split the prototype into the planned modules.
- [ ] Add configurable thresholds in `config.py`.
- [ ] Add unit tests for packet parsing and detection.
- [ ] Add event export (CSV/JSON).
- [ ] Add protocol-specific parsers for DNS and visible FTP/HTTP traffic.
- [ ] Add optional SSH/authentication log monitoring.
- [ ] Add firewall integrations with confirmation and rollback.
- [ ] Add allowlists for trusted IPs.
- [ ] Add better IPv6, multi-interface, and capture-backend handling.
- [ ] Add packaging and installation instructions.

## 15. Handoff notes for a new conversation

Paste this file or the following context into a new chat:

> I am building **ORVEX (Observe Real-time Vulnerabilities, Events & eXploits)**, a
> two-hour hackathon MVP: a Python terminal-based, cross-platform host-level network
> intrusion detection prototype for Windows 10/11 and Ubuntu/Kali Linux. It should
> monitor incoming IPv4 and IPv6 traffic addressed to the local machine across TCP,
> UDP, ICMP and other IP protocols. It should detect suspicious patterns such as port
> scanning, high packet rates and excessive TCP SYN packets, show live alerts in a
> Rich terminal dashboard, save alerts in SQLite, and provide **manual firewall
> blocking commands only** (no automatic blocking). Planned dependencies are Scapy,
> Npcap on Windows/libpcap on Linux, psutil, Rich and SQLite. A first-pass `main.py`
> was drafted but has not yet been validated. Help me continue step by step, prioritize
> a working capture-and-detection demo, verify/fix code rather than assuming it works,
> and keep the two-hour scope realistic.

### Current next action

**Start by creating the project folder, installing dependencies and the platform
capture driver, then run the interface-list command. Do not proceed to attack
detection until packet capture is confirmed working.**

## 16. LAN device discovery, port scanning, and CVE assessment (new requirements)

This section adds LAN assessment capabilities. All content in Sections 1–15 remains
unchanged. These additions extend the original host-level monitoring scope; the
original two-hour MVP may need a separate implementation phase for these features.

### Feature requirements

- [ ] Discover discoverable devices on the local network (LAN).
- [ ] Display discovered devices with available details such as IP address, MAC address, hostname, and discovery method. Show a field as unknown when the information cannot be determined.
- [ ] Support passive port observation from traffic visible to the selected interface.
- [ ] Support active port scanning of explicitly authorized LAN targets.
- [ ] Report port state as open, closed, filtered, or unknown when the scan method supports that distinction; do not present uncertain results as confirmed.
- [ ] Identify service names and versions when they can be detected reliably.
- [ ] Perform local vulnerability checks using available system and service information.
- [ ] Correlate detected services and versions with a CVE database or configured vulnerability data source.
- [ ] Show potential CVEs with their identifiers, severity where available, affected-version evidence, confidence, and source references.
- [ ] Provide findings and remediation guidance only. Do not automatically exploit vulnerabilities, change target configurations, or apply fixes.
- [ ] Clearly distinguish a potential CVE match from a confirmed vulnerability. Missing or ambiguous service-version data must be shown as an assessment limitation.

### Proposed workflow

```text
LAN interface selection
        |
        v
Device discovery
        |
        v
Discovered-device inventory
        |
        v
Passive port observations + authorized active port scans
        |
        v
Service and version identification (when available)
        |
        v
Local checks + CVE database correlation
        |
        v
Findings dashboard and report
        |
        v
Remediation guidance (no automatic exploitation or fixes)
```

### Safety and implementation constraints

- Run discovery and active scans only on networks and devices owned by the operator or explicitly authorized for assessment.
- Keep active scanning opt-in and let the operator select or confirm the target scope before probes are sent.
- Use configurable scan timeouts, rate limits, and port ranges to reduce disruption to LAN services.
- Passive observation can identify only ports and services visible in captured traffic; it cannot reliably enumerate every open port on a device.
- LAN discovery may miss devices because of VLAN separation, client isolation, firewalls, sleep states, VPNs, or interface limitations.
- CVE matching depends on accurate product/version identification and current vulnerability data. A version match alone is not proof that a system is vulnerable.
- Do not store credentials or attempt exploit-based validation. Present evidence, confidence, references, and remediation guidance for manual review.

### Additional test checklist

- [ ] Test device discovery in an isolated, authorized LAN or lab network.
- [ ] Confirm discovered IP/MAC/hostname fields are accurate when available and unknown fields are handled cleanly.
- [ ] Compare active scan results with known open and closed ports on controlled test devices.
- [ ] Confirm filtered or inconclusive ports are not incorrectly labelled as definitively open or closed.
- [ ] Verify passive observations are labelled as observed traffic rather than a complete port inventory.
- [ ] Test service-version detection against known lab services and record cases where versions cannot be identified.
- [ ] Test CVE correlation using known service/version examples and verify CVE identifiers, severity, evidence, and source references.
- [ ] Confirm uncertain matches are labelled as potential findings and include remediation guidance without running exploits or applying fixes.
- [ ] Verify scan scope confirmation, timeouts, and rate limits.
- [ ] Confirm the existing host-level monitoring, SQLite alert storage, terminal dashboard, and manual firewall-command behaviour still work.

### Implementation backlog additions

- [ ] Add a LAN device-discovery module and device inventory view.
- [ ] Add separate passive-observation and active-port-scan modules.
- [ ] Add service/version fingerprinting with explicit uncertainty handling.
- [ ] Choose and document the local-check sources and CVE data source, including update frequency and offline behaviour.
- [ ] Add CVE matching, severity display, evidence tracking, and remediation recommendations.
- [ ] Add tests for discovery gaps, scan-result accuracy, stale CVE data, ambiguous versions, and false-positive handling.
- [ ] Update the CLI help, configuration, documentation, and demo plan to cover the new LAN assessment workflow.
