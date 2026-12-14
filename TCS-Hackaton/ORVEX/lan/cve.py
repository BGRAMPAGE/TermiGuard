"""Local CVE correlation for ORVEX.

This module matches detected service/version information against a local JSON
vulnerability data source. Matches are POTENTIAL findings, not proof of
exploitability. ORVEX does not exploit vulnerabilities or apply fixes.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

from config import CVE_DATA_SOURCE, CVE_DATA_SOURCE_NAME
from lan.scanner import PortResult


@dataclass
class CVEFinding:
    ip: str
    port: int
    service: str
    detected_version: str
    cve_id: str
    severity: str
    cvss: float | None
    summary: str
    evidence: str
    confidence: str  # low | medium | high
    status: str      # potential | confirmed
    source: str
    references: list[str]
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_cve_db(path: str | Path | None = None) -> dict[str, Any]:
    p = Path(path or CVE_DATA_SOURCE)
    if not p.exists():
        raise FileNotFoundError(
            f"CVE data source not found: {p}. "
            f"Provide a JSON file with the ORVEX CVE schema or update config.CVE_DATA_SOURCE."
        )
    with p.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or "entries" not in data:
        raise ValueError("Invalid CVE DB format: expected a JSON object with an 'entries' list.")
    return data


def _normalize_product(name: str) -> str:
    return (name or "").strip().lower()


def _product_aliases(service: str, banner: str) -> list[str]:
    """Map observed service/banner strings to product names used in the CVE DB."""
    s = (service or "").lower().strip()
    b = (banner or "").lower()
    aliases: list[str] = []
    if s:
        aliases.append(s)
    # Common mappings
    if s in ("ssh",) or "openssh" in b:
        aliases.append("openssh")
    if s in ("ftp",) or "vsftpd" in b:
        aliases.append("vsftpd")
        aliases.append("proftpd")
    if s in ("http", "https", "http-alt", "https-alt") or "apache" in b:
        aliases.append("apache httpd")
    if "samba" in b or s == "smb":
        aliases.append("samba")
    if "mysql" in b or s == "mysql":
        aliases.append("mysql")
    # Deduplicate while preserving order
    seen = set()
    out = []
    for a in aliases:
        na = _normalize_product(a)
        if na and na not in seen:
            seen.add(na)
            out.append(na)
    return out


def correlate_port_result(port: PortResult, db: dict[str, Any]) -> list[CVEFinding]:
    """Return potential CVE findings for a single port result."""
    findings: list[CVEFinding] = []
    entries = db.get("entries", [])
    meta = db.get("meta", {})
    source_name = meta.get("name", CVE_DATA_SOURCE_NAME)
    source_updated = meta.get("updated", "unknown")
    source_ref = f"{source_name} (updated: {source_updated})"

    aliases = _product_aliases(port.service, port.banner)
    detected_version = (port.version or "unknown").strip()
    banner = (port.banner or "").strip()

    for entry in entries:
        product = _normalize_product(entry.get("product", ""))
        if not product or product not in aliases:
            continue

        affected = [str(v).strip().lower() for v in entry.get("affected_versions", [])]
        cve_id = str(entry.get("cve_id", "UNKNOWN"))
        severity = str(entry.get("severity", "UNKNOWN")).upper()
        cvss = entry.get("cvss")
        summary = str(entry.get("summary", ""))
        references = [str(r) for r in entry.get("references", [])]
        remediation = str(entry.get("remediation", "No remediation guidance provided."))

        if detected_version == "unknown":
            # Version unknown: cannot confirm match. Report as low-confidence potential.
            findings.append(CVEFinding(
                ip=port.ip,
                port=port.port,
                service=port.service,
                detected_version=detected_version,
                cve_id=cve_id,
                severity=severity,
                cvss=float(cvss) if isinstance(cvss, (int, float)) else None,
                summary=summary,
                evidence=(
                    f"Service/product '{product}' matched on port {port.port}, but version is unknown. "
                    f"Banner: {banner[:120] if banner else '(none)'}"
                ),
                confidence="low",
                status="potential",
                source=source_ref,
                references=references,
                remediation=remediation + " (Verify the actual service version before acting.)",
            ))
            continue

        if detected_version.lower() in affected:
            findings.append(CVEFinding(
                ip=port.ip,
                port=port.port,
                service=port.service,
                detected_version=detected_version,
                cve_id=cve_id,
                severity=severity,
                cvss=float(cvss) if isinstance(cvss, (int, float)) else None,
                summary=summary,
                evidence=(
                    f"Detected {product} version {detected_version} on {port.ip}:{port.port} "
                    f"(method={port.method}, banner={banner[:120] if banner else '(none)'}). "
                    f"Version matches affected version in local data source."
                ),
                confidence="medium",
                status="potential",  # never auto-confirmed; no exploit validation performed
                source=source_ref,
                references=references,
                remediation=remediation,
            ))

    # Deduplicate by (ip,port,cve_id)
    uniq: dict[tuple[str, int, str], CVEFinding] = {}
    for f in findings:
        uniq[(f.ip, f.port, f.cve_id)] = f
    return list(uniq.values())


def assess_ports(port_results: list[PortResult], db: dict[str, Any] | None = None) -> list[CVEFinding]:
    """Correlate a list of port scan results against the CVE DB."""
    if db is None:
        db = load_cve_db()
    findings: list[CVEFinding] = []
    for pr in port_results:
        # Only assess open ports or ports with some service signal
        if pr.state not in ("open", "unknown"):
            continue
        findings.extend(correlate_port_result(pr, db))
    # Sort by severity/cvss
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    findings.sort(key=lambda f: (sev_order.get(f.severity.upper(), 9), -(f.cvss or 0), f.ip, f.port))
    return findings
