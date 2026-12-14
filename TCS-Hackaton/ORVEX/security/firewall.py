"""Manual firewall command generation for ORVEX.

IMPORTANT: ORVEX never applies firewall rules automatically.
All commands are for administrator review and manual execution.
"""
from __future__ import annotations

import ipaddress
import platform
import shutil
from dataclasses import dataclass


@dataclass
class FirewallCommand:
    platform: str
    action: str
    ip: str
    command: str
    remove_command: str
    notes: str


def validate_ip(ip: str) -> str:
    """Validate and normalize an IP address string. Raises ValueError if invalid."""
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError as e:
        raise ValueError(f"Invalid IP address {ip!r}: {e}") from e


def is_private_or_special(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def generate_block_command(ip: str, os_name: str | None = None) -> FirewallCommand:
    """Return a manual firewall command for blocking an IP.

    The command is NOT executed. The administrator must review and run it manually.
    """
    normalized = validate_ip(ip)
    system = (os_name or platform.system()).lower()
    addr = ipaddress.ip_address(normalized)

    if "windows" in system:
        rule_name = f"ORVEX_Block_{normalized.replace(':', '_').replace('.', '_')}"
        cmd = f'netsh advfirewall firewall add rule name="{rule_name}" dir=in action=block remoteip={normalized}'
        remove = f'netsh advfirewall firewall delete rule name="{rule_name}"'
        notes = (
            "Windows netsh command (run in an elevated Administrator shell). "
            "Review the rule name and remote IP before applying. "
            "Verify with: netsh advfirewall firewall show rule name=\"" + rule_name + "\""
        )
        plat = "windows"
    else:
        # Linux: prefer ufw when available, but also show iptables as alternative.
        has_ufw = shutil.which("ufw") is not None
        if has_ufw:
            cmd = f"sudo ufw deny from {normalized} to any"
            remove = f"sudo ufw delete deny from {normalized} to any"
            notes = (
                "Linux UFW command. Assumes UFW is installed and active. "
                "Review before applying. Check status with: sudo ufw status numbered. "
                "If you do not use UFW, use iptables/nftables instead."
            )
        else:
            if addr.version == 6:
                cmd = f"sudo ip6tables -I INPUT -s {normalized} -j DROP"
                remove = f"sudo ip6tables -D INPUT -s {normalized} -j DROP"
                notes = (
                    "Linux ip6tables command (UFW not detected). "
                    "Review before applying. Ensure this matches your firewall setup. "
                    "Rules may not persist across reboot unless saved."
                )
            else:
                cmd = f"sudo iptables -I INPUT -s {normalized} -j DROP"
                remove = f"sudo iptables -D INPUT -s {normalized} -j DROP"
                notes = (
                    "Linux iptables command (UFW not detected). "
                    "Review before applying. Ensure this matches your firewall setup. "
                    "Rules may not persist across reboot unless saved."
                )
        plat = "linux"

    return FirewallCommand(
        platform=plat,
        action="block",
        ip=normalized,
        command=cmd,
        remove_command=remove,
        notes=notes,
    )


def format_block_command(ip: str, os_name: str | None = None) -> str:
    """Human-readable manual block command output."""
    try:
        normalized = validate_ip(ip)
    except ValueError as e:
        return f"[ERROR] {e}"

    addr = ipaddress.ip_address(normalized)
    warnings: list[str] = []
    if addr.is_loopback:
        warnings.append("WARNING: This is a loopback address. Blocking it may break local services.")
    if addr.is_private:
        warnings.append("WARNING: This is a private/RFC1918 address. Confirm it is not a trusted internal host.")
    if addr.is_link_local:
        warnings.append("WARNING: This is a link-local address. Blocking may affect local network behavior.")
    if addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        warnings.append("WARNING: This is a special-purpose address. Blocking is likely not appropriate.")

    fc = generate_block_command(normalized, os_name=os_name)
    lines = [
        "ORVEX manual firewall response (NOT applied automatically)",
        "=" * 58,
        f"Target IP : {fc.ip}",
        f"Platform  : {fc.platform}",
        "",
        "Review and run this command manually if appropriate:",
        f"  {fc.command}",
        "",
        "To remove / rollback the rule later:",
        f"  {fc.remove_command}",
        "",
        f"Notes: {fc.notes}",
    ]
    if warnings:
        lines.append("")
        lines.extend(warnings)
    lines.append("")
    lines.append("ORVEX does not automatically block IPs. Administrator review is required.")
    return "\n".join(lines)
