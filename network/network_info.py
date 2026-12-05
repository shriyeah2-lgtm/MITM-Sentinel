"""Network discovery utilities for local IP, gateway IP/MAC, interfaces, and OS ARP cache."""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import psutil


MAC_REGEX = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")
IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def normalize_mac(mac: Optional[str]) -> str:
    """Normalize MAC address to lowercase colon-separated format (aa:bb:cc:dd:ee:ff)."""
    if not mac:
        return ""
    cleaned = mac.strip().lower().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) == 6 and all(len(p) == 2 for p in parts):
        return ":".join(parts)
    return cleaned


@dataclass
class NetworkSnapshot:
    """Snapshot of the local host network configuration."""

    local_ip: str
    gateway_ip: str
    gateway_mac: str
    primary_interface: str
    interfaces: List[Dict[str, Any]] = field(default_factory=list)
    arp_cache: List[Dict[str, str]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def get_local_ip() -> str:
    """Determine the primary outbound IPv4 address without transmitting traffic."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(1.5)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        sock.close()

    try:
        hostname = socket.gethostname()
        ip = socket.gethostbyname(hostname)
        if ip:
            return ip
    except OSError:
        pass
    return "127.0.0.1"


def _run_text_command(cmd: List[str], timeout: float = 4.0) -> str:
    """Execute a local OS command safely without raising on non-zero exits."""
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return (completed.stdout or "") + "\n" + (completed.stderr or "")
    except Exception:
        return ""


def get_default_gateway() -> str:
    """Retrieve the IPv4 default gateway address using OS routing tables."""
    system = platform.system().lower()
    if system == "windows":
        # route print 0.0.0.0 reliably lists the active default route gateway
        output = _run_text_command(["route", "print", "0.0.0.0"])
        for line in output.splitlines():
            tokens = line.split()
            if len(tokens) >= 4 and tokens[0] == "0.0.0.0" and tokens[1] == "0.0.0.0":
                candidate = tokens[2]
                try:
                    ipaddress.IPv4Address(candidate)
                    return candidate
                except ValueError:
                    continue

        # Fallback to ipconfig parsing
        ipcfg = _run_text_command(["ipconfig"])
        for line in ipcfg.splitlines():
            if "Default Gateway" in line:
                match = IPV4_REGEX.search(line)
                if match:
                    return match.group(0)
    else:
        output = _run_text_command(["ip", "route", "show", "default"])
        match = re.search(r"default\s+via\s+((?:\d{1,3}\.){3}\d{1,3})", output)
        if match:
            return match.group(1)

    return "Unavailable"


def get_arp_cache_entries() -> List[Dict[str, str]]:
    """Read the local OS ARP table via `arp -a`."""
    output = _run_text_command(["arp", "-a"])
    entries: List[Dict[str, str]] = []
    current_iface = ""

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.lower().startswith("interface:"):
            ip_match = IPV4_REGEX.search(line)
            current_iface = ip_match.group(0) if ip_match else ""
            continue

        ip_match = IPV4_REGEX.search(line)
        mac_match = MAC_REGEX.search(line)
        if ip_match and mac_match:
            ip_addr = ip_match.group(0)
            mac_addr = normalize_mac(mac_match.group(0))
            if mac_addr in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                continue
            entry_type = "dynamic" if "dynamic" in line.lower() else ("static" if "static" in line.lower() else "observed")
            entries.append(
                {
                    "ip_address": ip_addr,
                    "mac_address": mac_addr,
                    "entry_type": entry_type,
                    "interface_ip": current_iface,
                }
            )

    return entries


def get_mac_for_ip(target_ip: str) -> str:
    """Resolve MAC address for a local IP using ARP cache first, then Scapy if available."""
    if not target_ip or target_ip == "Unavailable":
        return "Unavailable"

    for entry in get_arp_cache_entries():
        if entry["ip_address"] == target_ip:
            return entry["mac_address"]

    # Try Scapy getmacbyip only if available and non-fatal
    try:
        from scapy.layers.l2 import getmacbyip  # type: ignore

        mac = getmacbyip(target_ip)
        if mac:
            return normalize_mac(mac)
    except Exception:
        pass

    return "Unavailable"


def get_network_interfaces(local_ip: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return active network interfaces with IPv4, netmask, MAC, and link status."""
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    interfaces: List[Dict[str, Any]] = []

    for name, addr_list in addrs.items():
        ipv4 = ""
        netmask = ""
        mac = ""
        for addr in addr_list:
            if addr.family == socket.AF_INET:
                ipv4 = addr.address
                netmask = addr.netmask or ""
            elif getattr(psutil, "AF_LINK", None) == addr.family or addr.family.name in ("AF_LINK", "AF_PACKET"):
                mac = normalize_mac(addr.address)

        if not ipv4 and not mac:
            continue

        st = stats.get(name)
        is_up = bool(st.isup) if st else False
        speed = int(st.speed) if st else 0
        interfaces.append(
            {
                "name": name,
                "ipv4": ipv4 or "N/A",
                "netmask": netmask or "N/A",
                "mac": mac or "N/A",
                "is_up": is_up,
                "speed_mbps": speed,
                "is_primary": bool(local_ip and ipv4 == local_ip),
            }
        )

    interfaces.sort(key=lambda x: (not x["is_primary"], not x["is_up"], x["name"]))
    return interfaces


def collect_network_snapshot() -> NetworkSnapshot:
    """Collect a comprehensive snapshot of host networking and OS ARP entries."""
    errors: List[str] = []
    local_ip = get_local_ip()
    gateway_ip = get_default_gateway()
    if gateway_ip == "Unavailable":
        errors.append("Default gateway could not be determined from OS routing table.")
    gateway_mac = get_mac_for_ip(gateway_ip)
    if gateway_ip != "Unavailable" and gateway_mac == "Unavailable":
        errors.append("Gateway MAC address not currently present in local ARP cache.")

    interfaces = get_network_interfaces(local_ip=local_ip)
    primary_iface = next((i["name"] for i in interfaces if i["is_primary"]), "Unknown")
    arp_cache = get_arp_cache_entries()

    return NetworkSnapshot(
        local_ip=local_ip,
        gateway_ip=gateway_ip,
        gateway_mac=gateway_mac,
        primary_interface=primary_iface,
        interfaces=interfaces,
        arp_cache=arp_cache,
        errors=errors,
    )
