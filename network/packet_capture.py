"""Safe Scapy live packet capture controller with Npcap/privilege checks."""

from __future__ import annotations

import ctypes
import os
import platform
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional


@dataclass
class CaptureCapability:
    """Represents whether live packet sniffing is supported in the current environment."""

    available: bool
    scapy_installed: bool
    npcap_installed: bool
    is_admin: bool
    reason: str
    recommendation: str
    interfaces: List[str] = field(default_factory=list)


def is_user_admin() -> bool:
    """Check if the current process runs with elevated/administrator privileges."""
    if platform.system().lower() == "windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def is_npcap_installed() -> bool:
    """Detect whether Npcap (or WinPcap) is installed on Windows."""
    if platform.system().lower() != "windows":
        return True
    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    npcap_dir = sys_root / "System32" / "Npcap"
    wpcap_legacy = sys_root / "System32" / "wpcap.dll"
    return (npcap_dir / "wpcap.dll").exists() or wpcap_legacy.exists()


def check_capture_capability() -> CaptureCapability:
    """Verify Scapy, Npcap driver (on Windows), and elevated capture privileges."""
    admin = is_user_admin()
    npcap = is_npcap_installed()

    try:
        from scapy.interfaces import get_if_list  # type: ignore

        try:
            ifaces = list(get_if_list()) if (platform.system().lower() != "windows" or npcap) else []
        except Exception:
            ifaces = []
    except Exception as exc:
        return CaptureCapability(
            available=False,
            scapy_installed=False,
            npcap_installed=npcap,
            is_admin=admin,
            reason=f"Scapy is unavailable: {exc}",
            recommendation="Install dependencies via `pip install -r requirements.txt`.",
            interfaces=[],
        )

    if platform.system().lower() == "windows" and not npcap:
        return CaptureCapability(
            available=False,
            scapy_installed=True,
            npcap_installed=False,
            is_admin=admin,
            reason="Npcap packet capture driver is not installed on Windows.",
            recommendation=(
                "Install Npcap from https://npcap.com/ (with WinPcap API-compatible mode) "
                "or use Demo Mode and Active TLS Verification without Npcap."
            ),
            interfaces=ifaces,
        )

    if not admin:
        return CaptureCapability(
            available=False,
            scapy_installed=True,
            npcap_installed=npcap,
            is_admin=False,
            reason="Administrator / root privileges are required for raw packet capture.",
            recommendation=(
                "Run PowerShell/Terminal as Administrator to enable live Scapy capture, "
                "or continue using Safe Demo Mode, OS ARP Cache inspection, and Active TLS Verification."
            ),
            interfaces=ifaces,
        )

    return CaptureCapability(
        available=True,
        scapy_installed=True,
        npcap_installed=npcap,
        is_admin=True,
        reason="Live packet capture is ready.",
        recommendation="Select an interface and start monitoring on authorized networks only.",
        interfaces=ifaces,
    )


class LivePacketMonitor:
    """Background Scapy sniffer for ARP and DNS packets with safe start/stop lifecycle."""

    def __init__(
        self,
        on_arp_packet: Optional[Callable[[Dict[str, Any]], None]] = None,
        on_dns_packet: Optional[Callable[[Dict[str, Any]], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.on_arp_packet = on_arp_packet
        self.on_dns_packet = on_dns_packet
        self.on_error = on_error

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self.is_running = False
        self.last_error: str = ""
        self.packets_captured = 0
        self.arp_packets = 0
        self.dns_packets = 0
        self.active_interface: Optional[str] = None

    def start(self, interface: Optional[str] = None) -> tuple[bool, str]:
        """Start background packet capture if environment permits."""
        with self._lock:
            if self.is_running:
                return True, "Live packet monitor is already running."

            cap = check_capture_capability()
            if not cap.available:
                self.last_error = cap.reason
                return False, f"{cap.reason} {cap.recommendation}"

            self._stop_event.clear()
            self.last_error = ""
            self.active_interface = interface or None
            self.is_running = True
            self._thread = threading.Thread(
                target=self._sniff_loop,
                args=(self.active_interface,),
                daemon=True,
                name="MITMSentinelSniffer",
            )
            self._thread.start()
            return True, f"Live capture started on {self.active_interface or 'default interface'}."

    def stop(self) -> None:
        """Signal the background sniffer thread to stop gracefully."""
        with self._lock:
            self._stop_event.set()
            self.is_running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.5)

    def get_stats(self) -> Dict[str, Any]:
        """Return thread-safe capture statistics."""
        return {
            "is_running": self.is_running,
            "interface": self.active_interface or "Auto",
            "packets_captured": self.packets_captured,
            "arp_packets": self.arp_packets,
            "dns_packets": self.dns_packets,
            "last_error": self.last_error,
        }

    def _handle_packet(self, packet: Any) -> None:
        """Dispatch captured ARP and DNS packets to registered detection callbacks."""
        self.packets_captured += 1
        try:
            from scapy.layers.dns import DNS, DNSRR  # type: ignore
            from scapy.layers.inet import IP  # type: ignore
            from scapy.layers.l2 import ARP  # type: ignore

            if packet.haslayer(ARP):
                arp = packet[ARP]
                self.arp_packets += 1
                if self.on_arp_packet:
                    self.on_arp_packet(
                        {
                            "op": int(arp.op),  # 1=who-has (request), 2=is-at (reply)
                            "src_ip": str(arp.psrc),
                            "src_mac": str(arp.hwsrc).lower(),
                            "dst_ip": str(arp.pdst),
                            "dst_mac": str(arp.hwdst).lower(),
                        }
                    )

            if packet.haslayer(DNS) and int(packet[DNS].qr) == 1:
                dns = packet[DNS]
                self.dns_packets += 1
                qname = ""
                if dns.qd and getattr(dns.qd, "qname", None):
                    raw_qname = dns.qd.qname
                    qname = raw_qname.decode("utf-8", errors="ignore").rstrip(".") if isinstance(raw_qname, bytes) else str(raw_qname).rstrip(".")

                resolved_ips: List[str] = []
                min_ttl: Optional[int] = None
                ancount = int(getattr(dns, "ancount", 0) or 0)
                rr = dns.an
                for _ in range(ancount):
                    if rr is None:
                        break
                    if isinstance(rr, DNSRR) and rr.type in (1, 28):  # A or AAAA
                        rdata = rr.rdata.decode("utf-8", errors="ignore") if isinstance(rr.rdata, bytes) else str(rr.rdata)
                        resolved_ips.append(rdata)
                        ttl_val = int(getattr(rr, "ttl", 0))
                        min_ttl = ttl_val if min_ttl is None else min(min_ttl, ttl_val)
                    rr = rr.payload if hasattr(rr, "payload") else None

                dns_server = str(packet[IP].src) if packet.haslayer(IP) else ""
                if qname and resolved_ips and self.on_dns_packet:
                    self.on_dns_packet(
                        {
                            "domain": qname,
                            "resolved_ips": resolved_ips,
                            "ttl": min_ttl,
                            "dns_server": dns_server,
                        }
                    )
        except Exception:
            pass

    def _sniff_loop(self, interface: Optional[str]) -> None:
        """Run Scapy sniff loop with timeout chunks so stop_event exits promptly."""
        try:
            from scapy.all import sniff  # type: ignore

            while not self._stop_event.is_set():
                sniff_kwargs: Dict[str, Any] = {
                    "filter": "arp or udp port 53",
                    "prn": self._handle_packet,
                    "store": False,
                    "timeout": 2,
                    "stop_filter": lambda _pkt: self._stop_event.is_set(),
                }
                if interface:
                    sniff_kwargs["iface"] = interface
                sniff(**sniff_kwargs)
        except Exception as exc:
            self.last_error = f"Packet capture stopped due to error: {exc}"
            self.is_running = False
            if self.on_error:
                self.on_error(self.last_error)
