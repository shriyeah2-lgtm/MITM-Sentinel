"""ARP Spoofing and Gateway MAC Address Change Detector."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, List, Optional, Tuple

import config
from database.db_manager import DatabaseManager
from detection.threat_analyzer import ThreatAnalyzer
from network.network_info import normalize_mac


class ARPDetector:
    """
    Analyzes ARP observations and OS ARP cache entries against trusted baselines.
    Distinguishes verified gateway baseline violations from benign single-host changes.
    """

    def __init__(self, db: DatabaseManager, analyzer: Optional[ThreatAnalyzer] = None) -> None:
        self.db = db
        self.analyzer = analyzer or ThreatAnalyzer(db)
        # Tracks recent ARP timestamps per IP to detect rapid MAC flapping / bursts
        self._recent_changes: Dict[Tuple[str, str], Deque[datetime]] = {}
        self._gratuitous_bursts: Dict[Tuple[str, str], Deque[datetime]] = {}

    def set_trusted_gateway(self, gateway_ip: str, gateway_mac: str, verified_by_user: bool = True) -> None:
        """Persist the trusted default gateway IP and MAC baseline."""
        mac_norm = normalize_mac(gateway_mac)
        self.db.set_baseline(
            "gateway",
            {"gateway_ip": gateway_ip.strip(), "gateway_mac": mac_norm},
            verified_by_user=verified_by_user,
        )
        if gateway_ip and mac_norm and gateway_mac != "Unavailable":
            self.db.upsert_arp_mapping(
                ip_address=gateway_ip.strip(),
                mac_address=mac_norm,
                vendor_or_role="Default Gateway (Trusted Baseline)",
                is_gateway=True,
                is_trusted=verified_by_user,
                source_mode=config.SOURCE_REAL,
            )

    def get_trusted_gateway(self) -> Optional[Dict[str, Any]]:
        """Return stored trusted gateway baseline, if configured."""
        return self.db.get_baseline("gateway")

    def process_arp_observation(
        self,
        ip_address: str,
        mac_address: str,
        op_code: int = 2,
        dst_ip: str = "",
        source_mode: str = config.SOURCE_REAL,
        gateway_ip_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Evaluate a single IP-to-MAC ARP observation, update DB mappings,
        and log an event when anomalies or gateway changes occur.
        """
        ip_clean = ip_address.strip()
        mac_norm = normalize_mac(mac_address)
        if not ip_clean or not mac_norm or mac_norm in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return {"status": "ignored", "reason": "Broadcast or incomplete ARP frame"}

        baseline = self.get_trusted_gateway()
        trusted_gw_ip = gateway_ip_override or (baseline["value"].get("gateway_ip") if baseline else None)
        trusted_gw_mac = normalize_mac(baseline["value"].get("gateway_mac")) if baseline else ""
        baseline_verified = bool(baseline and baseline.get("verified_by_user"))

        is_gateway = bool(trusted_gw_ip and ip_clean == trusted_gw_ip)

        mapping_res = self.db.upsert_arp_mapping(
            ip_address=ip_clean,
            mac_address=mac_norm,
            vendor_or_role="Default Gateway" if is_gateway else "LAN Host",
            is_gateway=is_gateway,
            is_trusted=(is_gateway and baseline_verified and mac_norm == trusted_gw_mac),
            source_mode=source_mode,
        )

        # Check duplicate MAC claiming multiple distinct IPs in the same mode
        all_mappings = self.db.get_arp_mappings(source_mode=source_mode)
        ips_for_this_mac = [m["ip_address"] for m in all_mappings if m["mac_address"].lower() == mac_norm]

        now = datetime.now(timezone.utc)
        key = (ip_clean, source_mode)

        if mapping_res["changed"]:
            dq = self._recent_changes.setdefault(key, deque(maxlen=20))
            dq.append(now)
            # Prune entries older than 5 minutes
            while dq and (now - dq[0]) > timedelta(minutes=5):
                dq.popleft()

        # Gratuitous ARP tracking (op == 2 and src_ip == dst_ip)
        is_gratuitous = op_code == 2 and dst_ip == ip_clean
        if is_gratuitous:
            gdq = self._gratuitous_bursts.setdefault(key, deque(maxlen=20))
            gdq.append(now)
            while gdq and (now - gdq[0]) > timedelta(minutes=2):
                gdq.popleft()

        factors: List[Dict[str, Any]] = []
        benign_notes: List[str] = []
        actions: List[str] = []
        event_type = "GATEWAY" if is_gateway else "ARP"
        prefix = "[SIMULATED] " if source_mode == config.SOURCE_SIMULATED else ""

        # 1. Gateway baseline check
        if is_gateway and trusted_gw_mac and trusted_gw_mac != "unavailable" and mac_norm != trusted_gw_mac:
            if baseline_verified:
                factors.append(
                    {
                        "points": config.RISK_WEIGHTS["gateway_mac_mismatch_verified"],
                        "reason": (
                            f"Gateway {ip_clean} resolved to MAC {mac_norm}, contradicting "
                            f"user-verified trusted baseline {trusted_gw_mac}."
                        ),
                    }
                )
            else:
                factors.append(
                    {
                        "points": config.RISK_WEIGHTS["gateway_mac_change_unverified"],
                        "reason": (
                            f"Gateway {ip_clean} MAC changed to {mac_norm} (baseline {trusted_gw_mac} not user-verified)."
                        ),
                    }
                )
            benign_notes.extend(
                [
                    "Router hardware replacement or firmware reboot with virtual MAC failover (HSRP/VRRP).",
                    "Switching to a different Wi-Fi BSSID/mesh access point with proxy ARP.",
                ]
            )
            actions.extend(
                [
                    "Confirm the router's physical/admin MAC address before trusting the new mapping.",
                    "Run `arp -a` to inspect whether multiple IPs share the new MAC address.",
                ]
            )

        # 2. Observed IP-to-MAC change in session/DB
        if mapping_res["changed"] and not (is_gateway and trusted_gw_mac and mac_norm != trusted_gw_mac):
            recent_change_count = len(self._recent_changes.get(key, []))
            if recent_change_count >= 3 or mapping_res["change_count"] >= 3:
                factors.append(
                    {
                        "points": config.RISK_WEIGHTS["arp_rapid_flapping"],
                        "reason": (
                            f"IP {ip_clean} flapped MAC addresses {max(recent_change_count, mapping_res['change_count'])} "
                            f"times (latest: {mapping_res['previous_mac']} -> {mac_norm})."
                        ),
                    }
                )
                actions.append("Inspect host for competing ARP replies using Wireshark filter `arp.duplicate-address-detected`.")
            else:
                factors.append(
                    {
                        "points": config.RISK_WEIGHTS["arp_single_host_mac_change"],
                        "reason": (
                            f"IP {ip_clean} changed MAC from {mapping_res['previous_mac']} to {mac_norm}. "
                            "Single change is suspicious but not proof of spoofing."
                        ),
                    }
                )
                benign_notes.extend(
                    [
                        "DHCP lease reassignment to a different device.",
                        "Device switched between Ethernet dock and Wi-Fi adapter.",
                    ]
                )

        # 3. Duplicate MAC claiming multiple IPs (classic ARP MITM symptom when forwarding between victim & gateway)
        if len(ips_for_this_mac) > 1 and (is_gateway or mapping_res["changed"]):
            factors.append(
                {
                    "points": config.RISK_WEIGHTS["arp_duplicate_mac_multi_ip"],
                    "reason": (
                        f"MAC {mac_norm} is simultaneously associated with multiple IPs: "
                        f"{', '.join(sorted(ips_for_this_mac))}."
                    ),
                }
            )
            benign_notes.append("Legitimate multi-homed router/load-balancer or VM bridge sharing a physical NIC.")
            actions.append("Check whether a workstation NIC is impersonating both the gateway and another LAN host.")

        # 4. Gratuitous ARP burst
        if is_gratuitous and len(self._gratuitous_bursts.get(key, [])) >= 4:
            factors.append(
                {
                    "points": config.RISK_WEIGHTS["arp_gratuitous_burst"],
                    "reason": f"High rate of unsolicited gratuitous ARP replies observed for {ip_clean}.",
                }
            )

        assessment = self.analyzer.evaluate_factors(
            factors,
            benign_alternatives=benign_notes,
            recommended_actions=actions,
        )

        # Log significant events (anomalies, gateway checks, or simulated baseline checks)
        should_log = (
            assessment.severity != config.SEVERITY_NORMAL
            or (is_gateway and mapping_res["previous_mac"] is None)
            or source_mode == config.SOURCE_SIMULATED
        )

        event_id: Optional[int] = None
        if should_log:
            if assessment.severity == config.SEVERITY_NORMAL:
                title = f"{prefix}ARP Baseline Verified for {ip_clean}"
                description = (
                    f"Observed {ip_clean} mapped to {mac_norm}, consistent with expected network state."
                )
            elif is_gateway:
                title = f"{prefix}Gateway MAC Address Change Detected ({ip_clean})"
                description = (
                    f"Default gateway {ip_clean} observed at MAC {mac_norm}"
                    + (f" (expected {trusted_gw_mac})." if trusted_gw_mac else ".")
                )
            else:
                title = f"{prefix}Unexpected ARP Mapping Change ({ip_clean})"
                description = f"Host {ip_clean} observed at MAC {mac_norm}."

            event_id = self.db.log_event(
                event_type=event_type,
                severity=assessment.severity,
                risk_score=assessment.score,
                title=title,
                description=description,
                reasons=assessment.reasons,
                source_mode=source_mode,
                source_ip=ip_clean,
                source_mac=mac_norm,
                details={
                    "previous_mac": mapping_res["previous_mac"],
                    "trusted_gateway_mac": trusted_gw_mac,
                    "is_gateway": is_gateway,
                    "benign_alternatives": assessment.benign_alternatives,
                    "recommended_actions": assessment.recommended_actions,
                },
            )

            if assessment.severity != config.SEVERITY_NORMAL:
                self.analyzer.correlate_recent_threats(source_mode=source_mode)

        return {
            "event_id": event_id,
            "ip_address": ip_clean,
            "mac_address": mac_norm,
            "is_gateway": is_gateway,
            "changed": mapping_res["changed"],
            "severity": assessment.severity,
            "risk_score": assessment.score,
            "reasons": assessment.reasons,
            "benign_alternatives": assessment.benign_alternatives,
            "recommended_actions": assessment.recommended_actions,
        }

    def scan_os_arp_cache(
        self,
        arp_entries: List[Dict[str, str]],
        gateway_ip: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Analyze real OS ARP cache entries without requiring raw packet sniffing."""
        results: List[Dict[str, Any]] = []
        for entry in arp_entries:
            res = self.process_arp_observation(
                ip_address=entry["ip_address"],
                mac_address=entry["mac_address"],
                op_code=2,
                source_mode=config.SOURCE_REAL,
                gateway_ip_override=gateway_ip,
            )
            results.append(res)
        return results
