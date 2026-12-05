"""Safe Demonstration Simulator for faculty/classroom MITM Sentinel demos."""

from __future__ import annotations

from typing import Any, Dict

import config
from database.db_manager import DatabaseManager
from detection.arp_detector import ARPDetector
from detection.dns_detector import DNSDetector
from detection.threat_analyzer import ThreatAnalyzer
from detection.tls_verifier import TLSVerifier


class DemoSimulator:
    """
    Generates controlled, clearly-labeled SIMULATED security events without sending
    malicious packets or requiring administrator permissions.
    """

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db
        self.analyzer = ThreatAnalyzer(db)
        self.arp_detector = ARPDetector(db, self.analyzer)
        self.dns_detector = DNSDetector(db, self.analyzer)
        self.tls_verifier = TLSVerifier(db, self.analyzer)

    def _ensure_sim_gateway_baseline(self) -> tuple[str, str]:
        """Ensure a known gateway baseline exists for clean ARP simulation demos."""
        existing = self.arp_detector.get_trusted_gateway()
        if existing and existing.get("value", {}).get("gateway_ip") and existing.get("value", {}).get("gateway_mac") not in ("", "unavailable"):
            gw_ip = existing["value"]["gateway_ip"]
            gw_mac = existing["value"]["gateway_mac"]
            return gw_ip, gw_mac

        gw_ip = "192.168.1.1"
        gw_mac = "aa:bb:cc:11:22:33"
        self.arp_detector.set_trusted_gateway(gw_ip, gw_mac, verified_by_user=True)
        return gw_ip, gw_mac

    def simulate_normal_activity(self) -> Dict[str, Any]:
        """Simulate healthy ARP, DNS, and TLS baseline observations."""
        gw_ip, gw_mac = self._ensure_sim_gateway_baseline()

        arp_res = self.arp_detector.process_arp_observation(
            ip_address=gw_ip,
            mac_address=gw_mac,
            op_code=2,
            source_mode=config.SOURCE_SIMULATED,
            gateway_ip_override=gw_ip,
        )
        host_res = self.arp_detector.process_arp_observation(
            ip_address="192.168.1.42",
            mac_address="00:1a:2b:3c:4d:5e",
            op_code=2,
            source_mode=config.SOURCE_SIMULATED,
            gateway_ip_override=gw_ip,
        )
        dns_res = self.dns_detector.process_dns_observation(
            domain="github.com",
            resolved_ips=["140.82.121.4"],
            ttl=60,
            dns_server=gw_ip,
            source_mode=config.SOURCE_SIMULATED,
        )

        # Simulated valid TLS verification record
        tls_id = self.db.log_tls_check(
            hostname="github.com",
            port=443,
            is_valid=True,
            hostname_match=True,
            chain_trusted=True,
            issuer="CN=Sectigo ECC Domain Validation Secure Server CA, O=Sectigo Limited",
            subject="CN=github.com",
            not_before="Feb 05 00:00:00 2026 GMT",
            not_after="Feb 05 23:59:59 2027 GMT",
            days_remaining=62,
            sha256_fingerprint="A4:B9:12:8E:3C:77:4F:11:9D:02:E8:5A:63:7B:C4:10:8A:91:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF",
            protocol_version="TLSv1.3",
            cipher_suite="TLS_AES_128_GCM_SHA256",
            error_reason="",
            source_mode=config.SOURCE_SIMULATED,
        )
        tls_evt = self.db.log_event(
            event_type="TLS",
            severity=config.SEVERITY_NORMAL,
            risk_score=0,
            title="[SIMULATED] TLS Certificate Validated (github.com)",
            description="Controlled demo check: github.com presented a valid, trusted TLSv1.3 certificate.",
            reasons=["All evaluated checks match expected baseline behavior."],
            source_mode=config.SOURCE_SIMULATED,
            source_ip="140.82.121.4",
            target_host="github.com:443",
        )

        return {
            "summary": "Simulated normal ARP, DNS, and TLS baseline activity successfully.",
            "events_created": 4,
            "arp": arp_res,
            "host_arp": host_res,
            "dns": dns_res,
            "tls_check_id": tls_id,
            "tls_event_id": tls_evt,
        }

    def simulate_suspicious_arp_change(self) -> Dict[str, Any]:
        """Simulate a rogue/unexpected gateway MAC address change and duplicate MAC collision."""
        gw_ip, orig_mac = self._ensure_sim_gateway_baseline()
        # First ensure original gateway mapping exists in SIMULATED table
        self.db.upsert_arp_mapping(
            ip_address=gw_ip,
            mac_address=orig_mac,
            vendor_or_role="Default Gateway",
            is_gateway=True,
            is_trusted=True,
            source_mode=config.SOURCE_SIMULATED,
        )

        rogue_mac = "de:ad:be:ef:99:01"
        # Also associate rogue MAC with a second host to demonstrate duplicate-MAC MITM indicator
        self.db.upsert_arp_mapping(
            ip_address="192.168.1.99",
            mac_address=rogue_mac,
            vendor_or_role="LAN Host",
            is_gateway=False,
            is_trusted=False,
            source_mode=config.SOURCE_SIMULATED,
        )

        res = self.arp_detector.process_arp_observation(
            ip_address=gw_ip,
            mac_address=rogue_mac,
            op_code=2,
            dst_ip=gw_ip,
            source_mode=config.SOURCE_SIMULATED,
            gateway_ip_override=gw_ip,
        )
        return {
            "summary": (
                f"Simulated suspicious ARP mapping change for gateway {gw_ip}: "
                f"{orig_mac} -> {rogue_mac} (Severity: {res['severity']}, Score: {res['risk_score']})."
            ),
            "result": res,
        }

    def simulate_dns_anomaly(self) -> Dict[str, Any]:
        """Simulate an unexpected DNS resolution pointing a trusted public domain to a private IP."""
        self.dns_detector.ensure_default_baselines()
        res = self.dns_detector.process_dns_observation(
            domain="portal.college.edu",
            resolved_ips=["192.168.1.250"],
            ttl=10,
            dns_server="192.168.1.99",
            source_mode=config.SOURCE_SIMULATED,
        )
        return {
            "summary": (
                f"Simulated DNS anomaly for portal.college.edu -> 192.168.1.250 "
                f"(Severity: {res['severity']}, Score: {res['risk_score']})."
            ),
            "result": res,
        }

    def simulate_invalid_tls_certificate(self, live_host: Optional[str] = None) -> Dict[str, Any]:
        """
        Test an invalid TLS certificate.
        If `live_host` is supplied (e.g., expired.badssl.com), executes an active live TLS check
        labeled SIMULATED or REAL; otherwise generates an offline-safe simulated invalid certificate alert
        so the demo always works even without internet access.
        """
        if live_host:
            return self.tls_verifier.verify_certificate(
                raw_hostname=live_host,
                port=443,
                timeout=5.0,
                source_mode=config.SOURCE_SIMULATED,
            )

        factors = [
            {
                "points": config.RISK_WEIGHTS["tls_untrusted_chain"],
                "reason": "Self-signed / untrusted issuing CA ('CN=Local Proxy Interception CA') detected.",
            },
            {
                "points": config.RISK_WEIGHTS["tls_hostname_mismatch"],
                "reason": "Certificate SAN ('*.untrusted-proxy.local') does not match target hostname 'portal.college.edu'.",
            },
        ]
        assessment = self.analyzer.evaluate_factors(
            factors,
            benign_alternatives=[
                "Institutional SSL/TLS inspection proxy configured on managed campus devices.",
                "Local development server presenting a self-signed test certificate.",
            ],
            recommended_actions=[
                "Abort login immediately and do not bypass browser certificate warnings.",
                "Verify gateway MAC address and DNS records for correlated MITM activity.",
            ],
        )

        tls_id = self.db.log_tls_check(
            hostname="portal.college.edu",
            port=443,
            is_valid=False,
            hostname_match=False,
            chain_trusted=False,
            issuer="CN=Local Proxy Interception CA, O=Unknown",
            subject="CN=*.untrusted-proxy.local",
            not_before="Dec 01 00:00:00 2026 GMT",
            not_after="Dec 31 23:59:59 2026 GMT",
            days_remaining=26,
            sha256_fingerprint="DE:AD:BE:EF:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF:12:34:56:78:9A:BC:DE:F0:11:22:33:44",
            protocol_version="TLSv1.2",
            cipher_suite="TLS_RSA_WITH_AES_128_GCM_SHA256",
            error_reason="certificate verify failed: self-signed certificate / hostname mismatch",
            source_mode=config.SOURCE_SIMULATED,
        )

        event_id = self.db.log_event(
            event_type="TLS",
            severity=assessment.severity,
            risk_score=assessment.score,
            title="[SIMULATED] Invalid TLS Certificate Detected (portal.college.edu)",
            description=(
                "Simulated active TLS verification encountered a self-signed certificate with a hostname "
                "mismatch — a primary indicator of active HTTPS interception."
            ),
            reasons=assessment.reasons,
            source_mode=config.SOURCE_SIMULATED,
            source_ip="192.168.1.250",
            target_host="portal.college.edu:443",
            details={
                "is_valid": False,
                "hostname_match": False,
                "chain_trusted": False,
                "issuer": "CN=Local Proxy Interception CA, O=Unknown",
                "subject": "CN=*.untrusted-proxy.local",
                "sha256_fingerprint": "DE:AD:BE:EF:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF:12:34:56:78:9A:BC:DE:F0:11:22:33:44",
                "benign_alternatives": assessment.benign_alternatives,
                "recommended_actions": assessment.recommended_actions,
            },
        )
        self.analyzer.correlate_recent_threats(source_mode=config.SOURCE_SIMULATED)

        return {
            "summary": (
                f"Simulated invalid TLS certificate test for portal.college.edu "
                f"(Severity: {assessment.severity}, Score: {assessment.score})."
            ),
            "tls_check_id": tls_id,
            "event_id": event_id,
            "severity": assessment.severity,
            "risk_score": assessment.score,
            "reasons": assessment.reasons,
        }

    def clear_demo_events(self) -> Dict[str, int]:
        """Remove all SIMULATED records while keeping REAL logs and user baselines intact."""
        return self.db.clear_demo_events()
