"""DNS Anomaly Detection module with configurable trusted baselines."""

from __future__ import annotations

import ipaddress
import socket
from typing import Any, Dict, List, Optional

import config
from database.db_manager import DatabaseManager
from detection.threat_analyzer import ThreatAnalyzer

LOCAL_ONLY_SUFFIXES = (".local", ".lan", ".home", ".internal", ".localhost", ".arpa")

_LOCAL_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def _normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def _is_non_public_ip(ip_str: str) -> bool:
    """Return True for RFC 1918 private, loopback, link-local, or ULA addresses."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return any(ip_obj in net for net in _LOCAL_NETWORKS)
    except ValueError:
        return False


def _is_public_domain(domain: str) -> bool:
    return "." in domain and not any(domain.endswith(sfx) for sfx in LOCAL_ONLY_SUFFIXES)


class DNSDetector:
    """
    Analyzes passive and active DNS responses against trusted baselines.
    Flags unexpected resolution changes as warning indicators rather than proof of spoofing.
    """

    def __init__(self, db: DatabaseManager, analyzer: Optional[ThreatAnalyzer] = None) -> None:
        self.db = db
        self.analyzer = analyzer or ThreatAnalyzer(db)
        self.ensure_default_baselines()

    def ensure_default_baselines(self) -> None:
        """Seed default editable DNS baselines if none exist yet."""
        existing = self.db.get_all_baselines(prefix="dns:")
        if existing:
            return
        for domain, ips in config.DEFAULT_DNS_BASELINES.items():
            self.set_domain_baseline(domain, ips, verified_by_user=False)

    def set_domain_baseline(self, domain: str, expected_ips: List[str], verified_by_user: bool = True) -> None:
        """Save or update a trusted IP list for a domain name."""
        dom = _normalize_domain(domain)
        cleaned_ips = sorted({ip.strip() for ip in expected_ips if ip.strip()})
        if dom and cleaned_ips:
            self.db.set_baseline(f"dns:{dom}", cleaned_ips, verified_by_user=verified_by_user)

    def get_domain_baseline(self, domain: str) -> Optional[List[str]]:
        """Retrieve trusted expected IPs for a domain, if configured."""
        dom = _normalize_domain(domain)
        entry = self.db.get_baseline(f"dns:{dom}")
        if not entry:
            return None
        val = entry.get("value")
        return list(val) if isinstance(val, list) else None

    def get_all_domain_baselines(self) -> Dict[str, Dict[str, Any]]:
        """Return all configured DNS baselines keyed by domain name."""
        raw = self.db.get_all_baselines(prefix="dns:")
        return {key.removeprefix("dns:"): meta for key, meta in raw.items()}

    def delete_domain_baseline(self, domain: str) -> None:
        """Remove a domain baseline."""
        self.db.delete_baseline(f"dns:{_normalize_domain(domain)}")

    def process_dns_observation(
        self,
        domain: str,
        resolved_ips: List[str],
        ttl: Optional[int] = None,
        dns_server: str = "",
        source_mode: str = config.SOURCE_REAL,
    ) -> Dict[str, Any]:
        """
        Evaluate a DNS resolution against trusted baselines and historical observations.
        Logs to `dns_records` and creates a `security_events` entry when warranted.
        """
        dom = _normalize_domain(domain)
        clean_ips = []
        for ip in resolved_ips:
            ip_s = str(ip).strip()
            if ip_s and ip_s not in clean_ips:
                clean_ips.append(ip_s)

        if not dom or not clean_ips:
            return {"status": "ignored", "reason": "Empty domain or resolved IP list"}

        expected_ips = self.get_domain_baseline(dom) or []
        factors: List[Dict[str, Any]] = []
        benign_notes: List[str] = []
        actions: List[str] = []

        unexpected_ips: List[str] = []
        if expected_ips:
            unexpected_ips = [ip for ip in clean_ips if ip not in expected_ips]
            if unexpected_ips:
                factors.append(
                    {
                        "points": config.RISK_WEIGHTS["dns_unexpected_ip_baseline"],
                        "reason": (
                            f"Domain '{dom}' resolved to {', '.join(unexpected_ips)}, which is outside "
                            f"the configured baseline ({', '.join(expected_ips)}). "
                            "Note: Unexpected DNS change is a warning indicator, not standalone proof of spoofing."
                        ),
                    }
                )
                benign_notes.extend(
                    [
                        "CDN / Anycast geo-load-balancing returning a different edge IP.",
                        "Legitimate DNS record rotation or cloud failover by the domain owner.",
                    ]
                )
                actions.extend(
                    [
                        f"Verify {dom} over HTTPS/TLS in the TLS Verification tab before trusting the IP.",
                        "Cross-check resolution against a trusted resolver (e.g., 1.1.1.1 or 8.8.8.8).",
                    ]
                )
        else:
            # No static baseline: check historical drift in same source_mode
            recent = [
                r
                for r in self.db.get_dns_records(source_mode=source_mode, limit=100)
                if r["domain"] == dom
            ]
            if recent:
                prev_ips = recent[0].get("resolved_ips", [])
                if prev_ips and set(clean_ips).isdisjoint(set(prev_ips)):
                    factors.append(
                        {
                            "points": 25,
                            "reason": (
                                f"Domain '{dom}' changed resolution from {', '.join(prev_ips)} "
                                f"to {', '.join(clean_ips)} (no trusted baseline configured)."
                            ),
                        }
                    )
                    benign_notes.append("Normal round-robin DNS or CDN edge rotation.")

        # Check private/loopback IP returned for a public domain
        if _is_public_domain(dom):
            private_hits = [ip for ip in clean_ips if _is_non_public_ip(ip)]
            if private_hits:
                factors.append(
                    {
                        "points": config.RISK_WEIGHTS["dns_private_ip_for_public_domain"],
                        "reason": (
                            f"Public domain '{dom}' resolved to non-public/internal IP(s): "
                            f"{', '.join(private_hits)}. Possible DNS sinkholing, captive portal, or spoofing."
                        ),
                    }
                )
                benign_notes.append("Corporate split-horizon DNS, local hosts-file entry, or Pi-hole ad-blocker.")
                actions.append("Inspect local hosts file and verify router DNS server settings.")

        # Very low TTL alongside an unexpected resolution change
        if unexpected_ips and ttl is not None and ttl < 30:
            factors.append(
                {
                    "points": config.RISK_WEIGHTS["dns_low_ttl_with_change"],
                    "reason": f"Abnormally short DNS TTL ({ttl}s) accompanied the unexpected IP change.",
                }
            )

        assessment = self.analyzer.evaluate_factors(
            factors,
            benign_alternatives=benign_notes,
            recommended_actions=actions,
        )

        notes = (
            "Matches trusted baseline."
            if (expected_ips and not unexpected_ips and assessment.severity == config.SEVERITY_NORMAL)
            else " ".join(assessment.reasons)
        )
        dns_record_id = self.db.log_dns_record(
            domain=dom,
            resolved_ips=clean_ips,
            expected_ips=expected_ips,
            ttl=ttl,
            status=assessment.severity,
            source_mode=source_mode,
            notes=notes,
        )

        prefix = "[SIMULATED] " if source_mode == config.SOURCE_SIMULATED else ""
        should_log_event = assessment.severity != config.SEVERITY_NORMAL or source_mode == config.SOURCE_SIMULATED
        event_id: Optional[int] = None

        if should_log_event:
            if assessment.severity == config.SEVERITY_NORMAL:
                title = f"{prefix}DNS Resolution Verified ({dom})"
                description = f"Domain '{dom}' resolved to {', '.join(clean_ips)} consistent with expectations."
            else:
                title = f"{prefix}DNS Resolution Anomaly Indicator ({dom})"
                description = (
                    f"Domain '{dom}' resolved to {', '.join(clean_ips)}. "
                    "Unexpected DNS changes are warning indicators and should be correlated with TLS/ARP checks."
                )

            event_id = self.db.log_event(
                event_type="DNS",
                severity=assessment.severity,
                risk_score=assessment.score,
                title=title,
                description=description,
                reasons=assessment.reasons,
                source_mode=source_mode,
                source_ip=dns_server or clean_ips[0],
                target_host=dom,
                details={
                    "resolved_ips": clean_ips,
                    "expected_ips": expected_ips,
                    "ttl": ttl,
                    "dns_server": dns_server,
                    "benign_alternatives": assessment.benign_alternatives,
                    "recommended_actions": assessment.recommended_actions,
                },
            )

            if assessment.severity != config.SEVERITY_NORMAL:
                self.analyzer.correlate_recent_threats(source_mode=source_mode)

        return {
            "dns_record_id": dns_record_id,
            "event_id": event_id,
            "domain": dom,
            "resolved_ips": clean_ips,
            "expected_ips": expected_ips,
            "ttl": ttl,
            "severity": assessment.severity,
            "risk_score": assessment.score,
            "reasons": assessment.reasons,
            "benign_alternatives": assessment.benign_alternatives,
            "recommended_actions": assessment.recommended_actions,
        }

    def active_dns_lookup(self, domain: str) -> Dict[str, Any]:
        """Perform a live OS DNS lookup for a hostname and analyze the result."""
        dom = _normalize_domain(domain)
        if not dom:
            return {"error": "Please provide a valid domain name."}
        try:
            addr_info = socket.getaddrinfo(dom, None, proto=socket.IPPROTO_TCP)
            ips: List[str] = []
            for entry in addr_info:
                ip = entry[4][0]
                if ip not in ips:
                    ips.append(ip)
            if not ips:
                return {"error": f"No IP addresses returned for '{dom}'."}
            return self.process_dns_observation(
                domain=dom,
                resolved_ips=ips,
                ttl=None,
                dns_server="OS Resolver",
                source_mode=config.SOURCE_REAL,
            )
        except socket.gaierror as exc:
            return {"error": f"DNS lookup failed for '{dom}': {exc}"}
        except Exception as exc:
            return {"error": f"Unexpected error during DNS lookup: {exc}"}
