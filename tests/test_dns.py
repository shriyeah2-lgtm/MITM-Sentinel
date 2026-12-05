"""Unit tests for DNS Anomaly Detection module."""

from pathlib import Path

import config
from database.db_manager import DatabaseManager
from detection.dns_detector import DNSDetector


def test_dns_baseline_match_is_normal(tmp_path: Path) -> None:
    db = DatabaseManager(db_path=tmp_path / "dns1.db")
    detector = DNSDetector(db)
    detector.set_domain_baseline("example.edu", ["203.0.113.50"], verified_by_user=True)

    res = detector.process_dns_observation(
        domain="example.edu",
        resolved_ips=["203.0.113.50"],
        ttl=120,
        source_mode=config.SOURCE_REAL,
    )
    assert res["severity"] == config.SEVERITY_NORMAL
    assert res["risk_score"] == 0


def test_dns_unexpected_public_ip_is_suspicious_warning(tmp_path: Path) -> None:
    db = DatabaseManager(db_path=tmp_path / "dns2.db")
    detector = DNSDetector(db)
    detector.set_domain_baseline("example.edu", ["203.0.113.50"], verified_by_user=True)

    res = detector.process_dns_observation(
        domain="example.edu",
        resolved_ips=["198.51.100.77"],
        ttl=120,
        source_mode=config.SOURCE_SIMULATED,
    )
    assert res["severity"] == config.SEVERITY_SUSPICIOUS
    assert any("warning indicator" in r.lower() for r in res["reasons"])


def test_dns_public_domain_resolving_to_private_ip_is_high_risk(tmp_path: Path) -> None:
    db = DatabaseManager(db_path=tmp_path / "dns3.db")
    detector = DNSDetector(db)
    detector.set_domain_baseline("portal.college.edu", ["203.0.113.10"], verified_by_user=True)

    res = detector.process_dns_observation(
        domain="portal.college.edu",
        resolved_ips=["192.168.1.250"],
        ttl=10,
        source_mode=config.SOURCE_SIMULATED,
    )
    assert res["severity"] == config.SEVERITY_HIGH_RISK
    assert res["risk_score"] >= config.RISK_THRESHOLD_HIGH_RISK
