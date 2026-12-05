"""Unit tests for ARP Spoofing and Gateway MAC Change Detector."""

from pathlib import Path

import config
from database.db_manager import DatabaseManager
from detection.arp_detector import ARPDetector


def test_gateway_baseline_match_is_normal(tmp_path: Path) -> None:
    db = DatabaseManager(db_path=tmp_path / "arp1.db")
    detector = ARPDetector(db)
    detector.set_trusted_gateway("192.168.1.1", "AA-BB-CC-11-22-33", verified_by_user=True)

    res = detector.process_arp_observation(
        ip_address="192.168.1.1",
        mac_address="aa:bb:cc:11:22:33",
        source_mode=config.SOURCE_REAL,
    )
    assert res["is_gateway"] is True
    assert res["severity"] == config.SEVERITY_NORMAL
    assert res["risk_score"] == 0


def test_gateway_mac_mismatch_verified_is_high_risk(tmp_path: Path) -> None:
    db = DatabaseManager(db_path=tmp_path / "arp2.db")
    detector = ARPDetector(db)
    detector.set_trusted_gateway("192.168.1.1", "aa:bb:cc:11:22:33", verified_by_user=True)

    res = detector.process_arp_observation(
        ip_address="192.168.1.1",
        mac_address="de:ad:be:ef:00:99",
        source_mode=config.SOURCE_SIMULATED,
    )
    assert res["is_gateway"] is True
    assert res["severity"] == config.SEVERITY_HIGH_RISK
    assert res["risk_score"] >= config.RISK_THRESHOLD_HIGH_RISK
    assert len(res["benign_alternatives"]) > 0


def test_single_lan_host_mac_change_is_suspicious_not_high_risk(tmp_path: Path) -> None:
    db = DatabaseManager(db_path=tmp_path / "arp3.db")
    detector = ARPDetector(db)
    detector.set_trusted_gateway("192.168.1.1", "aa:bb:cc:11:22:33", verified_by_user=True)

    first = detector.process_arp_observation("192.168.1.50", "11:22:33:44:55:66", source_mode=config.SOURCE_REAL)
    assert first["severity"] == config.SEVERITY_NORMAL

    changed = detector.process_arp_observation("192.168.1.50", "11:22:33:44:55:77", source_mode=config.SOURCE_REAL)
    assert changed["changed"] is True
    assert changed["severity"] == config.SEVERITY_SUSPICIOUS
    assert changed["risk_score"] < config.RISK_THRESHOLD_HIGH_RISK


def test_duplicate_mac_claiming_multiple_ips_elevates_risk(tmp_path: Path) -> None:
    db = DatabaseManager(db_path=tmp_path / "arp4.db")
    detector = ARPDetector(db)
    detector.set_trusted_gateway("192.168.1.1", "aa:bb:cc:11:22:33", verified_by_user=True)

    detector.process_arp_observation("192.168.1.99", "de:ad:be:ef:12:34", source_mode=config.SOURCE_SIMULATED)
    res = detector.process_arp_observation("192.168.1.1", "de:ad:be:ef:12:34", source_mode=config.SOURCE_SIMULATED)
    assert res["risk_score"] == 100
    assert res["severity"] == config.SEVERITY_HIGH_RISK
    assert any("multiple IPs" in r for r in res["reasons"])
