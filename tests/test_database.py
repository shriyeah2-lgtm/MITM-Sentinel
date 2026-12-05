"""Unit tests for SQLite DatabaseManager."""

from pathlib import Path

import config
from database.db_manager import DatabaseManager


def test_event_logging_and_filtering(tmp_path: Path) -> None:
    db = DatabaseManager(db_path=tmp_path / "test.db")
    id1 = db.log_event(
        event_type="ARP",
        severity=config.SEVERITY_NORMAL,
        risk_score=0,
        title="Normal ARP",
        description="Baseline match",
        reasons=["All good"],
        source_mode=config.SOURCE_REAL,
        source_ip="192.168.1.1",
        source_mac="aa:bb:cc:dd:ee:ff",
    )
    id2 = db.log_event(
        event_type="DNS",
        severity=config.SEVERITY_SUSPICIOUS,
        risk_score=48,
        title="[SIMULATED] DNS Anomaly",
        description="Unexpected IP",
        reasons=["IP mismatch"],
        source_mode=config.SOURCE_SIMULATED,
        target_host="portal.college.edu",
    )
    assert id1 > 0 and id2 > id1

    all_events = db.get_events()
    assert len(all_events) == 2

    sim_only = db.get_events(source_mode=config.SOURCE_SIMULATED)
    assert len(sim_only) == 1
    assert sim_only[0]["event_type"] == "DNS"
    assert sim_only[0]["reasons"] == ["IP mismatch"]

    summary = db.get_event_summary()
    assert summary["total"] == 2
    assert summary["normal"] == 1
    assert summary["suspicious"] == 1


def test_clear_demo_preserves_real_data_and_baselines(tmp_path: Path) -> None:
    db = DatabaseManager(db_path=tmp_path / "test_clear.db")
    db.set_baseline("gateway", {"gateway_ip": "192.168.1.1", "gateway_mac": "aa:bb:cc:11:22:33"}, verified_by_user=True)
    db.log_event("ARP", config.SEVERITY_NORMAL, 0, "Real Event", "Real", source_mode=config.SOURCE_REAL)
    db.log_event("ARP", config.SEVERITY_HIGH_RISK, 80, "[SIMULATED] Attack", "Sim", source_mode=config.SOURCE_SIMULATED)
    db.upsert_arp_mapping("192.168.1.1", "aa:bb:cc:11:22:33", source_mode=config.SOURCE_REAL)
    db.upsert_arp_mapping("192.168.1.99", "de:ad:be:ef:00:01", source_mode=config.SOURCE_SIMULATED)

    counts = db.clear_demo_events()
    assert counts["security_events"] == 1
    assert counts["arp_mappings"] == 1

    remaining = db.get_events()
    assert len(remaining) == 1
    assert remaining[0]["source_mode"] == config.SOURCE_REAL
    assert db.get_baseline("gateway") is not None
