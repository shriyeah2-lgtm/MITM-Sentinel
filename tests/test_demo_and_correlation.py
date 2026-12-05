"""Integration tests for Safe Demo Mode and Multi-Vector Threat Correlation."""

from pathlib import Path

import config
from database.db_manager import DatabaseManager
from demo.demo_simulator import DemoSimulator


def test_full_demo_workflow_and_correlation(tmp_path: Path) -> None:
    db = DatabaseManager(db_path=tmp_path / "demo.db")
    sim = DemoSimulator(db)

    normal = sim.simulate_normal_activity()
    assert normal["events_created"] == 4

    arp = sim.simulate_suspicious_arp_change()
    assert arp["result"]["severity"] == config.SEVERITY_HIGH_RISK

    dns = sim.simulate_dns_anomaly()
    assert dns["result"]["severity"] == config.SEVERITY_HIGH_RISK

    tls = sim.simulate_invalid_tls_certificate()
    assert tls["severity"] == config.SEVERITY_HIGH_RISK

    sim_events = db.get_events(source_mode=config.SOURCE_SIMULATED)
    # Should include a CORRELATION event because multiple vectors triggered
    assert any(e["event_type"] == "CORRELATION" for e in sim_events)
    assert all(e["source_mode"] == config.SOURCE_SIMULATED for e in sim_events)

    # Clearing demo events should remove all SIMULATED entries cleanly
    cleared = sim.clear_demo_events()
    assert cleared["security_events"] >= 5
    assert db.get_events(source_mode=config.SOURCE_SIMULATED) == []
