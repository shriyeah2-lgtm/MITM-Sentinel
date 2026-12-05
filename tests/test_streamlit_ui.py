"""Automated Streamlit UI tests covering all 9 dashboard sections and Demo Mode."""

from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

import config


def test_all_nine_dashboard_sections_render_without_error(tmp_path: Path) -> None:
    test_db = tmp_path / "ui_test.db"
    with patch.object(config, "DB_PATH", test_db):
        at = AppTest.from_file(str(config.BASE_DIR / "app.py"), default_timeout=30)
        at.run()
        assert not at.exception

        sections = [
            "Overview",
            "Live Network Monitoring",
            "ARP Detection",
            "DNS Analysis",
            "TLS Verification",
            "Security Alerts",
            "Event History",
            "Settings",
            "Demo Mode",
        ]
        for section in sections:
            at.sidebar.radio(key="nav_radio").set_value(section)
            at.run()
            assert not at.exception, f"Section '{section}' raised exception: {at.exception}"


def test_demo_mode_buttons_in_ui(tmp_path: Path) -> None:
    test_db = tmp_path / "ui_demo_test.db"
    with patch.object(config, "DB_PATH", test_db):
        at = AppTest.from_file(str(config.BASE_DIR / "app.py"), default_timeout=30)
        at.run()
        at.sidebar.radio(key="nav_radio").set_value("Demo Mode")
        at.run()
        assert not at.exception

        # Click "1. Simulate Normal Network Activity"
        btn_normal = next(b for b in at.button if "Simulate Normal" in b.label)
        btn_normal.click()
        at.run()
        assert not at.exception
        assert any("Simulated normal" in s.value for s in at.success)

        # Click "2. Simulate Suspicious ARP Mapping Change"
        btn_arp = next(b for b in at.button if "Suspicious ARP" in b.label)
        btn_arp.click()
        at.run()
        assert not at.exception

        # Click "3. Simulate DNS Anomaly"
        btn_dns = next(b for b in at.button if "DNS Anomaly" in b.label)
        btn_dns.click()
        at.run()
        assert not at.exception

        # Click "4. Test Invalid TLS Certificate"
        btn_tls = next(b for b in at.button if "Invalid TLS" in b.label)
        btn_tls.click()
        at.run()
        assert not at.exception

        # Verify Security Alerts & Event History show the simulated events cleanly
        at.sidebar.radio(key="nav_radio").set_value("Security Alerts")
        at.run()
        assert not at.exception

        at.sidebar.radio(key="nav_radio").set_value("Event History")
        at.run()
        assert not at.exception

        # Go back to Demo Mode and click "5. Clear Demo Events"
        at.sidebar.radio(key="nav_radio").set_value("Demo Mode")
        at.run()
        btn_clear = next(b for b in at.button if "Clear Demo Events" in b.label)
        btn_clear.click()
        at.run()
        assert not at.exception
        assert any("Cleared SIMULATED" in s.value for s in at.success)
