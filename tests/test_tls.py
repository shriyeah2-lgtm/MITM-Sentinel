"""Unit tests for Active TLS Certificate Verification module."""

import ssl
from pathlib import Path
from unittest.mock import MagicMock, patch

import config
from database.db_manager import DatabaseManager
from detection.tls_verifier import TLSVerifier, clean_hostname


def test_clean_hostname_parses_urls_and_ports() -> None:
    assert clean_hostname("https://github.com/login") == ("github.com", None)
    assert clean_hostname("example.com:8443/api") == ("example.com", 8443)
    assert clean_hostname("  python.org  ") == ("python.org", None)


def test_tls_valid_certificate_mocked(tmp_path: Path) -> None:
    db = DatabaseManager(db_path=tmp_path / "tls1.db")
    verifier = TLSVerifier(db)

    fake_ssock = MagicMock()
    fake_ssock.getpeercert.side_effect = lambda binary_form=False: (
        b"dummy-der-cert"
        if binary_form
        else {
            "subject": ((("commonName", "github.com"),),),
            "issuer": ((("commonName", "Trusted Test CA"),),),
            "notBefore": "Jan 01 00:00:00 2026 GMT",
            "notAfter": "Dec 31 23:59:59 2030 GMT",
        }
    )
    fake_ssock.version.return_value = "TLSv1.3"
    fake_ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    fake_ctx = MagicMock()
    fake_ctx.wrap_socket.return_value.__enter__.return_value = fake_ssock

    with (
        patch("detection.tls_verifier.socket.gethostbyname", return_value="140.82.121.4"),
        patch("detection.tls_verifier.socket.create_connection") as mock_conn,
        patch("detection.tls_verifier.ssl.create_default_context", return_value=fake_ctx),
    ):
        mock_conn.return_value.__enter__.return_value = MagicMock()
        res = verifier.verify_certificate("github.com")

    assert res["is_valid"] is True
    assert res["hostname_match"] is True
    assert res["chain_trusted"] is True
    assert res["severity"] == config.SEVERITY_NORMAL
    assert res["risk_score"] == 0
    assert len(db.get_tls_checks()) == 1


def test_tls_hostname_mismatch_generates_high_risk_alert(tmp_path: Path) -> None:
    db = DatabaseManager(db_path=tmp_path / "tls2.db")
    verifier = TLSVerifier(db)

    err = ssl.SSLCertVerificationError(1, "Hostname mismatch, certificate is not valid for 'github.com'")
    err.verify_message = "Hostname mismatch, certificate is not valid for 'github.com'"

    fake_ctx = MagicMock()
    fake_ctx.wrap_socket.side_effect = err

    with (
        patch("detection.tls_verifier.socket.gethostbyname", return_value="192.168.1.250"),
        patch("detection.tls_verifier.socket.create_connection") as mock_conn,
        patch("detection.tls_verifier.ssl.create_default_context", return_value=fake_ctx),
        patch.object(verifier, "_inspect_unverified_metadata", return_value={"sha256_fingerprint": "AA:BB"}),
    ):
        mock_conn.return_value.__enter__.return_value = MagicMock()
        res = verifier.verify_certificate("github.com")

    assert res["is_valid"] is False
    assert res["hostname_match"] is False
    assert res["severity"] == config.SEVERITY_HIGH_RISK
    assert res["risk_score"] >= config.RISK_THRESHOLD_HIGH_RISK
    events = db.get_events(event_type="TLS")
    assert len(events) == 1
    assert events[0]["severity"] == config.SEVERITY_HIGH_RISK
