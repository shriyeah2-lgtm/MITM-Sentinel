"""Active HTTPS/TLS Certificate Verification module using Python's ssl & socket libraries."""

from __future__ import annotations

import hashlib
import os
import socket
import ssl
import tempfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import config
from database.db_manager import DatabaseManager
from detection.threat_analyzer import ThreatAnalyzer


def clean_hostname(raw_input: str) -> tuple[str, Optional[int]]:
    """Extract clean hostname and optional port from a hostname or URL input."""
    text = raw_input.strip()
    if not text:
        return "", None
    if "://" in text:
        parsed = urlparse(text)
        host = parsed.hostname or ""
        return host.strip(), parsed.port
    # Strip trailing path if someone pasted example.com/login
    text = text.split("/", 1)[0]
    if ":" in text and text.count(":") == 1:
        host_part, port_part = text.split(":", 1)
        try:
            return host_part.strip(), int(port_part)
        except ValueError:
            return host_part.strip(), None
    return text.strip(), None


def _format_name_tuples(name_tuples: Any) -> str:
    """Convert OpenSSL/Python ssl subject/issuer tuple-of-tuples into readable string."""
    if not name_tuples:
        return ""
    parts: List[str] = []
    for rdn in name_tuples:
        for key, val in rdn:
            parts.append(f"{key}={val}")
    return ", ".join(parts)


def _decode_der_with_stdlib(der_bytes: bytes) -> Dict[str, Any]:
    """Decode an untrusted DER certificate safely using stdlib ssl decoder if needed."""
    if not der_bytes:
        return {}
    pem = ssl.DER_cert_to_PEM_cert(der_bytes)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="utf-8") as tmp:
            tmp.write(pem)
            tmp_path = tmp.name
        decoder = getattr(ssl._ssl, "_test_decode_cert", None)  # type: ignore[attr-defined]
        if decoder:
            return decoder(tmp_path) or {}
    except Exception:
        return {}
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    return {}


def _parse_cert_time(date_str: str) -> Optional[datetime]:
    """Parse standard OpenSSL ASN.1 certificate timestamp string."""
    if not date_str:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(date_str, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


class TLSVerifier:
    """
    Separate active TLS verification tool.
    Passive packet capture cannot inspect encrypted TLS trust chains across arbitrary sessions,
    so this module actively connects via Python `ssl` to verify certificate validity,
    hostname identity, and CA trust chain.
    """

    def __init__(self, db: DatabaseManager, analyzer: Optional[ThreatAnalyzer] = None) -> None:
        self.db = db
        self.analyzer = analyzer or ThreatAnalyzer(db)

    def _inspect_unverified_metadata(self, hostname: str, port: int, timeout: float) -> Dict[str, Any]:
        """Retrieve peer certificate metadata without trust enforcement (only after failure)."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        meta: Dict[str, Any] = {}
        try:
            with socket.create_connection((hostname, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    der = ssock.getpeercert(binary_form=True) or b""
                    meta["sha256_fingerprint"] = (
                        ":".join(hashlib.sha256(der).hexdigest().upper()[i : i + 2] for i in range(0, 64, 2))
                        if der
                        else ""
                    )
                    meta["protocol_version"] = ssock.version() or ""
                    cipher = ssock.cipher()
                    meta["cipher_suite"] = cipher[0] if cipher else ""
                    decoded = _decode_der_with_stdlib(der)
                    meta["issuer"] = _format_name_tuples(decoded.get("issuer"))
                    meta["subject"] = _format_name_tuples(decoded.get("subject"))
                    meta["not_before"] = decoded.get("notBefore", "")
                    meta["not_after"] = decoded.get("notAfter", "")
        except Exception:
            pass
        return meta

    def verify_certificate(
        self,
        raw_hostname: str,
        port: int = 443,
        timeout: float = 6.0,
        source_mode: str = config.SOURCE_REAL,
    ) -> Dict[str, Any]:
        """Actively connect to hostname:port and verify TLS trust chain, hostname, and expiry."""
        hostname, parsed_port = clean_hostname(raw_hostname)
        target_port = parsed_port or int(port)
        if not hostname:
            return {"error": "Please enter a valid hostname (e.g., github.com)."}

        is_valid = False
        hostname_match = False
        chain_trusted = False
        issuer = ""
        subject = ""
        not_before = ""
        not_after = ""
        days_remaining: Optional[int] = None
        fingerprint = ""
        protocol_version = ""
        cipher_suite = ""
        error_reason = ""
        resolved_ip = ""

        factors: List[Dict[str, Any]] = []
        benign_notes: List[str] = []
        actions: List[str] = []

        try:
            resolved_ip = socket.gethostbyname(hostname)
        except OSError:
            resolved_ip = ""

        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED

        try:
            with socket.create_connection((hostname, target_port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert() or {}
                    der = ssock.getpeercert(binary_form=True) or b""
                    fingerprint = (
                        ":".join(hashlib.sha256(der).hexdigest().upper()[i : i + 2] for i in range(0, 64, 2))
                        if der
                        else ""
                    )
                    protocol_version = ssock.version() or ""
                    cipher = ssock.cipher()
                    cipher_suite = cipher[0] if cipher else ""
                    issuer = _format_name_tuples(cert.get("issuer"))
                    subject = _format_name_tuples(cert.get("subject"))
                    not_before = str(cert.get("notBefore", ""))
                    not_after = str(cert.get("notAfter", ""))

                    is_valid = True
                    hostname_match = True
                    chain_trusted = True

        except ssl.SSLCertVerificationError as exc:
            msg = str(getattr(exc, "verify_message", "") or exc)
            error_reason = msg
            msg_lower = msg.lower()
            is_valid = False

            if "hostname mismatch" in msg_lower or "ip address mismatch" in msg_lower or "doesn't match" in msg_lower:
                hostname_match = False
                chain_trusted = True
                factors.append(
                    {
                        "points": config.RISK_WEIGHTS["tls_hostname_mismatch"],
                        "reason": f"TLS certificate hostname mismatch for '{hostname}': {msg}",
                    }
                )
            elif "expired" in msg_lower:
                hostname_match = True
                chain_trusted = True
                factors.append(
                    {
                        "points": config.RISK_WEIGHTS["tls_expired"],
                        "reason": f"TLS certificate for '{hostname}' has expired: {msg}",
                    }
                )
            else:
                hostname_match = True
                chain_trusted = False
                factors.append(
                    {
                        "points": config.RISK_WEIGHTS["tls_untrusted_chain"],
                        "reason": f"Untrusted TLS certificate chain for '{hostname}': {msg}",
                    }
                )

            meta = self._inspect_unverified_metadata(hostname, target_port, timeout)
            issuer = meta.get("issuer", "")
            subject = meta.get("subject", "")
            not_before = meta.get("not_before", "")
            not_after = meta.get("not_after", "")
            fingerprint = meta.get("sha256_fingerprint", "")
            protocol_version = meta.get("protocol_version", "")
            cipher_suite = meta.get("cipher_suite", "")

            benign_notes.extend(
                [
                    "Corporate/college HTTPS inspection proxy with a custom local root CA.",
                    "Misconfigured or expired server certificate maintained by the site administrator.",
                ]
            )
            actions.extend(
                [
                    "Do NOT submit passwords or sensitive tokens to this endpoint.",
                    "Compare the SHA-256 certificate fingerprint from a trusted mobile network.",
                ]
            )

        except (ssl.SSLError, socket.timeout, OSError) as exc:
            error_reason = str(exc)
            factors.append(
                {
                    "points": config.RISK_WEIGHTS["tls_connection_error"],
                    "reason": f"TLS handshake could not complete for {hostname}:{target_port}: {exc}",
                }
            )
            benign_notes.append("Firewall blocking outbound port 443 or temporary network timeout.")
            actions.append("Verify internet connectivity and re-test the endpoint.")

        # Compute days remaining from not_after if available
        expiry_dt = _parse_cert_time(not_after)
        if expiry_dt is not None:
            days_remaining = int((expiry_dt - datetime.now(timezone.utc)).total_seconds() // 86400)
            if days_remaining < 0 and not any("expired" in f["reason"].lower() for f in factors):
                is_valid = False
                factors.append(
                    {
                        "points": config.RISK_WEIGHTS["tls_expired"],
                        "reason": f"Certificate expired {abs(days_remaining)} day(s) ago ({not_after}).",
                    }
                )
            elif 0 <= days_remaining <= 14 and is_valid:
                factors.append(
                    {
                        "points": config.RISK_WEIGHTS["tls_expiring_soon"],
                        "reason": f"Certificate expires soon in {days_remaining} day(s) ({not_after}).",
                    }
                )

        assessment = self.analyzer.evaluate_factors(
            factors,
            benign_alternatives=benign_notes,
            recommended_actions=actions,
        )

        tls_id = self.db.log_tls_check(
            hostname=hostname,
            port=target_port,
            is_valid=is_valid,
            hostname_match=hostname_match,
            chain_trusted=chain_trusted,
            issuer=issuer,
            subject=subject,
            not_before=not_before,
            not_after=not_after,
            days_remaining=days_remaining,
            sha256_fingerprint=fingerprint,
            protocol_version=protocol_version,
            cipher_suite=cipher_suite,
            error_reason=error_reason,
            source_mode=source_mode,
        )

        if is_valid and assessment.severity == config.SEVERITY_NORMAL:
            title = f"TLS Certificate Validated ({hostname})"
            description = (
                f"Active TLS handshake succeeded for {hostname}:{target_port} "
                f"using {protocol_version or 'TLS'} ({cipher_suite or 'verified cipher'})."
            )
        else:
            title = f"TLS Certificate Verification Alert ({hostname})"
            description = (
                f"Active TLS check for {hostname}:{target_port} flagged issues: "
                f"{error_reason or '; '.join(assessment.reasons)}"
            )

        event_id = self.db.log_event(
            event_type="TLS",
            severity=assessment.severity,
            risk_score=assessment.score,
            title=title,
            description=description,
            reasons=assessment.reasons,
            source_mode=source_mode,
            source_ip=resolved_ip or None,
            target_host=f"{hostname}:{target_port}",
            details={
                "is_valid": is_valid,
                "hostname_match": hostname_match,
                "chain_trusted": chain_trusted,
                "issuer": issuer,
                "subject": subject,
                "not_before": not_before,
                "not_after": not_after,
                "days_remaining": days_remaining,
                "sha256_fingerprint": fingerprint,
                "protocol_version": protocol_version,
                "cipher_suite": cipher_suite,
                "error_reason": error_reason,
                "benign_alternatives": assessment.benign_alternatives,
                "recommended_actions": assessment.recommended_actions,
            },
        )

        if assessment.severity != config.SEVERITY_NORMAL:
            self.analyzer.correlate_recent_threats(source_mode=source_mode)

        return {
            "tls_check_id": tls_id,
            "event_id": event_id,
            "hostname": hostname,
            "port": target_port,
            "resolved_ip": resolved_ip,
            "is_valid": is_valid,
            "hostname_match": hostname_match,
            "chain_trusted": chain_trusted,
            "issuer": issuer,
            "subject": subject,
            "not_before": not_before,
            "not_after": not_after,
            "days_remaining": days_remaining,
            "sha256_fingerprint": fingerprint,
            "protocol_version": protocol_version,
            "cipher_suite": cipher_suite,
            "error_reason": error_reason,
            "severity": assessment.severity,
            "risk_score": assessment.score,
            "reasons": assessment.reasons,
            "benign_alternatives": assessment.benign_alternatives,
            "recommended_actions": assessment.recommended_actions,
        }
