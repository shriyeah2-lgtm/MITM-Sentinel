"""Transparent risk scoring and multi-vector MITM correlation engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import config
from database.db_manager import DatabaseManager


@dataclass
class RiskAssessment:
    """Transparent evaluation of one or more security signals."""

    score: int
    severity: str
    reasons: List[str] = field(default_factory=list)
    benign_alternatives: List[str] = field(default_factory=list)
    recommended_actions: List[str] = field(default_factory=list)


def score_to_severity(score: int) -> str:
    """Map numeric risk score (0-100) to Normal, Suspicious, or High Risk."""
    if score >= config.RISK_THRESHOLD_HIGH_RISK:
        return config.SEVERITY_HIGH_RISK
    if score >= config.RISK_THRESHOLD_SUSPICIOUS:
        return config.SEVERITY_SUSPICIOUS
    return config.SEVERITY_NORMAL


class ThreatAnalyzer:
    """Combines ARP, Gateway, DNS, and TLS indicators with transparent scoring and correlation."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def evaluate_factors(
        self,
        factors: List[Dict[str, Any]],
        benign_alternatives: Optional[List[str]] = None,
        recommended_actions: Optional[List[str]] = None,
    ) -> RiskAssessment:
        """Compute bounded risk score from explicit weighted factors."""
        total = sum(int(f.get("points", 0)) for f in factors)
        bounded = max(0, min(100, total))
        severity = score_to_severity(bounded)
        reasons = [f"[+{f['points']} pts] {f['reason']}" for f in factors if int(f.get("points", 0)) > 0]
        if not reasons:
            reasons = ["All evaluated checks match expected baseline behavior."]
        return RiskAssessment(
            score=bounded,
            severity=severity,
            reasons=reasons,
            benign_alternatives=benign_alternatives or [],
            recommended_actions=recommended_actions or [],
        )

    def correlate_recent_threats(
        self,
        source_mode: str = config.SOURCE_REAL,
        window_minutes: int = 10,
    ) -> Optional[Dict[str, Any]]:
        """
        Inspect recent events in the same source_mode to detect multi-vector MITM indicators.
        Avoids declaring a confirmed attack from a single ambiguous signal.
        """
        recent = self.db.get_events(source_mode=source_mode, limit=50)
        if not recent:
            return None

        cutoff = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
        active_signals: Dict[str, Dict[str, Any]] = {}

        for evt in recent:
            if evt.get("event_type") == "CORRELATION":
                continue
            if evt.get("severity") not in (config.SEVERITY_SUSPICIOUS, config.SEVERITY_HIGH_RISK):
                continue
            try:
                ts = datetime.strptime(evt["timestamp"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            except Exception:
                continue
            if ts < cutoff:
                continue

            etype = evt["event_type"]
            if etype not in active_signals or evt["risk_score"] > active_signals[etype]["risk_score"]:
                active_signals[etype] = evt

        # Look for >= 2 distinct detection vectors within the window
        distinct_vectors = set(active_signals.keys())
        has_arp_or_gw = bool({"ARP", "GATEWAY"} & distinct_vectors)
        has_dns = "DNS" in distinct_vectors
        has_tls = "TLS" in distinct_vectors

        if len(distinct_vectors) < 2 or not (has_arp_or_gw and (has_dns or has_tls) or (has_dns and has_tls)):
            return None

        # Avoid duplicate identical correlation alerts in short succession
        latest_corr = next((e for e in recent if e.get("event_type") == "CORRELATION"), None)
        if latest_corr:
            try:
                corr_ts = datetime.strptime(latest_corr["timestamp"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                if (datetime.now(timezone.utc) - corr_ts) < timedelta(seconds=20):
                    return None
            except Exception:
                pass

        combined_vectors = sorted(distinct_vectors)
        base_max = max(e["risk_score"] for e in active_signals.values())
        corr_score = min(100, base_max + config.RISK_WEIGHTS["multi_vector_correlation_bonus"])
        reasons = [
            f"Multi-vector correlation across {', '.join(combined_vectors)} within {window_minutes} minutes."
        ]
        for vec in combined_vectors:
            ev = active_signals[vec]
            reasons.append(f"{vec} indicator (score {ev['risk_score']}): {ev['title']}")

        prefix = "[SIMULATED] " if source_mode == config.SOURCE_SIMULATED else ""
        title = f"{prefix}Correlated Multi-Vector MITM Risk ({' + '.join(combined_vectors)})"
        description = (
            "Multiple independent detection modules raised anomalies within the same time window. "
            "While a single indicator can be benign, simultaneous Layer-2 and Layer-7 anomalies "
            "strongly elevate the likelihood of an active Man-in-the-Middle condition."
        )

        event_id = self.db.log_event(
            event_type="CORRELATION",
            severity=config.SEVERITY_HIGH_RISK,
            risk_score=corr_score,
            title=title,
            description=description,
            reasons=reasons,
            source_mode=source_mode,
            details={
                "vectors": combined_vectors,
                "window_minutes": window_minutes,
                "recommended_actions": [
                    "Disconnect from untrusted Wi-Fi or isolate the affected host immediately.",
                    "Verify the default gateway MAC address directly on the router administration interface.",
                    "Inspect active HTTPS/TLS certificates before entering credentials.",
                ],
            },
        )
        return {
            "event_id": event_id,
            "title": title,
            "risk_score": corr_score,
            "severity": config.SEVERITY_HIGH_RISK,
            "vectors": combined_vectors,
            "reasons": reasons,
        }

    def get_overall_risk_summary(self, source_mode: Optional[str] = None) -> Dict[str, Any]:
        """Return an overall security posture summary for dashboard gauges and cards."""
        summary = self.db.get_event_summary(source_mode=source_mode)
        events = self.db.get_events(source_mode=source_mode, limit=25)
        recent_scores = [e["risk_score"] for e in events] if events else [0]
        peak_recent = max(recent_scores)
        avg_recent = round(sum(recent_scores) / len(recent_scores), 1) if recent_scores else 0.0

        posture = score_to_severity(peak_recent)
        return {
            "posture": posture,
            "peak_risk_score": peak_recent,
            "average_recent_score": avg_recent,
            "total_events": summary["total"],
            "normal_count": summary["normal"],
            "suspicious_count": summary["suspicious"],
            "high_risk_count": summary["high_risk"],
            "by_type": summary["by_type"],
        }
