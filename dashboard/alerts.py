"""Security Alerts and Event History Streamlit views with filtering and transparent explanations."""

from __future__ import annotations

import json
from typing import Any, Dict, List

import pandas as pd
import streamlit as st

import config
from database.db_manager import DatabaseManager


def _render_event_expander(evt: Dict[str, Any]) -> None:
    """Display an interactive alert card with risk score breakdown and recommended actions."""
    badge = "[SIMULATED]" if evt["source_mode"] == config.SOURCE_SIMULATED else "[REAL]"
    sev = evt["severity"]
    icon = "🔴" if sev == config.SEVERITY_HIGH_RISK else ("🟡" if sev == config.SEVERITY_SUSPICIOUS else "🟢")
    header = f"{icon} {badge} {evt['title']} — {sev} (Risk: {evt['risk_score']}/100) • {evt['timestamp']}"

    with st.expander(header, expanded=(sev == config.SEVERITY_HIGH_RISK)):
        c1, c2, c3, c4 = st.columns(4)
        c1.write(f"**Module:** `{evt['event_type']}`")
        c2.write(f"**Source Mode:** `{evt['source_mode']}`")
        c3.write(f"**Source IP / MAC:** `{evt.get('source_ip') or '-'}` / `{evt.get('source_mac') or '-'}`")
        c4.write(f"**Target:** `{evt.get('target_host') or '-'}`")

        st.markdown(f"**Summary:** {evt['description']}")

        st.markdown("**Risk Score Reasons:**")
        for r in evt.get("reasons", []):
            st.markdown(f"- {r}")

        details = evt.get("details", {})
        benign = details.get("benign_alternatives", [])
        actions = details.get("recommended_actions", [])

        if benign:
            st.markdown("**Possible Benign Explanations (False-Positive Awareness):**")
            for b in benign:
                st.markdown(f"- {b}")

        if actions:
            st.markdown("**Recommended Next Steps:**")
            for a in actions:
                st.markdown(f"- {a}")


def render_security_alerts(db: DatabaseManager) -> None:
    """Render filtered view of Suspicious and High Risk security alerts."""
    st.subheader("Security Alerts")
    st.caption(
        "Displays Suspicious and High Risk indicators with transparent risk-scoring factors "
        "and benign alternatives so single ambiguous signals are never blindly treated as attacks."
    )

    f1, f2, f3 = st.columns(3)
    with f1:
        alert_type = st.selectbox("Alert Type", ["All", "ARP", "GATEWAY", "DNS", "TLS", "CORRELATION"], key="alerts_type")
    with f2:
        severity = st.selectbox(
            "Severity",
            ["All Alerts (Suspicious + High Risk)", config.SEVERITY_HIGH_RISK, config.SEVERITY_SUSPICIOUS],
            key="alerts_sev",
        )
    with f3:
        source_mode = st.selectbox("Data Source", ["All", config.SOURCE_REAL, config.SOURCE_SIMULATED], key="alerts_src")

    sev_arg = None if severity.startswith("All") else severity
    events = db.get_events(event_type=alert_type, severity=sev_arg, source_mode=source_mode, limit=200)
    if severity.startswith("All"):
        events = [e for e in events if e["severity"] in (config.SEVERITY_SUSPICIOUS, config.SEVERITY_HIGH_RISK)]

    if not events:
        st.info("No suspicious or high-risk alerts match the selected filters.")
        return

    st.write(f"Showing **{len(events)}** alert(s):")
    for evt in events:
        _render_event_expander(evt)


def render_event_history(db: DatabaseManager) -> None:
    """Render full searchable & exportable audit log of all REAL and SIMULATED events."""
    st.subheader("Event History & Audit Log")

    f1, f2, f3, f4 = st.columns(4)
    with f1:
        event_type = st.selectbox("Module", ["All", "ARP", "GATEWAY", "DNS", "TLS", "CORRELATION"], key="hist_type")
    with f2:
        severity = st.selectbox(
            "Severity",
            ["All", config.SEVERITY_NORMAL, config.SEVERITY_SUSPICIOUS, config.SEVERITY_HIGH_RISK],
            key="hist_sev",
        )
    with f3:
        source_mode = st.selectbox("Source", ["All", config.SOURCE_REAL, config.SOURCE_SIMULATED], key="hist_src")
    with f4:
        search_query = st.text_input("Search host / IP / keyword", value="", key="hist_search")

    events = db.get_events(event_type=event_type, severity=severity, source_mode=source_mode, limit=500)
    if search_query.strip():
        q = search_query.strip().lower()
        events = [
            e
            for e in events
            if q in (e.get("title", "") + " " + e.get("description", "") + " " + str(e.get("source_ip") or "") + " " + str(e.get("target_host") or "")).lower()
        ]

    if not events:
        st.info("No events found matching the current filters.")
        return

    flat_rows: List[Dict[str, Any]] = [
        {
            "ID": e["id"],
            "Timestamp (UTC)": e["timestamp"],
            "Source": e["source_mode"],
            "Module": e["event_type"],
            "Severity": e["severity"],
            "Risk Score": e["risk_score"],
            "Title": e["title"],
            "Source IP": e.get("source_ip") or "-",
            "Source MAC": e.get("source_mac") or "-",
            "Target": e.get("target_host") or "-",
        }
        for e in events
    ]
    df = pd.DataFrame(flat_rows)
    st.dataframe(df, width="stretch", hide_index=True)

    exp1, exp2 = st.columns(2)
    with exp1:
        st.download_button(
            "Export Filtered History (CSV)",
            data=df.to_csv(index=False).encode("utf-8"),
            file_name="mitm_sentinel_events.csv",
            mime="text/csv",
            width="stretch",
        )
    with exp2:
        st.download_button(
            "Export Filtered History (JSON)",
            data=json.dumps(events, indent=2).encode("utf-8"),
            file_name="mitm_sentinel_events.json",
            mime="application/json",
            width="stretch",
        )
