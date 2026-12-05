"""Overview and Live Network Monitoring Streamlit views for MITM Sentinel."""

from __future__ import annotations

from typing import Any, Dict, List

import pandas as pd
import streamlit as st

import config
from dashboard.visualizations import (
    build_module_bar_chart,
    build_risk_gauge,
    build_risk_timeline,
    build_severity_donut,
)
from database.db_manager import DatabaseManager
from detection.arp_detector import ARPDetector
from detection.threat_analyzer import ThreatAnalyzer
from network.network_info import NetworkSnapshot, collect_network_snapshot
from network.packet_capture import CaptureCapability, LivePacketMonitor


def _severity_badge_html(severity: str) -> str:
    if severity == config.SEVERITY_HIGH_RISK:
        cls = "badge-high"
    elif severity == config.SEVERITY_SUSPICIOUS:
        cls = "badge-suspicious"
    else:
        cls = "badge-normal"
    return f'<span class="sentinel-badge {cls}">{severity}</span>'


def _source_badge_html(source_mode: str) -> str:
    cls = "badge-sim" if source_mode == config.SOURCE_SIMULATED else "badge-real"
    return f'<span class="sentinel-badge {cls}">{source_mode}</span>'


def render_overview(
    db: DatabaseManager,
    analyzer: ThreatAnalyzer,
    snapshot: NetworkSnapshot,
    monitor: LivePacketMonitor,
    capability: CaptureCapability,
    source_filter: str = "All",
) -> None:
    """Render the executive security overview dashboard."""
    mode_arg = None if source_filter == "All" else source_filter
    summary = db.get_event_summary(source_mode=mode_arg)
    risk_posture = analyzer.get_overall_risk_summary(source_mode=mode_arg)
    events = db.get_events(source_mode=mode_arg, limit=50)
    arp_mappings = db.get_arp_mappings(source_mode=mode_arg)
    tls_checks = db.get_tls_checks(source_mode=mode_arg, limit=25)
    dns_records = db.get_dns_records(source_mode=mode_arg, limit=25)

    monitored_devices = len({m["ip_address"] for m in arp_mappings})
    suspicious_total = summary["suspicious"] + summary["high_risk"]
    arp_alerts = sum(1 for e in events if e["event_type"] in ("ARP", "GATEWAY") and e["severity"] != config.SEVERITY_NORMAL)
    dns_alerts = sum(1 for e in events if e["event_type"] == "DNS" and e["severity"] != config.SEVERITY_NORMAL)
    tls_invalid = sum(1 for t in tls_checks if not t["is_valid"])

    # Top status banner
    stats = monitor.get_stats()
    status_label = "ACTIVE LIVE CAPTURE" if stats["is_running"] else "PASSIVE / DEMO READY"
    status_color = config.THEME["status_normal"] if stats["is_running"] else config.THEME["accent_cyan"]
    st.markdown(
        f"""
        <div class="sentinel-banner">
            <div>
                <div class="banner-title">Network Security Posture: <strong>{risk_posture['posture']}</strong></div>
                <div class="banner-sub">
                    Monitoring Status: <span style="color:{status_color};font-weight:700;">{status_label}</span>
                    &nbsp;|&nbsp; Filter Scope: <strong>{source_filter}</strong>
                    &nbsp;|&nbsp; Interface: <code>{snapshot.primary_interface}</code>
                </div>
            </div>
            <div>{_severity_badge_html(risk_posture['posture'])}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if not capability.available:
        st.info(
            f"**Live Raw Packet Capture Notice:** {capability.reason} {capability.recommendation} "
            "OS ARP cache scanning, Active TLS Verification, and Safe Demo Mode remain fully operational."
        )

    # Row 1: Core Network & Threat KPIs
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Local IP Address", snapshot.local_ip)
    c2.metric("Gateway IP", snapshot.gateway_ip)
    c3.metric("Gateway MAC", snapshot.gateway_mac)
    c4.metric("Monitored Devices", monitored_devices, delta=f"{len(snapshot.arp_cache)} in OS ARP cache")

    # Row 2: Detection Alerts KPIs
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Suspicious / High-Risk Events", suspicious_total, delta=f"{summary['high_risk']} High Risk")
    k2.metric("ARP / Gateway Alerts", arp_alerts)
    k3.metric("DNS Anomaly Alerts", dns_alerts, delta=f"{len(dns_records)} DNS logs")
    k4.metric("TLS Issues Detected", tls_invalid, delta=f"{len(tls_checks)} TLS checks")

    # Row 3: Charts
    g_col, d_col, b_col = st.columns([1.0, 1.0, 1.1])
    with g_col:
        st.plotly_chart(
            build_risk_gauge(risk_posture["peak_risk_score"], risk_posture["posture"]),
            width="stretch",
        )
    with d_col:
        st.plotly_chart(build_severity_donut(summary), width="stretch")
    with b_col:
        st.plotly_chart(build_module_bar_chart(summary), width="stretch")

    st.plotly_chart(build_risk_timeline(events), width="stretch")

    # Row 4: Recent Events & TLS Summary
    left, right = st.columns([1.35, 1.0])
    with left:
        st.subheader("Recent Security Events")
        if not events:
            st.caption("No security events recorded for the selected filter yet.")
        else:
            for evt in events[:8]:
                st.markdown(
                    f"""
                    <div class="event-card">
                        <div class="event-header">
                            <span>{_source_badge_html(evt['source_mode'])} {_severity_badge_html(evt['severity'])}
                            &nbsp;<strong>{evt['title']}</strong></span>
                            <span class="event-meta">Score: {evt['risk_score']}/100 &nbsp;|&nbsp; {evt['timestamp']}</span>
                        </div>
                        <div class="event-desc">{evt['description']}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    with right:
        st.subheader("Recent TLS Verification Checks")
        if not tls_checks:
            st.caption("No TLS verification checks logged yet. Use the TLS Verification tab to test a host.")
        else:
            tls_rows = [
                {
                    "Host": f"{t['hostname']}:{t['port']}",
                    "Status": "Valid" if t["is_valid"] else "Alert",
                    "Protocol": t["protocol_version"] or "-",
                    "Source": t["source_mode"],
                    "Timestamp": t["timestamp"],
                }
                for t in tls_checks[:8]
            ]
            st.dataframe(pd.DataFrame(tls_rows), width="stretch", hide_index=True)


def render_live_monitoring(
    db: DatabaseManager,
    arp_detector: ARPDetector,
    monitor: LivePacketMonitor,
    capability: CaptureCapability,
    snapshot: NetworkSnapshot,
) -> NetworkSnapshot:
    """Render Live Network Monitoring controls, interface inventory, and OS ARP scan."""
    st.subheader("Live Network Monitoring & Interface Discovery")
    st.caption(
        "Only perform packet monitoring on networks for which you have explicit authorization. "
        "OS ARP cache inspection works without raw socket privileges."
    )

    # Controls bar
    ctrl1, ctrl2, ctrl3 = st.columns([1.4, 1.0, 1.0])
    iface_names = ["Auto (Default Interface)"] + capability.interfaces
    with ctrl1:
        selected_iface = st.selectbox("Capture Interface (Scapy)", options=iface_names, key="capture_iface_select")
    with ctrl2:
        st.write("")
        st.write("")
        if not monitor.is_running:
            if st.button("Start Live Capture", type="primary", width="stretch"):
                iface_arg = None if selected_iface.startswith("Auto") else selected_iface
                ok, msg = monitor.start(interface=iface_arg)
                if ok:
                    st.success(msg)
                else:
                    st.error(msg)
        else:
            if st.button("Stop Live Capture", type="secondary", width="stretch"):
                monitor.stop()
                st.warning("Live packet capture stopped.")
    with ctrl3:
        st.write("")
        st.write("")
        if st.button("Scan OS ARP Cache Now", width="stretch"):
            snapshot = collect_network_snapshot()
            st.session_state["network_snapshot"] = snapshot
            results = arp_detector.scan_os_arp_cache(snapshot.arp_cache, gateway_ip=snapshot.gateway_ip)
            anomalies = [r for r in results if r.get("severity") != config.SEVERITY_NORMAL]
            st.success(
                f"Scanned {len(results)} OS ARP cache entries. "
                f"Detected {len(anomalies)} anomalous mapping(s)."
            )

    # Capability & Capture Stats
    stats = monitor.get_stats()
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Capture State", "RUNNING" if stats["is_running"] else "STOPPED")
    m2.metric("Total Packets", stats["packets_captured"])
    m3.metric("ARP Packets", stats["arp_packets"])
    m4.metric("DNS Packets", stats["dns_packets"])

    if not capability.available:
        st.warning(
            f"**Capture Capability Check:** {capability.reason}\n\n"
            f"**Recommendation:** {capability.recommendation}"
        )
    elif stats["last_error"]:
        st.error(stats["last_error"])

    # Trusted Gateway Baseline configuration
    st.markdown("---")
    st.subheader("Trusted Gateway Baseline")
    baseline = arp_detector.get_trusted_gateway()
    cur_gw_ip = baseline["value"]["gateway_ip"] if baseline else snapshot.gateway_ip
    cur_gw_mac = baseline["value"]["gateway_mac"] if baseline else snapshot.gateway_mac
    verified_flag = baseline.get("verified_by_user", False) if baseline else False

    b1, b2, b3 = st.columns([1.1, 1.1, 1.0])
    with b1:
        gw_ip_input = st.text_input("Trusted Gateway IP", value=cur_gw_ip, key="gw_ip_live")
    with b2:
        gw_mac_input = st.text_input("Trusted Gateway MAC", value=cur_gw_mac, key="gw_mac_live")
    with b3:
        st.write("")
        st.write("")
        if st.button("Verify & Save Gateway Baseline", width="stretch"):
            if gw_ip_input.strip() and gw_mac_input.strip() and gw_mac_input.lower() != "unavailable":
                arp_detector.set_trusted_gateway(gw_ip_input, gw_mac_input, verified_by_user=True)
                st.success(f"Trusted gateway baseline saved: {gw_ip_input} -> {gw_mac_input}")
            else:
                st.error("Enter a valid Gateway IP and MAC address.")

    st.caption(
        f"Current Baseline Status: {'User-Verified' if verified_flag else 'Auto-Detected / Unverified'} "
        f"({cur_gw_ip} -> {cur_gw_mac})"
    )

    # Interfaces & OS ARP Cache tables
    col_if, col_arp = st.columns(2)
    with col_if:
        st.subheader("Network Interfaces")
        if snapshot.interfaces:
            st.dataframe(pd.DataFrame(snapshot.interfaces), width="stretch", hide_index=True)
        else:
            st.info("No active network interfaces detected.")

    with col_arp:
        st.subheader("Live OS ARP Cache (`arp -a`)")
        if snapshot.arp_cache:
            st.dataframe(pd.DataFrame(snapshot.arp_cache), width="stretch", hide_index=True)
        else:
            st.info("No entries found in the OS ARP cache.")

    return snapshot
