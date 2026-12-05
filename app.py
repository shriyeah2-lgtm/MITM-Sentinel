"""MITM Sentinel – Streamlit Cybersecurity Dashboard Entrypoint."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

import pandas as pd
import streamlit as st

import config
from dashboard.alerts import render_event_history, render_security_alerts
from dashboard.overview import render_live_monitoring, render_overview
from database.db_manager import DatabaseManager
from demo.demo_simulator import DemoSimulator
from detection.arp_detector import ARPDetector
from detection.dns_detector import DNSDetector
from detection.threat_analyzer import ThreatAnalyzer
from detection.tls_verifier import TLSVerifier
from network.network_info import collect_network_snapshot
from network.packet_capture import LivePacketMonitor, check_capture_capability

st.set_page_config(
    page_title=f"{config.APP_NAME} | Network Security Monitor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

CUSTOM_CSS = f"""
<style>
    .stApp {{
        background: radial-gradient(circle at top right, #0E1F42 0%, {config.THEME['bg_primary']} 58%);
        color: {config.THEME['text_primary']};
    }}
    section[data-testid="stSidebar"] {{
        background-color: {config.THEME['bg_secondary']};
        border-right: 1px solid {config.THEME['border']};
    }}
    div[data-testid="stMetric"] {{
        background-color: {config.THEME['bg_card']};
        border: 1px solid {config.THEME['border']};
        border-left: 3px solid {config.THEME['accent_cyan']};
        border-radius: 10px;
        padding: 12px 16px;
        box-shadow: 0 4px 14px rgba(0, 0, 0, 0.25);
    }}
    div[data-testid="stMetricLabel"] {{
        color: {config.THEME['text_secondary']} !important;
        font-size: 0.85rem;
    }}
    div[data-testid="stMetricValue"] {{
        color: {config.THEME['text_primary']} !important;
        font-weight: 700;
    }}
    .sentinel-banner {{
        background: linear-gradient(90deg, rgba(16,30,61,0.95) 0%, rgba(11,22,48,0.95) 100%);
        border: 1px solid {config.THEME['border']};
        border-left: 4px solid {config.THEME['accent_cyan']};
        border-radius: 10px;
        padding: 14px 18px;
        margin-bottom: 16px;
        display: flex;
        justify-content: space-between;
        align-items: center;
    }}
    .banner-title {{
        font-size: 1.08rem;
        color: {config.THEME['text_primary']};
    }}
    .banner-sub {{
        font-size: 0.86rem;
        color: {config.THEME['text_secondary']};
        margin-top: 4px;
    }}
    .event-card {{
        background-color: {config.THEME['bg_card']};
        border: 1px solid {config.THEME['border']};
        border-radius: 8px;
        padding: 10px 14px;
        margin-bottom: 8px;
    }}
    .event-header {{
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 6px;
        font-size: 0.92rem;
    }}
    .event-meta {{
        color: {config.THEME['text_secondary']};
        font-size: 0.78rem;
    }}
    .event-desc {{
        color: {config.THEME['text_secondary']};
        font-size: 0.84rem;
        margin-top: 5px;
    }}
    .sentinel-badge {{
        display: inline-block;
        padding: 2px 8px;
        border-radius: 999px;
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.04em;
    }}
    .badge-normal {{ background: rgba(16,185,129,0.18); color: #34D399; border: 1px solid #10B981; }}
    .badge-suspicious {{ background: rgba(245,158,11,0.18); color: #FBBF24; border: 1px solid #F59E0B; }}
    .badge-high {{ background: rgba(239,68,68,0.20); color: #F87171; border: 1px solid #EF4444; }}
    .badge-sim {{ background: rgba(168,85,247,0.20); color: #D8B4FE; border: 1px solid #A855F7; }}
    .badge-real {{ background: rgba(6,182,212,0.18); color: #22D3EE; border: 1px solid #06B6D4; }}
    h1, h2, h3 {{
        color: {config.THEME['text_primary']} !important;
    }}
    code {{
        color: {config.THEME['accent_cyan']} !important;
    }}
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


def _init_services() -> None:
    """Initialize core detectors, DB manager, and sniffer once per Streamlit session."""
    if "db" not in st.session_state:
        db = DatabaseManager()
        analyzer = ThreatAnalyzer(db)
        arp_detector = ARPDetector(db, analyzer)
        dns_detector = DNSDetector(db, analyzer)
        tls_verifier = TLSVerifier(db, analyzer)
        demo_sim = DemoSimulator(db)

        snapshot = collect_network_snapshot()
        # Seed unverified auto-detected gateway baseline only if user hasn't set one yet
        if not arp_detector.get_trusted_gateway() and snapshot.gateway_ip != "Unavailable" and snapshot.gateway_mac != "Unavailable":
            arp_detector.set_trusted_gateway(snapshot.gateway_ip, snapshot.gateway_mac, verified_by_user=False)

        # Record real OS ARP cache entries on first load without inventing any alerts
        if snapshot.arp_cache:
            arp_detector.scan_os_arp_cache(snapshot.arp_cache, gateway_ip=snapshot.gateway_ip)

        def _on_arp(pkt: Dict[str, Any]) -> None:
            arp_detector.process_arp_observation(
                ip_address=pkt["src_ip"],
                mac_address=pkt["src_mac"],
                op_code=pkt.get("op", 2),
                dst_ip=pkt.get("dst_ip", ""),
                source_mode=config.SOURCE_REAL,
                gateway_ip_override=snapshot.gateway_ip if snapshot.gateway_ip != "Unavailable" else None,
            )

        def _on_dns(pkt: Dict[str, Any]) -> None:
            dns_detector.process_dns_observation(
                domain=pkt["domain"],
                resolved_ips=pkt["resolved_ips"],
                ttl=pkt.get("ttl"),
                dns_server=pkt.get("dns_server", ""),
                source_mode=config.SOURCE_REAL,
            )

        monitor = LivePacketMonitor(on_arp_packet=_on_arp, on_dns_packet=_on_dns)

        st.session_state["db"] = db
        st.session_state["analyzer"] = analyzer
        st.session_state["arp_detector"] = arp_detector
        st.session_state["dns_detector"] = dns_detector
        st.session_state["tls_verifier"] = tls_verifier
        st.session_state["demo_sim"] = demo_sim
        st.session_state["monitor"] = monitor
        st.session_state["network_snapshot"] = snapshot


def render_arp_detection(db: DatabaseManager, arp_detector: ARPDetector, snapshot: Any) -> None:
    """Render ARP Spoofing & Gateway MAC Change Detection view."""
    st.subheader("ARP Spoofing & Gateway MAC Detection")
    st.caption(
        "Monitors IP-to-MAC mappings and compares the default gateway against the trusted baseline. "
        "Single host MAC changes are flagged as suspicious rather than automatically declared an attack."
    )

    baseline = arp_detector.get_trusted_gateway()
    col_a, col_b, col_c = st.columns([1.2, 1.2, 0.9])
    if baseline:
        gw_val = baseline["value"]
        col_a.metric("Trusted Gateway IP", gw_val.get("gateway_ip", "Unavailable"))
        col_b.metric(
            "Trusted Gateway MAC",
            gw_val.get("gateway_mac", "Unavailable"),
            delta="User-Verified" if baseline.get("verified_by_user") else "Auto-Detected",
        )
    else:
        col_a.metric("Trusted Gateway IP", snapshot.gateway_ip)
        col_b.metric("Trusted Gateway MAC", snapshot.gateway_mac, delta="Not Saved")

    with col_c:
        st.write("")
        if st.button("Rescan OS ARP Cache", type="primary", width="stretch"):
            fresh = collect_network_snapshot()
            st.session_state["network_snapshot"] = fresh
            res = arp_detector.scan_os_arp_cache(fresh.arp_cache, gateway_ip=fresh.gateway_ip)
            st.success(f"Evaluated {len(res)} ARP cache mapping(s).")

    scope = st.radio("View ARP Table Scope", ["All", config.SOURCE_REAL, config.SOURCE_SIMULATED], horizontal=True, key="arp_scope")
    mappings = db.get_arp_mappings(source_mode=scope)
    if mappings:
        df = pd.DataFrame(mappings)[
            ["ip_address", "mac_address", "vendor_or_role", "is_gateway", "is_trusted", "change_count", "source_mode", "last_seen"]
        ]
        df.columns = ["IP Address", "MAC Address", "Role", "Gateway", "Trusted", "MAC Changes", "Source", "Last Seen (UTC)"]
        st.dataframe(df, width="stretch", hide_index=True)

        # Duplicate MAC check across distinct IPs
        mac_to_ips: Dict[str, list[str]] = {}
        for m in mappings:
            mac_to_ips.setdefault(f"{m['mac_address']} ({m['source_mode']})", []).append(m["ip_address"])
        dups = {k: v for k, v in mac_to_ips.items() if len(set(v)) > 1}
        if dups:
            st.warning(f"Duplicate MAC claiming multiple IPs detected: {dups}")
    else:
        st.info("No ARP mappings recorded yet.")

    st.markdown("---")
    st.subheader("Recent ARP & Gateway Events")
    arp_events = [
        e for e in db.get_events(source_mode=scope, limit=50) if e["event_type"] in ("ARP", "GATEWAY")
    ]
    if arp_events:
        for evt in arp_events[:10]:
            st.markdown(
                f"- **[{evt['source_mode']}] [{evt['severity']} - {evt['risk_score']}/100]** "
                f"{evt['title']} — {evt['description']} (`{evt['timestamp']}`)"
            )
    else:
        st.caption("No ARP or Gateway events recorded for this scope.")


def render_dns_analysis(db: DatabaseManager, dns_detector: DNSDetector) -> None:
    """Render DNS Anomaly Detection, Active Lookup, and Trusted DNS Baselines."""
    st.subheader("DNS Anomaly Detection")
    st.info(
        "**Analytical Note:** An unexpected DNS IP change is a **warning indicator**, not proof of DNS spoofing. "
        "CDNs (Cloudflare, Akamai, AWS) and geo-load-balancers legitimately rotate edge IPs. Correlate DNS alerts "
        "with TLS verification and gateway MAC integrity."
    )

    col_lookup, col_base = st.columns([1.05, 1.05])
    with col_lookup:
        st.markdown("#### Active DNS Resolution Check")
        domain_input = st.text_input("Domain Name to Inspect", value="github.com", key="dns_lookup_input")
        if st.button("Resolve & Analyze Domain", type="primary"):
            res = dns_detector.active_dns_lookup(domain_input)
            if "error" in res:
                st.error(res["error"])
            else:
                st.write(f"**Resolved IPs:** `{', '.join(res['resolved_ips'])}`")
                st.write(f"**Expected Baseline:** `{', '.join(res['expected_ips']) if res['expected_ips'] else 'None Configured'}`")
                st.write(f"**Severity:** `{res['severity']}` (Risk Score: **{res['risk_score']}/100**)")
                for r in res["reasons"]:
                    st.markdown(f"- {r}")

    with col_base:
        st.markdown("#### Configure Trusted DNS Baseline")
        b_dom = st.text_input("Domain", placeholder="e.g., portal.college.edu", key="dns_base_dom")
        b_ips = st.text_input("Expected IP(s) comma-separated", placeholder="e.g., 203.0.113.10, 203.0.113.11", key="dns_base_ips")
        if st.button("Save DNS Baseline"):
            ip_list = [x.strip() for x in b_ips.split(",") if x.strip()]
            if b_dom.strip() and ip_list:
                dns_detector.set_domain_baseline(b_dom, ip_list, verified_by_user=True)
                st.success(f"Saved trusted baseline for {b_dom.strip().lower()}.")
            else:
                st.error("Provide both a domain name and at least one IP address.")

    st.markdown("---")
    st.markdown("#### Active Trusted DNS Baselines")
    baselines = dns_detector.get_all_domain_baselines()
    if baselines:
        b_rows = [
            {
                "Domain": dom,
                "Expected IPs": ", ".join(meta["value"]),
                "User Verified": meta["verified_by_user"],
                "Updated (UTC)": meta["updated_at"],
            }
            for dom, meta in sorted(baselines.items())
        ]
        st.dataframe(pd.DataFrame(b_rows), width="stretch", hide_index=True)

    st.markdown("#### Observed DNS Resolution Log")
    scope = st.radio("DNS Log Scope", ["All", config.SOURCE_REAL, config.SOURCE_SIMULATED], horizontal=True, key="dns_scope")
    records = db.get_dns_records(source_mode=scope, limit=100)
    if records:
        df = pd.DataFrame(
            [
                {
                    "Timestamp (UTC)": r["timestamp"],
                    "Source": r["source_mode"],
                    "Domain": r["domain"],
                    "Resolved IPs": ", ".join(r["resolved_ips"]),
                    "Expected IPs": ", ".join(r["expected_ips"]) or "-",
                    "TTL": r["ttl"] if r["ttl"] is not None else "-",
                    "Status": r["status"],
                }
                for r in records
            ]
        )
        st.dataframe(df, width="stretch", hide_index=True)
    else:
        st.caption("No DNS observations logged yet.")


def render_tls_verification(db: DatabaseManager, tls_verifier: TLSVerifier) -> None:
    """Render the separate Active HTTPS/TLS Certificate Verification utility."""
    st.subheader("Active HTTPS / TLS Certificate Verification")
    st.caption(
        "Passive packet sniffing cannot inspect encrypted TLS certificate chains across arbitrary sessions. "
        "This utility performs a dedicated active TLS handshake using Python's `ssl` library to verify "
        "certificate validity, hostname identity, and CA trust."
    )

    c1, c2, c3 = st.columns([1.8, 0.6, 0.8])
    with c1:
        host_input = st.text_input(
            "Target Hostname or URL",
            value=st.session_state.get("tls_target_host", "github.com"),
            placeholder="e.g., github.com or expired.badssl.com",
        )
    with c2:
        port_input = st.number_input("Port", min_value=1, max_value=65535, value=443, step=1)
    with c3:
        st.write("")
        st.write("")
        run_check = st.button("Verify TLS Certificate", type="primary", width="stretch")

    st.write("**Quick Test Targets:**")
    qcols = st.columns(len(config.DEFAULT_TLS_TARGETS))
    for idx, preset in enumerate(config.DEFAULT_TLS_TARGETS):
        if qcols[idx].button(preset, key=f"tls_preset_{preset}", width="stretch"):
            st.session_state["tls_target_host"] = preset
            host_input = preset
            run_check = True

    if run_check:
        with st.spinner(f"Performing TLS handshake with {host_input}:{port_input}..."):
            res = tls_verifier.verify_certificate(host_input, port=int(port_input), source_mode=config.SOURCE_REAL)
        if "error" in res:
            st.error(res["error"])
        else:
            if res["is_valid"] and res["severity"] == config.SEVERITY_NORMAL:
                st.success(
                    f"VALID TLS CERTIFICATE for `{res['hostname']}:{res['port']}` "
                    f"({res['protocol_version']} / {res['cipher_suite']})"
                )
            else:
                st.error(
                    f"TLS ALERT ({res['severity']}, Risk {res['risk_score']}/100) for `{res['hostname']}:{res['port']}`: "
                    f"{res['error_reason'] or '; '.join(res['reasons'])}"
                )

            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Overall Valid", "YES" if res["is_valid"] else "NO")
            m2.metric("Hostname Match", "PASS" if res["hostname_match"] else "FAIL")
            m3.metric("CA Trust Chain", "TRUSTED" if res["chain_trusted"] else "UNTRUSTED")
            m4.metric("Days Remaining", res["days_remaining"] if res["days_remaining"] is not None else "N/A")

            with st.expander("Certificate & Cipher Details", expanded=True):
                st.write(f"**Subject:** `{res['subject'] or 'N/A'}`")
                st.write(f"**Issuer:** `{res['issuer'] or 'N/A'}`")
                st.write(f"**Valid From:** `{res['not_before'] or 'N/A'}` | **Expires:** `{res['not_after'] or 'N/A'}`")
                st.write(f"**SHA-256 Fingerprint:** `{res['sha256_fingerprint'] or 'N/A'}`")
                st.write(f"**Protocol / Cipher:** `{res['protocol_version'] or 'N/A'}` / `{res['cipher_suite'] or 'N/A'}`")
                for reason in res["reasons"]:
                    st.markdown(f"- {reason}")

    st.markdown("---")
    st.subheader("TLS Verification History")
    checks = db.get_tls_checks(limit=50)
    if checks:
        df = pd.DataFrame(
            [
                {
                    "Timestamp (UTC)": t["timestamp"],
                    "Source": t["source_mode"],
                    "Hostname": f"{t['hostname']}:{t['port']}",
                    "Valid": bool(t["is_valid"]),
                    "Hostname Match": bool(t["hostname_match"]),
                    "Chain Trusted": bool(t["chain_trusted"]),
                    "Days Left": t["days_remaining"] if t["days_remaining"] is not None else "-",
                    "Protocol": t["protocol_version"] or "-",
                    "Error": t["error_reason"] or "-",
                }
                for t in checks
            ]
        )
        st.dataframe(df, width="stretch", hide_index=True)
    else:
        st.caption("No TLS verification checks logged yet.")


def render_settings(db: DatabaseManager, arp_detector: ARPDetector, snapshot: Any, capability: Any) -> None:
    """Render Settings, Baselines, Risk Scoring Reference, and Maintenance tools."""
    st.subheader("Settings & System Diagnostics")

    col1, col2 = st.columns(2)
    with col1:
        st.markdown("#### Trusted Gateway Baseline")
        cur = arp_detector.get_trusted_gateway()
        gw_ip = cur["value"]["gateway_ip"] if cur else snapshot.gateway_ip
        gw_mac = cur["value"]["gateway_mac"] if cur else snapshot.gateway_mac
        in_ip = st.text_input("Default Gateway IP", value=gw_ip, key="set_gw_ip")
        in_mac = st.text_input("Default Gateway MAC", value=gw_mac, key="set_gw_mac")
        if st.button("Save Verified Gateway Baseline", type="primary"):
            if in_ip.strip() and in_mac.strip() and in_mac.lower() != "unavailable":
                arp_detector.set_trusted_gateway(in_ip, in_mac, verified_by_user=True)
                st.success(f"Verified gateway baseline updated: {in_ip} -> {in_mac}")
            else:
                st.error("Please enter valid IP and MAC addresses.")

    with col2:
        st.markdown("#### Packet Capture Environment Diagnostics")
        st.write(f"**Scapy Installed:** `{capability.scapy_installed}`")
        st.write(f"**Npcap Driver Installed (Windows):** `{capability.npcap_installed}`")
        st.write(f"**Administrator / Root Privileges:** `{capability.is_admin}`")
        st.write(f"**Live Capture Ready:** `{capability.available}`")
        st.caption(f"{capability.reason} {capability.recommendation}")

    st.markdown("---")
    st.markdown("#### Transparent Risk Scoring Model")
    st.caption(
        f"Thresholds: Normal (0–{config.RISK_THRESHOLD_SUSPICIOUS - 1}), "
        f"Suspicious ({config.RISK_THRESHOLD_SUSPICIOUS}–{config.RISK_THRESHOLD_HIGH_RISK - 1}), "
        f"High Risk ({config.RISK_THRESHOLD_HIGH_RISK}–100)."
    )
    weight_df = pd.DataFrame(
        [{"Indicator Key": k, "Risk Points": v} for k, v in config.RISK_WEIGHTS.items()]
    )
    st.dataframe(weight_df, width="stretch", hide_index=True)

    st.markdown("---")
    st.markdown("#### Database Maintenance")
    m1, m2 = st.columns(2)
    with m1:
        if st.button("Clear Demo (SIMULATED) Events Only", width="stretch"):
            counts = db.clear_demo_events()
            st.success(f"Removed simulated records: {counts}")
    with m2:
        if st.button("Clear ALL Event Logs (Keep Baselines)", width="stretch"):
            db.clear_all_events()
            st.warning("Cleared all event logs while retaining trusted baselines.")


def render_demo_mode(db: DatabaseManager, demo_sim: DemoSimulator) -> None:
    """Render the Safe Demonstration Mode page for faculty presentations."""
    st.subheader("Safe Demonstration Mode (Faculty Presentation Ready)")
    st.info(
        "All actions in this section generate controlled test events labeled **[SIMULATED]**. "
        "No malicious packets are transmitted on the network, and administrator privileges are not required."
    )

    b1, b2, b3 = st.columns(3)
    with b1:
        if st.button("1. Simulate Normal Network Activity", type="primary", width="stretch"):
            res = demo_sim.simulate_normal_activity()
            st.success(res["summary"])
    with b2:
        if st.button("2. Simulate Suspicious ARP Mapping Change", width="stretch"):
            res = demo_sim.simulate_suspicious_arp_change()
            st.warning(res["summary"])
    with b3:
        if st.button("3. Simulate DNS Anomaly", width="stretch"):
            res = demo_sim.simulate_dns_anomaly()
            st.warning(res["summary"])

    b4, b5, b6 = st.columns(3)
    with b4:
        use_live_badssl = st.checkbox("Use live badssl.com check (requires internet)", value=False, key="demo_badssl")
        if st.button("4. Test Invalid TLS Certificate", width="stretch"):
            target = "expired.badssl.com" if use_live_badssl else None
            res = demo_sim.simulate_invalid_tls_certificate(live_host=target)
            msg = res.get("summary") or f"Tested {res.get('hostname')} (Severity: {res.get('severity')}, Score: {res.get('risk_score')})"
            st.error(msg)
    with b5:
        st.write("")
        if st.button("5. Clear Demo Events", width="stretch"):
            counts = demo_sim.clear_demo_events()
            st.success(f"Cleared SIMULATED records: {counts}")
    with b6:
        st.write("")
        if st.button("Run Full Multi-Vector Demo Sequence", width="stretch"):
            demo_sim.clear_demo_events()
            demo_sim.simulate_normal_activity()
            demo_sim.simulate_suspicious_arp_change()
            demo_sim.simulate_dns_anomaly()
            demo_sim.simulate_invalid_tls_certificate()
            st.success("Full multi-vector MITM demonstration sequence executed (ARP + DNS + TLS + Correlation).")

    st.markdown("---")
    st.subheader("Live Preview of SIMULATED Events")
    sim_events = db.get_events(source_mode=config.SOURCE_SIMULATED, limit=30)
    if not sim_events:
        st.caption("No SIMULATED events currently stored. Click any simulation button above.")
    else:
        for evt in sim_events:
            st.markdown(
                f"""
                <div class="event-card">
                    <div class="event-header">
                        <span><span class="sentinel-badge badge-sim">SIMULATED</span>
                        <span class="sentinel-badge {'badge-high' if evt['severity']==config.SEVERITY_HIGH_RISK else ('badge-suspicious' if evt['severity']==config.SEVERITY_SUSPICIOUS else 'badge-normal')}">{evt['severity']}</span>
                        &nbsp;<strong>{evt['title']}</strong></span>
                        <span class="event-meta">Score: {evt['risk_score']}/100 &nbsp;|&nbsp; {evt['timestamp']}</span>
                    </div>
                    <div class="event-desc">{evt['description']}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )


def main() -> None:
    _init_services()

    db: DatabaseManager = st.session_state["db"]
    analyzer: ThreatAnalyzer = st.session_state["analyzer"]
    arp_detector: ARPDetector = st.session_state["arp_detector"]
    dns_detector: DNSDetector = st.session_state["dns_detector"]
    tls_verifier: TLSVerifier = st.session_state["tls_verifier"]
    demo_sim: DemoSimulator = st.session_state["demo_sim"]
    monitor: LivePacketMonitor = st.session_state["monitor"]
    snapshot = st.session_state["network_snapshot"]
    capability = check_capture_capability()

    # Sidebar Navigation
    with st.sidebar:
        logo_path = Path(config.LOGO_PATH)
        if logo_path.exists():
            st.image(str(logo_path), width=110)
        st.title(config.APP_NAME)
        st.caption(config.APP_SUBTITLE)

        nav_sections = [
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
        selected_page = st.radio("Navigation", nav_sections, key="nav_radio")

        st.markdown("---")
        source_filter = st.selectbox(
            "Overview Data Scope",
            ["All", config.SOURCE_REAL, config.SOURCE_SIMULATED],
            key="global_scope",
        )
        if st.button("Refresh Dashboard", width="stretch"):
            st.session_state["network_snapshot"] = collect_network_snapshot()
            st.rerun()

        st.markdown("---")
        stats = monitor.get_stats()
        st.caption(
            f"**Capture:** {'RUNNING' if stats['is_running'] else 'STOPPED'}  \n"
            f"**Local IP:** `{snapshot.local_ip}`  \n"
            f"**Gateway:** `{snapshot.gateway_ip}`  \n"
            f"**Version:** `v{config.APP_VERSION}`"
        )

    # Top Title Bar
    st.markdown(f"# 🛡️ {config.APP_NAME}")
    st.caption(f"{config.APP_SUBTITLE} • Network & Wireless Security Academic Project")

    if selected_page == "Overview":
        render_overview(db, analyzer, snapshot, monitor, capability, source_filter=source_filter)
    elif selected_page == "Live Network Monitoring":
        render_live_monitoring(db, arp_detector, monitor, capability, snapshot)
    elif selected_page == "ARP Detection":
        render_arp_detection(db, arp_detector, snapshot)
    elif selected_page == "DNS Analysis":
        render_dns_analysis(db, dns_detector)
    elif selected_page == "TLS Verification":
        render_tls_verification(db, tls_verifier)
    elif selected_page == "Security Alerts":
        render_security_alerts(db)
    elif selected_page == "Event History":
        render_event_history(db)
    elif selected_page == "Settings":
        render_settings(db, arp_detector, snapshot, capability)
    elif selected_page == "Demo Mode":
        render_demo_mode(db, demo_sim)


if __name__ == "__main__":
    main()
