# 🛡️ MITM Sentinel – Man-in-the-Middle Attack Detection and Prevention System

> **Subject:** Network and Wireless Security  
> **Academic Program:** B.Tech Artificial Intelligence and Data Science (Third Year Mini Project)  
> **Tech Stack:** Python • Scapy • Streamlit • SQLite • Pandas • Plotly • Socket/SSL • Wireshark & Npcap

---

## 1. Project Introduction

**MITM Sentinel** is a modular, defensive network security monitoring and threat-analysis system designed to detect potential **Man-in-the-Middle (MITM)** attack indicators across Layer 2 (ARP), Layer 3/7 (DNS), and Transport Layer Security (HTTPS/TLS).

Unlike opaque black-box security tools, MITM Sentinel provides a **transparent risk-scoring engine**, correlates multiple independent network anomalies before elevating severity, clearly distinguishes **real network telemetry** from **controlled simulated demonstrations**, and presents all findings in an interactive dark-themed cybersecurity dashboard built with Streamlit and Plotly.

> **Ethical & Legal Scope:** MITM Sentinel is strictly a **defensive monitoring and verification system**. Packet capture must only be performed on networks for which the user holds explicit authorization. No offensive packet injection, credential interception, or third-party exploitation is implemented.

---

## 2. Problem Statement

Public Wi-Fi hotspots, campus wireless networks, and shared local area networks (LANs) are susceptible to Man-in-the-Middle attacks such as ARP cache poisoning, rogue gateway impersonation, DNS spoofing, and TLS interception. Standard operating systems rarely alert end users immediately when a default gateway's MAC address silently changes or when multiple anomalies occur simultaneously across network layers. Furthermore, relying on a single ambiguous signal (such as a legitimate CDN IP rotation or DHCP lease change) often creates high false-positive rates.

There is a need for an accessible, transparent, multi-vector detection and verification tool that monitors host network health, verifies TLS identities actively, explains why an alert was raised, and supports safe classroom demonstrations without administrative privileges.

---

## 3. Objectives

1. **Host & Network Discovery:** Automatically detect the host's local IP address, default gateway IP/MAC, active interfaces, and OS ARP cache, while letting the user verify and lock a trusted gateway baseline.
2. **ARP Spoofing & Gateway Monitoring:** Inspect ARP packets (via Scapy) and OS ARP tables to spot unexpected IP-to-MAC changes, duplicate MACs claiming multiple IPs, and gateway MAC changes.
3. **DNS Anomaly Detection:** Monitor DNS responses and perform active DNS lookups against configurable expected IP baselines while noting that unexpected DNS changes are warning indicators rather than standalone proof of spoofing.
4. **Active HTTPS/TLS Verification:** Implement a dedicated active SSL/TLS inspection utility that verifies certificate validity, hostname identity, expiration, and CA trust chains.
5. **Transparent Threat Correlation:** Score indicators from `0–100`, categorize events into **Normal**, **Suspicious**, and **High Risk**, list benign alternatives, and correlate multi-vector events.
6. **Interactive Dashboard & Safe Demo Mode:** Deliver a 9-section Streamlit dashboard with SQLite persistence and a completely safe, admin-free **Demo Mode** for academic evaluation.

---

## 4. Existing System

Traditional or basic student/open-source monitoring approaches typically suffer from one or more of the following drawbacks:
- **Single-Layer Focus:** Tools like `arpwatch` check ARP mappings alone without correlating DNS or TLS anomalies.
- **Command-Line Only:** Utilities such as `tcpdump` or raw `arp -a` require manual interpretation and provide no persistent historical logs or visual risk summaries.
- **High False Positives:** Naive detectors immediately label any MAC or DNS IP change as a confirmed attack, ignoring legitimate router failovers, dual-adapter laptops, or CDN GeoDNS edge rotation.
- **Admin Lock-In:** Many packet-analysis scripts crash outright if Npcap or Administrator privileges are absent, making classroom demos difficult on restricted college lab systems.

---

## 5. Proposed System

**MITM Sentinel** addresses these limitations through a layered, fault-tolerant architecture:
- **Graceful Degradation:** Detects whether Scapy, Npcap, and Administrator privileges are available. If raw capture is unavailable, the system never crashes—it seamlessly supports **OS ARP Cache scanning**, **Active DNS lookups**, **Active TLS verification**, and **Safe Demo Mode**.
- **Multi-Vector Correlation Engine:** Evaluates ARP, Gateway, DNS, and TLS signals using explicit point weights and elevates correlated anomalies only when independent layers trigger together.
- **Strict Data Provenance (`REAL` vs. `SIMULATED`):** Every database record, chart marker, and alert badge explicitly distinguishes live host observations from simulated demonstration events.
- **Actionable Explanations:** Every alert explains *why* points were awarded, lists plausible *benign explanations*, and suggests *recommended verification steps*.

---

## 6. Research Gap

| Area | Typical Existing Tools | MITM Sentinel Approach |
| :--- | :--- | :--- |
| **Alert Explainability** | Binary "Attack / Safe" alerts | Explicit weighted scoring (`0–100`) + benign alternatives |
| **Cross-Layer Awareness** | Isolated ARP or DNS scripts | Time-window correlation across ARP, Gateway, DNS, and TLS |
| **Encrypted Traffic** | Claims passive sniffing reads HTTPS certs | Uses a dedicated **active** Python `ssl` handshake verifier |
| **Academic Usability** | Requires live attack or root privileges | Built-in **Safe Demo Mode** + isolated `SIMULATED` labeling |

---

## 7. Key Features

- **Real-Time & OS-Level Network Discovery:** Local IP, Default Gateway IP/MAC, interface status, and `arp -a` inspection.
- **Trusted Baseline Management:** Save and user-verify expected Gateway MAC and domain-to-IP DNS baselines.
- **Scapy Live Packet Capture (Optional Elevated Mode):** Background sniffing for ARP (`who-has` / `is-at`) and DNS (`UDP/53`) packets with safe start/stop controls.
- **Active TLS Certificate Verifier:** Inspects CA trust chain, hostname match, expiry dates, SHA-256 fingerprint, TLS version, and cipher suite.
- **9-Section Interactive Dashboard:** Overview, Live Network Monitoring, ARP Detection, DNS Analysis, TLS Verification, Security Alerts, Event History (CSV/JSON export), Settings, and Demo Mode.
- **SQLite Persistence:** Thread-safe local database storing events, ARP mappings, DNS records, TLS checks, and baselines.

---

## 8. Technologies Used

- **Python 3.10+** — Core application logic, sockets, threading, and modular architecture
- **Scapy** — Live ARP and DNS packet capture and protocol dissection
- **Streamlit** — Interactive multi-page web dashboard
- **SQLite (`sqlite3`)** — Lightweight embedded relational database with WAL mode
- **Pandas** — Tabular log processing and CSV export
- **Plotly** — Interactive dark-themed gauge, donut, bar, and timeline charts
- **`psutil` & `socket` / `ssl`** — Interface inspection, routing/ARP queries, DNS lookups, and TLS verification
- **Wireshark & Npcap** — Windows packet capture driver support and manual packet validation
- **Pytest** — Automated unit and integration testing

---

## 9. System Architecture

```text
+-----------------------------------------------------------------------+
|                     STREAMLIT CYBERSECURITY DASHBOARD                 |
|  Overview | Live Monitor | ARP | DNS | TLS | Alerts | History | Demo  |
+-----------------------------------+-----------------------------------+
                                    |
        +---------------------------+---------------------------+
        |                           |                           |
        v                           v                           v
+---------------+         +-------------------+       +-------------------+
| Network Info  |         | Detection Modules |       | Safe Demo Mode    |
| & Scapy Sniff |-------->| - ARPDetector     |<------| DemoSimulator     |
| (network/)    |         | - DNSDetector     |       | (SIMULATED label) |
+---------------+         | - TLSVerifier     |       +-------------------+
                          +---------+---------+
                                    |
                                    v
                      +---------------------------+
                      | ThreatAnalyzer            |
                      | - Transparent Risk Score  |
                      | - Multi-Vector Correlator |
                      +-------------+-------------+
                                    |
                                    v
                      +---------------------------+
                      | DatabaseManager (SQLite)  |
                      | security_events, baselines|
                      | arp_mappings, dns, tls    |
                      +---------------------------+
```

---

## 10. Detection Modules Explained (Simple Guide for Project Report)

### Module 1: Network Information Collection (`network/network_info.py`)
Collects the computer's local IP address, active network interfaces (`psutil`), default gateway IP (from Windows `route print 0.0.0.0` / `ipconfig`), and gateway MAC address (from `arp -a`). It stores a **Trusted Gateway Baseline** so future observations can be compared against a known-good router identity.

### Module 2: ARP Spoofing Detection (`detection/arp_detector.py`)
ARP (Address Resolution Protocol) maps IP addresses to hardware MAC addresses on a LAN. In an ARP spoofing attack, an attacker sends forged ARP replies claiming to own the gateway's IP. This module watches IP-to-MAC mappings, checks whether the gateway's MAC changed from its trusted baseline, checks if a single MAC address is claiming multiple IPs, and detects rapid MAC flapping. A single LAN host change is treated as *Suspicious* (since DHCP or Wi-Fi roaming can cause it), whereas a verified gateway MAC conflict raises a *High Risk* alert.

### Module 3: DNS Anomaly Detection (`detection/dns_detector.py`)
DNS translates domain names (like `github.com`) into IP addresses. This module compares observed or resolved domain IPs against configurable trusted baselines and checks whether a public domain unexpectedly resolves to a private/local IP address (such as `192.168.x.x`). It explicitly treats an unexpected DNS change as a **warning indicator**, not standalone proof of spoofing, because CDNs and cloud load balancers routinely rotate IPs.

### Module 4: Active TLS Certificate Verification (`detection/tls_verifier.py`)
Because HTTPS traffic is encrypted, passive packet capture cannot read and validate arbitrary TLS trust chains across the wire. Instead, MITM Sentinel runs a **separate active check** using Python's `ssl` and `socket` libraries. It connects to a user-specified hostname, checks whether the certificate is signed by a trusted Certificate Authority (CA), confirms the hostname matches the certificate's Subject Alternative Name (SAN), checks expiry dates, and logs the SHA-256 fingerprint. Invalid, expired, self-signed, or mismatched certificates immediately generate a High Risk alert.

### Module 5: Transparent Threat Analysis (`detection/threat_analyzer.py`)
Combines findings from all modules into a transparent **0–100 Risk Score**:
- **0 – 34:** `Normal`
- **35 – 69:** `Suspicious`
- **70 – 100:** `High Risk`

If two or more independent layers (for example, Gateway/ARP + DNS or DNS + TLS) raise anomalies within a 10-minute window, the analyzer logs a **Correlated Multi-Vector MITM Risk** alert.

---

## 11. Project Folder Structure

```text
MITM-Sentinel/
│
├── app.py                      # Main Streamlit application & 9-section UI
├── config.py                   # Theme tokens, risk weights, default baselines
├── requirements.txt            # Python package dependencies
├── README.md                   # Complete academic & technical documentation
├── .gitignore                  # Excludes venvs, caches, local DBs, secrets
│
├── .streamlit/
│   └── config.toml             # Dark navy + cyan Streamlit theme configuration
│
├── detection/
│   ├── __init__.py
│   ├── arp_detector.py         # ARP spoofing & gateway MAC baseline detector
│   ├── dns_detector.py         # DNS anomaly & baseline comparison engine
│   ├── tls_verifier.py         # Active HTTPS/TLS certificate verifier
│   └── threat_analyzer.py      # Risk scoring & multi-vector correlation
│
├── network/
│   ├── __init__.py
│   ├── network_info.py         # Local IP, gateway IP/MAC, interfaces, OS ARP cache
│   └── packet_capture.py       # Safe Scapy sniffer with Npcap & admin checks
│
├── database/
│   ├── __init__.py
│   ├── db_manager.py           # Thread-safe SQLite CRUD & demo cleanup
│   └── schema.sql              # Relational schema & indexes
│
├── dashboard/
│   ├── __init__.py
│   ├── overview.py             # Overview & Live Monitoring views
│   ├── alerts.py               # Security Alerts & Event History views
│   └── visualizations.py       # Plotly gauge, donut, bar, and timeline charts
│
├── demo/
│   ├── __init__.py
│   └── demo_simulator.py       # Safe SIMULATED attack & normal activity generator
│
├── tests/
│   ├── __init__.py
│   ├── conftest.py
│   ├── test_arp.py
│   ├── test_dns.py
│   ├── test_tls.py
│   ├── test_database.py
│   └── test_demo_and_correlation.py
│
└── assets/
    └── logo.png                # Custom cybersecurity shield logo
```

---

## 12. Windows Installation & Execution Instructions

### Prerequisites
- **Python 3.10 or higher** (tested on Python 3.13)
- *(Optional for live raw packet capture)* **Npcap** from [npcap.com](https://npcap.com/) installed with *WinPcap API-compatible mode*, plus **Wireshark** for independent packet validation.

### Step 1: Clone the Repository
```powershell
git clone https://github.com/shriyeah2-lgtm/MITM-Sentinel.git
cd MITM-Sentinel
```

### Step 2: Create & Activate a Virtual Environment (Recommended)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Step 3: Install Dependencies
```powershell
pip install -r requirements.txt
```

### Step 4: Run the Application
```powershell
streamlit run app.py
# Or, if Python Scripts directory is not on your Windows PATH:
python -m streamlit run app.py
```
Or simply double-click **`Start-MITM-Sentinel.bat`** on Windows.
The dashboard will open automatically in your browser at `http://localhost:8501`.

### Optional: Deploy Online via Streamlit Community Cloud
1. Sign in at [share.streamlit.io](https://share.streamlit.io/) with your GitHub account (`shriyeah2-lgtm`).
2. Click **Create app** → **Yup, I have an app**.
3. Select Repository: `shriyeah2-lgtm/MITM-Sentinel`, Branch: `main`, Main file path: `app.py`.
4. Click **Deploy!** to get a shareable public URL (supports Demo Mode, Active DNS Lookups, and Active TLS Verification; local LAN sniffing requires running locally on your machine).

> **Note on Live Packet Capture:** To use Scapy live sniffing on Windows, launch PowerShell **as Administrator** and ensure **Npcap** is installed. Without Administrator rights, the dashboard still launches cleanly and supports OS ARP cache inspection, Active DNS/TLS checks, and Safe Demo Mode.

---

## 13. How to Use Safe Demo Mode (Faculty Presentation Guide)

1. Open **Demo Mode** from the left sidebar.
2. Click **1. Simulate Normal Network Activity** to show healthy baseline ARP, DNS, and TLS checks (`Normal`, Score `0/100`).
3. Click **2. Simulate Suspicious ARP Mapping Change** to demonstrate gateway MAC impersonation and duplicate-MAC detection (`High Risk`).
4. Click **3. Simulate DNS Anomaly** to demonstrate a trusted domain unexpectedly resolving to a private LAN IP.
5. Click **4. Test Invalid TLS Certificate** to demonstrate detection of an untrusted/self-signed certificate with a hostname mismatch (or enable the live `badssl.com` checkbox when connected to the internet).
6. Inspect the **Overview**, **Security Alerts**, and **Event History** tabs to show the **Correlated Multi-Vector MITM Risk** alert, Plotly charts, and `[SIMULATED]` badges.
7. Click **5. Clear Demo Events** to cleanly reset all simulated records without affecting real monitoring logs or saved baselines.

---

## 14. Testing Instructions

Run the complete automated test suite using `pytest`:

```powershell
pytest -v
# Or, if Python Scripts directory is not on your Windows PATH:
python -m pytest -v
```

The test suite verifies:
- SQLite event storage, filtering, and demo-only cleanup (`tests/test_database.py`)
- Gateway MAC baseline checks, single-host vs. duplicate-MAC ARP logic (`tests/test_arp.py`)
- DNS baseline comparison and private-IP-for-public-domain alerts (`tests/test_dns.py`)
- Active TLS hostname/chain/expiry validation logic (`tests/test_tls.py`)
- End-to-end Demo Mode and multi-vector correlation (`tests/test_demo_and_correlation.py`)
- Automated Streamlit UI rendering across all 9 dashboard pages and Demo Mode controls (`tests/test_streamlit_ui.py`)

---

## 15. Limitations

1. **Encrypted Traffic Scope:** Passive packet capture cannot decrypt TLS payloads or inspect arbitrary HTTPS certificates on the wire; certificate verification must be performed actively on target hostnames.
2. **Privileges & Driver Dependency:** Raw Layer-2/Layer-3 packet sniffing via Scapy requires Npcap and Administrator privileges on Windows (though OS ARP cache scanning and Demo Mode work without them).
3. **Dynamic Cloud/CDN IPs:** Static DNS baselines may flag legitimate CDN edge IP changes if applied to large multi-region cloud services without updating expected IP ranges.
4. **No Active Blocking:** MITM Sentinel is a detection, verification, and alerting system; it does not automatically inject defensive ARP packets or modify system firewall rules.

---

## 16. Future Enhancements

- **Automated MAC OUI Vendor Lookup:** Identify hardware manufacturers (Cisco, TP-Link, Intel, etc.) for every observed MAC address.
- **Email / Webhook Alerting:** Send real-time notifications via Slack, Discord, or SMTP when High Risk multi-vector correlation triggers.
- **Machine Learning Anomaly Baseline:** Train an unsupervised model (Isolation Forest) on ARP inter-arrival rates and DNS TTL distributions.
- **PCAP Import & Export:** Allow offline inspection of `.pcap` / `.pcapng` files captured in Wireshark directly inside the dashboard.
