"""Global configuration, theme tokens, and detection thresholds for MITM Sentinel."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
ASSETS_DIR = BASE_DIR / "assets"
DB_PATH = DATA_DIR / "mitm_sentinel.db"
SCHEMA_PATH = BASE_DIR / "database" / "schema.sql"
LOGO_PATH = ASSETS_DIR / "logo.png"

APP_NAME = "MITM Sentinel"
APP_SUBTITLE = "Man-in-the-Middle Attack Detection and Prevention System"
APP_VERSION = "1.0.0"

# Severity and source constants
SEVERITY_NORMAL = "Normal"
SEVERITY_SUSPICIOUS = "Suspicious"
SEVERITY_HIGH_RISK = "High Risk"

SOURCE_REAL = "REAL"
SOURCE_SIMULATED = "SIMULATED"

# Transparent risk scoring thresholds (0 - 100)
RISK_THRESHOLD_SUSPICIOUS = 35
RISK_THRESHOLD_HIGH_RISK = 70

# Risk weights for transparent scoring
RISK_WEIGHTS = {
    "gateway_mac_mismatch_verified": 75,
    "gateway_mac_change_unverified": 55,
    "arp_duplicate_mac_multi_ip": 75,
    "arp_rapid_flapping": 70,
    "arp_single_host_mac_change": 40,
    "arp_gratuitous_burst": 35,
    "dns_unexpected_ip_baseline": 48,
    "dns_private_ip_for_public_domain": 65,
    "dns_low_ttl_with_change": 15,
    "tls_untrusted_chain": 80,
    "tls_hostname_mismatch": 85,
    "tls_expired": 80,
    "tls_expiring_soon": 35,
    "tls_connection_error": 40,
    "multi_vector_correlation_bonus": 20,
}

# Default trusted DNS baselines (fully editable in Settings / DNS Analysis)
DEFAULT_DNS_BASELINES = {
    "github.com": ["140.82.121.3", "140.82.121.4", "20.207.73.82"],
    "google.com": ["142.250.190.46", "142.250.183.14", "172.217.160.142"],
    "cloudflare.com": ["104.16.132.229", "104.16.133.229"],
    "portal.college.edu": ["203.0.113.10"],
}

# Default hosts for quick TLS inspection
DEFAULT_TLS_TARGETS = [
    "github.com",
    "google.com",
    "python.org",
    "expired.badssl.com",
    "wrong.host.badssl.com",
    "self-signed.badssl.com",
]

# Dark navy cybersecurity theme with cyan accents
THEME = {
    "bg_primary": "#060D1F",
    "bg_secondary": "#0B1630",
    "bg_card": "#101E3D",
    "bg_elevated": "#16284F",
    "border": "#1E3A5F",
    "accent_cyan": "#00E5FF",
    "accent_teal": "#14B8A6",
    "accent_blue": "#38BDF8",
    "text_primary": "#E6F1FF",
    "text_secondary": "#94A3B8",
    "status_normal": "#10B981",
    "status_suspicious": "#F59E0B",
    "status_high_risk": "#EF4444",
    "badge_simulated": "#A855F7",
    "badge_real": "#06B6D4",
}
