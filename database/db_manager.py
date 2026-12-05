"""Thread-safe SQLite database manager for MITM Sentinel."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import config


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class DatabaseManager:
    """Manages SQLite persistence for security events, baselines, ARP, DNS, and TLS checks."""

    def __init__(self, db_path: Optional[Path | str] = None, schema_path: Optional[Path | str] = None) -> None:
        self.db_path = Path(db_path) if db_path else config.DB_PATH
        self.schema_path = Path(schema_path) if schema_path else config.SCHEMA_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def init_db(self) -> None:
        """Create tables and indexes from schema.sql if they do not exist."""
        schema_sql = self.schema_path.read_text(encoding="utf-8")
        with self._connect() as conn:
            conn.executescript(schema_sql)

    # ------------------------------------------------------------------
    # Security Events
    # ------------------------------------------------------------------
    def log_event(
        self,
        event_type: str,
        severity: str,
        risk_score: int,
        title: str,
        description: str,
        reasons: Optional[List[str]] = None,
        source_mode: str = config.SOURCE_REAL,
        source_ip: Optional[str] = None,
        source_mac: Optional[str] = None,
        target_host: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        timestamp: Optional[str] = None,
    ) -> int:
        """Insert a security event and return its row ID."""
        ts = timestamp or utc_now_iso()
        mode = source_mode if source_mode in (config.SOURCE_REAL, config.SOURCE_SIMULATED) else config.SOURCE_REAL
        clamped_score = max(0, min(100, int(risk_score)))
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO security_events (
                    timestamp, event_type, severity, risk_score, source_mode,
                    title, description, reasons, source_ip, source_mac, target_host, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    event_type,
                    severity,
                    clamped_score,
                    mode,
                    title,
                    description,
                    json.dumps(reasons or []),
                    source_ip,
                    source_mac,
                    target_host,
                    json.dumps(details or {}),
                ),
            )
            return int(cur.lastrowid)

    def get_events(
        self,
        event_type: Optional[str] = None,
        severity: Optional[str] = None,
        source_mode: Optional[str] = None,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        """Query security events with optional filters, ordered newest first."""
        clauses: List[str] = []
        params: List[Any] = []
        if event_type and event_type != "All":
            clauses.append("event_type = ?")
            params.append(event_type)
        if severity and severity != "All":
            clauses.append("severity = ?")
            params.append(severity)
        if source_mode and source_mode != "All":
            clauses.append("source_mode = ?")
            params.append(source_mode)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM security_events {where_sql} ORDER BY id DESC LIMIT ?"
        params.append(int(limit))

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        results: List[Dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["reasons"] = json.loads(item.get("reasons") or "[]")
            item["details"] = json.loads(item.get("details_json") or "{}")
            results.append(item)
        return results

    def get_event_summary(self, source_mode: Optional[str] = None) -> Dict[str, Any]:
        """Return aggregate event counts by severity and type."""
        where_sql = "WHERE source_mode = ?" if source_mode in (config.SOURCE_REAL, config.SOURCE_SIMULATED) else ""
        params = [source_mode] if where_sql else []

        with self._connect() as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM security_events {where_sql}", params).fetchone()[0]
            sev_rows = conn.execute(
                f"SELECT severity, COUNT(*) AS cnt FROM security_events {where_sql} GROUP BY severity",
                params,
            ).fetchall()
            type_rows = conn.execute(
                f"SELECT event_type, COUNT(*) AS cnt FROM security_events {where_sql} GROUP BY event_type",
                params,
            ).fetchall()
            max_risk_row = conn.execute(
                f"SELECT COALESCE(MAX(risk_score), 0) FROM security_events {where_sql}",
                params,
            ).fetchone()

        by_severity = {r["severity"]: r["cnt"] for r in sev_rows}
        by_type = {r["event_type"]: r["cnt"] for r in type_rows}
        return {
            "total": total,
            "normal": by_severity.get(config.SEVERITY_NORMAL, 0),
            "suspicious": by_severity.get(config.SEVERITY_SUSPICIOUS, 0),
            "high_risk": by_severity.get(config.SEVERITY_HIGH_RISK, 0),
            "by_severity": by_severity,
            "by_type": by_type,
            "max_risk_score": int(max_risk_row[0]) if max_risk_row else 0,
        }

    # ------------------------------------------------------------------
    # ARP Mappings
    # ------------------------------------------------------------------
    def upsert_arp_mapping(
        self,
        ip_address: str,
        mac_address: str,
        vendor_or_role: str = "",
        is_gateway: bool = False,
        is_trusted: bool = False,
        source_mode: str = config.SOURCE_REAL,
        increment_change: bool = False,
    ) -> Dict[str, Any]:
        """Insert or update an IP-to-MAC mapping and return previous & current state."""
        now = utc_now_iso()
        mac_norm = mac_address.lower().strip()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM arp_mappings WHERE ip_address = ? AND source_mode = ?",
                (ip_address, source_mode),
            ).fetchone()

            if existing is None:
                conn.execute(
                    """
                    INSERT INTO arp_mappings (
                        ip_address, mac_address, vendor_or_role, is_gateway, is_trusted,
                        source_mode, first_seen, last_seen, change_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        ip_address,
                        mac_norm,
                        vendor_or_role,
                        int(is_gateway),
                        int(is_trusted),
                        source_mode,
                        now,
                        now,
                    ),
                )
                return {"changed": False, "previous_mac": None, "current_mac": mac_norm, "change_count": 0}

            prev_mac = existing["mac_address"].lower()
            changed = prev_mac != mac_norm
            new_count = existing["change_count"] + (1 if (changed or increment_change) else 0)
            conn.execute(
                """
                UPDATE arp_mappings
                SET mac_address = ?,
                    vendor_or_role = CASE WHEN ? != '' THEN ? ELSE vendor_or_role END,
                    is_gateway = MAX(is_gateway, ?),
                    is_trusted = CASE WHEN ? = 1 THEN 1 ELSE is_trusted END,
                    last_seen = ?,
                    change_count = ?
                WHERE ip_address = ? AND source_mode = ?
                """,
                (
                    mac_norm,
                    vendor_or_role,
                    vendor_or_role,
                    int(is_gateway),
                    int(is_trusted),
                    now,
                    new_count,
                    ip_address,
                    source_mode,
                ),
            )
            return {
                "changed": changed,
                "previous_mac": prev_mac,
                "current_mac": mac_norm,
                "change_count": new_count,
            }

    def get_arp_mappings(self, source_mode: Optional[str] = None) -> List[Dict[str, Any]]:
        """Retrieve observed ARP IP-to-MAC mappings."""
        with self._connect() as conn:
            if source_mode and source_mode != "All":
                rows = conn.execute(
                    "SELECT * FROM arp_mappings WHERE source_mode = ? ORDER BY is_gateway DESC, last_seen DESC",
                    (source_mode,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM arp_mappings ORDER BY is_gateway DESC, last_seen DESC"
                ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # DNS Records
    # ------------------------------------------------------------------
    def log_dns_record(
        self,
        domain: str,
        resolved_ips: List[str],
        expected_ips: Optional[List[str]] = None,
        ttl: Optional[int] = None,
        status: str = config.SEVERITY_NORMAL,
        source_mode: str = config.SOURCE_REAL,
        notes: str = "",
    ) -> int:
        """Record a DNS resolution observation."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO dns_records (
                    timestamp, domain, resolved_ips, expected_ips, ttl, status, source_mode, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    utc_now_iso(),
                    domain.lower().strip("."),
                    json.dumps(resolved_ips),
                    json.dumps(expected_ips or []),
                    ttl,
                    status,
                    source_mode,
                    notes,
                ),
            )
            return int(cur.lastrowid)

    def get_dns_records(self, source_mode: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Return recent DNS observation records."""
        with self._connect() as conn:
            if source_mode and source_mode != "All":
                rows = conn.execute(
                    "SELECT * FROM dns_records WHERE source_mode = ? ORDER BY id DESC LIMIT ?",
                    (source_mode, int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM dns_records ORDER BY id DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
        results: List[Dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["resolved_ips"] = json.loads(item["resolved_ips"])
            item["expected_ips"] = json.loads(item["expected_ips"])
            results.append(item)
        return results

    # ------------------------------------------------------------------
    # TLS Checks
    # ------------------------------------------------------------------
    def log_tls_check(
        self,
        hostname: str,
        port: int,
        is_valid: bool,
        hostname_match: bool,
        chain_trusted: bool,
        issuer: str = "",
        subject: str = "",
        not_before: str = "",
        not_after: str = "",
        days_remaining: Optional[int] = None,
        sha256_fingerprint: str = "",
        protocol_version: str = "",
        cipher_suite: str = "",
        error_reason: str = "",
        source_mode: str = config.SOURCE_REAL,
    ) -> int:
        """Persist a TLS certificate inspection result."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO tls_checks (
                    timestamp, hostname, port, is_valid, hostname_match, chain_trusted,
                    issuer, subject, not_before, not_after, days_remaining,
                    sha256_fingerprint, protocol_version, cipher_suite, error_reason, source_mode
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    utc_now_iso(),
                    hostname.strip(),
                    int(port),
                    int(is_valid),
                    int(hostname_match),
                    int(chain_trusted),
                    issuer,
                    subject,
                    not_before,
                    not_after,
                    days_remaining,
                    sha256_fingerprint,
                    protocol_version,
                    cipher_suite,
                    error_reason,
                    source_mode,
                ),
            )
            return int(cur.lastrowid)

    def get_tls_checks(self, source_mode: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Return recent TLS verification history."""
        with self._connect() as conn:
            if source_mode and source_mode != "All":
                rows = conn.execute(
                    "SELECT * FROM tls_checks WHERE source_mode = ? ORDER BY id DESC LIMIT ?",
                    (source_mode, int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM tls_checks ORDER BY id DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Trusted Baselines & Settings
    # ------------------------------------------------------------------
    def set_baseline(self, key: str, value: Any, verified_by_user: bool = False) -> None:
        """Save or update a trusted baseline entry."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO trusted_baselines (baseline_key, baseline_value, verified_by_user, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(baseline_key) DO UPDATE SET
                    baseline_value = excluded.baseline_value,
                    verified_by_user = excluded.verified_by_user,
                    updated_at = excluded.updated_at
                """,
                (key, json.dumps(value), int(verified_by_user), utc_now_iso()),
            )

    def get_baseline(self, key: str) -> Optional[Dict[str, Any]]:
        """Retrieve a single trusted baseline entry."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM trusted_baselines WHERE baseline_key = ?",
                (key,),
            ).fetchone()
        if not row:
            return None
        return {
            "key": row["baseline_key"],
            "value": json.loads(row["baseline_value"]),
            "verified_by_user": bool(row["verified_by_user"]),
            "updated_at": row["updated_at"],
        }

    def get_all_baselines(self, prefix: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
        """Retrieve all baselines, optionally filtered by key prefix."""
        with self._connect() as conn:
            if prefix:
                rows = conn.execute(
                    "SELECT * FROM trusted_baselines WHERE baseline_key LIKE ?",
                    (f"{prefix}%",),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM trusted_baselines").fetchall()
        return {
            r["baseline_key"]: {
                "value": json.loads(r["baseline_value"]),
                "verified_by_user": bool(r["verified_by_user"]),
                "updated_at": r["updated_at"],
            }
            for r in rows
        }

    def delete_baseline(self, key: str) -> None:
        """Delete a trusted baseline by key."""
        with self._connect() as conn:
            conn.execute("DELETE FROM trusted_baselines WHERE baseline_key = ?", (key,))

    def set_setting(self, key: str, value: Any) -> None:
        """Persist an application setting."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO app_settings (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, json.dumps(value), utc_now_iso()),
            )

    def get_setting(self, key: str, default: Any = None) -> Any:
        """Fetch an application setting or return default."""
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
        if not row:
            return default
        return json.loads(row["value"])

    # ------------------------------------------------------------------
    # Maintenance / Demo Cleanup
    # ------------------------------------------------------------------
    def clear_demo_events(self) -> Dict[str, int]:
        """Remove ONLY SIMULATED records while preserving REAL monitoring data and baselines."""
        counts: Dict[str, int] = {}
        with self._connect() as conn:
            for table in ("security_events", "arp_mappings", "dns_records", "tls_checks"):
                cur = conn.execute(f"DELETE FROM {table} WHERE source_mode = ?", (config.SOURCE_SIMULATED,))
                counts[table] = cur.rowcount
        return counts

    def clear_all_events(self) -> None:
        """Clear all recorded monitoring and demo logs (keeps trusted baselines and settings)."""
        with self._connect() as conn:
            for table in ("security_events", "arp_mappings", "dns_records", "tls_checks"):
                conn.execute(f"DELETE FROM {table}")
