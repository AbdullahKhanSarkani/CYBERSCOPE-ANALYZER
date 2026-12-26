"""Thread-safe SQLite persistence layer for CYBERSCOPE scan history and audits."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

from config.settings import DB_PATH
from core.models import ScanResult, utc_now_iso
from database.models import SCHEMA_SQL


class CyberScopeDB:
    """Manages scans, findings, discovered assets, and authorization audit logs."""

    def __init__(self, db_path: Path | str = DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(SCHEMA_SQL)
            conn.commit()

    def save_scan(self, result: ScanResult) -> int:
        """Persist a completed ScanResult with all findings and discovered assets."""
        sb = result.score_breakdown
        sev = sb.severity_counts if sb else {}
        payload = json.dumps(result.to_dict(), ensure_ascii=False)

        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO scans (
                    target_input, normalized_target, target_type, hostname,
                    profile, status, score, grade, risk_level,
                    critical_count, high_count, medium_count, low_count, info_count,
                    confirmed_count, indicator_count,
                    started_at, completed_at, duration_sec,
                    authorized_by, scope_note, result_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.target_input,
                    result.normalized_target,
                    result.target_type,
                    result.hostname,
                    result.profile,
                    result.status,
                    sb.score if sb else None,
                    sb.grade if sb else None,
                    sb.risk_level if sb else None,
                    int(sev.get("Critical", 0)),
                    int(sev.get("High", 0)),
                    int(sev.get("Medium", 0)),
                    int(sev.get("Low", 0)),
                    int(sev.get("Informational", 0)),
                    sb.confirmed_count if sb else 0,
                    sb.indicator_count if sb else 0,
                    result.started_at,
                    result.completed_at or utc_now_iso(),
                    round(result.duration_sec, 2),
                    result.authorized_by,
                    result.scope_note,
                    payload,
                ),
            )
            scan_id = int(cur.lastrowid)

            for f in result.findings:
                conn.execute(
                    """
                    INSERT INTO findings (
                        scan_id, finding_id, title, severity, confidence,
                        category, module, owasp_category, cwe, affected_asset,
                        description, evidence, remediation, references_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_id,
                        f.finding_id,
                        f.title,
                        f.severity.value,
                        f.confidence.value,
                        f.category,
                        f.module,
                        f.owasp_category,
                        f.cwe,
                        f.affected_asset,
                        f.description,
                        f.evidence,
                        f.remediation,
                        json.dumps(f.references),
                    ),
                )

            now = utc_now_iso()
            for asset in result.recon.get("asset_inventory", []) or []:
                conn.execute(
                    """
                    INSERT INTO assets (scan_id, hostname, ip_address, asset_type, source, first_seen)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_id,
                        str(asset.get("hostname", "")),
                        ",".join(asset.get("ips", [])[:5]) if isinstance(asset.get("ips"), list) else str(asset.get("ip", "")),
                        str(asset.get("type", "asset")),
                        str(asset.get("source", "")),
                        now,
                    ),
                )

            conn.commit()
        result.db_id = scan_id
        return scan_id

    def list_scans(self, limit: int = 100, search: str = "") -> List[Dict[str, Any]]:
        """Return summary rows for scan history newest-first."""
        with self._lock, self._connect() as conn:
            if search.strip():
                like = f"%{search.strip()}%"
                rows = conn.execute(
                    """
                    SELECT id, target_input, normalized_target, target_type, hostname,
                           profile, status, score, grade, risk_level,
                           critical_count, high_count, medium_count, low_count, info_count,
                           confirmed_count, indicator_count,
                           started_at, completed_at, duration_sec, authorized_by
                    FROM scans
                    WHERE normalized_target LIKE ? OR hostname LIKE ? OR profile LIKE ?
                    ORDER BY id DESC LIMIT ?
                    """,
                    (like, like, like, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, target_input, normalized_target, target_type, hostname,
                           profile, status, score, grade, risk_level,
                           critical_count, high_count, medium_count, low_count, info_count,
                           confirmed_count, indicator_count,
                           started_at, completed_at, duration_sec, authorized_by
                    FROM scans
                    ORDER BY id DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    def get_scan(self, scan_id: int) -> Optional[Dict[str, Any]]:
        """Fetch full deserialized scan result JSON by database ID."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT id, result_json FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
        if not row:
            return None
        data = json.loads(row["result_json"])
        data["db_id"] = row["id"]
        return data

    def delete_scan(self, scan_id: int) -> bool:
        """Delete a scan and cascade-remove its findings and assets."""
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            conn.commit()
            return cur.rowcount > 0

    def get_stats(self) -> Dict[str, Any]:
        """Aggregate summary metrics for the Overview dashboard."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_scans,
                    AVG(score) AS avg_score,
                    SUM(critical_count) AS total_critical,
                    SUM(high_count) AS total_high,
                    SUM(medium_count) AS total_medium,
                    SUM(low_count) AS total_low,
                    SUM(info_count) AS total_info,
                    COUNT(DISTINCT hostname) AS unique_targets
                FROM scans
                """
            ).fetchone()
            recent_scores = conn.execute(
                "SELECT id, hostname, score, started_at FROM scans WHERE score IS NOT NULL ORDER BY id DESC LIMIT 10"
            ).fetchall()
        return {
            "total_scans": int(row["total_scans"] or 0),
            "avg_score": round(float(row["avg_score"]), 1) if row["avg_score"] is not None else 0.0,
            "total_critical": int(row["total_critical"] or 0),
            "total_high": int(row["total_high"] or 0),
            "total_medium": int(row["total_medium"] or 0),
            "total_low": int(row["total_low"] or 0),
            "total_info": int(row["total_info"] or 0),
            "unique_targets": int(row["unique_targets"] or 0),
            "recent_scores": [dict(r) for r in reversed(recent_scores)],
        }

    def add_audit_log(
        self, event_type: str, target: str = "", actor: str = "", details: str = ""
    ) -> None:
        """Insert an immutable audit event entry."""
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (timestamp, event_type, target, actor, details)
                VALUES (?, ?, ?, ?, ?)
                """,
                (utc_now_iso(), event_type, target, actor, details),
            )
            conn.commit()

    def list_audit_logs(self, limit: int = 200) -> List[Dict[str, Any]]:
        """Return newest audit log entries."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, timestamp, event_type, target, actor, details FROM audit_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
