"""SQLite persistence with forward-only migrations.

Campaigns, discovered operations and findings are stored in three normalized
tables. Every query is parameterized; JSON documents (spec, stats, evidence)
are stored as text and parsed on read.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..errors import PersistenceError
from ..findings import Finding

MIGRATION_1 = (
    """
    CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS campaigns (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        target_url TEXT NOT NULL,
        spec_name TEXT NOT NULL,
        spec_json TEXT NOT NULL,
        seed INTEGER NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'completed', 'failed')),
        created_at TEXT NOT NULL,
        started_at TEXT,
        finished_at TEXT,
        stats_json TEXT NOT NULL DEFAULT '{}',
        error TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS operations (
        campaign_id TEXT NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
        node_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        execution_index INTEGER NOT NULL,
        auth_required INTEGER NOT NULL,
        mutation_count INTEGER NOT NULL DEFAULT 0,
        request_count INTEGER NOT NULL DEFAULT 0,
        probed INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (campaign_id, node_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS findings (
        id TEXT PRIMARY KEY,
        campaign_id TEXT NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
        fingerprint TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
        confidence TEXT NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        identity TEXT NOT NULL,
        parameter TEXT NOT NULL,
        location TEXT NOT NULL,
        description TEXT NOT NULL,
        remediation TEXT NOT NULL,
        evidence_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_operations_campaign ON operations(campaign_id)",
    "CREATE INDEX IF NOT EXISTS idx_findings_campaign ON findings(campaign_id)",
    "CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity)",
    "CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint)",
    "CREATE INDEX IF NOT EXISTS idx_campaigns_created ON campaigns(created_at)",
)

MIGRATIONS: tuple[tuple[int, tuple[str, ...]], ...] = ((1, MIGRATION_1),)
CAMPAIGN_COLUMNS = {
    "name",
    "target_url",
    "spec_name",
    "spec_json",
    "seed",
    "status",
    "started_at",
    "finished_at",
    "stats",
    "stats_json",
    "error",
}
SEVERITY_SQL = (
    "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
    "WHEN 'low' THEN 3 ELSE 4 END"
)


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _loads(value: str | None, fallback: Any) -> Any:
    if not value:
        return fallback
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return fallback


class Database:
    """Small repository layer around a SQLite file."""

    def __init__(self, path: str | Path) -> None:
        if str(path) == ":memory:":
            raise ValueError("use a file-backed SQLite database; in-memory is not supported")
        self.path = Path(path)
        self._memory = False
        self.path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(str(self.path), timeout=10.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
            yield connection
            connection.commit()
        except sqlite3.Error as exc:
            connection.rollback()
            raise PersistenceError(f"sqlite operation failed: {exc}") from exc
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def migrate(self) -> int:
        with self.connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
        with self.connect() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
            )
            applied = {
                int(row["version"])
                for row in connection.execute("SELECT version FROM schema_migrations")
            }
            for version, statements in MIGRATIONS:
                if version in applied:
                    continue
                for statement in statements:
                    connection.execute(statement)
                connection.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (version, utc_now()),
                )
        return self.schema_version()

    def schema_version(self) -> int:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT MAX(version) AS version FROM schema_migrations"
            ).fetchone()
        return int(row["version"]) if row and row["version"] is not None else 0

    def health(self) -> bool:
        with self.connect() as connection:
            connection.execute("SELECT 1").fetchone()
        return True

    def create_campaign(
        self,
        *,
        campaign_id: str,
        name: str,
        target_url: str,
        spec_name: str,
        spec: dict[str, Any],
        seed: int,
        status: str = "pending",
    ) -> dict[str, Any]:
        created_at = utc_now()
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO campaigns (id, name, target_url, spec_name, spec_json, seed, status, "
                "created_at, stats_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}')",
                (
                    campaign_id,
                    name,
                    target_url,
                    spec_name,
                    json.dumps(spec, separators=(",", ":")),
                    seed,
                    status,
                    created_at,
                ),
            )
        record = self.get_campaign(campaign_id)
        if record is None:
            raise PersistenceError("campaign vanished immediately after insert")
        return record

    def update_campaign(self, campaign_id: str, **fields: Any) -> dict[str, Any]:
        updates: list[str] = []
        values: list[Any] = []
        for key, value in fields.items():
            if key not in CAMPAIGN_COLUMNS:
                raise PersistenceError(f"cannot update unknown campaign column {key!r}")
            if key in ("stats_json",) or key == "stats":
                column = "stats_json"
                value = json.dumps(value or {}, separators=(",", ":"))
            else:
                column = key
            updates.append(f"{column} = ?")
            values.append(value)
        if not updates:
            return self.require_campaign(campaign_id)
        values.append(campaign_id)
        with self.connect() as connection:
            connection.execute(
                f"UPDATE campaigns SET {', '.join(updates)} WHERE id = ?",
                values,
            )
        return self.require_campaign(campaign_id)

    def claim_campaign(self, campaign_id: str) -> bool:
        """Atomically move a campaign into the running state.

        Returns False when another execution already claimed the campaign,
        which prevents two concurrent scan requests from mutating the same rows.
        """

        with self.connect() as connection:
            cursor = connection.execute(
                "UPDATE campaigns SET status = 'running', started_at = ?, finished_at = NULL, "
                "error = NULL WHERE id = ? AND status != 'running'",
                (utc_now(), campaign_id),
            )
            return cursor.rowcount == 1

    def get_campaign(self, campaign_id: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT c.*, (SELECT COUNT(*) FROM findings f WHERE f.campaign_id = c.id) "
                "AS findings_count FROM campaigns c WHERE c.id = ?",
                (campaign_id,),
            ).fetchone()
        return _campaign_row(row, include_spec=True) if row else None

    def require_campaign(self, campaign_id: str) -> dict[str, Any]:
        record = self.get_campaign(campaign_id)
        if record is None:
            raise PersistenceError(f"campaign {campaign_id} not found")
        return record

    def list_campaigns(self, limit: int = 20, offset: int = 0) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT c.*, (SELECT COUNT(*) FROM findings f WHERE f.campaign_id = c.id) "
                "AS findings_count FROM campaigns c ORDER BY c.created_at DESC, c.id DESC "
                "LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [_campaign_row(row, include_spec=False) for row in rows]

    def count_campaigns(self) -> int:
        with self.connect() as connection:
            row = connection.execute("SELECT COUNT(*) AS total FROM campaigns").fetchone()
        return int(row["total"]) if row else 0

    def replace_operations(self, campaign_id: str, operations: list[dict[str, Any]]) -> None:
        with self.connect() as connection:
            connection.execute("DELETE FROM operations WHERE campaign_id = ?", (campaign_id,))
            connection.executemany(
                "INSERT INTO operations (campaign_id, node_id, operation_id, method, path, "
                "execution_index, auth_required, mutation_count, request_count, probed) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        campaign_id,
                        item["node_id"],
                        item.get("operation_id", ""),
                        item["method"],
                        item["path"],
                        int(item.get("execution_index", 0)),
                        1 if item.get("auth_required") else 0,
                        int(item.get("mutation_count", 0)),
                        int(item.get("request_count", 0)),
                        1 if item.get("probed") else 0,
                    )
                    for item in operations
                ],
            )

    def list_operations(self, campaign_id: str) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT node_id, operation_id, method, path, execution_index, auth_required, "
                "mutation_count, request_count, probed FROM operations WHERE campaign_id = ? "
                "ORDER BY execution_index ASC",
                (campaign_id,),
            ).fetchall()
        return [_operation_row(row) for row in rows]

    def add_findings(self, campaign_id: str, findings: list[Finding]) -> int:
        records = _finding_records(campaign_id, findings)
        with self.connect() as connection:
            connection.executemany(
                "INSERT INTO findings (id, campaign_id, fingerprint, rule_id, title, severity, "
                "confidence, method, path, operation_id, identity, parameter, location, "
                "description, remediation, evidence_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                records,
            )
        return len(records)

    def replace_findings(self, campaign_id: str, findings: list[Finding]) -> int:
        records = _finding_records(campaign_id, findings)
        with self.connect() as connection:
            connection.execute("DELETE FROM findings WHERE campaign_id = ?", (campaign_id,))
            connection.executemany(
                "INSERT INTO findings (id, campaign_id, fingerprint, rule_id, title, severity, "
                "confidence, method, path, operation_id, identity, parameter, location, "
                "description, remediation, evidence_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                records,
            )
        return len(records)

    def list_findings(
        self,
        campaign_id: str,
        *,
        severity: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        query = (
            "SELECT * FROM findings WHERE campaign_id = ?"
            + (" AND severity = ?" if severity else "")
            + f" ORDER BY {SEVERITY_SQL} ASC, method ASC, path ASC, parameter ASC LIMIT ? OFFSET ?"
        )
        parameters: list[Any] = [campaign_id]
        if severity:
            parameters.append(severity)
        parameters.extend([limit, offset])
        with self.connect() as connection:
            rows = connection.execute(query, parameters).fetchall()
        return [_finding_row(row) for row in rows]

    def count_findings(self, campaign_id: str, *, severity: str | None = None) -> int:
        query = "SELECT COUNT(*) AS total FROM findings WHERE campaign_id = ?"
        parameters: list[Any] = [campaign_id]
        if severity:
            query += " AND severity = ?"
            parameters.append(severity)
        with self.connect() as connection:
            row = connection.execute(query, parameters).fetchone()
        return int(row["total"]) if row else 0

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM findings WHERE id = ?", (finding_id,)
            ).fetchone()
        return _finding_row(row) if row else None

    def global_stats(self) -> dict[str, Any]:
        with self.connect() as connection:
            campaigns = connection.execute("SELECT COUNT(*) AS total FROM campaigns").fetchone()
            findings = connection.execute("SELECT COUNT(*) AS total FROM findings").fetchone()
            by_severity = connection.execute(
                "SELECT severity, COUNT(*) AS total FROM findings GROUP BY severity"
            ).fetchall()
            by_rule = connection.execute(
                "SELECT rule_id, COUNT(*) AS total FROM findings GROUP BY rule_id "
                "ORDER BY total DESC, rule_id ASC LIMIT 12"
            ).fetchall()
            by_status = connection.execute(
                "SELECT status, COUNT(*) AS total FROM campaigns GROUP BY status"
            ).fetchall()
        severity_totals = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for row in by_severity:
            severity_totals[str(row["severity"])] = int(row["total"])
        return {
            "campaigns": int(campaigns["total"]) if campaigns else 0,
            "findings": int(findings["total"]) if findings else 0,
            "by_severity": severity_totals,
            "by_rule": {str(row["rule_id"]): int(row["total"]) for row in by_rule},
            "campaigns_by_status": {
                str(row["status"]): int(row["total"]) for row in by_status
            },
            "schema_version": self.schema_version(),
        }


def _campaign_row(row: sqlite3.Row, *, include_spec: bool) -> dict[str, Any]:
    payload = {
        "id": row["id"],
        "name": row["name"],
        "target_url": row["target_url"],
        "spec_name": row["spec_name"],
        "seed": int(row["seed"]),
        "status": row["status"],
        "created_at": row["created_at"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "stats": _loads(row["stats_json"], {}),
        "error": row["error"],
        "findings_count": int(row["findings_count"]) if "findings_count" in row.keys() else 0,
    }
    if include_spec:
        payload["spec"] = _loads(row["spec_json"], {})
    return payload


def _operation_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "node_id": row["node_id"],
        "operation_id": row["operation_id"],
        "method": row["method"],
        "path": row["path"],
        "execution_index": int(row["execution_index"]),
        "auth_required": bool(row["auth_required"]),
        "mutation_count": int(row["mutation_count"]),
        "request_count": int(row["request_count"]),
        "probed": bool(row["probed"]),
    }


def _finding_records(campaign_id: str, findings: list[Finding]) -> list[tuple[Any, ...]]:
    created_at = utc_now()
    return [
        (
            uuid.uuid4().hex,
            campaign_id,
            finding.fingerprint,
            finding.rule_id,
            finding.title,
            finding.severity,
            finding.confidence,
            finding.method,
            finding.path,
            finding.operation_id,
            finding.identity,
            finding.parameter,
            finding.location,
            finding.description,
            finding.remediation,
            json.dumps(finding.evidence, separators=(",", ":")),
            created_at,
        )
        for finding in findings
    ]


def _finding_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "campaign_id": row["campaign_id"],
        "fingerprint": row["fingerprint"],
        "rule_id": row["rule_id"],
        "title": row["title"],
        "severity": row["severity"],
        "confidence": row["confidence"],
        "method": row["method"],
        "path": row["path"],
        "operation_id": row["operation_id"],
        "identity": row["identity"],
        "parameter": row["parameter"],
        "location": row["location"],
        "description": row["description"],
        "remediation": row["remediation"],
        "evidence": _loads(row["evidence_json"], []),
        "created_at": row["created_at"],
    }
