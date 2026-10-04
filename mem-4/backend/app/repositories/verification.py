"""SQLite-backed repository for completed verification runs and receipts."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from app.schemas.receipt import TrustReceipt
from app.schemas.scan import ScanResult
from app.schemas.security_diff import Regression, SecurityStateDiff
from app.schemas.verification import VerificationResult


DEFAULT_DATABASE_URL = "sqlite:///./data/chainguard.db"


class VerificationRepository:
    def __init__(self, database_url: str | None = None, connect_factory=None):
        self.database_url = database_url or os.getenv("DATABASE_URL") or DEFAULT_DATABASE_URL
        self.connect_factory = connect_factory
        self._initialized = False

    def initialize(self) -> None:
        if self._initialized:
            return
        if self.connect_factory is not None:
            self._initialized = True
            return
        database_path = self._database_path()
        if database_path != Path(":memory:"):
            database_path.parent.mkdir(parents=True, exist_ok=True)
        migration_directory = Path(__file__).parents[2] / "migrations"
        with closing(sqlite3.connect(str(database_path))) as connection:
            for migration in sorted(migration_directory.glob("*.sql")):
                connection.executescript(migration.read_text(encoding="utf-8"))
            columns = {
                row[1]
                for row in connection.execute("PRAGMA table_info(verification_runs)")
            }
            for column in ("before_security_state_json", "after_security_state_json"):
                if column not in columns:
                    connection.execute(
                        f"ALTER TABLE verification_runs ADD COLUMN {column} TEXT"
                    )
            connection.commit()
        self._initialized = True

    def save(
        self,
        verification: VerificationResult,
        diff: SecurityStateDiff,
        regressions: list[Regression],
        receipt: TrustReceipt,
        before_state=None,
        after_state=None,
    ) -> None:
        finding_json = _model_json(receipt.finding)
        values = (
            verification.verification_id,
            verification.project_id,
            verification.fix_id,
            verification.started_at.isoformat(),
            verification.completed_at.isoformat(),
            verification.status,
            finding_json,
            _model_json(verification.build),
            _model_json(verification.tests),
            _model_json(verification.owasp_rescan),
            _model_json(diff),
            _model_json(regressions),
            _model_json(verification),
            _model_json(receipt),
            _model_json(before_state) if before_state is not None else None,
            _model_json(after_state) if after_state is not None else None,
        )
        statement = """
            INSERT INTO verification_runs (
                verification_id, project_id, fix_id, started_at, completed_at,
                status, finding_json, build_result_json, test_result_json,
                owasp_result_json, before_after_diff_json, regression_result_json,
                verification_result_json, trust_receipt_json,
                before_security_state_json, after_security_state_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (verification_id) DO UPDATE SET
                project_id = EXCLUDED.project_id,
                fix_id = EXCLUDED.fix_id,
                started_at = EXCLUDED.started_at,
                completed_at = EXCLUDED.completed_at,
                status = EXCLUDED.status,
                finding_json = EXCLUDED.finding_json,
                build_result_json = EXCLUDED.build_result_json,
                test_result_json = EXCLUDED.test_result_json,
                owasp_result_json = EXCLUDED.owasp_result_json,
                before_after_diff_json = EXCLUDED.before_after_diff_json,
                regression_result_json = EXCLUDED.regression_result_json,
                verification_result_json = EXCLUDED.verification_result_json,
                trust_receipt_json = EXCLUDED.trust_receipt_json
                ,before_security_state_json = EXCLUDED.before_security_state_json
                ,after_security_state_json = EXCLUDED.after_security_state_json
        """
        with self._connect() as connection:
            with closing(connection.cursor()) as cursor:
                cursor.execute(statement, values)

    def get_verification(self, verification_id: str) -> VerificationResult | None:
        record = self.get_record(verification_id)
        return _model_validate(VerificationResult, record["verification_result"]) if record else None

    def get_receipt(self, verification_id: str) -> TrustReceipt | None:
        record = self.get_record(verification_id)
        return _model_validate(TrustReceipt, record["trust_receipt"]) if record else None

    def get_record(self, verification_id: str) -> dict[str, Any] | None:
        statement = """
            SELECT verification_id, project_id, fix_id, started_at, completed_at,
                   status, finding_json, build_result_json, test_result_json,
                   owasp_result_json, before_after_diff_json,
                   regression_result_json, verification_result_json,
                   trust_receipt_json, before_security_state_json,
                   after_security_state_json
            FROM verification_runs
            WHERE verification_id = ?
        """
        with self._connect() as connection:
            with closing(connection.cursor()) as cursor:
                cursor.execute(statement, (verification_id,))
                row = cursor.fetchone()
        if row is None:
            return None
        keys = (
            "verification_id",
            "project_id",
            "fix_id",
            "started_at",
            "completed_at",
            "status",
            "finding",
            "build_result",
            "test_result",
            "owasp_result",
            "before_after_diff",
            "regression_result",
            "verification_result",
            "trust_receipt",
            "before_security_state",
            "after_security_state",
        )
        record = dict(zip(keys, row))
        for key in keys[6:]:
            record[key] = _decode_json(record[key])
        return record

    def list_records(self) -> list[dict[str, Any]]:
        statement = """
            SELECT verification_id FROM verification_runs
            ORDER BY completed_at DESC, verification_id DESC
        """
        with self._connect() as connection:
            with closing(connection.cursor()) as cursor:
                cursor.execute(statement)
                verification_ids = [row[0] for row in cursor.fetchall()]
        return [self.get_record(verification_id) for verification_id in verification_ids]

    def save_scan(self, scan: ScanResult) -> None:
        statement = """
            INSERT INTO project_scans (scan_id, project_id, project_path, timestamp, status, result_json)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT (scan_id) DO UPDATE SET
                project_id = EXCLUDED.project_id,
                project_path = EXCLUDED.project_path,
                timestamp = EXCLUDED.timestamp,
                status = EXCLUDED.status,
                result_json = EXCLUDED.result_json
        """
        with self._connect() as connection:
            with closing(connection.cursor()) as cursor:
                cursor.execute(
                    statement,
                    (scan.scan_id, scan.project_id, scan.project_path, scan.timestamp.isoformat(), scan.status, _model_json(scan)),
                )

    def get_scan(self, scan_id: str) -> ScanResult | None:
        with self._connect() as connection:
            with closing(connection.cursor()) as cursor:
                cursor.execute("SELECT result_json FROM project_scans WHERE scan_id = ?", (scan_id,))
                row = cursor.fetchone()
        return _model_validate(ScanResult, row[0]) if row else None

    def list_scans(self, project_id: str | None = None) -> list[ScanResult]:
        statement = "SELECT result_json FROM project_scans"
        values: tuple = ()
        if project_id is not None:
            statement += " WHERE project_id = ?"
            values = (project_id,)
        statement += " ORDER BY timestamp DESC, scan_id DESC"
        with self._connect() as connection:
            with closing(connection.cursor()) as cursor:
                cursor.execute(statement, values)
                rows = cursor.fetchall()
        return [_model_validate(ScanResult, row[0]) for row in rows]

    def get_latest_scan(self, project_id: str | None = None) -> ScanResult | None:
        scans = self.list_scans(project_id)
        return scans[0] if scans else None

    def _connect(self):
        if self.connect_factory is not None:
            return self.connect_factory()
        self.initialize()
        connection = sqlite3.connect(str(self._database_path()))
        connection.row_factory = sqlite3.Row
        return _ClosingConnection(connection)

    def _database_path(self) -> Path:
        if not self.database_url.startswith("sqlite:///"):
            raise ValueError("Only SQLite DATABASE_URL values are supported by this prototype")
        path = self.database_url[len("sqlite:///"):]
        if path == ":memory:":
            raise ValueError("Use a file-backed SQLite DATABASE_URL for verification persistence")
        return Path(path)


class _ClosingConnection:
    """Give sqlite connections normal connection context-manager close behavior."""

    def __init__(self, connection):
        self.connection = connection

    def __enter__(self):
        self.connection.__enter__()
        return self.connection

    def __exit__(self, *args):
        try:
            return self.connection.__exit__(*args)
        finally:
            self.connection.close()


def _model_json(value: Any) -> str:
    if hasattr(value, "model_dump_json"):
        return value.model_dump_json()
    if isinstance(value, list):
        return json.dumps([_model_data(item) for item in value])
    return json.dumps(_model_data(value))


def _model_data(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if hasattr(value, "dict"):
        return json.loads(value.json())
    return value


def _model_validate(model, value):
    value = _decode_json(value)
    if hasattr(model, "model_validate"):
        return model.model_validate(value)
    return model.parse_obj(value)


def _decode_json(value):
    return json.loads(value) if isinstance(value, (str, bytes, bytearray)) else value
