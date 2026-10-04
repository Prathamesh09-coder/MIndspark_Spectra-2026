"""SQLite persistence for Member 3 Remediation records."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core.config import get_settings
from app.core.logging import get_logger
from app.models.domain import (
    PatchApplyResult,
    RemediationCandidate,
    SimulationResult,
    VerificationResult,
)

logger = get_logger("db")


class RemediationDB:
    """Synchronous/asynchronous SQLite manager for remediation artifacts."""

    def __init__(self, db_path: str | None = None) -> None:
        if not db_path:
            settings = get_settings()
            # Extract sqlite file from database_url if needed
            raw_url = settings.database_url
            if "///" in raw_url:
                db_path = raw_url.split("///")[-1]
            else:
                db_path = "chainguard_remediation.db"
        self.db_path = db_path
        self._init_db()

    def _init_db(self) -> None:
        """Create tables if not existing."""
        conn = sqlite3.connect(self.db_path)
        try:
            with conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS remediation_simulations (
                        simulation_id TEXT PRIMARY KEY,
                        project_id TEXT NOT NULL,
                        baseline_scan_id TEXT,
                        simulation_scan_id TEXT,
                        status TEXT NOT NULL,
                        result_json TEXT NOT NULL,
                        timestamp TEXT NOT NULL
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_sim_project ON remediation_simulations(project_id)")

                conn.execute("""
                    CREATE TABLE IF NOT EXISTS remediation_candidates (
                        candidate_id TEXT PRIMARY KEY,
                        project_id TEXT NOT NULL,
                        cve_id TEXT NOT NULL,
                        package_name TEXT NOT NULL,
                        target_version TEXT NOT NULL,
                        strategy TEXT NOT NULL,
                        risk_score REAL NOT NULL,
                        payload_json TEXT NOT NULL,
                        timestamp TEXT NOT NULL
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_cand_project ON remediation_candidates(project_id)")

                conn.execute("""
                    CREATE TABLE IF NOT EXISTS remediation_verifications (
                        verification_id TEXT PRIMARY KEY,
                        simulation_id TEXT NOT NULL,
                        project_id TEXT NOT NULL,
                        status TEXT NOT NULL,
                        result_json TEXT NOT NULL,
                        timestamp TEXT NOT NULL
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_verif_sim ON remediation_verifications(simulation_id)")

                conn.execute("""
                    CREATE TABLE IF NOT EXISTS fixpilot_patches (
                        patch_id TEXT PRIMARY KEY,
                        project_id TEXT NOT NULL,
                        target_file TEXT NOT NULL,
                        backup_path TEXT NOT NULL,
                        status TEXT NOT NULL,
                        timestamp TEXT NOT NULL
                    )
                """)
        finally:
            conn.close()

    def store_simulation(self, result: SimulationResult) -> None:
        """Save a simulation result."""
        conn = sqlite3.connect(self.db_path)
        try:
            with conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO remediation_simulations
                    (simulation_id, project_id, baseline_scan_id, simulation_scan_id, status, result_json, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        result.simulation_id,
                        result.project_id,
                        result.baseline_scan_id,
                        result.simulation_scan_id,
                        result.status,
                        result.model_dump_json(),
                        result.timestamp,
                    ),
                )
        finally:
            conn.close()

    def get_simulation(self, simulation_id: str) -> SimulationResult | None:
        """Retrieve simulation by ID."""
        conn = sqlite3.connect(self.db_path)
        try:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT result_json FROM remediation_simulations WHERE simulation_id = ?", (simulation_id,))
            row = cursor.fetchone()
            if row:
                return SimulationResult.model_validate_json(row["result_json"])
            return None
        finally:
            conn.close()

    def store_verification(self, verif: VerificationResult) -> None:
        """Save verification record."""
        conn = sqlite3.connect(self.db_path)
        try:
            with conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO remediation_verifications
                    (verification_id, simulation_id, project_id, status, result_json, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        verif.verification_id,
                        verif.simulation_id,
                        verif.project_id,
                        verif.status.value,
                        verif.model_dump_json(),
                        verif.timestamp,
                    ),
                )
        finally:
            conn.close()

    def get_verification(self, verification_id: str) -> VerificationResult | None:
        """Retrieve verification by ID."""
        conn = sqlite3.connect(self.db_path)
        try:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT result_json FROM remediation_verifications WHERE verification_id = ?", (verification_id,))
            row = cursor.fetchone()
            if row:
                return VerificationResult.model_validate_json(row["result_json"])
            return None
        finally:
            conn.close()

    def get_simulation_isolated(self, simulation_id: str, project_id: str) -> SimulationResult | None:
        """Retrieve simulation by ID strictly validating project ownership."""
        sim = self.get_simulation(simulation_id)
        if sim and sim.project_id == project_id:
            return sim
        return None

    def list_simulations_by_project(self, project_id: str) -> list[SimulationResult]:
        """List all simulations strictly for a given project."""
        conn = sqlite3.connect(self.db_path)
        try:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(
                "SELECT result_json FROM remediation_simulations WHERE project_id = ? ORDER BY timestamp DESC",
                (project_id,),
            )
            rows = cursor.fetchall()
            return [SimulationResult.model_validate_json(r["result_json"]) for r in rows]
        finally:
            conn.close()

    def store_patch(self, patch: PatchApplyResult, project_id: str = "default-project") -> None:
        """Save patch application record."""
        conn = sqlite3.connect(self.db_path)
        try:
            with conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO fixpilot_patches
                    (patch_id, project_id, target_file, backup_path, status, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        patch.patch_id,
                        project_id,
                        patch.target_file,
                        patch.backup_file_path,
                        patch.status,
                        patch.applied_at,
                    ),
                )
        finally:
            conn.close()


_db_singleton: RemediationDB | None = None


def get_remediation_db() -> RemediationDB:
    """Get or create singleton database instance."""
    global _db_singleton
    if _db_singleton is None:
        _db_singleton = RemediationDB()
    return _db_singleton
