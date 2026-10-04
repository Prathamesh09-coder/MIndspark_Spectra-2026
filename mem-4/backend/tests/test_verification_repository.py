from datetime import datetime, timezone

import sqlite3

from app.repositories.verification import DEFAULT_DATABASE_URL, VerificationRepository
from app.schemas.receipt import ReceiptFinding, TrustReceipt
from app.schemas.scan import ScanResult
from app.schemas.security_diff import (
    AttackPathDiff,
    DependencyDiff,
    LicenseDiff,
    Regression,
    RiskDiff,
    SecurityStateDiff,
    VerificationChecks,
    VulnerabilityDiff,
)
from app.schemas.verification import (
    ExecutionResult,
    OWASPRescanResult,
    VerificationConditions,
    VerificationResult,
)
from app.services.owasp_normalizer import OwaspNormalizer


def test_repository_initializes_and_persists_all_verification_data(tmp_path):
    database_path = tmp_path / "nested" / "data" / "verification.db"
    database_url = f"sqlite:///{database_path.as_posix()}"
    repository = VerificationRepository(database_url=database_url)
    verification, diff, regressions, receipt = _record()

    repository.initialize()
    repository.save(verification, diff, regressions, receipt)

    record = repository.get_record(verification.verification_id)
    recreated_repository = VerificationRepository(database_url=database_url)
    loaded = recreated_repository.get_verification(verification.verification_id)
    loaded_receipt = recreated_repository.get_receipt(verification.verification_id)
    assert loaded.verification_id == "verify-1"
    assert loaded.completed_at == verification.completed_at
    assert loaded.started_at == verification.started_at
    assert loaded.status == "VERIFIED_FIXED"
    assert loaded.project_id == "project-1"
    assert loaded.fix_id == "fix-1"
    assert loaded.before_state_id == "before"
    assert loaded.after_state_id == "after"
    assert loaded.diff_id == "diff-1"
    assert loaded.patch_applied is True
    assert loaded.build.status == "PASS"
    assert loaded.tests.exit_code == 0
    assert loaded.owasp_rescan.status == "PASS"
    assert loaded.conditions.vulnerability_resolved is True
    assert record["finding"]["package"] == "lodash"
    assert record["before_after_diff"]["vulnerabilities"]["resolved"][0]["vulnerability_id"] == "GHSA-1"
    assert record["regression_result"][0]["type"] == "NO_REGRESSION"
    assert loaded_receipt.verification_id == "verify-1"
    assert loaded_receipt.evidence_ids == ["E-1"]

    updated_receipt = (
        loaded_receipt.model_copy(update={"receipt_id": "receipt-updated"})
        if hasattr(loaded_receipt, "model_copy")
        else loaded_receipt.copy(update={"receipt_id": "receipt-updated"})
    )
    recreated_repository.save(loaded, diff, regressions, updated_receipt)
    assert VerificationRepository(database_url=database_url).get_receipt("verify-1").receipt_id == "receipt-updated"

    with sqlite3.connect(database_path) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(verification_runs)")}
    assert {"verification_id", "started_at", "completed_at", "status"} <= columns


def test_repository_persists_scan_state_in_the_existing_database(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'scans.db').as_posix()}"
    repository = VerificationRepository(database_url=database_url)
    state = OwaspNormalizer.normalize(
        {"dependencies": [], "vulnerabilities": [], "attack_paths": [], "licenses": [], "risk_level": "LOW", "risk_score": 0},
        project_id="project-1",
        scan_id="scan-1",
    )
    scan = ScanResult(
        scan_id="scan-1",
        project_id="project-1",
        project_path=str(tmp_path),
        timestamp=datetime.now(timezone.utc),
        status="COMPLETE",
        security_state=state,
    )
    repository.initialize()
    repository.save_scan(scan)
    recreated = VerificationRepository(database_url=database_url)
    assert recreated.get_scan("scan-1").security_state.state_id == state.state_id
    assert recreated.get_latest_scan("project-1").scan_id == "scan-1"
    with sqlite3.connect(tmp_path / "scans.db") as connection:
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"verification_runs", "project_scans"} <= tables


def test_repository_uses_local_sqlite_default_when_database_url_is_missing(tmp_path, monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.chdir(tmp_path)
    repository = VerificationRepository()

    assert repository.database_url == DEFAULT_DATABASE_URL
    repository.initialize()
    assert (tmp_path / "data" / "chainguard.db").is_file()


def test_repository_returns_none_for_unknown_verification(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'verification.db').as_posix()}"
    repository = VerificationRepository(database_url=database_url)

    assert repository.get_verification("missing") is None
    assert repository.get_receipt("missing") is None


def _record():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    verification = VerificationResult(
        verification_id="verify-1",
        project_id="project-1",
        fix_id="fix-1",
        started_at=now,
        completed_at=now,
        patch_applied=True,
        build=ExecutionResult(status="PASS", exit_code=0),
        tests=ExecutionResult(status="PASS", exit_code=0),
        owasp_rescan=OWASPRescanResult(status="PASS"),
        before_state_id="before",
        after_state_id="after",
        diff_id="diff-1",
        conditions=VerificationConditions(
            patch_applied=True,
            build_passed=True,
            tests_passed=True,
            owasp_rescan_passed=True,
            vulnerability_resolved=True,
            no_unacceptable_regression=True,
        ),
        status="VERIFIED_FIXED",
    )
    diff = SecurityStateDiff(
        before_state_id="before",
        after_state_id="after",
        dependencies=DependencyDiff(),
        vulnerabilities=VulnerabilityDiff(resolved=[{"vulnerability_id": "GHSA-1"}]),
        reachability={},
        attack_paths=AttackPathDiff(),
        licenses=LicenseDiff(),
        risk=RiskDiff(),
        verification=VerificationChecks(build="PASS", tests="PASS", owasp_rescan="PASS"),
    )
    regressions = [Regression(type="NO_REGRESSION", description="No regressions")]
    receipt = TrustReceipt(
        receipt_id="receipt-1",
        verification_id="verify-1",
        project_id="project-1",
        scan_id_before="scan-before",
        scan_id_after="scan-after",
        timestamp=now,
        finding=ReceiptFinding(
            vulnerability_id="GHSA-1",
            package="lodash",
            original_version="1.0",
            fixed_version="1.1",
        ),
        build_status="PASS",
        tests_status="PASS",
        owasp_rescan_status="PASS",
        vulnerabilities_before=1,
        vulnerabilities_after=0,
        attack_paths_before=0,
        attack_paths_after=0,
        regressions=[],
        evidence_ids=["E-1"],
        verification_status="VERIFIED_FIXED",
    )
    return verification, diff, regressions, receipt
