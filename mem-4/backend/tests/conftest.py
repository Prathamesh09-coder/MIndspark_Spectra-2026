import pytest

from app.api.verification import get_verification_repository
from app.main import app


class MemoryVerificationRepository:
    def __init__(self):
        self.records = {}
        self.scans = {}

    def save_scan(self, scan):
        self.scans[scan.scan_id] = scan

    def get_scan(self, scan_id):
        return self.scans.get(scan_id)

    def list_scans(self, project_id=None):
        scans = list(self.scans.values())
        if project_id is not None:
            scans = [scan for scan in scans if scan.project_id == project_id]
        return sorted(scans, key=lambda scan: (scan.timestamp, scan.scan_id), reverse=True)

    def get_latest_scan(self, project_id=None):
        scans = self.list_scans(project_id)
        return scans[0] if scans else None

    def save(self, verification, diff, regressions, receipt, before_state=None, after_state=None):
        self.records[verification.verification_id] = {
            "verification": verification,
            "diff": diff,
            "regressions": regressions,
            "receipt": receipt,
            "before_state": before_state,
            "after_state": after_state,
        }

    def get_verification(self, verification_id):
        record = self.records.get(verification_id)
        return record["verification"] if record else None

    def get_receipt(self, verification_id):
        record = self.records.get(verification_id)
        return record["receipt"] if record else None

    def list_records(self):
        return []

    def get_record(self, verification_id):
        record = self.records.get(verification_id)
        if not record:
            return None
        verification = record["verification"]
        return {
            "verification_id": verification.verification_id,
            "project_id": verification.project_id,
            "fix_id": verification.fix_id,
            "started_at": verification.started_at.isoformat(),
            "completed_at": verification.completed_at.isoformat(),
            "status": verification.status,
            "finding": record["receipt"].finding.model_dump(),
            "build_result": verification.build.model_dump(),
            "test_result": verification.tests.model_dump(),
            "owasp_result": verification.owasp_rescan.model_dump(),
            "before_after_diff": record["diff"].model_dump(),
            "regression_result": [item.model_dump() for item in record["regressions"]],
            "verification_result": verification.model_dump(mode="json"),
            "trust_receipt": record["receipt"].model_dump(mode="json"),
            "before_security_state": record["before_state"].model_dump(mode="json") if record["before_state"] else None,
            "after_security_state": record["after_state"].model_dump(mode="json") if record["after_state"] else None,
        }


@pytest.fixture(autouse=True)
def use_memory_verification_repository():
    repository = MemoryVerificationRepository()
    app.dependency_overrides[get_verification_repository] = lambda: repository
    yield repository
    app.dependency_overrides.pop(get_verification_repository, None)
