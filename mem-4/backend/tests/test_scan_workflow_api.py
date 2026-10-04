from pathlib import Path
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from app.api.scans import get_project_scan_service
from app.api.what_if import get_hypothetical_state_provider
from app.main import app
from app.services.owasp_normalizer import OwaspNormalizer
from app.services.project_scan import ProjectScanService
from app.api.what_if import UnavailableHypotheticalStateProvider


client = TestClient(app)


class DemoAnalyzer:
    def scan(self, project: Path, project_id: str, scan_id: str):
        return OwaspNormalizer.normalize(
            {
                "dependencies": [{"name": "lodash", "version": "4.17.15", "purl": "pkg:npm/lodash@4.17.15", "direct": False}],
                "vulnerabilities": [{"id": "GHSA-XXXX", "package": "lodash", "version": "4.17.15", "severity": "HIGH"}],
                "attack_paths": [],
                "licenses": [],
                "risk_level": "HIGH",
                "risk_score": 82,
            },
            project_id=project_id,
            scan_id=scan_id,
        )


@pytest.fixture
def scan_api():
    app.dependency_overrides[get_project_scan_service] = lambda: ProjectScanService(DemoAnalyzer())
    app.dependency_overrides[get_hypothetical_state_provider] = UnavailableHypotheticalStateProvider
    yield
    app.dependency_overrides.pop(get_project_scan_service, None)
    app.dependency_overrides.pop(get_hypothetical_state_provider, None)


def test_scan_to_findings_what_if_and_fix_keep_unavailable_analysis_explicit(tmp_path, scan_api, use_memory_verification_repository):
    project = tmp_path / "project"
    project.mkdir()
    (project / "package-lock.json").write_text("fixture content")

    scan = client.post("/api/scan", json={"project_path": str(project), "project_id": "project-1"})
    assert scan.status_code == 200
    scan_id = scan.json()["scan_id"]
    findings = client.get("/api/findings", params={"scan_id": scan_id}).json()["findings"]
    assert findings[0]["vulnerability_id"] == "GHSA-XXXX"

    simulation = client.post("/api/what-if", json={"scan_id": scan_id, "package": "lodash", "proposed_version": "4.17.21"})
    assert simulation.status_code == 503
    assert simulation.json()["detail"]["code"] == "WHAT_IF_UNAVAILABLE"

    fix = client.post("/api/fix", json={"project_path": str(project), "scan_id": scan_id, "fix_id": "fix-success", "vulnerability_id": "GHSA-XXXX"})
    assert fix.status_code == 200
    assert fix.json()["patch_applied"] is False
    assert fix.json()["status"] == "NOT_APPLIED"
    assert fix.json()["changed_files"] == []
    assert (project / "package-lock.json").read_text() == "fixture content"


def test_applied_fix_returns_context_accepted_by_existing_verification_api(tmp_path, scan_api, use_memory_verification_repository, monkeypatch):
    from dev.verification_mocks import FixtureVerificationAdapterFactory

    project = tmp_path / "project"
    project.mkdir()
    manifest = project / "package-lock.json"
    manifest.write_text("lodash 4.17.15")
    scan_id = client.post("/api/scan", json={"project_path": str(project), "project_id": "project-1"}).json()["scan_id"]

    fixture_factory = FixtureVerificationAdapterFactory()

    class ApplyingPatch:
        def __call__(self, target, fix_id):
            (target / "package-lock.json").write_text("lodash 4.17.21")
            return True

    class FixFactory:
        def for_scenario(self, scenario):
            return replace(fixture_factory.for_scenario(scenario), patch_provider=ApplyingPatch())

    monkeypatch.setattr("app.api.fixes.get_verification_adapter_factory", lambda: FixFactory())
    fix = client.post("/api/fix", json={"project_path": str(project), "scan_id": scan_id, "fix_id": "fix-success", "vulnerability_id": "GHSA-XXXX"})
    assert fix.status_code == 200
    fix_result = fix.json()
    assert fix_result["patch_applied"] is True
    assert fix_result["changed_files"] == ["package-lock.json"]

    verified = client.post("/api/verification/run", json={
        "verification_id": "scan-fix-verify",
        "project_id": fix_result["project_id"],
        "fix_id": fix_result["fix_id"],
        "target_vulnerability_id": fix_result["target_vulnerability_id"],
        "diff_id": "scan-fix-diff",
        "project_path": fix_result["project_path"],
        "scenario": "success",
    })
    assert verified.status_code == 200
    assert verified.json()["status"] == "VERIFIED_FIXED"
