from pathlib import Path
import shutil
import tempfile

import pytest
from fastapi.testclient import TestClient

from app.api.scans import get_project_scan_service
from app.main import app
from app.services.owasp_normalizer import OwaspNormalizer
from app.services.project_scan import AnalyzerUnavailable, CommandProjectSecurityAnalyzer, ProjectScanService


client = TestClient(app)


REPORT = {
    "dependencies": [{"name": "demo", "version": "1.0", "purl": "pkg:pypi/demo@1.0", "direct": True}],
    "vulnerabilities": [{"id": "CVE-1", "package": "demo", "version": "1.0", "severity": "CRITICAL", "affected_versions": ["<2"]}],
    "attack_paths": [{"id": "AP-1", "entry_point": "web", "dependency_path": ["web", "demo"], "vulnerability_id": "CVE-1", "status": "OPEN"}],
    "licenses": [{"package": "demo", "version": "1.0", "license": "GPL-3.0", "status": "NON_COMPLIANT"}],
    "risk_level": "HIGH",
    "risk_score": 88,
}


class Analyzer:
    def scan(self, project: Path, project_id: str, scan_id: str):
        return OwaspNormalizer.normalize(REPORT, project_id=project_id, scan_id=scan_id)


class FailedAnalyzer:
    def scan(self, project: Path, project_id: str, scan_id: str):
        raise AnalyzerUnavailable("test analyzer unavailable")


@pytest.fixture
def scan_analyzer():
    app.dependency_overrides[get_project_scan_service] = lambda: ProjectScanService(Analyzer())
    yield
    app.dependency_overrides.pop(get_project_scan_service, None)


def test_scan_persists_normalized_security_state_and_vulnerability_summary(tmp_path, scan_analyzer, use_memory_verification_repository):
    response = client.post("/api/scan", json={"project_path": str(tmp_path), "project_id": "scan-project"})
    assert response.status_code == 200
    result = response.json()
    assert result["status"] == "COMPLETE"
    assert result["security_state"]["dependencies"]["total"] == 1
    assert result["security_state"]["vulnerabilities"]["findings"][0]["vulnerability_id"] == "CVE-1"
    assert result["security_state"]["attack_paths"]["total"] == 1
    assert result["security_state"]["licenses"]["findings"][0]["status"] == "NON_COMPLIANT"
    assert result["security_state"]["risk"]["overall"] == 88
    stored = client.get(f"/api/scans/{result['scan_id']}")
    assert stored.status_code == 200
    assert stored.json()["security_state"]["state_id"] == result["security_state"]["state_id"]


def test_scan_rejects_invalid_path(tmp_path):
    response = client.post("/api/scan", json={"project_path": str(tmp_path / "missing")})
    assert response.status_code == 400


def test_scan_analyzer_unavailable_is_structured_and_persisted(tmp_path, use_memory_verification_repository):
    app.dependency_overrides[get_project_scan_service] = lambda: ProjectScanService(FailedAnalyzer())
    try:
        response = client.post("/api/scan", json={"project_path": str(tmp_path)})
    finally:
        app.dependency_overrides.pop(get_project_scan_service, None)
    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "ANALYZER_UNAVAILABLE"
    scan_id = response.json()["detail"]["scan_id"]
    assert client.get(f"/api/scans/{scan_id}").json()["status"] == "ERROR"


def test_findings_dependencies_attack_paths_and_missing_scan(tmp_path, scan_analyzer, use_memory_verification_repository):
    result = client.post("/api/scan", json={"project_path": str(tmp_path)}).json()
    scan_id = result["scan_id"]
    assert client.get("/api/findings", params={"scan_id": scan_id}).json()["findings"][0]["severity"] == "CRITICAL"
    assert client.get("/api/dependencies", params={"scan_id": scan_id}).json()["dependencies"]["total"] == 1
    assert client.get("/api/attack-paths", params={"scan_id": scan_id}).json()["attack_paths"]["total"] == 1
    assert client.get("/api/findings", params={"scan_id": "missing"}).status_code == 404


def test_findings_empty_scan_returns_empty_list(tmp_path, use_memory_verification_repository):
    class CleanAnalyzer:
        def scan(self, project, project_id, scan_id):
            return OwaspNormalizer.normalize(
                {"dependencies": [], "vulnerabilities": [], "attack_paths": [], "licenses": [], "risk_level": "LOW", "risk_score": 0},
                project_id=project_id,
                scan_id=scan_id,
            )

    app.dependency_overrides[get_project_scan_service] = lambda: ProjectScanService(CleanAnalyzer())
    try:
        result = client.post("/api/scan", json={"project_path": str(tmp_path)}).json()
    finally:
        app.dependency_overrides.pop(get_project_scan_service, None)
    response = client.get("/api/findings", params={"scan_id": result["scan_id"]})
    assert response.status_code == 200
    assert response.json()["findings"] == []


def test_project_scan_reuses_configured_owasp_service_when_no_full_analyzer_is_set(tmp_path, monkeypatch):
    from app.schemas.verification import OWASPRescanResult

    class FakeSandbox:
        def create_workspace(self):
            return Path(tempfile.mkdtemp(prefix="chainguard-sandbox-"))

        def cleanup(self, workspace):
            shutil.rmtree(workspace)

    class FakeOwaspService:
        command = ["depscan"]

        def __init__(self, sandbox):
            self.sandbox = sandbox

        def scan(self, project):
            assert (project / "requirements.txt").exists()
            return OWASPRescanResult(status="PASS", raw_result=REPORT)

    monkeypatch.setattr("app.services.project_scan.OwaspService", FakeOwaspService)
    monkeypatch.delenv("CHAINGUARD_SCAN_COMMAND", raising=False)
    (tmp_path / "requirements.txt").write_text("demo==1.0")
    state = CommandProjectSecurityAnalyzer(FakeSandbox(), command="").scan(tmp_path, "project", "scan")
    assert state.dependencies.total == 1
    assert state.vulnerabilities.findings[0].vulnerability_id == "CVE-1"
