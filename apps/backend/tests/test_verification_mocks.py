import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app.api.verification as verification_api
from app.main import app
from app.services.receipt import ReceiptService
from app.schemas.security_state import (
    AttackPath,
    AttackPathsState,
    LicenseFinding,
    LicensesState,
    VulnerabilityFinding,
    VulnerabilitiesState,
)
from app.schemas.verification import ExecutionResult, OWASPRescanResult
from app.services.sandbox import SandboxService
from app.services.security_diff import BeforeAfterDiffService
from app.services.verification import VerificationService
from app.services.verification_engine import VerificationEngine
from app.services.regression import RegressionService
from dev.verification_mocks import (
    FixtureExecutionService,
    FixtureFixAdapter,
    FixtureOwaspResultAdapter,
    FixturePatchResultAdapter,
    FixtureSecurityAnalyzer,
    FixtureVerificationService,
)


BACKEND = Path(__file__).parents[1]
PROJECT_FIXTURE = BACKEND / "tests" / "fixtures" / "python_build_project"


def _run_scenario(tmp_path, scenario, project_id, fix_id):
    project = tmp_path / "project"
    shutil.copytree(PROJECT_FIXTURE, project)
    analyzer = FixtureSecurityAnalyzer(scenario)
    sandbox = SandboxService()
    service = FixtureVerificationService(
        sandbox=sandbox,
        patch_applier=FixturePatchResultAdapter(scenario),
        workspace_stager=lambda source, destination: shutil.copytree(
            source, destination, dirs_exist_ok=True
        ),
        build_service=FixtureExecutionService(scenario, "build"),
        test_service=FixtureExecutionService(scenario, "tests"),
        owasp_service=FixtureOwaspResultAdapter(scenario),
        security_analyzer=analyzer,
    )

    return service.verify(
        project=project,
        before_state=analyzer.before_state(project_id),
        verification_id=f"verification-{scenario}",
        project_id=project_id,
        fix_id=fix_id,
        target_vulnerability_id="GHSA-XXXX",
        diff_id=f"diff-{scenario}",
    )


def test_fixture_successful_remediation_scenario(tmp_path):
    result = _run_scenario(tmp_path, "success", "project-success", "fix-success")

    assert result.status == "VERIFIED_FIXED"
    assert result.conditions.vulnerability_resolved is True


def test_fixture_failed_remediation_regression_scenario(tmp_path):
    result = _run_scenario(tmp_path, "regression", "project-regression", "fix-regression")

    assert result.status == "REGRESSION_DETECTED"
    assert result.conditions.no_unacceptable_regression is False


def test_end_to_end_successful_remediation_and_persisted_receipt(
    monkeypatch, use_memory_verification_repository
):
    events = []
    repository = use_memory_verification_repository
    analyzer = FixtureSecurityAnalyzer("success")
    patch_adapter = FixturePatchResultAdapter("success")
    fix = FixtureFixAdapter("success").get("fix-success")
    sandbox = SandboxService()
    original_create_workspace = sandbox.create_workspace

    def create_workspace():
        workspace = original_create_workspace()
        events.append(("sandbox_created", workspace))
        return workspace

    original_cleanup = sandbox.cleanup

    def cleanup(workspace):
        events.append(("sandbox_cleaned", workspace))
        original_cleanup(workspace)

    sandbox.create_workspace = create_workspace
    sandbox.cleanup = cleanup

    class RecordingAnalyzer(FixtureSecurityAnalyzer):
        def before_state(self, project_id):
            state = super().before_state(project_id)
            events.append(("before_state", state))
            return state

        def after_state(self, project_id):
            state = super().after_state(project_id)
            events.append(("after_state", state))
            return state

    analyzer = RecordingAnalyzer("success")

    class RecordingDiffService(BeforeAfterDiffService):
        def compare_dependencies(self, before, after):
            result = super().compare_dependencies(before, after)
            events.append(("dependency_diff", result))
            return result

        def compare_vulnerabilities(self, before, after):
            result = super().compare_vulnerabilities(before, after)
            events.append(("vulnerability_diff", result))
            return result

        def compare_attack_paths(self, before, after):
            result = super().compare_attack_paths(before, after)
            events.append(("attack_path_diff", result))
            return result

        def compare_licenses(self, before, after):
            result = super().compare_licenses(before, after)
            events.append(("license_diff", result))
            return result

        def compare_risk(self, before, after):
            result = super().compare_risk(before, after)
            events.append(("risk_diff", result))
            return result

    diff_service = RecordingDiffService()

    class RecordingRegressionService(RegressionService):
        def detect(self, diff):
            result = super().detect(diff)
            events.append(("regression_check", result))
            return result

    regression_service = RecordingRegressionService()

    class RecordingVerificationEngine(VerificationEngine):
        def evaluate(self, **kwargs):
            result = super().evaluate(**kwargs)
            events.append(("verification_engine", result))
            return result

    engine = RecordingVerificationEngine()

    def apply_patch(project, fix_id):
        applied = patch_adapter(project, fix_id)
        events.append(("patch_applied", applied))
        return applied

    def stage_workspace(source, destination):
        shutil.copytree(source, destination, dirs_exist_ok=True)
        events.append(("workspace_staged", destination))

        class FixtureDependencyInstallationAdapter:
            """Mock install step for this dependency-free fixture project."""

            def install(self, workspace):
                if not (workspace / "pyproject.toml").is_file():
                    return ExecutionResult(
                        status="FAIL",
                        exit_code=1,
                        duration_ms=0,
                        logs="Fixture project configuration is missing.",
                    )
                return ExecutionResult(
                    status="PASS",
                    command="mock-fixture-dependency-install",
                    exit_code=0,
                    duration_ms=0,
                    stdout="MOCK: dependency installation succeeded",
                    logs="MOCK: no packages installed; fixture adapter reported success.",
                )

        install_result = FixtureDependencyInstallationAdapter().install(destination)
        events.append(("dependency_install", destination, install_result))

    class RecordingExecutionService:
        def __init__(self, scenario, result_name):
            self.service = FixtureExecutionService(scenario, result_name)
            self.stage = result_name

        def run(self, workspace):
            result = self.service.run(workspace)
            events.append((self.stage, workspace, result))
            return result

    class RecordingOwaspService:
        def __init__(self, scenario):
            self.service = FixtureOwaspResultAdapter(scenario)

        def scan(self, workspace, sbom=None):
            result = self.service.scan(workspace, sbom=sbom)
            events.append(("owasp_rescan", workspace, result))
            return result

    service = FixtureVerificationService(
        sandbox=sandbox,
        patch_applier=apply_patch,
        workspace_stager=stage_workspace,
        build_service=RecordingExecutionService("success", "build"),
        test_service=RecordingExecutionService("success", "tests"),
        owasp_service=RecordingOwaspService("success"),
        security_analyzer=analyzer,
        diff_service=diff_service,
        regression_service=regression_service,
        verification_engine=engine,
    )

    class RecordingReceiptService:
        def generate(self, **kwargs):
            receipt = ReceiptService().generate(**kwargs)
            events.append(("receipt_generated", receipt, kwargs["fix"]))
            return receipt

    monkeypatch.setattr(verification_api, "_service", lambda scenario: (service, analyzer))
    monkeypatch.setattr(verification_api, "BeforeAfterDiffService", lambda: diff_service)
    monkeypatch.setattr(verification_api, "RegressionService", lambda: regression_service)
    monkeypatch.setattr(verification_api, "ReceiptService", RecordingReceiptService)

    client = TestClient(app)
    verification_id = "e2e-success"
    response = client.post(
        "/api/verification/run",
        json={
            "verification_id": verification_id,
            "project_id": "project-success-e2e",
            "fix_id": fix.fix_id,
            "target_vulnerability_id": "GHSA-XXXX",
            "diff_id": "diff-success-e2e",
            "project_path": str(PROJECT_FIXTURE),
            "scenario": "success",
        },
    )

    assert response.status_code == 200
    result = response.json()
    assert result["status"] == "VERIFIED_FIXED"
    assert result["patch_applied"] is True
    assert result["build"]["status"] == "PASS"
    assert result["tests"]["status"] == "PASS"
    assert result["owasp_rescan"]["status"] == "PASS"
    assert result["conditions"]["vulnerability_resolved"] is True
    assert result["conditions"]["no_unacceptable_regression"] is True

    recorded = {event[0]: event[1] for event in events if len(event) == 2}
    before_state = recorded["before_state"]
    after_state = recorded["after_state"]
    assert any(finding.vulnerability_id == "GHSA-XXXX" for finding in before_state.vulnerabilities.findings)
    assert any(package.version == fix.from_version for package in before_state.dependencies.packages)
    # The fixture's post-fix scan state reports the fixed dependency version.
    assert any(package.version == fix.to_version for package in after_state.dependencies.packages)
    assert fix.from_version == "4.17.15"
    assert fix.to_version == "4.17.21"
    assert recorded["patch_applied"] is True
    sandbox_workspace = recorded["sandbox_created"]
    assert sandbox_workspace == recorded["workspace_staged"]
    assert not sandbox_workspace.exists()
    build_event = next(event for event in events if event[0] == "build")
    test_event = next(event for event in events if event[0] == "tests")
    owasp_event = next(event for event in events if event[0] == "owasp_rescan")
    install_event = next(event for event in events if event[0] == "dependency_install")
    assert install_event[1] == sandbox_workspace
    assert install_event[2].status == "PASS"
    assert "MOCK:" in install_event[2].stdout
    assert events.index(install_event) < events.index(build_event)
    assert events.index(install_event) < events.index(test_event)
    assert events.index(install_event) < events.index(owasp_event)
    assert build_event[2].status == "PASS"
    assert build_event[1] == sandbox_workspace
    assert test_event[2].status == "PASS"
    assert test_event[1] == sandbox_workspace
    assert owasp_event[2].status == "PASS"
    assert owasp_event[1] == sandbox_workspace
    assert recorded["dependency_diff"].version_changes[0].before == fix.from_version
    assert recorded["dependency_diff"].version_changes[0].after == fix.to_version
    assert recorded["vulnerability_diff"].resolved[0]["vulnerability_id"] == "GHSA-XXXX"
    assert "attack_path_diff" in recorded
    assert "license_diff" in recorded
    assert "risk_diff" in recorded
    assert recorded["regression_check"] == []
    assert recorded["verification_engine"].status == "VERIFIED_FIXED"
    assert any(event[0] == "sandbox_cleaned" for event in events)

    persisted = repository.get_verification(verification_id)
    assert persisted is not None
    assert persisted.status == "VERIFIED_FIXED"
    receipt_event = next(event for event in events if event[0] == "receipt_generated")
    assert receipt_event[2].fix_id == "fix-success"
    assert receipt_event[2].package == "lodash"

    receipt_response = client.get(f"/api/receipts/{verification_id}")
    assert receipt_response.status_code == 200
    receipt = receipt_response.json()
    assert receipt["verification_id"] == verification_id
    assert receipt["finding"]["vulnerability_id"] == "GHSA-XXXX"
    assert receipt["finding"]["original_version"] == "4.17.15"
    assert receipt["finding"]["fixed_version"] == "4.17.21"
    assert receipt["verification_status"] == "VERIFIED_FIXED"


def _negative_after_state(scenario, before_state, success_after_state):
    if scenario == "target_vulnerability_still_present":
        return success_after_state.model_copy(
            update={"vulnerabilities": before_state.vulnerabilities}
        )

    if scenario in {"new_critical_vulnerability", "new_high_vulnerability"}:
        severity = "CRITICAL" if scenario == "new_critical_vulnerability" else "HIGH"
        finding = VulnerabilityFinding(
            vulnerability_id=f"CVE-{severity}-NEW",
            package_id="pkg:npm/example@1.0.0",
            package="example",
            version="1.0.0",
            severity=severity,
            status="OPEN",
        )
        return success_after_state.model_copy(
            update={
                "vulnerabilities": VulnerabilitiesState(
                    total=1,
                    findings=[finding],
                )
            }
        )

    if scenario == "new_attack_path":
        return success_after_state.model_copy(
            update={
                "attack_paths": AttackPathsState(
                    status="AVAILABLE",
                    total=1,
                    paths=[
                        AttackPath(
                            path_id="AP-NEW-1",
                            vulnerability_id="GHSA-XXXX",
                            status="OPEN",
                        )
                    ],
                )
            }
        )

    if scenario == "license_regression":
        return success_after_state.model_copy(
            update={
                "licenses": LicensesState(
                    status="NON_COMPLIANT",
                    findings=[
                        LicenseFinding(
                            package_id="pkg:npm/lodash@4.17.21",
                            license="GPL-3.0",
                            status="NON_COMPLIANT",
                        )
                    ],
                )
            }
        )

    return success_after_state


@pytest.mark.parametrize(
    ("scenario", "expected_status", "expected_reason"),
    [
        ("patch_not_applied", "VERIFICATION_FAILED", None),
        ("build_failure", "VERIFICATION_FAILED", "BUILD_FAILURE"),
        ("test_failure", "VERIFICATION_FAILED", "TEST_FAILURE"),
        ("owasp_rescan_failure", "VERIFICATION_FAILED", "OWASP_VERIFICATION_FAILURE"),
        ("target_vulnerability_still_present", "FIX_APPLIED_NOT_VERIFIED", None),
        ("new_critical_vulnerability", "REGRESSION_DETECTED", "NEW_CRITICAL_VULNERABILITY"),
        ("new_high_vulnerability", "REGRESSION_DETECTED", "NEW_HIGH_VULNERABILITY"),
        ("new_attack_path", "REGRESSION_DETECTED", "NEW_ATTACK_PATH"),
        ("license_regression", "REGRESSION_DETECTED", "NEW_LICENSE_CONFLICT"),
    ],
)
def test_negative_verification_scenarios_are_persisted_with_receipts(
    monkeypatch,
    use_memory_verification_repository,
    scenario,
    expected_status,
    expected_reason,
):
    repository = use_memory_verification_repository
    base_analyzer = FixtureSecurityAnalyzer("success")
    before_state = base_analyzer.before_state(f"project-{scenario}")
    successful_after_state = base_analyzer.after_state(f"project-{scenario}")
    after_state = _negative_after_state(scenario, before_state, successful_after_state)

    class ScenarioAnalyzer(FixtureSecurityAnalyzer):
        def before_state(self, project_id):
            return before_state

        def after_state(self, project_id):
            return after_state

    analyzer = ScenarioAnalyzer("success")
    patch_adapter = FixturePatchResultAdapter("success")

    def apply_patch(project, fix_id):
        if scenario == "patch_not_applied":
            return False
        return patch_adapter(project, fix_id)

    build_service = FixtureExecutionService("success", "build")
    if scenario == "build_failure":
        build_service.result = ExecutionResult(status="FAIL", exit_code=1, stderr="fixture build failed")
    test_service = FixtureExecutionService("success", "tests")
    if scenario == "test_failure":
        test_service.result = ExecutionResult(status="FAIL", exit_code=1, stderr="fixture tests failed")
    owasp_service = FixtureOwaspResultAdapter("success")
    if scenario == "owasp_rescan_failure":
        owasp_service.scan = lambda project, sbom=None: OWASPRescanResult(
            status="ERROR",
            raw_result={"error": "fixture OWASP rescan failed"},
        )

    service = FixtureVerificationService(
        sandbox=SandboxService(),
        patch_applier=apply_patch,
        workspace_stager=lambda source, destination: shutil.copytree(
            source, destination, dirs_exist_ok=True
        ),
        build_service=build_service,
        test_service=test_service,
        owasp_service=owasp_service,
        security_analyzer=analyzer,
    )
    monkeypatch.setattr(verification_api, "_service", lambda request_scenario: (service, analyzer))

    verification_id = f"negative-{scenario}"
    client = TestClient(app)
    response = client.post(
        "/api/verification/run",
        json={
            "verification_id": verification_id,
            "project_id": f"project-{scenario}",
            "fix_id": "fix-success",
            "target_vulnerability_id": "GHSA-XXXX",
            "diff_id": f"diff-{scenario}",
            "project_path": str(PROJECT_FIXTURE),
            "scenario": "success",
        },
    )

    assert response.status_code == 200
    result = response.json()
    assert result["status"] == expected_status
    assert result["status"] != "VERIFIED_FIXED"
    if scenario == "patch_not_applied":
        assert result["conditions"]["patch_applied"] is False
    if scenario == "target_vulnerability_still_present":
        assert result["conditions"]["vulnerability_resolved"] is False
    if scenario == "build_failure":
        assert result["build"]["status"] == "FAIL"
    if scenario == "test_failure":
        assert result["tests"]["status"] == "FAIL"
    if scenario == "owasp_rescan_failure":
        assert result["owasp_rescan"]["status"] == "ERROR"

    record = repository.get_record(verification_id)
    assert record is not None
    assert record["verification_result"]["status"] == expected_status
    reason_types = {reason["type"] for reason in record["regression_result"]}
    if expected_reason:
        assert expected_reason in reason_types
    else:
        assert record["verification_result"]["conditions"][
            "patch_applied" if scenario == "patch_not_applied" else "vulnerability_resolved"
        ] is False

    receipt_response = client.get(f"/api/receipts/{verification_id}")
    assert receipt_response.status_code == 200
    receipt = receipt_response.json()
    assert receipt["verification_id"] == verification_id
    assert receipt["verification_status"] == expected_status
    if expected_reason:
        assert any(expected_reason in reason for reason in receipt["regressions"])
