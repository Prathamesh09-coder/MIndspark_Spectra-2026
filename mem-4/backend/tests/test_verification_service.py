import json
import shutil
from pathlib import Path
from unittest.mock import Mock

import pytest

from app.schemas.verification import ExecutionResult, OWASPRescanResult
from app.services.owasp import OwaspService
from app.services.owasp_normalizer import OwaspNormalizer
from app.services.sandbox import SandboxService
from app.services.verification import VerificationService


BACKEND = Path(__file__).parents[1]
FIXTURES = BACKEND / "app" / "fixtures"


def test_verification_service_completes_fixture_based_flow(tmp_path):
    project = tmp_path / "project"
    shutil.copytree(BACKEND / "tests" / "fixtures" / "python_build_project", project)
    before_raw = json.loads((FIXTURES / "scans" / "before.json").read_text())
    after_raw = json.loads((FIXTURES / "scans" / "after.json").read_text())
    before_state = OwaspNormalizer.normalize(
        before_raw,
        project_id="project-1",
        scan_id="scan-before",
        state_id="state-before",
    )

    sandbox = Mock()
    sandbox.create_workspace.return_value = tmp_path / "verification-workspace"
    sandbox.create_workspace.return_value.mkdir()
    patch_applier = Mock(return_value=True)
    workspace_stager = Mock(
        side_effect=lambda source, destination: shutil.copytree(
            source, destination, dirs_exist_ok=True
        )
    )
    build_service = Mock()
    build_service.run.return_value = ExecutionResult(status="PASS", exit_code=0)
    test_service = Mock()
    test_service.run.return_value = ExecutionResult(status="PASS", exit_code=0)
    owasp_service = Mock()
    owasp_service.scan.return_value = OwaspService.parse_report(after_raw)

    service = VerificationService(
        sandbox=sandbox,
        patch_applier=patch_applier,
        workspace_stager=workspace_stager,
        build_service=build_service,
        test_service=test_service,
        owasp_service=owasp_service,
    )

    result = service.verify(
        project=project,
        before_state=before_state,
        verification_id="verification-1",
        project_id="project-1",
        fix_id="fix-1",
        target_vulnerability_id="GHSA-XXXX",
        diff_id="diff-1",
    )

    assert result.status == "VERIFIED_FIXED"
    assert result.conditions.vulnerability_resolved is True
    workspace_stager.assert_called_once_with(project, sandbox.create_workspace.return_value)
    patch_applier.assert_called_once_with(sandbox.create_workspace.return_value, "fix-1")
    assert (sandbox.create_workspace.return_value / "pyproject.toml").is_file()
    build_service.run.assert_called_once_with(sandbox.create_workspace.return_value)
    test_service.run.assert_called_once_with(sandbox.create_workspace.return_value)
    owasp_service.scan.assert_called_once_with(sandbox.create_workspace.return_value, sbom=None)
    sandbox.cleanup.assert_called_once_with(sandbox.create_workspace.return_value)


def test_verification_service_cleans_workspace_when_staging_fails(tmp_path):
    class TrackingSandbox(SandboxService):
        workspace: Path | None = None

        def create_workspace(self) -> Path:
            self.workspace = super().create_workspace()
            return self.workspace

    sandbox = TrackingSandbox()
    def fail_staging(_source: Path, _destination: Path) -> None:
        raise RuntimeError("staging failed")

    service = VerificationService(
        sandbox=sandbox,
        patch_applier=lambda _project, _fix_id: True,
        workspace_stager=fail_staging,
        build_service=Mock(),
        test_service=Mock(),
        owasp_service=Mock(),
    )

    with pytest.raises(RuntimeError, match="staging failed"):
        service.verify(
            project=tmp_path,
            before_state=None,
            verification_id="verification-cleanup",
            project_id="project-cleanup",
            fix_id="fix-cleanup",
            target_vulnerability_id="CVE-cleanup",
            diff_id="diff-cleanup",
        )

    assert sandbox.workspace is not None
    assert not sandbox.workspace.exists()
