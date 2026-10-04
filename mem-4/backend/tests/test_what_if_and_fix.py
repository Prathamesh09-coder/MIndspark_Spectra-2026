from pathlib import Path

import pytest

from app.schemas.security_state import SecurityState
from app.services.fix import FixPilotService
from app.services.owasp_normalizer import OwaspNormalizer
from app.api.what_if import UnavailableHypotheticalStateProvider, WhatIfService, WhatIfUnavailable


def state(scan_id, version, findings=(), attack_paths=(), licenses=(), risk=50):
    return OwaspNormalizer.normalize(
        {
            "dependencies": [{"name": "demo", "version": version, "purl": f"pkg:pypi/demo@{version}", "direct": True}],
            "vulnerabilities": list(findings),
            "attack_paths": list(attack_paths),
            "licenses": list(licenses),
            "risk_level": "HIGH",
            "risk_score": risk,
        },
        project_id="project-1",
        scan_id=scan_id,
        state_id=scan_id,
    )


def test_what_if_uses_diff_and_regression_without_modifying_project(tmp_path):
    project_file = tmp_path / "requirements.txt"
    project_file.write_text("demo==1.0")
    before = state("scan-1", "1.0", findings=[{"id": "CVE-1", "package": "demo", "version": "1.0", "severity": "HIGH"}], risk=80)
    after = state("hypothetical-1", "2.0", risk=20)

    class Provider:
        def analyze(self, old, package, proposed_version):
            assert package == "demo"
            assert proposed_version == "2.0"
            return after

    result = WhatIfService(Provider()).simulate(before, "demo", "2.0")
    assert result["hypothetical"] is True
    assert result["verified"] is False
    assert result["current_version"] == "1.0"
    assert result["diff"].dependencies.version_changes[0].after == "2.0"
    assert [item["vulnerability_id"] for item in result["diff"].vulnerabilities.resolved] == ["CVE-1"]
    assert result["diff"].risk.delta == -60
    assert project_file.read_text() == "demo==1.0"


def test_what_if_reports_introduced_findings_and_attack_path_regression():
    before = state("before", "1.0")
    after = state(
        "after",
        "2.0",
        findings=[{"id": "CVE-NEW", "package": "demo", "version": "2.0", "severity": "CRITICAL"}],
        attack_paths=[{"id": "AP-NEW", "entry_point": "web", "dependency_path": ["web", "demo"], "status": "OPEN"}],
    )

    class Provider:
        def analyze(self, *_):
            return after

    result = WhatIfService(Provider()).simulate(before, "demo", "2.0")
    assert result["diff"].vulnerabilities.new[0]["vulnerability_id"] == "CVE-NEW"
    assert result["diff"].attack_paths.added[0]["path_id"] == "AP-NEW"
    assert {item.type for item in result["regressions"]} == {"NEW_CRITICAL_VULNERABILITY", "NEW_ATTACK_PATH"}


def test_what_if_reports_license_regression():
    before = state("before", "1.0")
    after = state("after", "2.0", licenses=[{"package": "demo", "version": "2.0", "license": "GPL-3.0", "status": "NON_COMPLIANT"}])

    class Provider:
        def analyze(self, *_):
            return after

    result = WhatIfService(Provider()).simulate(before, "demo", "2.0")
    assert result["diff"].licenses.new_issues
    assert any(item.type == "NEW_LICENSE_CONFLICT" for item in result["regressions"])


def test_what_if_unavailable_provider_does_not_invent_results():
    with pytest.raises(WhatIfUnavailable):
        WhatIfService(UnavailableHypotheticalStateProvider()).simulate(state("scan", "1.0"), "demo", "2.0")


def test_what_if_marks_incomplete_states_as_unknown_regression_status():
    before = state("before", "1.0")
    after = state("after", "2.0")
    after.status = "PARTIAL"

    class Provider:
        def analyze(self, *_):
            return after

    result = WhatIfService(Provider()).simulate(before, "demo", "2.0")
    assert result["regression_status"] == "UNKNOWN"


class FixDetails:
    def get(self, fix_id):
        from app.schemas.fix import Fix
        return Fix(fix_id=fix_id, package_id="pkg:pypi/demo", package="demo", from_version="1.0", to_version="2.0", status="RECOMMENDED")


def test_fix_result_only_claims_applied_when_project_files_changed(tmp_path):
    file = tmp_path / "requirements.txt"
    file.write_text("demo==1.0")

    class Patch:
        def __call__(self, project, fix_id):
            (project / "requirements.txt").write_text("demo==2.0")
            return True

    result = FixPilotService(Patch(), FixDetails()).apply(tmp_path, "fix-1", "CVE-1")
    assert result.status == "APPLIED"
    assert result.patch_applied is True
    assert result.changed_files == ["requirements.txt"]
    assert result.recommended_version == "2.0"


def test_fixture_patch_without_file_changes_is_not_reported_as_applied(tmp_path):
    result = FixPilotService(lambda *_: True, FixDetails()).apply(tmp_path, "fix-1", "CVE-1")
    assert result.status == "NOT_APPLIED"
    assert result.patch_applied is False
    assert result.changed_files == []


def test_fixpilot_unavailable_does_not_claim_remediation(tmp_path):
    class MissingDetails:
        def get(self, _):
            raise LookupError("FixPilot unavailable")

    result = FixPilotService(lambda *_: True, MissingDetails()).apply(tmp_path, "missing")
    assert result.status == "UNAVAILABLE"
    assert result.patch_applied is False
    assert "unavailable" in result.error


def test_fixpilot_error_reports_partial_file_changes_without_claiming_applied(tmp_path):
    class PartialPatch:
        def __call__(self, project, fix_id):
            (project / "requirements.txt").write_text("demo==2.0")
            raise RuntimeError("adapter interrupted")

    result = FixPilotService(PartialPatch(), FixDetails()).apply(tmp_path, "fix-1")
    assert result.status == "ERROR"
    assert result.patch_applied is False
    assert result.changed_files == ["requirements.txt"]
