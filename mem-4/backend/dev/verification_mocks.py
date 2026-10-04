"""Fixture-backed adapters for local verification workflow development."""

from __future__ import annotations

import json
from pathlib import Path

from app.schemas.security_state import SecurityState
from app.schemas.fix import Fix
from app.schemas.verification import ExecutionResult, OWASPRescanResult
from app.services.owasp_normalizer import OwaspNormalizer
from app.services.verification_adapters import VerificationAdapters
from app.services.verification import VerificationService


FIXTURE_ROOT = Path(__file__).parents[1] / "app" / "fixtures" / "verification"
BASELINE_FIXTURE = Path(__file__).parents[1] / "app" / "fixtures" / "scans" / "before.json"


class FixturePatchResultAdapter:
    def __init__(self, scenario: str):
        self.data = _load_scenario(scenario)

    def __call__(self, project: Path, fix_id: str) -> bool:
        result = self.data["patch_result"]
        return result["patch_applied"] if result["fix_id"] == fix_id else False


class FixtureFixAdapter:
    def __init__(self, scenario: str):
        self.data = _load_scenario(scenario)

    def get(self, fix_id: str) -> Fix:
        fix = self.data["fix"]
        if fix["fix_id"] != fix_id:
            raise ValueError(f"Unknown fixture fix: {fix_id}")
        return _validate_model(Fix, fix)


class FixtureSecurityAnalyzer:
    def __init__(self, scenario: str):
        self.data = _load_scenario(scenario)

    def before_state(self, project_id: str) -> SecurityState:
        raw = json.loads(BASELINE_FIXTURE.read_text(encoding="utf-8"))
        return OwaspNormalizer.normalize(
            raw,
            project_id=project_id,
            scan_id=f"{project_id}-before",
            state_id=f"{project_id}-before",
        )

    def after_state(self, project_id: str) -> SecurityState:
        raw = self.data["after_state"]
        if "state_id" in raw:
            return _validate_model(SecurityState, raw)
        return OwaspNormalizer.normalize(
            raw,
            project_id=project_id,
            scan_id=f"{project_id}-after",
            state_id=f"{project_id}-after",
        )


class FixtureOwaspResultAdapter:
    def __init__(self, scenario: str):
        self.data = _load_scenario(scenario)

    def scan(self, project: Path, sbom: Path | None = None) -> OWASPRescanResult:
        return _validate_model(OWASPRescanResult, self.data["owasp_result"])


class FixtureExecutionService:
    def __init__(self, scenario: str, result_name: str):
        self.result = _validate_model(
            ExecutionResult,
            _load_scenario(scenario)["execution_results"][result_name],
        )

    def run(self, workspace: Path) -> ExecutionResult:
        return self.result


class FixtureVerificationService(VerificationService):
    def __init__(self, *, security_analyzer: FixtureSecurityAnalyzer, **kwargs):
        self.security_analyzer = security_analyzer
        super().__init__(**kwargs)

    def _after_state(self, owasp_result, before_state, *, project_id):
        return self.security_analyzer.after_state(project_id)


class FixtureVerificationAdapterFactory:
    """Build replaceable fixture adapters for local demos and tests."""

    def for_scenario(self, scenario: str) -> VerificationAdapters:
        return VerificationAdapters(
            patch_provider=FixturePatchResultAdapter(scenario),
            security_state_provider=FixtureSecurityAnalyzer(scenario),
            owasp_result_provider=FixtureOwaspResultAdapter(scenario),
            build_provider=FixtureExecutionService(scenario, "build"),
            test_provider=FixtureExecutionService(scenario, "tests"),
            fix_details_provider=FixtureFixAdapter(scenario),
        )


def _load_scenario(name: str) -> dict:
    path = FIXTURE_ROOT / name / "scenario.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _validate_model(model, value):
    if hasattr(model, "model_validate"):
        return model.model_validate(value)
    return model.parse_obj(value)
