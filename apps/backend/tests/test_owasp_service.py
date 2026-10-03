import json
from pathlib import Path
from unittest.mock import Mock

from app.schemas.verification import ExecutionResult
from app.services.owasp import OwaspService
from app.services.sandbox import SandboxService


MOCK_REPORT = Path(__file__).parents[1] / "app" / "fixtures" / "owasp" / "mock_report.json"


def test_parser_maps_mock_report_to_existing_result_contract():
    raw_report = json.loads(MOCK_REPORT.read_text(encoding="utf-8"))

    result = OwaspService.parse_report(raw_report)

    assert result.status == "PASS"
    assert result.scanner == "owasp-dep-scan"
    assert result.tool_version == "mock-1.0"
    assert result.vulnerabilities_before == 2
    assert result.vulnerabilities_after == 1
    assert result.resolved == ["CVE-2024-0001"]
    assert result.new == []
    assert result.raw_result == raw_report


def test_adapter_executes_configured_command_through_sandbox(tmp_path):
    sandbox = Mock(spec=SandboxService)
    sandbox.execute.return_value = ExecutionResult(
        status="PASS",
        stdout=MOCK_REPORT.read_text(encoding="utf-8"),
        exit_code=0,
        duration_ms=12,
    )
    service = OwaspService(
        sandbox,
        command=["depscan", "--src", "{project}", "--sbom", "{sbom}"],
        timeout_seconds=45,
    )

    result = service.scan(tmp_path, sbom=tmp_path / "bom.json")

    assert result.status == "PASS"
    sandbox.execute.assert_called_once_with(
        tmp_path,
        ["depscan", "--src", str(tmp_path), "--sbom", str(tmp_path / "bom.json")],
        45,
    )


def test_adapter_reports_execution_and_parse_errors():
    failed_execution = ExecutionResult(
        status="FAIL", stderr="scanner failed", exit_code=2, duration_ms=5
    )
    malformed_execution = ExecutionResult(
        status="PASS", stdout="not json", exit_code=0, duration_ms=5
    )

    failed_result = OwaspService.adapt_execution(failed_execution)
    malformed_result = OwaspService.adapt_execution(malformed_execution)

    assert failed_result.status == "ERROR"
    assert failed_result.raw_result["error"] == "scanner failed"
    assert malformed_result.status == "ERROR"
    assert malformed_result.raw_result["error"] == "OWASP dep-scan returned invalid JSON."
