from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api.verification import get_verification_repository
from app.main import app
from app.repositories.verification import VerificationRepository


client = TestClient(app)
PROJECT_FIXTURE = Path(__file__).parent / "fixtures" / "python_build_project"


@pytest.fixture
def sqlite_repository(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'history.db').as_posix()}"
    repository = VerificationRepository(database_url=database_url)
    repository.initialize()
    app.dependency_overrides[get_verification_repository] = lambda: repository
    yield repository
    app.dependency_overrides.pop(get_verification_repository, None)


def _run(verification_id, scenario="success"):
    return client.post(
        "/api/verification/run",
        json={
            "verification_id": verification_id,
            "project_id": "history-project",
            "fix_id": "fix-regression" if scenario == "regression" else "fix-success",
            "target_vulnerability_id": "GHSA-XXXX",
            "diff_id": f"diff-{verification_id}",
            "project_path": str(PROJECT_FIXTURE),
            "scenario": scenario,
        },
    )


def test_history_list_order_and_single_record(sqlite_repository):
    assert _run("history-old").status_code == 200
    assert _run("history-new", "regression").status_code == 200

    response = client.get("/api/history")
    assert response.status_code == 200
    items = response.json()
    assert [item["verification_id"] for item in items] == ["history-new", "history-old"]
    assert items[0]["project_id"] == "history-project"
    assert items[0]["package_finding"]["package"] == "lodash"
    assert "vulnerability_summary" in items[0]
    assert "risk_summary" in items[0]
    assert items[0]["verification_status"] == "REGRESSION_DETECTED"

    detail = client.get("/api/history/history-old")
    assert detail.status_code == 200
    record = detail.json()
    assert record["verification_id"] == "history-old"
    assert record["build_result"]["status"] == "PASS"
    assert record["test_result"]["status"] == "PASS"
    assert record["owasp_result"]["status"] == "PASS"
    assert record["before_after_diff"]
    assert isinstance(record["regression_result"], list)
    assert record["verification_result"]["status"] == "VERIFIED_FIXED"
    assert record["trust_receipt"]["verification_id"] == "history-old"
    assert record["before_security_state"]
    assert record["after_security_state"]


def test_history_comparison_uses_persisted_security_states(sqlite_repository):
    assert _run("comparison-before").status_code == 200
    assert _run("comparison-after", "regression").status_code == 200

    response = client.get(
        "/api/history/compare",
        params={"before": "comparison-before", "after": "comparison-after"},
    )
    assert response.status_code == 200
    comparison = response.json()
    assert comparison["before_verification_id"] == "comparison-before"
    assert comparison["after_verification_id"] == "comparison-after"
    assert comparison["dependencies"]["added"]
    assert comparison["vulnerabilities"]["new"]
    assert comparison["attack_paths"]["added"]
    assert comparison["licenses"]["new_issues"]
    assert comparison["verification_status"] == {
        "before": "VERIFIED_FIXED",
        "after": "REGRESSION_DETECTED",
        "changed": True,
    }


def test_history_returns_404_for_missing_record_and_invalid_comparison_ids(sqlite_repository):
    assert client.get("/api/history/not-found").status_code == 404
    response = client.get(
        "/api/history/compare", params={"before": "missing", "after": "also-missing"}
    )
    assert response.status_code == 404
