from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)
PROJECT_FIXTURE = Path(__file__).parent / "fixtures" / "python_build_project"


def _request(verification_id: str, project_id: str, fix_id: str, scenario: str):
    return {
        "verification_id": verification_id,
        "project_id": project_id,
        "fix_id": fix_id,
        "target_vulnerability_id": "GHSA-XXXX",
        "diff_id": f"diff-{verification_id}",
        "project_path": str(PROJECT_FIXTURE),
        "scenario": scenario,
    }


def test_verification_api_success_and_get_result():
    response = client.post(
        "/api/verification/run",
        json=_request("api-success", "api-success-project", "fix-success", "success"),
    )

    assert response.status_code == 200
    assert response.json()["status"] == "VERIFIED_FIXED"
    fetched = client.get("/api/verification/api-success")
    assert fetched.status_code == 200
    assert fetched.json() == response.json()


def test_verification_api_returns_regression_result():
    response = client.post(
        "/api/verification/run",
        json=_request(
            "api-regression", "project-regression", "fix-regression", "regression"
        ),
    )

    assert response.status_code == 200
    assert response.json()["status"] == "REGRESSION_DETECTED"
