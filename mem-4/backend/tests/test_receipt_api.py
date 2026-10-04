from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)
PROJECT_FIXTURE = Path(__file__).parent / "fixtures" / "python_build_project"


def test_receipt_api_returns_existing_trust_receipt_contract():
    verification_id = "receipt-api-success"
    response = client.post(
        "/api/verification/run",
        json={
            "verification_id": verification_id,
            "project_id": "receipt-api-project",
            "fix_id": "fix-success",
            "target_vulnerability_id": "GHSA-XXXX",
            "diff_id": "receipt-api-diff",
            "project_path": str(PROJECT_FIXTURE),
            "scenario": "success",
        },
    )
    assert response.status_code == 200

    receipt_response = client.get(f"/api/receipts/{verification_id}")

    assert receipt_response.status_code == 200
    receipt = receipt_response.json()
    assert receipt["verification_id"] == verification_id
    assert receipt["finding"]["vulnerability_id"] == "GHSA-XXXX"
    assert receipt["finding"]["recommended_version"] == "4.17.21"
    assert receipt["verification_status"] == "VERIFIED_FIXED"
