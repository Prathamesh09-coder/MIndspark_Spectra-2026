"""Pytest fixtures for member3-remediation test suite."""

import pytest
import tempfile
import shutil
from pathlib import Path
from httpx import AsyncClient, ASGITransport

from app.main import app
from app.models.domain import RemediationCandidate, RemediationStrategy, SemVerImpact


@pytest.fixture
def sample_candidate() -> RemediationCandidate:
    """Sample candidate for tests."""
    return RemediationCandidate(
        id="cand-test-01",
        cve_id="CVE-2023-32681",
        package_name="requests",
        ecosystem="pip",
        current_version="2.25.0",
        target_version="2.31.0",
        strategy=RemediationStrategy.SAFE_PATCH,
        semver_impact=SemVerImpact.PATCH,
        breaking_change_risk_score=0.15,
        risk_factors=["Patch level upgrade"],
        manifest_path="requirements.txt",
    )


@pytest.fixture
def temp_project_dir():
    """Create a temporary directory with dummy manifests for testing."""
    tmp = Path(tempfile.mkdtemp(prefix="cg_test_proj_"))
    
    # Create sample package.json
    (tmp / "package.json").write_text(
        '{\n  "name": "sample-app",\n  "dependencies": {\n    "lodash": "^4.17.15",\n    "express": "^4.16.0"\n  }\n}',
        encoding="utf-8",
    )

    # Create sample requirements.txt
    (tmp / "requirements.txt").write_text(
        "requests==2.25.0\nurllib3==1.26.4\n# Comment line\npytest>=8.0.0\n",
        encoding="utf-8",
    )

    yield tmp

    shutil.rmtree(tmp, ignore_errors=True)


import pytest_asyncio

@pytest_asyncio.fixture
async def async_client():
    """Async HTTP test client for FastAPI."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client
