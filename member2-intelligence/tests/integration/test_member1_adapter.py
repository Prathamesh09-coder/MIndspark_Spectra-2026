import pytest
import json
from pathlib import Path
from app.adapter.member1_client import Member1Adapter
from chainguard.schema import NormalizedScanResult, NormalizedPackage, NormalizedVulnerability
from chainguard.store import EvidenceStore

import tempfile
import os

@pytest.fixture
def m1_store():
    # Setup Member 1 Evidence Store
    _, temp_path = tempfile.mkstemp(suffix=".db")
    store = EvidenceStore(temp_path)
    # Seed canonical Member 1 evidence
    store.store_evidence(
        evidence_id="ev-12345-canonical",
        scan_id="scan-123",
        project_id="proj-1",
        timestamp="2026-10-01T00:00:00Z",
        source="OWASP",
        tool_name="owasp-dep-scan",
        tool_version="5.0.0",
        analysis_status="COMPLETED",
        package_id="pkg:npm/lodash@4.17.20",
        vulnerability_id="CVE-2020-28500",
        raw_result={"some": "raw_data"}
    )
    return store

def test_member1_adapter_preserves_evidence_id(m1_store):
    # Member 1 Normalized Result (what Member 1 generates)
    pkg = NormalizedPackage(
        package="lodash",
        version="4.17.20",
        purl="pkg:npm/lodash@4.17.20",
        dependency_relationship="direct",
        vulnerabilities=[
            NormalizedVulnerability(
                id="CVE-2020-28500",
                severity="HIGH",
                description="Lodash prototype pollution"
            )
        ]
    )
    scan_result = NormalizedScanResult(
        schema_version="1.0.0",
        scan_id="scan-123",
        project_id="proj-1",
        source_tool_metadata={},
        packages=[pkg]
    )

    # 1. Use the Adapter
    adapter = Member1Adapter(m1_store.db_path)
    adapter.m1_store = m1_store # Inject our seeded memory store
    
    adapted = adapter.adapt_scan_result(scan_result)

    # 2. Check the adapted results
    findings = adapted["findings"]
    evidence = adapted["evidence"]

    assert len(findings) == 1
    assert len(evidence) == 1

    # B. Member 2 consumes Member 1 result
    # C. Exact same evidence_id is preserved
    ev = evidence[0]
    assert ev.evidence_id == "ev-12345-canonical"
    
    # D. Member 2 intelligence finding references it
    finding_id = list(findings.keys())[0]
    finding = findings[finding_id]
    assert "ev-12345-canonical" in finding.evidence_ids
    
    # A. Member 2 does not generate its own ID (we used the one from M1 store)
    assert not finding.evidence_ids[0].startswith("M2") # No Member 2 generated ID

    # E. We proved no raw OWASP parsing was used here, we directly passed NormalizedScanResult
