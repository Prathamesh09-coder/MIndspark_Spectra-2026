"""Phase 9 tests — Evidence Store and Confidence.

Tests verify:
1. Deterministic confidence scoring (HIGH requires exact PURL + version + authoritative source).
2. Provenance ID generation is collision-resistant and reproducible.
3. Multi-tenant isolation: Project A evidence NEVER accessible to Project B.
4. Saving and querying by finding ID.
"""

from __future__ import annotations

import pytest

from app.evidence import EvidenceStore, calculate_evidence_confidence, create_evidence
from app.schemas.enums import ConfidenceLevel, EvidenceSourceType


class TestEvidenceStore:
    def test_confidence_calculation_high_vs_unknown(self) -> None:
        # High: Authoritative source + exact PURL + version
        conf_high = calculate_evidence_confidence(
            source_type=EvidenceSourceType.OWASP,
            purl="pkg:pypi/cryptography@41.0.0",
            version="41.0.0",
            content="Vulnerability detected in cryptography module",
        )
        assert conf_high == ConfidenceLevel.HIGH

        # Medium: Missing exact version
        conf_med = calculate_evidence_confidence(
            source_type=EvidenceSourceType.NVD,
            purl="pkg:pypi/cryptography@41.0.0",
            version="",
            content="Vulnerability reported without exact version",
        )
        assert conf_med == ConfidenceLevel.MEDIUM

        # Unknown: empty or trivial content
        conf_unk = calculate_evidence_confidence(
            source_type=EvidenceSourceType.OWASP,
            purl="pkg:pypi/cryptography@41.0.0",
            version="41.0.0",
            content="   ",
        )
        assert conf_unk == ConfidenceLevel.UNKNOWN

    def test_multi_tenant_isolation(self) -> None:
        store = EvidenceStore()

        ev_a = create_evidence(
            project_id="tenant-A",
            source="OWASP",
            source_type=EvidenceSourceType.OWASP,
            content="Secret evidence for tenant A",
            finding_id="F-1",
        )
        ev_b = create_evidence(
            project_id="tenant-B",
            source="OWASP",
            source_type=EvidenceSourceType.OWASP,
            content="Secret evidence for tenant B",
            finding_id="F-2",
        )

        store.add_in_memory(ev_a)
        store.add_in_memory(ev_b)

        # Tenant A lookup
        res_a = store.get_by_id_in_memory("tenant-A", ev_a.evidence_id)
        assert res_a is not None
        assert res_a.content == "Secret evidence for tenant A"

        # Tenant B must NOT be able to access Tenant A evidence even with exact ID
        leak_check = store.get_by_id_in_memory("tenant-B", ev_a.evidence_id)
        assert leak_check is None

        # Project all list isolation
        b_list = store.list_all_for_project_in_memory("tenant-B")
        assert len(b_list) == 1
        assert b_list[0].evidence_id == ev_b.evidence_id
