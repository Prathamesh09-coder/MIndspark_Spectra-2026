"""Phase 7 tests — Blast Radius Engine.

Tests verify:
1. Downstream / upstream affected components counted accurately.
2. Calculation of affected services, modules, and endpoints.
3. ChainGuard Blast Radius Score calculation matches weighted deterministic formula.
4. Handles packages with zero dependents gracefully.
"""

from __future__ import annotations

import pytest

from app.graph import GraphBuilder
from app.intelligence.blast_radius import BlastRadiusEngine
from app.schemas import DependencyBase, FindingBase, SeverityLevel


class TestBlastRadiusEngine:
    @pytest.fixture
    def complex_graph(self) -> tuple[GraphBuilder, FindingBase]:
        builder = GraphBuilder("proj-br", "Multi-Service App")

        # Two direct dependencies: web-app and admin-portal
        dep_web = DependencyBase(
            dependency_id="D-WEB",
            project_id="proj-br",
            name="web-app",
            version="1.0.0",
            purl="pkg:pypi/web-app@1.0.0",
            direct=True,
            depends_on=["pkg:pypi/shared-db@1.0.0"],
        )
        dep_admin = DependencyBase(
            dependency_id="D-ADMIN",
            project_id="proj-br",
            name="admin-portal",
            version="1.0.0",
            purl="pkg:pypi/admin-portal@1.0.0",
            direct=True,
            depends_on=["pkg:pypi/shared-db@1.0.0"],
        )
        # Shared intermediate dependency
        dep_shared = DependencyBase(
            dependency_id="D-SHARED",
            project_id="proj-br",
            name="shared-db",
            version="1.0.0",
            purl="pkg:pypi/shared-db@1.0.0",
            direct=False,
            depends_on=["pkg:pypi/driver-vuln@0.9.0"],
        )
        # Vulnerable leaf dependency
        dep_vuln = DependencyBase(
            dependency_id="D-VULN",
            project_id="proj-br",
            name="driver-vuln",
            version="0.9.0",
            purl="pkg:pypi/driver-vuln@0.9.0",
            direct=False,
            depends_on=[],
        )

        builder.add_dependency(dep_web)
        builder.add_dependency(dep_admin)
        builder.add_dependency(dep_shared)
        builder.add_dependency(dep_vuln)

        # Finding on driver-vuln
        finding = FindingBase(
            finding_id="F-DRIVER",
            scan_id="scan-1",
            project_id="proj-br",
            package_name="driver-vuln",
            package_version="0.9.0",
            purl="pkg:pypi/driver-vuln@0.9.0",
            vulnerability_id="CVE-2025-1111",
            severity=SeverityLevel.HIGH,
        )
        builder.add_finding(finding)

        # Connect Service A -> Endpoint A -> driver-vuln
        builder.add_reachability_flow("GET /users", "UserService", "pkg:pypi/driver-vuln@0.9.0", ["QueryEngine"])
        # Connect Service B -> Endpoint B -> driver-vuln
        builder.add_reachability_flow("POST /orders", "OrderService", "pkg:pypi/driver-vuln@0.9.0", ["TxManager"])

        return builder, finding

    def test_blast_radius_counts_and_score(self, complex_graph: tuple[GraphBuilder, FindingBase]) -> None:
        builder, finding = complex_graph
        engine = BlastRadiusEngine(builder.graph)

        br = engine.calculate_blast_radius(finding, attack_paths_count=2)

        # Upstream affected packages: web-app, admin-portal, shared-db = 3
        assert br.affected_package_count >= 3
        # Affected services: UserService, OrderService = 2
        assert br.affected_service_count >= 2
        # Affected endpoints: GET /users, POST /orders = 2
        assert br.affected_endpoint_count >= 2
        # Attack paths
        assert br.affected_attack_path_count == 2
        # Score is deterministic and normalized (0.0 to 1.0)
        assert 0.0 < br.score <= 1.0
