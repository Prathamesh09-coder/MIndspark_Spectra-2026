import unittest
import json

from chainguard.schema import NormalizedScanResult, NormalizedPackage, NormalizedVulnerability
from chainguard.graph import EvidenceGraph

class TestEvidenceGraph(unittest.TestCase):
    def setUp(self):
        self.pkg1 = NormalizedPackage(
            package="dep1",
            version="1.0",
            purl="pkg:maven/dep1@1.0",
            dependency_relationship="DIRECT",
            vulnerabilities=[
                NormalizedVulnerability(id="CVE-2023-1", severity="HIGH", cwes=["CWE-1"])
            ],
            licenses=["MIT"],
            reachability="UNKNOWN",
            evidence={"source": "vdr.json", "bom_ref": "ref1"}
        )
        
        self.pkg2 = NormalizedPackage(
            package="dep2",
            version="UNKNOWN",
            purl="UNKNOWN",
            dependency_relationship="TRANSITIVE",
            vulnerabilities=[
                NormalizedVulnerability(id="CVE-2023-1", severity="HIGH", cwes=["CWE-1"]) # same vuln
            ],
            licenses=[],
            reachability="UNKNOWN",
            evidence={"source": "vdr.json", "bom_ref": "ref2"}
        )
        
        self.result = NormalizedScanResult(
            schema_version="1.0.0",
            scan_id="scan-123",
            project_id="proj-1",
            source_tool_metadata={"engine_name": "owasp-dep-scan"},
            packages=[self.pkg1, self.pkg2]
        )

    def test_graph_creation_and_deduplication(self):
        graph = EvidenceGraph()
        graph.build_from_normalized_result(self.result)
        
        # Test deduplication: Both packages share CVE-2023-1
        vuln_nodes = [n for n in graph.nodes.values() if n["label"] == "Vulnerability"]
        self.assertEqual(len(vuln_nodes), 1)
        self.assertEqual(vuln_nodes[0]["id"], "vuln:CVE-2023-1")
        
        # Two packages
        pkg_nodes = [n for n in graph.nodes.values() if n["label"] == "Package"]
        self.assertEqual(len(pkg_nodes), 2)
        
        # Missing PURL creates synthetic ID
        purl1 = "pkg:maven/dep1@1.0"
        purl2 = "pkg:unknown/dep2@UNKNOWN"
        self.assertIn(purl1, graph.nodes)
        self.assertIn(purl2, graph.nodes)
        
        # Version node scoped correctly (dep1 version 1.0)
        version_nodes = [n for n in graph.nodes.values() if n["label"] == "Version"]
        self.assertEqual(len(version_nodes), 1)
        self.assertEqual(version_nodes[0]["id"], f"version:{purl1}:1.0")

    def test_identity_scoping(self):
        # Package A vs Package B with same version
        pkg_a = NormalizedPackage(package="pkgA", version="1.0", purl="pkg:a@1.0", dependency_relationship="DIRECT")
        pkg_b = NormalizedPackage(package="pkgB", version="1.0", purl="pkg:b@1.0", dependency_relationship="DIRECT")
        
        res = NormalizedScanResult("1.0", "scan-1", "proj", {}, [pkg_a, pkg_b])
        graph = EvidenceGraph()
        graph.build_from_normalized_result(res)
        
        version_nodes = [n for n in graph.nodes.values() if n["label"] == "Version"]
        self.assertEqual(len(version_nodes), 2)
        self.assertIn("version:pkg:a@1.0:1.0", graph.nodes)
        self.assertIn("version:pkg:b@1.0:1.0", graph.nodes)

    def test_evidence_scoping_across_scans(self):
        # Same package/vulnerability across two scan IDs creates distinct evidence.
        res1 = NormalizedScanResult("1.0", "scan-1", "proj", {}, [self.pkg1])
        res2 = NormalizedScanResult("1.0", "scan-2", "proj", {}, [self.pkg1])
        
        graph = EvidenceGraph()
        graph.build_from_normalized_result(res1)
        graph.build_from_normalized_result(res2)
        
        # Same scan does not create duplicate evidence (run res1 again)
        graph.build_from_normalized_result(res1)
        
        evidence_nodes = [n for n in graph.nodes.values() if n["label"] == "Evidence"]
        # Exactly 2 evidence nodes expected: one for scan-1, one for scan-2
        self.assertEqual(len(evidence_nodes), 2)
        
        ev_ids = [n["id"] for n in evidence_nodes]
        self.assertIn("evidence:scan-1:vdr.json:ref1:CVE-2023-1", ev_ids)
        self.assertIn("evidence:scan-2:vdr.json:ref1:CVE-2023-1", ev_ids)

    def test_graph_queries(self):
        graph = EvidenceGraph()
        graph.build_from_normalized_result(self.result)
        
        # test project lookup
        proj = graph.get_project("proj-1")
        self.assertIsNotNone(proj)
        
        # test package lookup
        pkgs = graph.get_packages_for_project("proj-1")
        self.assertEqual(len(pkgs), 2)
        
        # test relationship filter
        direct_pkgs = graph.get_packages_for_project("proj-1", dep_type="DIRECT")
        self.assertEqual(len(direct_pkgs), 1)
        self.assertEqual(direct_pkgs[0]["id"], "pkg:maven/dep1@1.0")
        
        # test vuln lookup
        vulns = graph.get_vulnerabilities_for_package("pkg:maven/dep1@1.0")
        self.assertEqual(len(vulns), 1)
        self.assertEqual(vulns[0]["id"], "vuln:CVE-2023-1")
        
        # test evidence lookup
        evidence = graph.get_evidence_for_vulnerability("vuln:CVE-2023-1")
        # should have two evidence nodes because they have different bom_refs/origins
        self.assertEqual(len(evidence), 2)

    def test_serialization(self):
        graph = EvidenceGraph()
        graph.build_from_normalized_result(self.result)
        
        data = graph.to_dict()
        self.assertIn("nodes", data)
        self.assertIn("edges", data)
        
        graph2 = EvidenceGraph()
        graph2.load_from_dict(data)
        
        self.assertEqual(len(graph.nodes), len(graph2.nodes))
        self.assertEqual(len(graph.edges), len(graph2.edges))

if __name__ == '__main__':
    unittest.main()
