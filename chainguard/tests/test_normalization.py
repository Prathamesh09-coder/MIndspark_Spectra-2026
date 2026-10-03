import os
import unittest

from chainguard.models import ScanExecutionResult
from chainguard.normalization import DepScanNormalizer

class TestDepScanNormalizer(unittest.TestCase):
    def setUp(self):
        self.normalizer = DepScanNormalizer()
        
        # Resolve real OWASP test data paths
        chainguard_dir = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
        workspace_dir = os.path.dirname(chainguard_dir)
        self.test_data_dir = os.path.join(workspace_dir, "dep-scan", "test", "data")
        
    def test_normalize_real_vdr(self):
        # We will point it to a real file in the OWASP dep-scan repo:
        # dep-scan/test/data/jinja-report.vdr.json (has components)
        # We might need to copy/rename it to end with .vdr.json if we mock raw_result_refs.
        # It's already named jinja-report.vdr.json!
        
        vdr_file = os.path.join(self.test_data_dir, "jinja-report.vdr.json")
        
        execution_result = ScanExecutionResult(
            scan_id="test-scan-id",
            project_id="test-project",
            start_time="2026-01-01T00:00:00Z",
            end_time="2026-01-01T00:01:00Z",
            duration=60.0,
            engine_name="owasp-dep-scan",
            engine_version="1.0.0",
            exit_status=0,
            execution_status="SUCCESS",
            stdout_ref="stdout.log",
            stderr_ref="stderr.log",
            raw_result_refs=[vdr_file]
        )
        
        normalized = self.normalizer.normalize(execution_result)
        
        # Verify schema version
        self.assertEqual(normalized.schema_version, "1.0.0")
        
        # Verify source metadata
        self.assertEqual(normalized.source_tool_metadata["engine_name"], "owasp-dep-scan")
        
        # Ensure we successfully parsed components
        self.assertTrue(len(normalized.packages) > 0)
        
        # Check a specific known package from jinja-report.vdr.json
        # The file contains 'io.quarkus.resteasy.reactive/resteasy-reactive-common'
        found = False
        for pkg in normalized.packages:
            if "quarkus-resteasy-reactive" in pkg.package:
                found = True
                self.assertIn(pkg.dependency_relationship, ["DIRECT", "TRANSITIVE", "UNKNOWN"])
                self.assertIn("Apache-2.0", pkg.licenses)
        self.assertTrue(found, "Expected to find quarkus-resteasy-reactive in packages")

    def test_normalize_with_vulnerabilities(self):
        import tempfile
        import shutil
        
        # crapi-lint.json contains vulnerabilities
        src_file = os.path.join(self.test_data_dir, "crapi", "crapi-lint.json")
        
        with tempfile.TemporaryDirectory() as temp_dir:
            vdr_file = os.path.join(temp_dir, "crapi-lint.vdr.json")
            shutil.copy(src_file, vdr_file)
            
            execution_result = ScanExecutionResult(
                scan_id="test-scan-id-2",
                project_id="test-project",
                start_time="2026-01-01T00:00:00Z",
                end_time="2026-01-01T00:01:00Z",
                duration=60.0,
                engine_name="owasp-dep-scan",
                engine_version="1.0.0",
                exit_status=0,
                execution_status="SUCCESS",
                stdout_ref="stdout.log",
                stderr_ref="stderr.log",
                raw_result_refs=[vdr_file]
            )
            
            normalized = self.normalizer.normalize(execution_result)
            
            # Find a package with vulnerabilities
            vuln_found = False
            for pkg in normalized.packages:
                if len(pkg.vulnerabilities) > 0:
                    vuln_found = True
                    vuln = pkg.vulnerabilities[0]
                    self.assertIsNotNone(vuln.id)
                    self.assertNotEqual(vuln.severity, "UNKNOWN")
            self.assertTrue(vuln_found, "Expected to find vulnerabilities parsed from crapi-lint")

    def test_normalize_edge_cases_and_relationships(self):
        import tempfile
        import json
        
        with tempfile.TemporaryDirectory() as temp_dir:
            # 1. Create a fully populated BOM/VDR hybrid that tests everything
            mock_data = {
                "metadata": {
                    "component": {
                        "bom-ref": "root-app",
                        "type": "application"
                    }
                },
                "components": [
                    {
                        "bom-ref": "pkg:maven/dep1@1.0",
                        "name": "dep1",
                        "group": "maven",
                        # version missing
                        # purl missing
                        # licenses missing
                    },
                    {
                        "bom-ref": "pkg:maven/dep2@2.0",
                        "name": "dep2",
                        "version": "2.0",
                        "purl": "pkg:maven/dep2@2.0",
                        "licenses": [{"license": {"id": "MIT"}}]
                    }
                ],
                "vulnerabilities": [
                    {
                        "id": "CVE-MULTI-1",
                        # missing severity
                        "affects": [{"ref": "pkg:maven/dep1@1.0"}]
                    },
                    {
                        "id": "CVE-MULTI-2",
                        "ratings": [{"severity": "critical"}],
                        "affects": [{"ref": "pkg:maven/dep1@1.0"}]
                    },
                    {
                        "id": "CVE-SINGLE-1",
                        "ratings": [{"severity": "high"}],
                        "affects": [{"ref": "pkg:maven/dep2@2.0"}]
                    }
                ],
                "dependencies": [
                    {
                        "ref": "root-app",
                        "dependsOn": ["pkg:maven/dep1@1.0"]
                    },
                    {
                        "ref": "pkg:maven/dep1@1.0",
                        "dependsOn": ["pkg:maven/dep2@2.0"]
                    }
                ]
            }
            
            vdr_file = os.path.join(temp_dir, "mock.vdr.json")
            with open(vdr_file, "w") as f:
                json.dump(mock_data, f)
                
            # Create a malformed file
            malformed_file = os.path.join(temp_dir, "malformed.bom.json")
            with open(malformed_file, "w") as f:
                f.write("not json")
                
            # Create empty VDR
            empty_file = os.path.join(temp_dir, "empty.vdr.json")
            with open(empty_file, "w") as f:
                f.write("{}")
                
            # Create Risk file
            risk_file = os.path.join(temp_dir, "depscan-risk-mock.json")
            with open(risk_file, "w") as f:
                json.dump([{"purl": "pkg:maven/dep2@2.0", "risk_score": 9.9}], f)

            execution_result = ScanExecutionResult(
                scan_id="test-scan-id-3",
                project_id="test-project",
                start_time="2026-01-01T00:00:00Z",
                end_time="2026-01-01T00:01:00Z",
                duration=60.0,
                engine_name="owasp-dep-scan",
                engine_version="1.0.0",
                exit_status=0,
                execution_status="SUCCESS",
                stdout_ref="stdout.log",
                stderr_ref="stderr.log",
                raw_result_refs=[vdr_file, malformed_file, empty_file, risk_file]
            )
            
            normalized = self.normalizer.normalize(execution_result)
            
            # Map packages for easy assertions
            pkgs = {p.package: p for p in normalized.packages}
            
            # dep1 missing fields verification
            dep1 = pkgs.get("maven/dep1")
            self.assertIsNotNone(dep1)
            self.assertEqual(dep1.version, "UNKNOWN")
            self.assertEqual(dep1.purl, "UNKNOWN")
            self.assertEqual(dep1.licenses, [])
            self.assertEqual(dep1.reachability, "UNKNOWN") # Should always be unknown
            self.assertEqual(dep1.dependency_relationship, "DIRECT") # because root depends on it
            self.assertEqual(dep1.evidence["source"], "mock.vdr.json")
            self.assertEqual(dep1.evidence["bom_ref"], "pkg:maven/dep1@1.0")
            
            # dep1 multiple vulnerabilities including missing severity
            self.assertEqual(len(dep1.vulnerabilities), 2)
            vuln1 = next(v for v in dep1.vulnerabilities if v.id == "CVE-MULTI-1")
            self.assertEqual(vuln1.severity, "UNKNOWN")
            vuln2 = next(v for v in dep1.vulnerabilities if v.id == "CVE-MULTI-2")
            self.assertEqual(vuln2.severity, "CRITICAL")
            
            # dep2 fully populated
            dep2 = pkgs.get("dep2")
            self.assertIsNotNone(dep2)
            self.assertEqual(dep2.dependency_relationship, "TRANSITIVE") # dep1 depends on dep2
            self.assertEqual(dep2.licenses, ["MIT"])
            self.assertEqual(dep2.risk_signals.get("risk_score"), 9.9)

if __name__ == '__main__':
    unittest.main()
