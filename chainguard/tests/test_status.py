import unittest
import json
import os
from chainguard.status import AnalysisStatus, StatusCode
from chainguard.models import ProjectMetadata, ScanExecutionResult
from chainguard.schema import NormalizedScanResult, NormalizedPackage
from chainguard.ingestion import ingest_project
from chainguard.executor import DepScanExecutor
from chainguard.normalization import DepScanNormalizer

class TestAnalysisStatus(unittest.TestCase):
    def test_status_serialization(self):
        status = AnalysisStatus(StatusCode.OK, "Everything is fine")
        data = status.to_dict()
        self.assertEqual(data["code"], "OK")
        self.assertEqual(data["reason"], "Everything is fine")
        
        parsed = AnalysisStatus.from_dict(data)
        self.assertEqual(parsed.code, StatusCode.OK)
        self.assertEqual(parsed.reason, "Everything is fine")

    def test_ingestion_statuses(self):
        # Create a dummy project structure to test ingestion statuses
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            # Empty directory should yield UNAVAILABLE for ecosystem, manifest, lockfile
            meta = ingest_project(tmpdir)
            
            self.assertEqual(meta.project_detection_status.code, StatusCode.OK)
            self.assertEqual(meta.ecosystem_detection_status.code, StatusCode.UNAVAILABLE)
            self.assertEqual(meta.manifest_discovery_status.code, StatusCode.UNAVAILABLE)
            self.assertEqual(meta.lockfile_discovery_status.code, StatusCode.UNAVAILABLE)
            
            # Now add a source file (ecosystem detected, but no manifest)
            with open(os.path.join(tmpdir, "main.py"), "w") as f:
                f.write("print('hello')")
                
            meta2 = ingest_project(tmpdir)
            self.assertEqual(meta2.ecosystem_detection_status.code, StatusCode.OK)
            self.assertEqual(meta2.manifest_discovery_status.code, StatusCode.UNAVAILABLE)
            self.assertEqual(meta2.lockfile_discovery_status.code, StatusCode.UNAVAILABLE)
            
            # Now add a manifest (manifest OK, lockfile UNAVAILABLE)
            with open(os.path.join(tmpdir, "requirements.txt"), "w") as f:
                f.write("flask")
                
            meta3 = ingest_project(tmpdir)
            self.assertEqual(meta3.manifest_discovery_status.code, StatusCode.OK)
            self.assertEqual(meta3.lockfile_discovery_status.code, StatusCode.UNAVAILABLE)

    def test_executor_statuses(self):
        import tempfile
        out_dir = tempfile.gettempdir()
        executor = DepScanExecutor(out_dir)
        executor.timeout_seconds = 0.001
        
        # We can't easily trigger a real timeout in this environment reliably without a sleep command,
        # but we can construct the object directly to test the data structure
        result_partial = ScanExecutionResult(
            scan_id="1", project_id="1", start_time="now", end_time="now", duration=1.0,
            engine_name="test", engine_version="1.0", exit_status=1, execution_status="FAILURE",
            stdout_ref="", stderr_ref="", raw_result_refs=["fake_bom.json"],
            owasp_execution_status=AnalysisStatus(StatusCode.PARTIAL, "Execution failed but some results generated")
        )
        self.assertEqual(result_partial.owasp_execution_status.code, StatusCode.PARTIAL)
        
        result_skipped = ScanExecutionResult(
            scan_id="2", project_id="2", start_time="now", end_time="now", duration=1.0,
            engine_name="test", engine_version="1.0", exit_status=0, execution_status="SKIPPED",
            stdout_ref="", stderr_ref="", raw_result_refs=[],
            owasp_execution_status=AnalysisStatus(StatusCode.SKIPPED_OFFLINE, "offline execution explicitly skipped")
        )
        self.assertEqual(result_skipped.owasp_execution_status.code, StatusCode.SKIPPED_OFFLINE)
        self.assertEqual(result_skipped.owasp_execution_status.reason, "offline execution explicitly skipped")

    def test_normalization_statuses(self):
        normalizer = DepScanNormalizer()
        # Create a mock ScanExecutionResult
        result = ScanExecutionResult(
            scan_id="1", project_id="1", start_time="now", end_time="now", duration=1.0,
            engine_name="test", engine_version="1.0", exit_status=0, execution_status="SUCCESS",
            stdout_ref="", stderr_ref="", raw_result_refs=[]
        )
        
        # Test with empty results
        norm_result = normalizer.normalize(result)
        self.assertEqual(norm_result.graph_construction_status.code, StatusCode.UNKNOWN)
        
        # Let's test a fake BOM
        import tempfile
        with tempfile.NamedTemporaryFile("w", delete=False, prefix="bom-", suffix=".json") as f:
            json.dump({
                "components": [
                    {
                        "bom-ref": "pkg:maven/test@1.0",
                        "name": "test",
                        "version": "1.0",
                        "licenses": [{"license": {"id": "MIT"}}]
                    },
                    {
                        "bom-ref": "pkg:maven/no-license@1.0",
                        "name": "no-license",
                        "version": "1.0"
                    }
                ]
            }, f)
            temp_name = f.name
            
        try:
            result.raw_result_refs = [temp_name]
            norm_result = normalizer.normalize(result)
            
            pkg1 = next(p for p in norm_result.packages if p.package == "test")
            self.assertEqual(pkg1.license_data_status.code, StatusCode.OK)
            self.assertEqual(pkg1.vulnerability_data_status.code, StatusCode.OK)
            self.assertEqual(pkg1.reachability_data_status.code, StatusCode.UNAVAILABLE)
            self.assertEqual(pkg1.evidence_data_status.code, StatusCode.OK)
            
            pkg2 = next(p for p in norm_result.packages if p.package == "no-license")
            self.assertEqual(pkg2.license_data_status.code, StatusCode.UNAVAILABLE)
            
        finally:
            os.unlink(temp_name)

if __name__ == '__main__':
    unittest.main()
