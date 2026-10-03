import unittest
import tempfile
import os
import json

from chainguard.manager import ScanManager
from chainguard.store import EvidenceStore

class TestScanManager(unittest.TestCase):
    def setUp(self):
        self.temp_db = tempfile.NamedTemporaryFile(delete=False)
        self.temp_db.close()
        self.store = EvidenceStore(db_path=self.temp_db.name)
        self.manager = ScanManager(db_path=self.temp_db.name)
        
    def tearDown(self):
        try:
            os.unlink(self.temp_db.name)
        except PermissionError:
            pass

    def test_start_and_track_scan(self):
        scan_id = self.manager.start_scan("proj-1")
        self.assertIsNotNone(scan_id)
        
        self.manager.update_scan(scan_id, "INGEST_PROJECT")
        scan = self.manager.get_scan(scan_id)
        self.assertEqual(scan["status"], "INGEST_PROJECT")
        self.assertEqual(scan["project_id"], "proj-1")

    def test_duplicate_scan_requests_get_distinct_ids(self):
        scan_id_1 = self.manager.start_scan("proj-1")
        scan_id_2 = self.manager.start_scan("proj-1")
        self.assertNotEqual(scan_id_1, scan_id_2)

    def test_historical_retrieval(self):
        s1 = self.manager.start_scan("proj-A")
        s2 = self.manager.start_scan("proj-A")
        self.manager.start_scan("proj-B")
        
        scans_A = self.manager.get_scans_for_project("proj-A")
        self.assertEqual(len(scans_A), 2)
        scan_ids = [s["scan_id"] for s in scans_A]
        self.assertIn(s1, scan_ids)
        self.assertIn(s2, scan_ids)

    def test_run_scan_pipeline_failure(self):
        # Passing an invalid directory will cause INGEST_PROJECT to fail
        scan_id = self.manager.run_scan_pipeline("/invalid/path/that/doesnt/exist", "proj-fail", self.store)
        scan = self.manager.get_scan(scan_id)
        self.assertEqual(scan["status"], "FAILED")
        self.assertIn("error_info", scan)
        self.assertIsNotNone(scan["error_info"])
        
    def test_run_scan_partial_failure(self):
        import unittest.mock as mock
        
        # We need a valid project path to pass INGEST_PROJECT
        # We can use the current dir, and mock the executor to succeed
        project_path = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
        
        with mock.patch("chainguard.manager.DepScanExecutor") as MockExec:
            # Setup a successful executor mock
            mock_inst = MockExec.return_value
            
            # Setup fake execution result
            class FakeResult:
                raw_result_refs = ["fake_bom.json"]
                engine_name = "test"
                engine_version = "1.0"
                execution_status = "SUCCESS"
                scan_id = "to-be-overridden"
            
            mock_inst.execute_sync.return_value = FakeResult()
            
            # Intentionally fail NORMALIZE
            with mock.patch("chainguard.manager.DepScanNormalizer") as MockNorm:
                mock_norm_inst = MockNorm.return_value
                mock_norm_inst.normalize.side_effect = ValueError("Intentional Normalizer Crash")
                
                scan_id = self.manager.run_scan_pipeline(project_path, "proj-partial", self.store)
                
        scan = self.manager.get_scan(scan_id)
        # Should be marked as PARTIAL_SUCCESS because raw results were stored
        self.assertEqual(scan["status"], "PARTIAL_SUCCESS")
        
        # Raw evidence remains retrievable
        self.assertIn("fake_bom.json", scan.get("result_refs", []))
        
        # Error info is recorded
        error_info = json.loads(scan["error_info"])
        self.assertEqual(error_info["failed_stage"], "NORMALIZE")
        self.assertEqual(error_info["error_type"], "ValueError")
        self.assertIn("Intentional Normalizer Crash", error_info["error_message"])
        self.assertIn("STORE_RAW_RESULT", error_info["successful_stages"])
        
    def test_compare_scans(self):
        s1 = self.manager.start_scan("proj-1")
        s2 = self.manager.start_scan("proj-1")
        
        self.manager.update_scan(s1, "COMPLETED")
        self.manager.update_scan(s2, "COMPLETED")
        
        # Manually inject evidence to test comparison logic
        self.store.store_evidence("ev1", s1, "proj-1", "now", "src", "tool", "1.0", "NEW", "pkgA", "CVE-1")
        self.store.store_evidence("ev2", s1, "proj-1", "now", "src", "tool", "1.0", "NEW", "pkgB", "CVE-2")
        
        self.store.store_evidence("ev3", s2, "proj-1", "now", "src", "tool", "1.0", "NEW", "pkgA", "CVE-1") # unchanged
        self.store.store_evidence("ev4", s2, "proj-1", "now", "src", "tool", "1.0", "NEW", "pkgC", "CVE-3") # new
        # pkgB/CVE-2 is resolved
        
        comp = self.manager.compare_scans(s1, s2, self.store)
        
        self.assertIn(s1, comp["metadata_comparison"])
        self.assertIn(s2, comp["metadata_comparison"])
        
        self.assertIn(("pkgA", "CVE-1"), comp["findings_unchanged"])
        self.assertIn(("pkgC", "CVE-3"), comp["findings_new"])
        self.assertIn(("pkgB", "CVE-2"), comp["findings_resolved"])

if __name__ == '__main__':
    unittest.main()
