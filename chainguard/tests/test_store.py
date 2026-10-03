import unittest
import sqlite3
import json
import tempfile
import os

from chainguard.store import EvidenceStore

class TestEvidenceStore(unittest.TestCase):
    def setUp(self):
        self.temp_db = tempfile.NamedTemporaryFile(delete=False)
        self.temp_db.close()
        self.store = EvidenceStore(db_path=self.temp_db.name)
        
    def tearDown(self):
        try:
            os.unlink(self.temp_db.name)
        except PermissionError:
            pass
        
    def test_store_and_retrieve_evidence(self):
        evidence_id = "ev-1"
        self.store.store_evidence(
            evidence_id=evidence_id,
            scan_id="scan-123",
            project_id="proj-1",
            timestamp="2026-01-01T00:00:00Z",
            source="vdr.json",
            tool_name="dep-scan",
            tool_version="1.0.0",
            analysis_status="NEW",
            package_id="pkg:maven/test@1.0",
            vulnerability_id="CVE-2023-1",
            raw_result={"raw": True},
            normalized_result={"normalized": True},
            graph_references={"node": "vuln:CVE-2023-1"}
        )
        
        result = self.store.get_evidence(evidence_id)
        self.assertIsNotNone(result)
        self.assertEqual(result["evidence_id"], evidence_id)
        self.assertEqual(result["scan_id"], "scan-123")
        self.assertEqual(result["project_id"], "proj-1")
        self.assertEqual(result["package_id"], "pkg:maven/test@1.0")
        self.assertEqual(result["vulnerability_id"], "CVE-2023-1")
        self.assertEqual(result["raw_result"], {"raw": True})
        self.assertEqual(result["normalized_result"], {"normalized": True})
        
    def test_prevent_historical_overwrite(self):
        self.store.store_evidence(
            evidence_id="ev-1",
            scan_id="scan-1",
            project_id="proj-1",
            timestamp="now",
            source="test",
            tool_name="tool",
            tool_version="1",
            analysis_status="NEW"
        )
        
        with self.assertRaises(ValueError) as context:
            self.store.store_evidence(
                evidence_id="ev-1", # Same ID
                scan_id="scan-2",
                project_id="proj-1",
                timestamp="now",
                source="test",
                tool_name="tool",
                tool_version="1",
                analysis_status="NEW"
            )
        self.assertIn("already exists", str(context.exception))
        
    def test_update_analysis_status(self):
        self.store.store_evidence(
            evidence_id="ev-1",
            scan_id="scan-1",
            project_id="proj-1",
            timestamp="now",
            source="test",
            tool_name="tool",
            tool_version="1",
            analysis_status="NEW",
            graph_references={"old": True}
        )
        
        self.store.update_analysis_status("ev-1", "REVIEWED", {"new": True})
        
        result = self.store.get_evidence("ev-1")
        self.assertEqual(result["analysis_status"], "REVIEWED")
        self.assertEqual(result["graph_references"], {"old": True, "new": True})
        
    def test_query(self):
        self.store.store_evidence("ev-1", "scan-1", "proj-1", "now", "src", "tool", "1", "NEW", package_id="pkg1", vulnerability_id="vuln1")
        self.store.store_evidence("ev-2", "scan-1", "proj-1", "now", "src", "tool", "1", "NEW", package_id="pkg2", vulnerability_id="vuln2")
        self.store.store_evidence("ev-3", "scan-2", "proj-2", "now", "src", "tool", "1", "NEW", package_id="pkg1", vulnerability_id="vuln1")
        
        self.assertEqual(len(self.store.query(scan_id="scan-1")), 2)
        self.assertEqual(len(self.store.query(project_id="proj-2")), 1)
        self.assertEqual(len(self.store.query(package_id="pkg1")), 2)
        self.assertEqual(len(self.store.query(vulnerability_id="vuln2")), 1)
        self.assertEqual(len(self.store.query(scan_id="scan-1", package_id="pkg2")), 1)

    def test_graceful_corrupted_json_handling(self):
        # Insert raw invalid JSON directly into db to bypass Python's json.dumps
        with sqlite3.connect(self.store.db_path) as conn:
            conn.execute('''
                INSERT INTO evidence (evidence_id, scan_id, project_id, timestamp, analysis_status, raw_result)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', ("ev-bad", "s", "p", "t", "NEW", "{bad json}"))
            
        result = self.store.get_evidence("ev-bad")
        self.assertIsNotNone(result)
        # Should return the raw string because it couldn't parse it
        self.assertEqual(result["raw_result"], "{bad json}")

if __name__ == '__main__':
    unittest.main()
