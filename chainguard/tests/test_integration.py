import unittest
import os
import sqlite3
import tempfile
import logging
import json
import hashlib
from unittest.mock import patch

from chainguard.manager import ScanManager
from chainguard.store import EvidenceStore

logging.basicConfig(level=logging.INFO)

def get_dir_hash(directory):
    """Calculates a consistent hash of the directory contents for immutability verification."""
    hasher = hashlib.sha256()
    for root, dirs, files in os.walk(directory):
        # Exclude virtual environment and cache directories created by python/uv during tool execution
        dirs[:] = [d for d in dirs if d not in ('.venv', '__pycache__')]
        # Sort files to ensure deterministic hashing
        for file in sorted(files):
            if file.endswith('.pyc') or file.endswith('.log') or file.endswith('.tmp'):
                continue
            filepath = os.path.join(root, file)
            # Add file path to hash to detect renames/moves
            rel_path = os.path.relpath(filepath, directory)
            hasher.update(rel_path.encode('utf-8'))
            try:
                with open(filepath, 'rb') as f:
                    hasher.update(f.read())
            except Exception:
                pass
    return hasher.hexdigest()

class TestIntegration(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.store = EvidenceStore(self.db_path)
        self.manager = ScanManager(self.db_path)
        self.fixture_dir = os.path.join(os.path.dirname(__file__), "fixtures", "small_project")
        self.depscan_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "dep-scan")
        self.depscan_pre_hash = get_dir_hash(self.depscan_dir)
        
    def tearDown(self):
        os.close(self.db_fd)
        try:
            os.unlink(self.db_path)
        except PermissionError:
            pass
            
        # Verify OWASP Immutability rigorously after every test
        post_hash = get_dir_hash(self.depscan_dir)
        self.assertEqual(self.depscan_pre_hash, post_hash, "OWASP dep-scan directory was modified during execution!")
        
    def test_end_to_end_pipeline_success(self):
        """Verifies successful end-to-end tracebility and status."""
        scan_id_1 = self.manager.run_scan_pipeline(self.fixture_dir, "test-integration-1", self.store)
        scan1 = self.manager.get_scan(scan_id_1)
        
        self.assertEqual(scan1["status"], "COMPLETED")
        self.assertEqual(scan1["project_id"], "test-integration-1")
        
        # Verify traceability end-to-end
        self.assertTrue(len(scan1["result_refs"]) > 0, "No raw result artifacts preserved")
        
        graph_ref = next((ref for ref in scan1["result_refs"] if "graph_" in ref), None)
        self.assertIsNotNone(graph_ref, "EvidenceGraph was not serialized to result_refs")
        
        # Load the graph
        with open(graph_ref, 'r') as f:
            graph_data = json.load(f)
            
        evidence_nodes = [n for n in graph_data.get("nodes", []) if n["label"] == "Evidence"]
        
        # Verify Evidence Store matches
        store_evidence = self.store.query(scan_id=scan_id_1)
        self.assertEqual(len(store_evidence), len(evidence_nodes))
        
        # Verify repeated scans do not overwrite
        scan_id_2 = self.manager.run_scan_pipeline(self.fixture_dir, "test-integration-1", self.store)
        self.assertNotEqual(scan_id_1, scan_id_2)
        
        scan2 = self.manager.get_scan(scan_id_2)
        self.assertEqual(scan2["project_id"], "test-integration-1")
        self.assertEqual(scan2["status"], "COMPLETED")
        
        # Verify that store separates them
        store_evidence_2 = self.store.query(scan_id=scan_id_2)
        self.assertEqual(len(store_evidence_2), len(evidence_nodes))
        
        # Verify they don't overwrite each other (Total evidence should be 2x)
        all_evidence = self.store.query(project_id="test-integration-1")
        self.assertEqual(len(all_evidence), len(store_evidence) + len(store_evidence_2))
        
        # Compare scans works
        comparison = self.manager.compare_scans(scan_id_1, scan_id_2, self.store)
        self.assertIn("added_packages", comparison)
        
    @patch('chainguard.manager.DepScanNormalizer.normalize')
    def test_end_to_end_partial_success(self, mock_normalize):
        """Verifies partial success when normalization or later stages fail."""
        mock_normalize.side_effect = Exception("Mocked normalization failure")
        
        scan_id = self.manager.run_scan_pipeline(self.fixture_dir, "test-integration-partial", self.store)
        scan = self.manager.get_scan(scan_id)
        
        self.assertEqual(scan["status"], "PARTIAL_SUCCESS")
        
        error_info = json.loads(scan["error_info"])
        self.assertEqual(error_info["failed_stage"], "NORMALIZE")
        self.assertIn("STORE_RAW_RESULT", error_info["successful_stages"])
        
        # Raw results MUST be preserved even on partial failure
        self.assertTrue(len(scan["result_refs"]) > 0, "Raw result artifacts lost during partial failure!")
        
    @patch('chainguard.executor.subprocess.run')
    def test_owasp_execution_failure(self, mock_subprocess):
        """Verifies behavior when OWASP execution fails outright."""
        # Mocking an immediate crash with no output
        import subprocess
        mock_subprocess.returncode = 1
        mock_subprocess.side_effect = subprocess.CalledProcessError(1, "cmd")
        
        scan_id = self.manager.run_scan_pipeline(self.fixture_dir, "test-integration-fail", self.store)
        scan = self.manager.get_scan(scan_id)
        
        self.assertEqual(scan["status"], "FAILED")
        
        error_info = json.loads(scan["error_info"])
        self.assertEqual(error_info["failed_stage"], "STORE_RAW_RESULT")
        self.assertIn("INGEST_PROJECT", error_info["successful_stages"])

if __name__ == '__main__':
    unittest.main()
