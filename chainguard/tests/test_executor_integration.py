import os
import unittest
import tempfile
import json
import shutil
from typing import List

from chainguard.models import ProjectMetadata
from chainguard.executor import DepScanExecutor

class TestDepScanExecutorIntegration(unittest.TestCase):
    def setUp(self):
        # Determine the absolute path to the actual dep-scan module
        # To avoid running against random environments, we mock just the external system calls 
        # inside OWASP if necessary, but here we'll try to run a very fast local scan.
        self.output_dir = tempfile.TemporaryDirectory()
        self.executor = DepScanExecutor(output_dir=self.output_dir.name)
        
        self.project_dir = tempfile.TemporaryDirectory()
        # Create a dummy project structure that OWASP can scan fast
        with open(os.path.join(self.project_dir.name, "requirements.txt"), "w") as f:
            f.write("flask==2.0.0\n")
            
        self.project = ProjectMetadata(
            identifier="integration-test-id",
            path=self.project_dir.name,
            ecosystems=["python"],
            manifests=["requirements.txt"],
            lockfiles=[],
            source_files=[]
        )
        
        # Verify the actual dep-scan exists
        chainguard_dir = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
        workspace_dir = os.path.dirname(chainguard_dir)
        self.depscan_dir = os.path.join(workspace_dir, "dep-scan")
        
        # Take a snapshot of dep-scan directory modification times
        self.depscan_mtimes = self._snapshot_mtimes(self.depscan_dir)

    def tearDown(self):
        self.output_dir.cleanup()
        self.project_dir.cleanup()
        
    def _snapshot_mtimes(self, directory: str) -> dict:
        mtimes = {}
        for root, dirs, files in os.walk(directory):
            # Exclude virtual environment and Python bytecode cache directories
            dirs[:] = [d for d in dirs if d not in ('.venv', '__pycache__')]
            for f in files:
                if f.endswith('.pyc') or f.endswith('.log') or f.endswith('.tmp'):
                    continue
                filepath = os.path.join(root, f)
                try:
                    mtimes[filepath] = os.path.getmtime(filepath)
                except OSError:
                    pass
        return mtimes

    def test_real_execution_flow(self):
        # We need a small fast execution.
        # Dep-scan without internet/VDB download can still parse the BOM and fail/warn.
        # We just want to ensure it runs without crashing our wrapper and generates output.
        result = self.executor.execute_sync(self.project)
        
        # dep-scan exit code might be non-zero if vulnerabilities are found or VDB fails,
        # but execution_status should not be "ERROR" (which means the wrapper crashed).
        self.assertIn(result.execution_status, ["SUCCESS", "FAILURE", "TIMEOUT"])
        
        scan_out_dir = os.path.join(self.output_dir.name, result.scan_id)
        
        # Verify stdout/stderr
        self.assertTrue(os.path.exists(result.stdout_ref))
        self.assertTrue(os.path.exists(result.stderr_ref))
        
        with open(result.stdout_ref, "r", encoding="utf-8") as f:
            stdout_content = f.read()
            
        # Verify no files under dep-scan/ were modified
        new_mtimes = self._snapshot_mtimes(self.depscan_dir)
        for filepath, old_mtime in self.depscan_mtimes.items():
            if filepath in new_mtimes:
                self.assertEqual(
                    old_mtime, new_mtimes[filepath],
                    f"File {filepath} was modified by the executor!"
                )
        
        # We expect raw result references to point to artifacts generated (e.g., vdr.json or .html)
        # If it failed entirely, it might just have logs.
        for ref in result.raw_result_refs:
            self.assertTrue(os.path.exists(ref))
            self.assertTrue(ref.startswith(scan_out_dir))
            
if __name__ == '__main__':
    unittest.main()
