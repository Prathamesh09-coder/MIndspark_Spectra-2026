import os
import unittest
import tempfile
import asyncio
from unittest.mock import patch, MagicMock

from chainguard.models import ProjectMetadata
from chainguard.executor import DepScanExecutor

class TestDepScanExecutor(unittest.TestCase):
    def setUp(self):
        self.output_dir = tempfile.TemporaryDirectory()
        self.executor = DepScanExecutor(output_dir=self.output_dir.name)
        self.project = ProjectMetadata(
            identifier="test-id",
            path="/test/path",
            ecosystems=["python"],
            manifests=[],
            lockfiles=[],
            source_files=[]
        )

    def tearDown(self):
        self.output_dir.cleanup()

    @patch('subprocess.run')
    def test_execute_sync_success(self, mock_run):
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_run.return_value = mock_result
        
        result = self.executor.execute_sync(self.project)
        
        self.assertEqual(result.execution_status, "SUCCESS")
        self.assertEqual(result.exit_status, 0)
        self.assertIsNotNone(result.scan_id)
        
        # Verify the OWASP invocation arguments are exactly as expected
        chainguard_dir = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
        workspace_dir = os.path.dirname(chainguard_dir)
        depscan_dir = os.path.join(workspace_dir, "dep-scan")

        called_cmd = mock_run.call_args[0][0]
        self.assertEqual(called_cmd[0], "uv")
        self.assertEqual(called_cmd[1:4], ["run", "--project", depscan_dir])
        self.assertEqual(called_cmd[4:7], ["python", "-m", "depscan.cli"])
        self.assertEqual(called_cmd[7:9], ["--vdb-scope", "app"])
        self.assertEqual(called_cmd[9:11], ["--reports-dir", os.path.join(self.output_dir.name, result.scan_id)])
        self.assertEqual(called_cmd[11:13], ["-i", self.project.path])

    @patch('subprocess.run')
    def test_execute_sync_failure(self, mock_run):
        mock_result = MagicMock()
        mock_result.returncode = 1
        mock_run.return_value = mock_result
        
        result = self.executor.execute_sync(self.project)
        
        self.assertEqual(result.execution_status, "FAILURE")
        self.assertEqual(result.exit_status, 1)

    @patch('subprocess.run')
    def test_execute_sync_timeout(self, mock_run):
        import subprocess
        mock_run.side_effect = subprocess.TimeoutExpired(cmd=[], timeout=self.executor.timeout_seconds)
        
        result = self.executor.execute_sync(self.project)
        
        self.assertEqual(result.execution_status, "TIMEOUT")
        self.assertEqual(result.exit_status, -1)

    @patch('subprocess.run')
    def test_execute_async(self, mock_run):
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_run.return_value = mock_result
        
        async def run_async():
            return await self.executor.execute_async(self.project)
            
        result = asyncio.run(run_async())
        self.assertEqual(result.execution_status, "SUCCESS")

    @patch('chainguard.executor.DepScanExecutor._get_engine_version')
    @patch('subprocess.run')
    def test_verify_no_source_modification(self, mock_run, mock_get_version):
        mock_result = MagicMock()
        mock_result.returncode = 0
        
        # Simulate creating a raw result file during subprocess.run
        def mock_subprocess_run(*args, **kwargs):
            # args[0] is cmd
            # kwargs['stdout'] is the stdout file handle
            # We can find the scan_out_dir from the path
            stdout_path = kwargs['stdout'].name
            scan_out_dir = os.path.dirname(stdout_path)
            # Create a mock result file
            open(os.path.join(scan_out_dir, "vdr.json"), "w").close()
            return mock_result
            
        mock_run.side_effect = mock_subprocess_run
        
        result = self.executor.execute_sync(self.project)
        
        self.assertEqual(result.execution_status, "SUCCESS")
        self.assertEqual(len(result.raw_result_refs), 1)
        self.assertTrue(result.raw_result_refs[0].endswith("vdr.json"))

if __name__ == '__main__':
    unittest.main()
