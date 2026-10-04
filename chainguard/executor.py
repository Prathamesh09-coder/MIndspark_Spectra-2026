import asyncio
import os
import sys
import uuid
import time
import subprocess
from typing import List, Optional
from datetime import datetime, timezone

from chainguard.models import ProjectMetadata, ScanExecutionResult

class DepScanExecutor:
    def __init__(self, output_dir: str, timeout_seconds: int = 3600):
        self.output_dir = os.path.abspath(output_dir)
        self.timeout_seconds = timeout_seconds
        os.makedirs(self.output_dir, exist_ok=True)

    def _get_engine_version(self) -> Optional[str]:
        try:
            from depscan import get_version
            return get_version()
        except ImportError:
            return None

    def execute_sync(self, project: ProjectMetadata) -> ScanExecutionResult:
        scan_id = str(uuid.uuid4())
        scan_out_dir = os.path.join(self.output_dir, scan_id)
        os.makedirs(scan_out_dir, exist_ok=True)

        stdout_path = os.path.join(scan_out_dir, "stdout.log")
        stderr_path = os.path.join(scan_out_dir, "stderr.log")

        # Resolve dep-scan path dynamically relative to chainguard directory
        chainguard_dir = os.path.dirname(os.path.realpath(__file__))
        workspace_dir = os.path.dirname(chainguard_dir)
        depscan_dir = os.path.join(workspace_dir, "dep-scan")

        # Command is formulated as array to prevent command injection
        # using the exact repository mechanism without modification.
        # Use 'uv run' to ensure dep-scan executes in its own isolated 
        # dependency environment rather than inheriting the caller's env.
        cmd = [
            "uv", "run", "--project", depscan_dir,
            "python", "-m", "depscan.cli",
            "--vdb-scope", "app",
            "--reports-dir", scan_out_dir,
            "-i", project.path
        ]
        
        start_time = datetime.now(timezone.utc)
        start_ts = time.time()
        
        error_info = None
        exit_code = -1
        status = "STARTED"

        env = os.environ.copy()
        paths = [depscan_dir]
        packages_dir = os.path.join(depscan_dir, "packages")
        if os.path.exists(packages_dir):
            for pkg in os.listdir(packages_dir):
                src_dir = os.path.join(packages_dir, pkg, "src")
                if os.path.exists(src_dir):
                    paths.append(src_dir)
                    
        paths_str = os.pathsep.join(paths)
        if "PYTHONPATH" in env:
            env["PYTHONPATH"] = f"{paths_str}{os.pathsep}{env['PYTHONPATH']}"
        else:
            env["PYTHONPATH"] = paths_str

        local_bin = os.path.expanduser("~/.local/bin")
        if local_bin not in env.get("PATH", ""):
            env["PATH"] = f"{local_bin}{os.pathsep}{env.get('PATH', '')}"
        if "DOCKER_CMD" not in env:
            env["DOCKER_CMD"] = "none"

        try:
            with open(stdout_path, "w") as out_f, open(stderr_path, "w") as err_f:
                result = subprocess.run(
                    cmd,
                    stdout=out_f,
                    stderr=err_f,
                    timeout=self.timeout_seconds,
                    cwd=project.path,
                    env=env
                )
                exit_code = result.returncode
                if exit_code == 0:
                    status = "SUCCESS"
                else:
                    status = "FAILURE"
                    # Read stderr for diagnostics
                    with open(stderr_path, "r") as ef:
                        err_content = ef.read().strip()
                    error_info = (
                        f"Process exited with code {exit_code}.\n"
                        f"Command: {' '.join(cmd)}\n"
                        f"Expected result dir: {scan_out_dir}\n"
                        f"Stderr output:\n{err_content}"
                    )
        except subprocess.TimeoutExpired as e:
            status = "TIMEOUT"
            error_info = f"Execution timed out after {self.timeout_seconds} seconds. Command: {' '.join(cmd)}"
        except Exception as e:
            status = "ERROR"
            error_info = f"{type(e).__name__}: {str(e)}\nCommand: {' '.join(cmd)}"
            
        end_ts = time.time()
        end_time = datetime.now(timezone.utc)
        
        # Discover raw result references in scan_out_dir
        raw_result_refs = []
        if os.path.exists(scan_out_dir):
            for f in os.listdir(scan_out_dir):
                # Ignore stdout and stderr logs for raw results
                if f not in ["stdout.log", "stderr.log"]:
                    raw_result_refs.append(os.path.join(scan_out_dir, f))
        
        from chainguard.status import AnalysisStatus, StatusCode
        if status == "SUCCESS":
            owasp_exec_status = AnalysisStatus(StatusCode.OK, reason="OWASP dep-scan executed successfully")
        elif status == "TIMEOUT":
            owasp_exec_status = AnalysisStatus(StatusCode.PARTIAL, reason=error_info)
        elif status == "FAILURE" and raw_result_refs:
            owasp_exec_status = AnalysisStatus(StatusCode.PARTIAL, reason="Execution failed but some results generated")
        else:
            owasp_exec_status = AnalysisStatus(StatusCode.UNAVAILABLE, reason=error_info)

        return ScanExecutionResult(
            scan_id=scan_id,
            project_id=project.identifier,
            start_time=start_time.isoformat(),
            end_time=end_time.isoformat(),
            duration=end_ts - start_ts,
            engine_name="owasp-dep-scan",
            engine_version=self._get_engine_version(),
            exit_status=exit_code,
            execution_status=status,
            stdout_ref=stdout_path,
            stderr_ref=stderr_path,
            raw_result_refs=sorted(raw_result_refs),
            error_info=error_info,
            owasp_execution_status=owasp_exec_status
        )

    async def execute_async(self, project: ProjectMetadata) -> ScanExecutionResult:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self.execute_sync, project)
