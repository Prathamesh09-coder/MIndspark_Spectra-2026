from dataclasses import dataclass, field
from typing import List, Dict, Optional
import json

from chainguard.status import AnalysisStatus, StatusCode

@dataclass
class ProjectMetadata:
    identifier: str
    path: str
    ecosystems: List[str] = field(default_factory=list)
    manifests: List[str] = field(default_factory=list)
    lockfiles: List[str] = field(default_factory=list)
    source_files: List[str] = field(default_factory=list)
    
    project_detection_status: AnalysisStatus = field(default_factory=lambda: AnalysisStatus(StatusCode.UNKNOWN))
    ecosystem_detection_status: AnalysisStatus = field(default_factory=lambda: AnalysisStatus(StatusCode.UNKNOWN))
    manifest_discovery_status: AnalysisStatus = field(default_factory=lambda: AnalysisStatus(StatusCode.UNKNOWN))
    lockfile_discovery_status: AnalysisStatus = field(default_factory=lambda: AnalysisStatus(StatusCode.UNKNOWN))
    
    def to_dict(self) -> Dict:
        return {
            "identifier": self.identifier,
            "path": self.path,
            "ecosystems": self.ecosystems,
            "manifests": self.manifests,
            "lockfiles": self.lockfiles,
            "source_files": self.source_files,
            "project_detection_status": self.project_detection_status.to_dict(),
            "ecosystem_detection_status": self.ecosystem_detection_status.to_dict(),
            "manifest_discovery_status": self.manifest_discovery_status.to_dict(),
            "lockfile_discovery_status": self.lockfile_discovery_status.to_dict(),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

@dataclass
class ScanExecutionResult:
    scan_id: str
    project_id: str
    start_time: str
    end_time: str
    duration: float
    engine_name: str
    engine_version: Optional[str]
    exit_status: int
    execution_status: str
    stdout_ref: str
    stderr_ref: str
    raw_result_refs: List[str]
    error_info: Optional[str] = None
    
    owasp_execution_status: AnalysisStatus = field(default_factory=lambda: AnalysisStatus(StatusCode.UNKNOWN))

    def to_dict(self) -> Dict:
        return {
            "scan_id": self.scan_id,
            "project_id": self.project_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration": self.duration,
            "engine_name": self.engine_name,
            "engine_version": self.engine_version,
            "exit_status": self.exit_status,
            "execution_status": self.execution_status,
            "stdout_ref": self.stdout_ref,
            "stderr_ref": self.stderr_ref,
            "raw_result_refs": self.raw_result_refs,
            "error_info": self.error_info,
            "owasp_execution_status": self.owasp_execution_status.to_dict(),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)
