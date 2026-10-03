import json
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any

from chainguard.status import AnalysisStatus, StatusCode

@dataclass
class NormalizedVulnerability:
    id: str
    severity: str
    source_name: Optional[str] = None
    source_url: Optional[str] = None
    description: Optional[str] = None
    cwes: List[str] = field(default_factory=list)

@dataclass
class NormalizedPackage:
    package: str
    version: str
    purl: str
    dependency_relationship: str
    vulnerabilities: List[NormalizedVulnerability] = field(default_factory=list)
    licenses: List[str] = field(default_factory=list)
    reachability: str = "UNKNOWN"
    risk_signals: Dict[str, Any] = field(default_factory=dict)
    evidence: Dict[str, Any] = field(default_factory=dict)
    
    vulnerability_data_status: AnalysisStatus = field(default_factory=lambda: AnalysisStatus(StatusCode.UNKNOWN))
    license_data_status: AnalysisStatus = field(default_factory=lambda: AnalysisStatus(StatusCode.UNKNOWN))
    reachability_data_status: AnalysisStatus = field(default_factory=lambda: AnalysisStatus(StatusCode.UNKNOWN))
    evidence_data_status: AnalysisStatus = field(default_factory=lambda: AnalysisStatus(StatusCode.UNKNOWN))

@dataclass
class NormalizedScanResult:
    schema_version: str
    scan_id: str
    project_id: str
    source_tool_metadata: Dict[str, Any]
    packages: List[NormalizedPackage] = field(default_factory=list)
    
    graph_construction_status: AnalysisStatus = field(default_factory=lambda: AnalysisStatus(StatusCode.UNKNOWN))

    def to_dict(self) -> Dict:
        return {
            "schema_version": self.schema_version,
            "scan_id": self.scan_id,
            "project_id": self.project_id,
            "source_tool_metadata": self.source_tool_metadata,
            "graph_construction_status": self.graph_construction_status.to_dict(),
            "packages": [
                {
                    "package": p.package,
                    "version": p.version,
                    "purl": p.purl,
                    "dependency_relationship": p.dependency_relationship,
                    "vulnerabilities": [
                        {
                            "id": v.id,
                            "severity": v.severity,
                            "source_name": v.source_name,
                            "source_url": v.source_url,
                            "description": v.description,
                            "cwes": v.cwes
                        }
                        for v in p.vulnerabilities
                    ],
                    "licenses": p.licenses,
                    "reachability": p.reachability,
                    "risk_signals": p.risk_signals,
                    "evidence": p.evidence,
                    "vulnerability_data_status": p.vulnerability_data_status.to_dict(),
                    "license_data_status": p.license_data_status.to_dict(),
                    "reachability_data_status": p.reachability_data_status.to_dict(),
                    "evidence_data_status": p.evidence_data_status.to_dict(),
                }
                for p in self.packages
            ]
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)
