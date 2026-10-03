import json
import os
from typing import List, Dict, Any, Optional
from chainguard.models import ScanExecutionResult
from chainguard.schema import NormalizedScanResult, NormalizedPackage, NormalizedVulnerability

class DepScanNormalizer:
    def __init__(self):
        self.schema_version = "1.0.0"

    def normalize(self, execution_result: ScanExecutionResult) -> NormalizedScanResult:
        packages_dict: Dict[str, NormalizedPackage] = {}
        source_tool_metadata = {
            "engine_name": execution_result.engine_name,
            "engine_version": execution_result.engine_version,
            "scan_id": execution_result.scan_id,
        }
        
        # 1. First pass: Collect all packages from any CycloneDX file (bom or vdr)
        # We also collect dependencies and vulnerabilities from all valid files.
        all_cdx_files = [f for f in execution_result.raw_result_refs if f.endswith(".json") and ("bom" in f or "vdr" in f)]
        
        dependencies_info = []
        root_bom_ref = None

        for cdx_file in all_cdx_files:
            try:
                with open(cdx_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    
                # Collect components
                components = data.get("components", [])
                
                # Identify root component
                metadata = data.get("metadata", {})
                root_comp = metadata.get("component", {})
                if root_comp and root_comp.get("bom-ref"):
                    root_bom_ref = root_comp.get("bom-ref")
                    
                for comp in components:
                    bom_ref = comp.get("bom-ref")
                    if not bom_ref:
                        continue
                        
                    name = comp.get("name", "UNKNOWN")
                    group = comp.get("group")
                    if group:
                        name = f"{group}/{name}"
                        
                    version = comp.get("version", "UNKNOWN")
                    purl = comp.get("purl", "UNKNOWN")
                    
                    licenses = []
                    for lic in comp.get("licenses", []):
                        if "license" in lic and "id" in lic["license"]:
                            licenses.append(lic["license"]["id"])
                        elif "license" in lic and "name" in lic["license"]:
                            licenses.append(lic["license"]["name"])
                    
                    from chainguard.status import AnalysisStatus, StatusCode
                    
                    # Determine statuses
                    license_status = AnalysisStatus(StatusCode.OK, reason="License data found") if licenses else AnalysisStatus(StatusCode.UNAVAILABLE, reason="No license data provided")
                    
                    if bom_ref not in packages_dict:
                        packages_dict[bom_ref] = NormalizedPackage(
                            package=name,
                            version=version,
                            purl=purl,
                            dependency_relationship="UNKNOWN",
                            vulnerabilities=[],
                            licenses=licenses,
                            reachability="UNKNOWN",
                            risk_signals={},
                            evidence={"source": os.path.basename(cdx_file), "bom_ref": bom_ref},
                            vulnerability_data_status=AnalysisStatus(StatusCode.OK, reason="Vulnerability data mapped successfully"),
                            license_data_status=license_status,
                            reachability_data_status=AnalysisStatus(StatusCode.UNAVAILABLE, reason="reachability data is unavailable in this result/context"),
                            evidence_data_status=AnalysisStatus(StatusCode.OK, reason="BOM reference mapped")
                        )
                        
                # Collect vulnerabilities
                vulnerabilities = data.get("vulnerabilities", [])
                for vuln in vulnerabilities:
                    vuln_id = vuln.get("id", "UNKNOWN")
                    
                    severity = "UNKNOWN"
                    ratings = vuln.get("ratings", [])
                    if ratings:
                        severity = str(ratings[0].get("severity", "UNKNOWN")).upper()
                        
                    source_name = None
                    source_url = None
                    source = vuln.get("source", {})
                    if source:
                        source_name = source.get("name")
                        source_url = source.get("url")
                        
                    description = vuln.get("description")
                    cwes = [str(cwe) for cwe in vuln.get("cwes", [])]
                    
                    norm_vuln = NormalizedVulnerability(
                        id=vuln_id,
                        severity=severity,
                        source_name=source_name,
                        source_url=source_url,
                        description=description,
                        cwes=cwes
                    )
                    
                    affects = vuln.get("affects", [])
                    for affect in affects:
                        ref = affect.get("ref")
                        if ref and ref in packages_dict:
                            # Avoid duplicates if multiple files report the same vuln
                            existing = [v.id for v in packages_dict[ref].vulnerabilities]
                            if norm_vuln.id not in existing:
                                packages_dict[ref].vulnerabilities.append(norm_vuln)
                                
                                # Extract reachability from analysis.state if present
                                analysis = vuln.get("analysis", {})
                                state = analysis.get("state")
                                if state:
                                    # Update the package reachability
                                    packages_dict[ref].reachability = state
                                    packages_dict[ref].reachability_data_status = AnalysisStatus(StatusCode.OK, reason="Reachability data extracted from analysis.state")

                # Collect dependencies
                if "dependencies" in data:
                    dependencies_info.extend(data["dependencies"])
                    
            except Exception:
                pass

        # Calculate relationship from dependencies_info
        if dependencies_info:
            direct_deps = set()
            transitive_deps = set()
            
            # Find what the root depends on directly
            for dep in dependencies_info:
                if root_bom_ref and dep.get("ref") == root_bom_ref:
                    direct_deps.update(dep.get("dependsOn", []))
                else:
                    # Anyone else's dependencies are transitive by definition
                    transitive_deps.update(dep.get("dependsOn", []))
                    
            # If we don't have a root_bom_ref, maybe it's just the first entry in dependencies?
            if not root_bom_ref and dependencies_info:
                direct_deps.update(dependencies_info[0].get("dependsOn", []))
                for dep in dependencies_info[1:]:
                    transitive_deps.update(dep.get("dependsOn", []))
                    
            for bom_ref, pkg in packages_dict.items():
                if bom_ref in direct_deps:
                    pkg.dependency_relationship = "DIRECT"
                elif bom_ref in transitive_deps:
                    pkg.dependency_relationship = "TRANSITIVE"

        # 2. Process risk files for risk signals
        risk_files = [f for f in execution_result.raw_result_refs if os.path.basename(f).startswith("depscan-risk-") and f.endswith(".json")]
        for risk_file in risk_files:
            try:
                with open(risk_file, "r", encoding="utf-8") as f:
                    risk_data = json.load(f)
                
                # Risk data is usually a list of dicts. We map by purl.
                for risk_entry in risk_data:
                    purl = risk_entry.get("purl")
                    if purl:
                        # Find the package by purl
                        for pkg in packages_dict.values():
                            if pkg.purl == purl:
                                pkg.risk_signals.update(risk_entry)
            except Exception:
                pass

        return NormalizedScanResult(
            schema_version=self.schema_version,
            scan_id=execution_result.scan_id,
            project_id=execution_result.project_id,
            source_tool_metadata=source_tool_metadata,
            packages=list(packages_dict.values())
        )
