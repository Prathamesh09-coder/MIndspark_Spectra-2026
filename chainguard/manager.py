import sqlite3
import json
import uuid
import traceback
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from chainguard.ingestion import ingest_project
from chainguard.executor import DepScanExecutor
from chainguard.normalization import DepScanNormalizer
from chainguard.graph import EvidenceGraph
from chainguard.store import EvidenceStore

import logging

logger = logging.getLogger("chainguard.manager")

class ScanManager:
    def __init__(self, db_path: str = ":memory:"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute('''
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    start_time TEXT NOT NULL,
                    end_time TEXT,
                    engine_metadata TEXT,
                    execution_status TEXT,
                    result_refs TEXT,
                    error_info TEXT,
                    coverage_info TEXT
                )
            ''')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_scan_project_id ON scans(project_id)')

    def start_scan(self, project_id: str, scan_id: Optional[str] = None) -> str:
        if not scan_id:
            scan_id = str(uuid.uuid4())
            
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO scans (scan_id, project_id, status, start_time)
                VALUES (?, ?, ?, ?)
            ''', (scan_id, project_id, "START_SCAN", datetime.now(timezone.utc).isoformat()))
            
        return scan_id

    def update_scan(self, scan_id: str, status: str, error_info: str = None, 
                    engine_metadata: Dict = None, execution_status: str = None,
                    result_refs: List[str] = None, coverage_info: Dict = None):
        
        updates = ["status = ?"]
        params = [status]
        
        if error_info is not None:
            updates.append("error_info = ?")
            params.append(error_info)
        if engine_metadata is not None:
            updates.append("engine_metadata = ?")
            params.append(json.dumps(engine_metadata))
        if execution_status is not None:
            updates.append("execution_status = ?")
            params.append(execution_status)
        if result_refs is not None:
            updates.append("result_refs = ?")
            params.append(json.dumps(result_refs))
        if coverage_info is not None:
            updates.append("coverage_info = ?")
            params.append(json.dumps(coverage_info))
            
        if status in ("COMPLETED", "FAILED"):
            updates.append("end_time = ?")
            params.append(datetime.now(timezone.utc).isoformat())
            
        query = f"UPDATE scans SET {', '.join(updates)} WHERE scan_id = ?"
        params.append(scan_id)
        
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(query, params)

    def get_scan(self, scan_id: str) -> Optional[Dict]:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,))
            row = cursor.fetchone()
            if row:
                return self._row_to_dict(row)
            return None

    def get_scans_for_project(self, project_id: str) -> List[Dict]:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM scans WHERE project_id = ? ORDER BY start_time DESC", (project_id,))
            return [self._row_to_dict(row) for row in cursor.fetchall()]

    def compare_scans(self, scan_id_1: str, scan_id_2: str, store: EvidenceStore) -> Dict:
        """Compares metadata and evidence result differences between two scans."""
        scan1 = self.get_scan(scan_id_1)
        scan2 = self.get_scan(scan_id_2)
        
        if not scan1 or not scan2:
            raise ValueError("One or both scans not found.")
            
        def load_graph_nodes(scan):
            refs = scan.get("result_refs") or []
            for ref in refs:
                if ref.endswith(".json") and "graph_" in ref:
                    try:
                        import os
                        if os.path.exists(ref):
                            with open(ref, 'r') as f:
                                return json.load(f).get("nodes", {})
                    except Exception:
                        pass
            return {}
            
        nodes1 = load_graph_nodes(scan1)
        nodes2 = load_graph_nodes(scan2)
        
        packages_1 = {n["id"]: n["properties"] for n in nodes1 if n["label"] == "Package"}
        packages_2 = {n["id"]: n["properties"] for n in nodes2 if n["label"] == "Package"}
        
        added_pkgs = list(set(packages_2.keys()) - set(packages_1.keys()))
        removed_pkgs = list(set(packages_1.keys()) - set(packages_2.keys()))
        
        vulns_1 = {n["id"] for n in nodes1 if n["label"] == "Vulnerability"}
        vulns_2 = {n["id"] for n in nodes2 if n["label"] == "Vulnerability"}
        
        new_vulns = list(vulns_2 - vulns_1)
        resolved_vulns = list(vulns_1 - vulns_2)
        
        # Also include evidence fallback logic if graphs aren't present
        ev1 = store.query(scan_id=scan_id_1)
        ev2 = store.query(scan_id=scan_id_2)
        
        set1 = {(e.get("package_id"), e.get("vulnerability_id")) for e in ev1 if e.get("vulnerability_id")}
        set2 = {(e.get("package_id"), e.get("vulnerability_id")) for e in ev2 if e.get("vulnerability_id")}
        
        findings_resolved = list(set1 - set2)
        findings_new = list(set2 - set1)
        
        return {
            "metadata_comparison": {
                scan_id_1: {"status": scan1["status"], "execution_status": scan1.get("execution_status")},
                scan_id_2: {"status": scan2["status"], "execution_status": scan2.get("execution_status")}
            },
            "added_packages": added_pkgs,
            "removed_packages": removed_pkgs,
            "new_vulnerabilities": new_vulns,
            "resolved_vulnerabilities": resolved_vulns,
            "findings_resolved": findings_resolved,
            "findings_new": findings_new,
            "findings_unchanged": list(set1 & set2)
        }

    def _row_to_dict(self, row: sqlite3.Row) -> Dict:
        d = dict(row)
        for json_field in ['engine_metadata', 'result_refs', 'coverage_info']:
            if d.get(json_field):
                try:
                    d[json_field] = json.loads(d[json_field])
                except json.JSONDecodeError:
                    pass
        return d

    def run_scan_pipeline(self, project_path: str, project_id: str, store: EvidenceStore) -> str:
        scan_id = self.start_scan(project_id)
        successful_stages = []
        current_stage = "START_SCAN"
        
        try:
            # 1. INGEST_PROJECT
            current_stage = "INGEST_PROJECT"
            self.update_scan(scan_id, current_stage)
            logger.info(f"Scan {scan_id} [INGEST_PROJECT]: Ingesting project at {project_path}")
            metadata = ingest_project(project_path)
            logger.info(f"Scan {scan_id} [INGEST_PROJECT]: Found ecosystems {metadata.ecosystems}")
            successful_stages.append(current_stage)
            
            # 2. EXECUTE_OWASP
            current_stage = "EXECUTE_OWASP"
            self.update_scan(scan_id, current_stage)
            import os, tempfile
            out_dir = os.path.join(tempfile.gettempdir(), f"owasp_scan_{scan_id}")
            logger.info(f"Scan {scan_id} [EXECUTE_OWASP]: Running dep-scan, output dir {out_dir}")
            executor = DepScanExecutor(output_dir=out_dir)
            
            # The executor natively generates or accepts project metadata. 
            # In executor.execute_sync, we pass the metadata.
            execution_result = executor.execute_sync(metadata)
            execution_result.scan_id = scan_id
            logger.info(f"Scan {scan_id} [EXECUTE_OWASP]: Completed with status {execution_result.execution_status}, generated {len(execution_result.raw_result_refs)} results")
            successful_stages.append(current_stage)
            
            # 3. STORE_RAW_RESULT
            current_stage = "STORE_RAW_RESULT"
            self.update_scan(scan_id, current_stage, 
                             result_refs=execution_result.raw_result_refs,
                             engine_metadata={"engine": execution_result.engine_name, "version": execution_result.engine_version},
                             execution_status=execution_result.execution_status)
                             
            if execution_result.execution_status != "SUCCESS":
                raise RuntimeError("OWASP Execution failed.")
            successful_stages.append(current_stage)

            return self.run_scan_pipeline_from_results(
                raw_result_refs=execution_result.raw_result_refs,
                project_id=project_id,
                store=store,
                scan_id=scan_id,
                engine_name=execution_result.engine_name,
                engine_version=execution_result.engine_version,
                successful_stages=successful_stages,
            )
            
        except Exception as e:
            logger.error(f"Scan {scan_id} [{current_stage}]: Failed due to {type(e).__name__} - {str(e)}")
            error_details = {
                "failed_stage": current_stage,
                "error_type": type(e).__name__,
                "error_message": str(e),
                "successful_stages": successful_stages
            }
            
            status = "PARTIAL_SUCCESS" if "STORE_RAW_RESULT" in successful_stages else "FAILED"
            self.update_scan(scan_id, status, error_info=json.dumps(error_details))
            return scan_id

    def run_scan_pipeline_from_results(
        self,
        raw_result_refs: List[str],
        project_id: str,
        store: EvidenceStore,
        scan_id: Optional[str] = None,
        engine_name: str = "owasp-dep-scan",
        engine_version: str = "5.0.0",
        successful_stages: Optional[List[str]] = None,
    ) -> str:
        """Processes raw scan execution result files through Member 1 normalization,
        graph construction, and evidence persistence pipeline.
        """
        if not scan_id:
            scan_id = self.start_scan(project_id)
        else:
            if not self.get_scan(scan_id):
                with sqlite3.connect(self.db_path) as conn:
                    conn.execute('''
                        INSERT INTO scans (scan_id, project_id, status, start_time)
                        VALUES (?, ?, ?, ?)
                    ''', (scan_id, project_id, "START_SCAN", datetime.now(timezone.utc).isoformat()))

        successful_stages = list(successful_stages or [])
        current_stage = "STORE_RAW_RESULT"
        try:
            # 3. STORE_RAW_RESULT
            self.update_scan(
                scan_id,
                current_stage,
                result_refs=raw_result_refs,
                engine_metadata={"engine": engine_name, "version": engine_version},
                execution_status="SUCCESS",
            )
            successful_stages.append(current_stage)

            # 4. NORMALIZE
            current_stage = "NORMALIZE"
            self.update_scan(scan_id, current_stage)
            logger.info(f"Scan {scan_id} [NORMALIZE]: Normalizing results")
            from chainguard.models import ScanExecutionResult
            exec_res = ScanExecutionResult(
                scan_id=scan_id,
                project_id=project_id,
                start_time="",
                end_time="",
                duration=0.0,
                engine_name=engine_name,
                engine_version=engine_version,
                exit_status=0,
                execution_status="SUCCESS",
                stdout_ref="",
                stderr_ref="",
                raw_result_refs=raw_result_refs,
                error_info=None,
            )
            normalizer = DepScanNormalizer()
            normalized_result = normalizer.normalize(exec_res)
            logger.info(f"Scan {scan_id} [NORMALIZE]: Extracted {len(normalized_result.packages)} packages")
            successful_stages.append(current_stage)

            # 5. BUILD_EVIDENCE_GRAPH
            current_stage = "BUILD_EVIDENCE_GRAPH"
            self.update_scan(scan_id, current_stage)
            graph = EvidenceGraph()
            graph.build_from_normalized_result(normalized_result)

            from chainguard.status import AnalysisStatus, StatusCode
            normalized_result.graph_construction_status = AnalysisStatus(StatusCode.OK, reason="Graph constructed successfully")

            import tempfile, os
            graph_path = os.path.join(tempfile.gettempdir(), f"graph_{scan_id}.json")
            with open(graph_path, "w", encoding="utf-8") as f:
                f.write(graph.to_json())

            refs = list(raw_result_refs)
            refs.append(graph_path)
            self.update_scan(scan_id, current_stage, result_refs=refs)
            successful_stages.append(current_stage)

            # 6. STORE_EVIDENCE
            current_stage = "STORE_EVIDENCE"
            self.update_scan(scan_id, current_stage)
            logger.info(f"Scan {scan_id} [STORE_EVIDENCE]: Persisting to database")
            evidence_nodes = [n for n in graph.nodes.values() if n["label"] == "Evidence"]

            timestamp = datetime.now(timezone.utc).isoformat()
            for ev_node in evidence_nodes:
                ev_id = ev_node["id"]
                props = ev_node["properties"]
                store.store_evidence(
                    evidence_id=ev_id,
                    scan_id=scan_id,
                    project_id=project_id,
                    timestamp=timestamp,
                    source=props.get("source", "unknown"),
                    tool_name=engine_name,
                    tool_version=engine_version,
                    analysis_status="NEW",
                    package_id=props.get("package_id"),
                    vulnerability_id=props.get("vuln_id"),
                    raw_result={"bom_ref": props.get("bom_ref")},
                    graph_references={"graph_node_id": ev_id},
                )
            successful_stages.append(current_stage)

            self.update_scan(scan_id, "COMPLETED")
            logger.info(f"Scan {scan_id} [COMPLETED]: Pipeline completed successfully")
            return scan_id

        except Exception as e:
            logger.error(f"Scan {scan_id} [{current_stage}]: Failed due to {type(e).__name__} - {str(e)}")
            error_details = {
                "failed_stage": current_stage,
                "error_type": type(e).__name__,
                "error_message": str(e),
                "successful_stages": successful_stages,
            }
            status = "PARTIAL_SUCCESS" if "STORE_RAW_RESULT" in successful_stages else "FAILED"
            self.update_scan(scan_id, status, error_info=json.dumps(error_details))
            return scan_id

