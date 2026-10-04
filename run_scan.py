import sys
import os
import json
import logging
from pprint import pprint

from chainguard.manager import ScanManager
from chainguard.store import EvidenceStore

# Configure logging so you can see the stages progressing
logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')

def run_manual_scan(target_dir: str, project_id: str):
    print(f"==================================================")
    print(f" Starting ChainGuard Manual Scan")
    print(f" Target Directory: {target_dir}")
    print(f" Project ID: {project_id}")
    print(f"==================================================")

    # 1. Initialize the Evidence Store (using a local sqlite file for persistence)
    db_path = "chainguard_evidence.db"
    store = EvidenceStore(db_path)
    print(f" Initialized Evidence Store at: {db_path}")

    # 2. Initialize the Scan Manager
    manager = ScanManager(db_path)
    print(f" Initialized Scan Manager")

    # 3. Run the end-to-end pipeline
    print("\n---  Executing Pipeline ---")
    scan_id = manager.run_scan_pipeline(target_dir, project_id, store)
    
    # 4. Retrieve the results
    print("\n---  Scan Results ---")
    scan_record = manager.get_scan(scan_id)
    
    print(f"Scan ID: {scan_record['scan_id']}")
    print(f"Status:  {scan_record['status']}")
    
    if scan_record['status'] in ["COMPLETED", "PARTIAL_SUCCESS"]:
        # Let's inspect the graph artifacts
        result_refs = scan_record.get('result_refs', [])
        graph_ref = next((ref for ref in result_refs if "graph_" in ref), None)
        
        if graph_ref and os.path.exists(graph_ref):
            with open(graph_ref, "r") as f:
                graph_data = json.load(f)
                
            nodes = graph_data.get("nodes", [])
            edges = graph_data.get("edges", [])
            
            packages = [n for n in nodes if n["label"] == "Package"]
            vulnerabilities = [n for n in nodes if n["label"] == "Vulnerability"]
            
            print(f"\n Graph Summary:")
            print(f"  - Total Packages Found: {len(packages)}")
            print(f"  - Total Vulnerabilities Found: {len(vulnerabilities)}")
            print(f"  - Total Relationships (Edges): {len(edges)}")
            
            if vulnerabilities:
                print("\n Vulnerabilities:")
                for v in vulnerabilities:
                    props = v.get("properties", {})
                    # Find packages that have this vulnerability
                    affected_pkgs = []
                    for e in edges:
                        if e["target"] == v["id"] and e["relationship"] == "HAS_VULNERABILITY":
                            pkg_node = next((p for p in packages if p["id"] == e["source"]), None)
                            if pkg_node:
                                affected_pkgs.append(pkg_node["properties"].get("name", "Unknown"))
                    
                    pkg_str = ", ".join(affected_pkgs) if affected_pkgs else "N/A"
                    print(f"  - [{props.get('severity', 'UNKNOWN')}] {v['id']} ({pkg_str})")
        else:
            print("\n No Evidence Graph was generated.")
            
        print(f"\n Evidence Store Query:")
        evidence = store.query(scan_id=scan_id)
        print(f"  - Total evidence records persisted in DB: {len(evidence)}")
        
    else:
        print(f"\n Pipeline failed to complete successfully.")
        print(f"Error Info: {scan_record.get('error_info')}")

    print(f"==================================================")
    print(f"Done!")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: uv run --project dep-scan python run_scan.py <path_to_project_directory> [project_id]")
        sys.exit(1)
        
    target_dir = os.path.abspath(sys.argv[1])
    proj_id = sys.argv[2] if len(sys.argv) > 2 else "manual-test-project"
    
    if not os.path.exists(target_dir):
        print(f"Error: Directory '{target_dir}' does not exist.")
        sys.exit(1)
        
    run_manual_scan(target_dir, proj_id)
