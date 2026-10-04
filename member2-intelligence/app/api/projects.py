"""Project-level supply-chain intelligence endpoints.

Endpoints:
- GET /api/v1/projects/{project_id}/risk-context
- GET /api/v1/projects/{project_id}/graph
- GET /api/v1/projects/{project_id}/choke-points
"""

from __future__ import annotations

from typing import Any
from fastapi import APIRouter, HTTPException, Response, File, UploadFile, Form

from app.api.service import get_platform_state
from app.intelligence.choke_points import ChokePointEngine

router = APIRouter(prefix="/projects", tags=["projects"])


from pydantic import BaseModel, Field

class ProjectCreateRequest(BaseModel):
    name: str
    source_path: str = Field(default="sample-1")


@router.get("")
@router.get("/")
async def list_projects_endpoint() -> list[dict[str, Any]]:
    """List projects conforming to ProjectResponse."""
    state = get_platform_state()
    return state.get_projects()


@router.post("")
@router.post("/")
async def create_project_endpoint(payload: ProjectCreateRequest) -> dict[str, Any]:
    """Ingest a new project into Member 1 inventory and Member 2 state."""
    state = get_platform_state()
    from pathlib import Path
    from chainguard.ingestion import ingest_project
    workspace_dir = Path(__file__).resolve().parent.parent.parent.parent
    
    target_path = Path(payload.source_path)
    if not target_path.is_absolute() or not target_path.exists():
        candidates = [
            workspace_dir / payload.source_path,
            workspace_dir.parent / payload.source_path,
            workspace_dir / "sample-1",
            workspace_dir.parent / "sample-1",
        ]
        for c in candidates:
            if c.exists() and c.is_dir():
                target_path = c
                break

    if not target_path.is_dir():
        raise HTTPException(status_code=400, detail=f"Source path '{target_path}' is not a valid directory.")
        
    try:
        metadata = ingest_project(str(target_path.resolve()))
        project_id = payload.name.strip().lower().replace(" ", "-") or metadata.identifier
        
        # Ensure project exists in state
        if project_id not in state.findings:
            state.findings[project_id] = {}
            
        ecosystem = metadata.ecosystems[0].capitalize() if metadata.ecosystems else "Python"
        
        return {
            "project_id": project_id,
            "name": payload.name,
            "source": str(target_path),
            "ecosystem": ecosystem,
            "latest_scan_id": None,
            "latest_scan_time": None,
            "risk_status": "OK",
            "findings_count": 0,
            "manifests": metadata.manifests,
            "lockfiles": metadata.lockfiles,
        }
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to ingest project: {str(exc)}")


@router.post("/upload")
@router.post("/upload/")
async def upload_project_endpoint(
    name: str = Form(...),
    files: list[UploadFile] = File(...),
) -> dict[str, Any]:
    """Ingest a project directory uploaded directly from the user's computer."""
    state = get_platform_state()
    from pathlib import Path
    import time
    from chainguard.ingestion import ingest_project

    workspace_dir = Path(__file__).resolve().parent.parent.parent.parent
    project_id = name.strip().lower().replace(" ", "-") or f"project-{int(time.time())}"
    target_dir = workspace_dir / "user_projects" / project_id
    target_dir.mkdir(parents=True, exist_ok=True)

    for file in files:
        clean_filename = file.filename.replace("\\", "/").strip("/")
        if ".." in clean_filename:
            continue
        dest_path = target_dir / clean_filename
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        content = await file.read()
        dest_path.write_bytes(content)

    try:
        metadata = ingest_project(str(target_dir.resolve()))
        if project_id not in state.findings:
            state.findings[project_id] = {}

        ecosystem = metadata.ecosystems[0].capitalize() if metadata.ecosystems else "Python"

        return {
            "project_id": project_id,
            "name": name,
            "source": str(target_dir),
            "ecosystem": ecosystem,
            "latest_scan_id": None,
            "latest_scan_time": None,
            "risk_status": "OK",
            "findings_count": 0,
            "manifests": metadata.manifests,
            "lockfiles": metadata.lockfiles,
        }
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to ingest uploaded project: {str(exc)}")



@router.get("/{project_id}")
@router.get("/{project_id}/")
async def get_project_endpoint(project_id: str) -> dict[str, Any]:
    """Get project details conforming to ProjectResponse."""
    state = get_platform_state()
    projects = state.get_projects()
    match = next((p for p in projects if p["project_id"] == project_id), None)
    if not match:
        if projects:
            return projects[0]
        return {
            "project_id": project_id,
            "name": project_id,
            "source": "Local Workspace",
            "ecosystem": "Python",
            "latest_scan_id": None,
            "latest_scan_time": None,
            "risk_status": "OK",
            "findings_count": 0,
        }
    return match


@router.post("/{project_id}")
@router.post("/{project_id}/")
@router.post("/{project_id}/scan")
@router.post("/{project_id}/scan/")
async def trigger_project_scan_shortcut(project_id: str) -> dict[str, Any]:
    """Trigger a Member 1 scan pipeline for a project directly via POST."""
    state = get_platform_state()
    from pathlib import Path
    workspace_dir = Path(__file__).resolve().parent.parent.parent.parent
    projects = state.get_projects()
    match = next((p for p in projects if p["project_id"] == project_id), None)
    raw_source = match.get("source", "sample-1") if match else "sample-1"

    target_path = Path(raw_source)
    if not target_path.is_absolute() or not target_path.exists() or not target_path.is_dir():
        candidates = [
            workspace_dir / "user_projects" / project_id,
            workspace_dir / raw_source,
            workspace_dir.parent / raw_source,
            workspace_dir / "sample-1",
            workspace_dir.parent / "sample-1",
        ]
        for c in candidates:
            if c.exists() and c.is_dir():
                target_path = c
                break

    try:
        scan_id = state.run_scan_pipeline(project_path=str(target_path.resolve()), project_id=project_id)
        scan = state.get_scan(project_id, scan_id) or {}
        return {
            "scan_id": scan_id,
            "project_id": project_id,
            "status": scan.get("status", "COMPLETED"),
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Scan execution failed: {str(exc)}")


@router.get("/{project_id}/risk-context")
async def get_project_risk_context(project_id: str) -> dict[str, Any]:
    """Summary of project-level security context, total vulnerabilities, and critical choke points."""
    state = get_platform_state()
    findings = list(state.findings.get(project_id, {}).values())
    graph = state.get_or_create_graph(project_id)

    engine = ChokePointEngine(graph)
    choke_points = engine.identify_project_choke_points(project_id, findings)
    critical_chokes = [cp.model_dump() for cp in choke_points if cp.is_choke_point]

    sev_counts: dict[str, int] = {}
    for f in findings:
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1

    return {
        "project_id": project_id,
        "total_findings": len(findings),
        "severity_breakdown": sev_counts,
        "total_graph_nodes": len(graph.nodes),
        "total_graph_edges": len(graph.edges),
        "critical_choke_points": critical_chokes,
    }


@router.get("/{project_id}/graph")
async def get_project_graph(project_id: str) -> dict[str, Any]:
    """Export project graph nodes and edges for visualization."""
    state = get_platform_state()
    graph = state.get_or_create_graph(project_id)

    nodes = []
    for n, data in graph.nodes(data=True):
        nodes.append({
            "id": str(n),
            "label": data.get("label", str(n)),
            "type": data.get("node_type", "UNKNOWN"),
        })

    edges = []
    for u, v, data in graph.edges(data=True):
        edges.append({
            "source": str(u),
            "target": str(v),
            "type": data.get("edge_type", "DEPENDS_ON"),
        })

    return {
        "project_id": project_id,
        "nodes": nodes,
        "edges": edges,
    }


@router.get("/{project_id}/choke-points")
async def get_project_choke_points(project_id: str) -> list[dict[str, Any]]:
    """List all evaluated dependencies and their choke-point status."""
    state = get_platform_state()
    findings = list(state.findings.get(project_id, {}).values())
    graph = state.get_or_create_graph(project_id)

    engine = ChokePointEngine(graph)
    choke_points = engine.identify_project_choke_points(project_id, findings)
    return [cp.model_dump() for cp in choke_points]


@router.get("/{project_id}/report/pdf")
async def get_project_report_pdf(project_id: str) -> Response:
    """Generate and download authoritative ChainGuard Security Audit Report PDF."""
    state = get_platform_state()
    from app.reporting.audit_pdf import generate_audit_report_pdf

    # Find project info
    projects = state.get_projects()
    proj = next((p for p in projects if p.get("project_id") == project_id), {
        "name": project_id,
        "project_id": project_id,
        "ecosystem": "Python",
        "risk_status": "OK",
        "source": "Local Workspace",
    })

    findings = state.get_findings_for_project(project_id)

    pdf_bytes = generate_audit_report_pdf(
        project_data=proj,
        findings=findings,
    )

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="chainguard-audit-report-{project_id}.pdf"',
            "Content-Type": "application/pdf",
        },
    )
