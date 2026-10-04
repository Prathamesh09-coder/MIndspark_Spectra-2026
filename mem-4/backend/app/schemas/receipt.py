from datetime import datetime

from pydantic import BaseModel, Field


class ReceiptFinding(BaseModel):
    vulnerability_id: str | None = None
    package: str
    original_version: str
    fixed_version: str
    recommended_version: str | None = None


class TrustReceipt(BaseModel):
    schema_version: str = "1.0"

    receipt_id: str
    verification_id: str

    project_id: str
    scan_id_before: str
    scan_id_after: str

    timestamp: datetime

    finding: ReceiptFinding

    original_risk: float | None = None
    final_risk: float | None = None

    files_changed: list[str] = Field(default_factory=list)

    build_status: str
    tests_status: str
    owasp_rescan_status: str

    vulnerabilities_before: int
    vulnerabilities_after: int

    attack_paths_before: int
    attack_paths_after: int

    regressions: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)

    verification_status: str
