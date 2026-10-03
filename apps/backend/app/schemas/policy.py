from typing import Literal

from pydantic import BaseModel, Field


PolicyDecision = Literal["PASS", "REVIEW", "BLOCK"]


class PolicyReason(BaseModel):
    rule: str
    decision: Literal["REVIEW", "BLOCK"]
    message: str
    vulnerability_id: str | None = None
    package_id: str | None = None


class PolicyResult(BaseModel):
    decision: PolicyDecision
    reasons: list[PolicyReason] = Field(default_factory=list)
