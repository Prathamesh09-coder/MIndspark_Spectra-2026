from enum import Enum
from dataclasses import dataclass
from typing import Optional, Dict

class StatusCode(str, Enum):
    OK = "OK"
    PARTIAL = "PARTIAL"
    UNAVAILABLE = "UNAVAILABLE"
    SKIPPED_OFFLINE = "SKIPPED_OFFLINE"
    UNKNOWN = "UNKNOWN"

@dataclass
class AnalysisStatus:
    code: StatusCode
    reason: Optional[str] = None
    
    def to_dict(self) -> Dict:
        return {"code": self.code.value, "reason": self.reason}
        
    @classmethod
    def from_dict(cls, data: dict) -> 'AnalysisStatus':
        if not data:
            return cls(code=StatusCode.UNKNOWN, reason="No status provided")
        return cls(
            code=StatusCode(data.get("code", "UNKNOWN")),
            reason=data.get("reason")
        )
