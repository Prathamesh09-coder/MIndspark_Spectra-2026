"""Canonical Enums for ChainGuard.

Defines strict enum types for:
- ReachabilityStatus (with first-class UNKNOWN/PARTIAL/UNAVAILABLE)
- SeverityLevel
- NodeType & EdgeType (Graph domain)
- EvidenceSourceType & ConfidenceLevel
- JEVTier
- ValidationStatus
"""

from __future__ import annotations

from enum import Enum


class ReachabilityStatus(str, Enum):
    """Reachability evaluation state."""
    REACHABLE = "REACHABLE"
    NOT_REACHABLE = "NOT_REACHABLE"
    UNKNOWN = "UNKNOWN"
    PARTIAL = "PARTIAL"
    UNAVAILABLE = "UNAVAILABLE"


class SeverityLevel(str, Enum):
    """Standardized CVSS / Vulnerability Severity."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    NONE = "NONE"
    UNKNOWN = "UNKNOWN"


class ConfidenceLevel(str, Enum):
    """Deterministic Confidence Level."""
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class EvidenceSourceType(str, Enum):
    """Categorization of evidence provenance."""
    OWASP = "OWASP"
    OSV = "OSV"
    NVD = "NVD"
    GHSA = "GHSA"
    PACKAGE_METADATA = "PACKAGE_METADATA"
    PROJECT_SOURCE = "PROJECT_SOURCE"
    DEPENDENCY_GRAPH = "DEPENDENCY_GRAPH"
    REACHABILITY = "REACHABILITY"
    HISTORICAL_SCAN = "HISTORICAL_SCAN"
    POLICY = "POLICY"
    REMEDIATION = "REMEDIATION"


class NodeType(str, Enum):
    """Graph Node Types."""
    PROJECT = "PROJECT"
    PACKAGE = "PACKAGE"
    VERSION = "VERSION"
    FILE = "FILE"
    MODULE = "MODULE"
    FUNCTION = "FUNCTION"
    SERVICE = "SERVICE"
    ENDPOINT = "ENDPOINT"
    VULNERABILITY = "VULNERABILITY"
    LICENSE = "LICENSE"
    FINDING = "FINDING"


class EdgeType(str, Enum):
    """Graph Edge Types."""
    DEPENDS_ON = "DEPENDS_ON"
    INTRODUCES = "INTRODUCES"
    CONTAINS = "CONTAINS"
    IMPORTS = "IMPORTS"
    CALLS = "CALLS"
    REACHES = "REACHES"
    AFFECTED_BY = "AFFECTED_BY"
    LICENSED_UNDER = "LICENSED_UNDER"
    EXPOSES = "EXPOSES"
    RELATED_TO = "RELATED_TO"


class JEVTier(str, Enum):
    """Adaptive Reasoning Tiers."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    DEEP = "DEEP"


class ValidationStatus(str, Enum):
    """Deterministic Validation Outcome."""
    PASS = "PASS"
    FAIL = "FAIL"
    REJECTED_CLAIM = "REJECTED_CLAIM"
    WARNING = "WARNING"


class ContextualRiskTier(str, Enum):
    """Contextual risk prioritization classification."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"
