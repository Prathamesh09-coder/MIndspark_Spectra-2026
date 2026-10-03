"""Deterministic Query Classifier for Vectorless RAG.

Classifies incoming security queries into explicit intent categories using
deterministic regex rules, security keywords, and identifier extraction.
NO LLM or embedding model is used for query classification.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum


class QueryIntent(str, Enum):
    """Categorized intent of a security query."""
    VULNERABILITY_LOOKUP = "VULNERABILITY_LOOKUP"
    PACKAGE_LOOKUP = "PACKAGE_LOOKUP"
    FINDING_LOOKUP = "FINDING_LOOKUP"
    DEPENDENCY_LOOKUP = "DEPENDENCY_LOOKUP"
    ATTACK_PATH_LOOKUP = "ATTACK_PATH_LOOKUP"
    BLAST_RADIUS_LOOKUP = "BLAST_RADIUS_LOOKUP"
    CHOKE_POINT_LOOKUP = "CHOKE_POINT_LOOKUP"
    REMEDIATION_LOOKUP = "REMEDIATION_LOOKUP"
    GENERAL_SECURITY_QUERY = "GENERAL_SECURITY_QUERY"


@dataclass
class ClassifiedQuery:
    """Structured decomposition of a security query."""
    raw_query: str
    primary_intent: QueryIntent
    cve_ids: list[str] = field(default_factory=list)
    ghsa_ids: list[str] = field(default_factory=list)
    purls: list[str] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    package_names: list[str] = field(default_factory=list)
    versions: list[str] = field(default_factory=list)
    tokens: set[str] = field(default_factory=set)


class DeterministicQueryClassifier:
    """Analyzes text queries using deterministic pattern matching."""

    # Identifier patterns
    CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
    GHSA_PATTERN = re.compile(r"\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b", re.IGNORECASE)
    PURL_PATTERN = re.compile(r"pkg:[a-z0-9\.\-_/]+(?:@[a-z0-9\.\-_]+)?", re.IGNORECASE)
    FINDING_PATTERN = re.compile(r"\bF-[a-f0-9]{8,16}\b", re.IGNORECASE)
    VERSION_PATTERN = re.compile(r"\bv?(\d+\.\d+(?:\.\d+)?(?:-[a-zA-Z0-9\.]*)?)\b")

    # Intent keyword heuristics
    REMEDIATION_KEYWORDS = {
        "fix", "remediate", "remediation", "patch", "upgrade", "mitigate",
        "update", "workaround", "solution", "resolve", "fixed",
    }
    ATTACK_PATH_KEYWORDS = {
        "attack path", "attack paths", "entry point", "entrypoint", "call path",
        "call flow", "ingress", "reachability flow", "reachable path", "route",
    }
    BLAST_RADIUS_KEYWORDS = {
        "blast radius", "affected services", "impacted services", "affected components",
        "downstream", "reach", "scope of impact", "how many services",
    }
    CHOKE_POINT_KEYWORDS = {
        "choke point", "chokepoint", "bottleneck", "structural bottleneck",
        "central dependency", "critical dependency", "single point of failure",
    }
    DEPENDENCY_KEYWORDS = {
        "depend", "depends", "dependency", "dependents", "transitive",
        "direct dependency", "tree", "subgraph", "graph",
    }

    def classify(self, query: str) -> ClassifiedQuery:
        """Classify a user query and extract all deterministic security identifiers."""
        q_clean = query.strip()
        tokens = set(re.findall(r"\w+", q_clean.lower()))

        cves = [c.upper() for c in self.CVE_PATTERN.findall(q_clean)]
        ghsas = [g.upper() for g in self.GHSA_PATTERN.findall(q_clean)]
        purls = self.PURL_PATTERN.findall(q_clean)
        finding_ids = self.FINDING_PATTERN.findall(q_clean)
        versions = self.VERSION_PATTERN.findall(q_clean)

        # Check intent rules in hierarchical priority order
        intent = QueryIntent.GENERAL_SECURITY_QUERY

        q_lower = q_clean.lower()

        if any(kw in q_lower for kw in self.REMEDIATION_KEYWORDS):
            intent = QueryIntent.REMEDIATION_LOOKUP
        elif any(kw in q_lower for kw in self.ATTACK_PATH_KEYWORDS):
            intent = QueryIntent.ATTACK_PATH_LOOKUP
        elif any(kw in q_lower for kw in self.BLAST_RADIUS_KEYWORDS):
            intent = QueryIntent.BLAST_RADIUS_LOOKUP
        elif any(kw in q_lower for kw in self.CHOKE_POINT_KEYWORDS):
            intent = QueryIntent.CHOKE_POINT_LOOKUP
        elif finding_ids:
            intent = QueryIntent.FINDING_LOOKUP
        elif cves or ghsas:
            intent = QueryIntent.VULNERABILITY_LOOKUP
        elif purls:
            intent = QueryIntent.PACKAGE_LOOKUP
        elif any(kw in q_lower for kw in self.DEPENDENCY_KEYWORDS):
            intent = QueryIntent.DEPENDENCY_LOOKUP
        elif any(kw in tokens for kw in {"vulnerability", "cve", "vuln", "advisory", "severity"}):
            intent = QueryIntent.VULNERABILITY_LOOKUP
        elif any(kw in tokens for kw in {"package", "lib", "library", "component", "module"}):
            intent = QueryIntent.PACKAGE_LOOKUP

        return ClassifiedQuery(
            raw_query=q_clean,
            primary_intent=intent,
            cve_ids=cves,
            ghsa_ids=ghsas,
            purls=purls,
            finding_ids=finding_ids,
            package_names=[],
            versions=versions,
            tokens=tokens,
        )
