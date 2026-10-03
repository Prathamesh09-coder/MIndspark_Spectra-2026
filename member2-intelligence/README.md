# ChainGuard — End-to-End Security Intelligence Platform

ChainGuard is an evidence-grounded software supply-chain security intelligence platform built **on top of OWASP dep-scan**.

---

## 1. Architectural Philosophy: OWASP Dep-Scan Remains Untouched

```
                     OWASP dep-scan (External Engine)
                                   ↓
                       Structured JSON Reports
                                   ↓
                     ┌───────────────────────────┐
                     │   ChainGuard Ingestion    │
                     └─────────────┬─────────────┘
                                   ↓
                     ┌───────────────────────────┐
                     │       Normalization       │
                     └─────────────┬─────────────┘
                                   ↓
                     ┌───────────────────────────┐
                     │     Dependency Graph      │
                     └─────────────┬─────────────┘
                                   ↓
         ┌─────────────────────────┼─────────────────────────┐
         ↓                         ↓                         ↓
   Attack Paths              Blast Radius              Choke Points
         │                         │                         │
         └─────────────────────────┼─────────────────────────┘
                                   ↓
                     ┌───────────────────────────┐
                     │      Evidence Store       │
                     └─────────────┬─────────────┘
                                   ↓
                     ┌───────────────────────────┐
                     │      Vectorless RAG       │
                     └─────────────┬─────────────┘
                                   ↓
                     ┌───────────────────────────┐
                     │   JEV (Adaptive Budget)   │
                     └─────────────┬─────────────┘
                                   ↓
                     ┌───────────────────────────┐
                     │    LLM Security Analyst   │
                     └─────────────┬─────────────┘
                                   ↓
                     ┌───────────────────────────┐
                     │  Deterministic Validator  │
                     └─────────────┬─────────────┘
                                   ↓
                     ┌───────────────────────────┐
                     │   Developer Explanation   │
                     └───────────────────────────┘
```

### Why OWASP is Never Forked or Duplicated:
- OWASP dep-scan is the authoritative security analysis engine for CVE scanning, SBOM component parsing, and static reachability slicing.
- ChainGuard's responsibility begins **after** OWASP produces its structured artifacts.
- Deterministic analysis and OWASP findings are the **source of truth**. The LLM is **never** the source of truth.

---

## 2. Key Capabilities & Innovations

1. **PURL-First Component Identity**: All dependencies are identified by Package URLs (`pkg:ecosystem/name@version`), never simple ambiguous package names.
2. **First-Class UNKNOWN Semantics**: Missing data is never silently converted into `SAFE`, `NOT_REACHABLE`, or `LOW_RISK`. `UNKNOWN` is tracked as an explicit, first-class state.
3. **Attack Path Engine**: Traces call paths from external ingress points (`ENDPOINT`, `SERVICE`) down to vulnerable packages. Static reachability is strictly distinguished from runtime exploitation.
4. **ChainGuard Blast Radius Score**: Deterministic structural calculation weighing downstream direct and transitive dependents, exposed services, endpoints, and betweenness centrality.
5. **Choke-Point Engine**: Detects structural bottlenecks. A choke point is defined as a *structurally important single point of failure*, **not** inherently malicious.
6. **Immutable Evidence Store**: Every factual statement is backed by an `evidence_id` with verified provenance.
7. **Vectorless RAG & Deterministic Reranker**: 100% deterministic retrieval without embedding models or vector databases. 5-factor scoring formula:
   $$\text{Score} = 0.35 \times \text{Exact} + 0.25 \times \text{Keyword/FTS} + 0.15 \times \text{Metadata} + 0.15 \times \text{Graph} + 0.10 \times \text{Source Confidence}$$
8. **JEV (Joint Evaluation Value)**: Adaptive reasoning router (0–100) allocating LLM token budgets and retrieval depths based on severity, graph complexity, and reachability uncertainty. Skips LLM calls when deterministic metrics are sufficient.
9. **Pre-LLM Secret Redaction**: `SensitiveDataRedactor` scrubs API keys, JWTs, AWS credentials, passwords, and connection strings before prompt construction.
10. **Deterministic Validation & Hallucination Protection**: Second-pass verification cross-checks AI claims against stored facts:
    - Invented CVEs $\rightarrow$ `REJECTED_CLAIM`
    - Runtime exploitation claims from static analysis $\rightarrow$ `REJECTED_CLAIM`
    - Unverified fix versions $\rightarrow$ `REJECTED_CLAIM`
    - Overriding `UNKNOWN` reachability $\rightarrow$ `REJECTED_CLAIM`

---

## 3. Technology Stack

- **Language**: Python 3.12+
- **API Framework**: FastAPI, Pydantic v2
- **Database & ORM**: SQLAlchemy 2 (async), SQLite (zero-configuration default for local dev/CI) & PostgreSQL 16+ (optional)
- **Graph Engine**: NetworkX with SQLite/PostgreSQL persistence
- **RAG & Search**: Deterministic Vectorless RAG (Exact identifier matching, SQLite-compatible token/keyword search, metadata filtering, graph neighborhood retrieval, 5-factor deterministic reranking)
- **LLM Abstraction**: Protocol supporting Mock, OpenAI-compatible, vLLM, Ollama, and NVIDIA Nemotron
- **Observability**: Structlog structured JSON logging with context correlation IDs (`request_id`, `project_id`, `scan_id`, `finding_id`, `evidence_id`)

---

## 4. Quick Start

### Option A: Local Virtual Environment

```bash
cd member2-intelligence

# 1. Create and activate venv
python3 -m venv .venv
source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Copy environment configuration
cp .env.example .env

# 4. Run full unit & integration tests
python -m pytest tests/ -v

# 5. Run the end-to-end interactive demo
python scripts/run_e2e_demo.py
```

### Option B: Docker Compose

```bash
cd member2-intelligence

# Start PostgreSQL 16 and the ChainGuard API
docker-compose up --build
```

Access API Documentation at: `http://localhost:8000/docs`

---

## 5. API Reference Summary

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/health` | Platform & database health status |
| `POST` | `/api/v1/scans/{scan_id}/ingest` | Ingest OWASP dep-scan JSON report |
| `POST` | `/api/v1/findings/{finding_id}/analyze` | Complete E2E AI intelligence analysis |
| `GET` | `/api/v1/findings/{finding_id}` | Normalized finding details |
| `GET` | `/api/v1/findings/{finding_id}/attack-paths` | Deterministic attack paths |
| `GET` | `/api/v1/findings/{finding_id}/blast-radius` | Blast radius impact score and components |
| `GET` | `/api/v1/findings/{finding_id}/choke-points` | Structural choke-point assessment |
| `GET` | `/api/v1/findings/{finding_id}/evidence` | Supporting evidence items |
| `POST` | `/api/v1/rag/search` | Vectorless RAG search with project isolation |
| `POST` | `/api/v1/jev/score` | Compute adaptive reasoning budget (JEV) |
| `POST` | `/api/v1/ai/analyze` | Direct AI analyst execution |
| `POST` | `/api/v1/ai/validate` | Deterministic cross-checking of AI output |
| `GET` | `/api/v1/projects/{project_id}/risk-context`| Project security summary |
| `GET` | `/api/v1/projects/{project_id}/graph` | Graph nodes and edges export |
| `GET` | `/api/v1/projects/{project_id}/choke-points`| Project-wide choke-point rankings |

---

## 6. Sample Developer Experience Output

```json
{
  "finding": {
    "vulnerability_id": "CVE-2025-0001",
    "package": "vulnerable-lib",
    "version": "1.2.3",
    "severity": "CRITICAL",
    "purl": "pkg:pypi/vulnerable-lib@1.2.3"
  },
  "reachability": {
    "status": "REACHABLE",
    "confidence": 0.85
  },
  "attack_paths": [
    {
      "path_id": "AP-6e248a1a26d101fd",
      "path": [
        "ENDPOINT:app/api/upload.py:parse_input",
        "MODULE:app/api/upload.py",
        "MODULE:app/services/parser.py",
        "MODULE:vulnerable-lib/parser.py",
        "pkg:pypi/vulnerable-lib@1.2.3",
        "VULN:CVE-2025-0001"
      ],
      "confidence": 0.828
    }
  ],
  "blast_radius": {
    "packages": 0,
    "services": 1,
    "endpoints": 1,
    "attack_paths": 1,
    "score": 0.176
  },
  "choke_point": {
    "is_choke_point": true,
    "dependent_count": 0,
    "risk_context": "Package 'vulnerable-lib' acts as a structural choke point..."
  },
  "jev": {
    "score": 49,
    "tier": "MEDIUM",
    "requires_llm": true,
    "reasons": [
      "high severity vulnerability (CRITICAL)",
      "reachable attack surface",
      "attack path identified from external perimeter"
    ]
  },
  "ai_analysis": {
    "summary": "Identified vulnerability CVE-2025-0001 affecting dependency vulnerable-lib@1.2.3.",
    "why_it_matters": "vulnerable-lib is incorporated into application services...",
    "impact": "Exploitation could compromise integrity and service availability.",
    "reachability_explanation": "Analysis shows status REACHABLE based on static call graph inspection.",
    "attack_path_explanation": "Request flows from public perimeter through internal controllers into vulnerable-lib.",
    "blast_radius_explanation": "Downstream services and endpoints relying on this package are potentially exposed.",
    "recommended_action": "Upgrade vulnerable-lib to version 1.3.0.",
    "confidence": "HIGH",
    "evidence_ids": [
      "E-8a58c23fe936e62f",
      "E-65e9cc76ca482684"
    ],
    "unknowns": [
      "Runtime dynamic exploitation has not been demonstrated with telemetry."
    ]
  },
  "validation": {
    "status": "PASS",
    "rejected_claims": []
  }
}
```

---

## 7. Security & Isolation Assurances

1. **Multi-Tenant Project Isolation**: Every database query, graph traversal, and RAG retrieval explicitly checks `project_id`. Project A evidence can never be retrieved by Project B queries.
2. **Exploitation Boundaries**: Static reachability is never reported as confirmed runtime exploitation.
3. **Deterministic Superiority**: When AI claims conflict with deterministic findings or lack backing evidence IDs, the second-pass validator replaces them with ground truth facts and registers a `REJECTED_CLAIM`.
