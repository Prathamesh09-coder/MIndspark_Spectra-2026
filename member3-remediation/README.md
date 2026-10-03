# Member 3 — Remediation Intelligence + FixPilot

**ChainGuard** software supply-chain security platform — Remediation Intelligence component.

Built on top of **OWASP dep-scan** as the source of truth for vulnerability analysis.

---

## 🚀 Key Capabilities

1. **Candidate Fix Generator**
   - Direct upgrades, safe patch bumps, minor/major version bumps
   - Transitive dependency overrides (`overrides` in `package.json`, constraints in `requirements.txt`, `<dependencyManagement>` in `pom.xml`, `replace` in `go.mod`, inline tables in `Cargo.toml`)
   - Breaking change risk scoring based on SemVer analysis, blast radius, and dependents cascade.

2. **What-If Remediation Simulator**
   - Creates isolated, sandboxed project copies in `/tmp/chainguard_workspaces/` (never mutating original repository during simulation)
   - Applies proposed fixes in isolated sandbox
   - Runs OWASP dep-scan / ChainGuard pipeline in the sandbox
   - Generates before/after diff reports with resolved CVEs, new regressions, persisting vulnerabilities, and net risk reduction percentage.

3. **Minimal-Fix Solver**
   - Multi-objective optimization solving greedy set-cover
   - Maximizes resolved high/critical vulnerabilities
   - Minimizes total packages touched and overall breaking change risk score.

4. **FixPilot (Automated Patch, Preview, Apply & Rollback)**
   - Generates standard unified diff previews
   - Atomic disk application with timestamped `.bak` backups
   - Automatic rollback on verification failure or manual request.

5. **Remediation Explanation Engine**
   - Evidence-grounded rationale for each proposed fix
   - Concrete ecosystem-specific verification commands (`npm test`, `mvn test`, `pytest`, `cargo test`, `go test`)
   - Step-by-step rollback guidance.

---

## 🛠️ API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` / `/api/v1/health` | Service health status |
| `POST` | `/api/v1/remediation/candidates` | Generate remediation fix candidates |
| `POST` | `/api/v1/remediation/simulate` | Run isolated what-if simulation |
| `POST` | `/api/v1/remediation/minimal-fix` | Compute optimal minimal fix plan |
| `POST` | `/api/v1/remediation/explain` | Generate evidence-grounded explanation |
| `POST` | `/api/v1/fixpilot/preview` | Generate unified diff preview |
| `POST` | `/api/v1/fixpilot/apply` | Apply patch to project with backup |
| `POST` | `/api/v1/fixpilot/rollback` | Rollback manifest to backup snapshot |

---

## 🧪 Running Locally & Testing

```bash
cd member3-remediation
pip install -r requirements.txt
pytest -v
```

To run the API server:
```bash
uvicorn app.main:app --host 0.0.0.0 --port 8002 --reload
```
