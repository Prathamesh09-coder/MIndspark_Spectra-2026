# ChainGuard: implementation status

This document summarizes the ChainGuard prototype built in this repository to date. It describes the implemented verification and developer-experience slice, not the full product roadmap in `README_MEMBER4.md` and `TRACEX-Info.pdf`.

## What ChainGuard does today

The backend provides a fixture-backed verification workflow for checking a proposed dependency remediation. Its intended workflow is:

```text
Patch result
  -> temporary workspace
  -> build and tests
  -> OWASP rescan result
  -> normalized after-state
  -> before/after diff
  -> regression detection
  -> verification decision
  -> Trust Receipt
  -> persisted history
```

The verification engine returns `VERIFIED_FIXED` only when the patch is marked applied, build and tests pass, the OWASP rescan passes, the target vulnerability is resolved, and no unacceptable regression is found. Other outcomes use the existing failure, not-verified, or regression statuses.

## Backend components

- **Schemas and normalized state:** Pydantic contracts represent verification results, execution results, security states, diffs, regressions, policy results, and Trust Receipts. OWASP reports can be normalized into the shared security-state shape.
- **OWASP adapter:** Accepts a configured dep-scan command through `OWASP_DEPSCAN_COMMAND`, captures/parses its output, and supports a local report fixture. It does not reimplement OWASP analysis.
- **Build and test services:** Resolve configured project commands and return status, exit code, duration, and logs. Build execution goes through the isolated-runner interface. Test execution uses the current sandbox adapter.
- **Diff and regression services:** Compare dependencies, vulnerability state, attack paths, licenses, and risk. Configurable initial regression rules detect new critical or high vulnerabilities, attack paths, license conflicts, and build/test/OWASP failures.
- **Verification engine and service:** Combine the existing results and determine the final status. The service orchestrates the workflow without duplicating each service's logic.
- **Replaceable integration adapters:** Protocols define FixPilot patch-result, security-state, and OWASP-result interfaces. Fixture adapters are selected for the local/demo app and remain usable in tests. The API and workflow use mock data where real teammate integrations are not available.
- **Trust Receipts:** Completed verification results can be converted to the existing receipt contract and retrieved later.
- **Policy engine:** Configurable rules produce `PASS`, `REVIEW`, or `BLOCK`, with structured reasons for vulnerability severity, known exploitation, new findings, attack paths, license conflicts, and verification failures.

## API

The FastAPI backend currently exposes:

| Route | Purpose |
|---|---|
| `POST /api/verification/run` | Run the verification workflow and return a `VerificationResult`. |
| `GET /api/verification/{verification_id}` | Retrieve a stored verification result. |
| `GET /api/receipts/{verification_id}` | Retrieve the Trust Receipt. |
| `GET /api/history` | List persisted verification history, newest first. |
| `GET /api/history/{verification_id}` | Retrieve the complete stored verification record. |
| `GET /api/history/compare?before={id}&after={id}` | Compare two stored security states using the existing diff service. |

Missing verification and receipt IDs return 404 responses. History comparison also reports when stored security-state snapshots are unavailable.

## Persistence

Completed runs are stored by the existing `VerificationRepository` in SQLite. It persists verification metadata and status, finding/package information, build and test results, OWASP results, before/after diff, regression results, complete verification result, Trust Receipt, and security-state snapshots.

`DATABASE_URL` can select the local database. The default is `sqlite:///./data/chainguard.db`; the parent directory and schema are initialized automatically. The current prototype repository supports SQLite only.

## CLI and GitHub Actions

The Python package installs the `chainguard` command. `verify` calls the verification API and displays patch, build, test, OWASP, vulnerability, regression, and final status. `receipt` retrieves a Trust Receipt and supports JSON output. `scan`, `findings`, `dependencies`, `attack-paths`, `what-if`, and `fix` exist as command placeholders and report that they are not implemented.

The GitHub Actions workflow checks out the repository, installs and starts the backend/CLI, runs fixture-backed verification, obtains an OWASP result from a configured command or the development fixture, evaluates `PolicyEngine`, and reports `PASS`, `REVIEW`, or `BLOCK` with exit codes. It does not require production secrets. See [GitHub Actions demo instructions](apps/backend/GITHUB_ACTIONS.md).

## Running locally

From `apps/backend`:

```bash
python -m pip install -r requirements.txt
python -m pip install -e .
python -m uvicorn app.main:app --reload
```

In another terminal, run `chainguard --help` for all commands. The demo `verify` path uses fixture adapters and accepts `success` or `regression` scenarios. For example:

```bash
chainguard verify --project-path tests/fixtures/python_build_project --project-id demo \
  --fix-id fix-success --target-vulnerability-id GHSA-XXXX \
  --scenario success
chainguard receipt <verification-id>
```

The verification ID printed by `verify` can be supplied to `receipt`.

Run the backend tests with:

```bash
python -m pytest tests
```

At the time this document was written, the complete backend suite reported 100 passed and 1 skipped.

## Current limitations

- The local fixture adapters simulate patch outcome, security states, build/test results, and OWASP results. They do not provide real FixPilot or security-analyzer integrations, and the fixture patch adapter does not edit the project.
- The end-to-end installation stage is a deterministic mock that reports success; it does not install packages.
- A Docker-backed `DockerIsolatedRunner` is selected by default for build execution; `SandboxService` delegates test and OWASP commands through it. Networking defaults to `none` and can be set to `bridge` with `CHAINGUARD_SANDBOX_NETWORK=bridge` for dependency installation in a local/SIH prototype. Supported values are `none` and `bridge`; other modes are rejected. The container drops capabilities, enables no-new-privileges, runs as a configurable non-root UID/GID, applies CPU/memory/PID limits, mounts only the active workspace, uses a read-only container root, and enforces command timeouts. There is no host-process fallback. Production deployments should restrict outbound traffic to approved package registries rather than enabling unrestricted bridge access.
- Docker Engine and the documented local runner image must be installed/configured before commands can run. If either is unavailable, execution returns a structured unavailable/failure result. The Docker runner has only been tested with a mocked Docker SDK in this environment; no live Docker daemon is available here.
- Host bind-mount ownership is platform-dependent. The implementation reports incompatible workspace ownership instead of widening permissions or running as root. A portable disk quota is not implemented, so writes to the mounted workspace can consume host disk space.
- The OWASP adapter can run a configured command, but the demo and CI fallback may use fixture reports. Results from a mock report must not be treated as a production scan.
- There is no web dashboard or VS Code integration. Most CLI analysis commands remain placeholders. The policy workflow is a development/demo integration, not a production security gate.
- PostgreSQL and external service integrations are not configured in this prototype.
- See [Docker runner setup and limits](apps/backend/DOCKER_RUNNER.md) for building the trusted runner image and Docker host requirements.

## Source files

- Backend contracts and services: `apps/backend/app/schemas/` and `apps/backend/app/services/`
- API routes: `apps/backend/app/api/`
- Verification persistence: `apps/backend/app/repositories/verification.py`
- Fixture adapters: `apps/backend/dev/verification_mocks.py`
- CLI: `apps/backend/chainguard_cli/`
- GitHub Actions workflow: `.github/workflows/chainguard.yml`
- Backend tests: `apps/backend/tests/`
