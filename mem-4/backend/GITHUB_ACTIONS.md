# ChainGuard GitHub Actions demo

The workflow at `.github/workflows/chainguard.yml` runs on pushes, pull requests, or manually from the Actions tab. A manual run can select the `success` or `regression` fixture scenario. It checks out the repository, installs the backend and `chainguard` CLI, starts the local API, and runs the CLI verification flow. No production secrets are required; the workflow requests read-only repository access.

The current API verification/analyzer adapters are fixture-backed development implementations. The workflow uses those existing fixtures as the temporary analyzer fallback. It also runs the existing OWASP service. To run a configured dep-scan command, add a repository Actions variable named `CHAINGUARD_OWASP_DEPSCAN_COMMAND`; its value is the command accepted by `OWASP_DEPSCAN_COMMAND`, and may use `{project}` and `{sbom}` placeholders. If the variable is unset, the workflow explicitly falls back to the existing OWASP mock fixture.

The workflow evaluates the persisted verification, security state, and diff through `PolicyEngine` and records the decision and reasons in the job summary. Exit codes are `0` for `PASS`, `10` for `REVIEW`, and `20` for `BLOCK`; GitHub Actions marks nonzero outcomes as failed. Verification CLI failure is allowed through to policy evaluation so the policy step can report its decision.
