# OWASP dep-scan to ChainGuard Normalization Mapping

This document explicitly maps how raw OWASP dep-scan artifacts (such as CycloneDX `.vdr.json` and `depscan-risk-*.json` files) are transformed into the ChainGuard Normalized Security Schema.

## Global Metadata

| OWASP Element | ChainGuard Field | Transformation Rule |
| :--- | :--- | :--- |
| N/A | `schema_version` | Hardcoded to current ChainGuard schema version (`1.0.0`). |
| `ScanExecutionResult.scan_id` | `scan_id` | Preserved explicitly from the Executor phase. |
| `ScanExecutionResult.project_id` | `project_id` | Preserved explicitly from the Ingestion phase. |
| `ScanExecutionResult.engine_name` | `source_tool_metadata.engine_name` | Preserved explicitly from the Executor phase. |
| `ScanExecutionResult.engine_version` | `source_tool_metadata.engine_version` | Preserved explicitly from the Executor phase. |

## Packages (`components` in `.vdr.json`)

| OWASP Field | ChainGuard Field | Transformation Rule |
| :--- | :--- | :--- |
| `group` + `/` + `name` | `packages[].package` | Concatenated if `group` is present; otherwise just `name`. Falls back to `"UNKNOWN"` if missing. |
| `version` | `packages[].version` | Mapped exactly as-is. Falls back to `"UNKNOWN"` if missing. |
| `purl` | `packages[].purl` | Mapped exactly as-is. Falls back to `"UNKNOWN"` if missing. |
| `licenses[].license.id` / `.name` | `packages[].licenses` | Extracts standard SPDX ID (`id`) or named fallback (`name`) into a flat array of strings. |
| `dependencies` array (matched by `bom-ref`) | `packages[].dependency_relationship` | Resolved using CycloneDX `dependencies` matrix. If component is listed in the root component's `dependsOn`, it is `"DIRECT"`. If listed in another's `dependsOn`, it is `"TRANSITIVE"`. Else `"UNKNOWN"`. |
| `depscan-risk-*.json` (matched by `purl`) | `packages[].risk_signals` | The matching JSON object from the risk report is assigned verbatim to risk signals. |
| Origin filename + `bom-ref` | `packages[].evidence` | Records the raw OWASP filename (e.g., `jinja-report.vdr.json`) the component was discovered in and its raw `bom_ref` for 1:1 traceability. |

## Vulnerabilities (`vulnerabilities` in `.vdr.json` / `.bom.json`)

OWASP `vulnerabilities` arrays contain references (`bom-ref`) under `affects[]` that are correlated to the components discovered above.

| OWASP Field | ChainGuard Field | Transformation Rule |
| :--- | :--- | :--- |
| `id` (e.g., `CVE-2023-XXXX`) | `packages[].vulnerabilities[].id` | Preserved exactly as-is. |
| `ratings[0].severity` | `packages[].vulnerabilities[].severity` | Extracts the first available severity rating, cast to uppercase. Falls back to `"UNKNOWN"` if missing. |
| `source.name` | `packages[].vulnerabilities[].source_name` | Extract provider name (e.g., `NVD`, `GitHub`) if present. Null otherwise. |
| `source.url` | `packages[].vulnerabilities[].source_url` | Extract external reference URL if present. Null otherwise. |
| `description` | `packages[].vulnerabilities[].description` | Preserved exactly as-is. Null if missing. |
| `cwes[]` | `packages[].vulnerabilities[].cwes` | Casts the integer CWE IDs into an array of strings. |
| (Not reliably mapped) | `packages[].reachability` | Hardcoded to `"UNKNOWN"`. After reviewing OWASP source data, `analysis.state` is not consistently populated with verifiable code-level reachability semantics, thus the extraction was disabled. |

### Integrity Rules Followed:
1. **Never fabricate values**: Any absent fields dynamically fall back to Python `None` (JSON `null`) or the explicit string `"UNKNOWN"`.
2. **Deterministic execution**: Normalization is resilient to parsing errors and runs stably across varied inputs.
3. **No destructive mutation**: OWASP artifacts are read strictly from disk; they are never modified in place.
