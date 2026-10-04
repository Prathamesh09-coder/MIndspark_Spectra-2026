"""Command line entry point for ChainGuard."""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from typing import Sequence, TextIO
from urllib.parse import quote

from chainguard_cli.client import ApiClient, ApiError


EXIT_OK = 0
EXIT_VERIFICATION_FAILED = 1
EXIT_NOT_IMPLEMENTED = 3
EXIT_API_ERROR = 4


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="chainguard", description="ChainGuard security workflow CLI")
    parser.add_argument(
        "--api-url",
        default=os.getenv("CHAINGUARD_API_URL", "http://127.0.0.1:8000"),
        help="ChainGuard API base URL (default: %(default)s)",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="Scan a project using the configured analyzer")
    scan.add_argument("project_path")
    scan.add_argument("--project-id")
    scan.add_argument("--json", action="store_true")

    for name in ("findings", "dependencies", "attack-paths"):
        reader = commands.add_parser(name, help=f"Show persisted scan {name}")
        reader.add_argument("--scan-id")
        reader.add_argument("--project-id")
        reader.add_argument("--severity", choices=("critical", "high", "medium", "low", "unknown")) if name == "findings" else None
        reader.add_argument("--json", action="store_true")

    what_if = commands.add_parser("what-if", help="Simulate a package version using a configured hypothetical analyzer")
    what_if.add_argument("package")
    what_if.add_argument("version")
    what_if.add_argument("--scan-id")
    what_if.add_argument("--project-id")
    what_if.add_argument("--json", action="store_true")

    fix = commands.add_parser("fix", help="Request remediation through the configured FixPilot adapter")
    fix.add_argument("project_path")
    fix.add_argument("--fix-id", required=True)
    fix.add_argument("--scan-id")
    fix.add_argument("--vulnerability-id")
    fix.add_argument("--json", action="store_true")

    verify = commands.add_parser("verify", help="Run a verification through the API")
    verify.add_argument("--project-path", required=True, help="Path to the project to verify")
    verify.add_argument("--project-id", required=True)
    verify.add_argument("--fix-id", required=True, help="Fix identifier supplied to verification")
    verify.add_argument("--target-vulnerability-id", required=True)
    verify.add_argument("--verification-id", default=None, help="Optional ID; generated when omitted")
    verify.add_argument("--diff-id", default=None, help="Optional diff ID; generated when omitted")
    verify.add_argument("--scenario", choices=("success", "regression"), default="success")
    verify.add_argument("--json", action="store_true", help="Print the raw verification result as JSON")

    receipt = commands.add_parser("receipt", help="Fetch a Trust Receipt through the API")
    receipt.add_argument("verification_id", help="Verification run ID")
    receipt.add_argument("--json", action="store_true", help="Print the raw Trust Receipt as JSON")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    client: ApiClient | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    args = _parser().parse_args(argv)

    client = client or ApiClient(args.api_url)
    try:
        if args.command == "scan":
            result = client.post("/api/scan", {"project_path": args.project_path, "project_id": args.project_id})
            if args.json:
                _print_json(stdout, result)
            else:
                _print_scan(stdout, result)
            return EXIT_OK if result.get("status") in {"COMPLETE", "PARTIAL"} else EXIT_VERIFICATION_FAILED
        if args.command in {"findings", "dependencies", "attack-paths"}:
            scan_id = _resolve_scan_id(client, args.scan_id, args.project_id)
            route = {"findings": "findings", "dependencies": "dependencies", "attack-paths": "attack-paths"}[args.command]
            result = client.get(f"/api/{route}?scan_id={quote(scan_id)}")
            if args.command == "findings" and args.severity:
                result["findings"] = [item for item in result.get("findings", []) if str(item.get("severity", "unknown")).lower() == args.severity]
            if args.json:
                _print_json(stdout, result)
            else:
                {"findings": _print_findings, "dependencies": _print_dependencies, "attack-paths": _print_attack_paths}[args.command](stdout, result)
            return EXIT_OK
        if args.command == "what-if":
            scan_id = _resolve_scan_id(client, args.scan_id, args.project_id)
            result = client.post("/api/what-if", {"scan_id": scan_id, "package": args.package, "proposed_version": args.version})
            if args.json:
                _print_json(stdout, result)
            else:
                _print_what_if(stdout, result)
            return EXIT_OK
        if args.command == "fix":
            result = client.post("/api/fix", {
                "project_path": args.project_path,
                "fix_id": args.fix_id,
                "scan_id": args.scan_id,
                "vulnerability_id": args.vulnerability_id,
            })
            if args.json:
                _print_json(stdout, result)
            else:
                _print_fix(stdout, result)
            return EXIT_OK if result.get("patch_applied") else EXIT_VERIFICATION_FAILED
        if args.command == "verify":
            result = client.post(
                "/api/verification/run",
                {
                    "verification_id": args.verification_id or str(uuid.uuid4()),
                    "project_id": args.project_id,
                    "fix_id": args.fix_id,
                    "target_vulnerability_id": args.target_vulnerability_id,
                    "diff_id": args.diff_id or str(uuid.uuid4()),
                    "project_path": args.project_path,
                    "scenario": args.scenario,
                },
            )
            if args.json:
                _print_json(stdout, result)
            else:
                _print_verification(stdout, result)
            return EXIT_OK if result.get("status") == "VERIFIED_FIXED" else EXIT_VERIFICATION_FAILED

        result = client.get(f"/api/receipts/{args.verification_id}")
        if args.json:
            _print_json(stdout, result)
        else:
            _print_receipt(stdout, result)
        return EXIT_OK
    except ApiError as exc:
        print(f"chainguard: {exc}", file=stderr)
        return EXIT_API_ERROR


def _print_json(stream: TextIO, result: dict) -> None:
    print(json.dumps(result, indent=2, sort_keys=True), file=stream)


def _print_verification(stream: TextIO, result: dict) -> None:
    conditions = result.get("conditions") or {}
    build = result.get("build") or {}
    tests = result.get("tests") or {}
    owasp = result.get("owasp_rescan") or {}
    print(f"Verification ID: {result.get('verification_id', 'UNKNOWN')}", file=stream)
    print(f"Patch: {'APPLIED' if result.get('patch_applied') else 'NOT APPLIED'}", file=stream)
    print(f"Build: {build.get('status', 'UNKNOWN')}", file=stream)
    print(f"Tests: {tests.get('status', 'UNKNOWN')}", file=stream)
    print(f"OWASP: {owasp.get('status', 'UNKNOWN')}", file=stream)
    vuln_status = "RESOLVED" if conditions.get("vulnerability_resolved") else "NOT RESOLVED"
    print(f"Vulnerability: {vuln_status}", file=stream)
    regression_status = (
        "NO UNACCEPTABLE REGRESSION"
        if conditions.get("no_unacceptable_regression")
        else "REGRESSION DETECTED"
    )
    print(f"Regression: {regression_status}", file=stream)
    print(f"Verification: {result.get('status', 'UNKNOWN')}", file=stream)


def _print_receipt(stream: TextIO, receipt: dict) -> None:
    finding = receipt.get("finding") or {}
    print(f"Trust Receipt: {receipt.get('receipt_id', 'UNKNOWN')}", file=stream)
    print(f"Verification ID: {receipt.get('verification_id', 'UNKNOWN')}", file=stream)
    vulnerability_id = finding.get("vulnerability_id") or "Unknown vulnerability"
    print(
        f"Finding: {vulnerability_id} in {finding.get('package', 'UNKNOWN')} "
        f"{finding.get('original_version', 'UNKNOWN')} -> {finding.get('fixed_version', 'UNKNOWN')}",
        file=stream,
    )
    print(f"Build / Tests / OWASP: {receipt.get('build_status', 'UNKNOWN')} / "
          f"{receipt.get('tests_status', 'UNKNOWN')} / {receipt.get('owasp_rescan_status', 'UNKNOWN')}", file=stream)
    print(f"Vulnerabilities: {receipt.get('vulnerabilities_before', '?')} -> {receipt.get('vulnerabilities_after', '?')}", file=stream)
    print(f"Attack paths: {receipt.get('attack_paths_before', '?')} -> {receipt.get('attack_paths_after', '?')}", file=stream)
    if receipt.get("original_risk") is not None or receipt.get("final_risk") is not None:
        print(f"Risk: {receipt.get('original_risk', '?')} -> {receipt.get('final_risk', '?')}", file=stream)
    print(f"Verification: {receipt.get('verification_status', 'UNKNOWN')}", file=stream)


def _resolve_scan_id(client: ApiClient, scan_id: str | None, project_id: str | None) -> str:
    if scan_id:
        return scan_id
    suffix = f"?project_id={quote(project_id)}" if project_id else ""
    latest = client.get(f"/api/scans/latest{suffix}")
    resolved = latest.get("scan_id")
    if not resolved:
        raise ApiError("No persisted scan was found; run chainguard scan first.")
    return resolved


def _print_scan(stream: TextIO, result: dict) -> None:
    state = result.get("security_state") or {}
    findings = (state.get("vulnerabilities") or {}).get("findings", [])
    counts = {level: sum(str(item.get("severity", "UNKNOWN")).upper() == level for item in findings) for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")}
    print(f"Scan ID: {result.get('scan_id', 'UNKNOWN')}", file=stream)
    print(f"Dependencies: {(state.get('dependencies') or {}).get('total', 0)}", file=stream)
    print("Vulnerabilities: " + ", ".join(f"{key} {value}" for key, value in counts.items()), file=stream)
    print(f"Attack paths: {(state.get('attack_paths') or {}).get('total', 0)}", file=stream)
    licenses = state.get("licenses") or {}
    issues = sum(item.get("status") == "NON_COMPLIANT" for item in licenses.get("findings", []))
    print(f"License issues: {issues}", file=stream)
    print(f"Overall risk: {(state.get('risk') or {}).get('overall', 'UNKNOWN')}", file=stream)
    if result.get("status") == "PARTIAL":
        print("Scan completed with partial data.", file=stream)


def _print_findings(stream: TextIO, result: dict) -> None:
    findings = result.get("findings", [])
    if not findings:
        print(f"No findings for scan {result.get('scan_id', 'UNKNOWN')}.", file=stream)
        return
    for finding in findings:
        print(
            f"{finding.get('severity', 'UNKNOWN')} {finding.get('vulnerability_id', 'UNKNOWN')} "
            f"{finding.get('package', 'UNKNOWN')}@{finding.get('version', 'UNKNOWN')} "
            f"[{finding.get('status', 'UNKNOWN')}]",
            file=stream,
        )
        for label, key in (("Affected", "affected_versions"), ("Remediation", "fixed_versions"), ("Evidence", "evidence_ids")):
            value = finding.get(key)
            if value:
                print(f"  {label}: {', '.join(value) if isinstance(value, list) else value}", file=stream)
        for label, key in (("Description", "description"), ("Recommendation", "remediation")):
            if finding.get(key):
                print(f"  {label}: {finding[key]}", file=stream)
        if finding.get("dependency_path"):
            print(f"  Dependency path: {' -> '.join(finding['dependency_path'])}", file=stream)
        for path in finding.get("attack_paths", []):
            print(f"  Attack path: {path.get('path_id', 'UNKNOWN')}", file=stream)


def _print_dependencies(stream: TextIO, result: dict) -> None:
    state = result.get("dependencies") or {}
    packages = state.get("packages", [])
    print(f"Dependencies for scan {result.get('scan_id', 'UNKNOWN')}: {len(packages)}", file=stream)
    for package in packages:
        print(f"{package.get('relationship', 'UNKNOWN')} {package.get('name', 'UNKNOWN')}@{package.get('version', 'UNKNOWN')}", file=stream)


def _print_attack_paths(stream: TextIO, result: dict) -> None:
    state = result.get("attack_paths") or {}
    paths = state.get("paths", [])
    print(f"Attack paths for scan {result.get('scan_id', 'UNKNOWN')}: {len(paths)}", file=stream)
    for path in paths:
        print(f"{path.get('path_id', 'UNKNOWN')}: {' -> '.join(path.get('nodes', []))}", file=stream)


def _print_what_if(stream: TextIO, result: dict) -> None:
    print(f"HYPOTHETICAL: {result.get('package')} {result.get('current_version') or '?'} -> {result.get('proposed_version')}", file=stream)
    diff = result.get("diff") or {}
    vulnerabilities = diff.get("vulnerabilities") or {}
    print(f"Vulnerabilities resolved: {len(vulnerabilities.get('resolved', []))}", file=stream)
    print(f"Vulnerabilities introduced: {len(vulnerabilities.get('new', []))}", file=stream)
    print(f"Attack paths added/removed: {len((diff.get('attack_paths') or {}).get('added', []))}/{len((diff.get('attack_paths') or {}).get('removed', []))}", file=stream)
    print(f"License changes: {len((diff.get('licenses') or {}).get('changed', [])) + len((diff.get('licenses') or {}).get('new_issues', [])) + len((diff.get('licenses') or {}).get('resolved_issues', []))}", file=stream)
    risk = diff.get("risk") or {}
    print(f"Risk: {risk.get('before', '?')} -> {risk.get('after', '?')} (delta {risk.get('delta', '?')})", file=stream)
    regressions = result.get("regressions", [])
    print(f"Regression status: {result.get('regression_status', 'UNKNOWN')}", file=stream)
    for regression in regressions:
        print(f"- {regression.get('description', regression)}", file=stream)
    print("This simulation is hypothetical and is not verification.", file=stream)


def _print_fix(stream: TextIO, result: dict) -> None:
    print(f"Fix ID: {result.get('fix_id', 'UNKNOWN')}", file=stream)
    if result.get("adapter"):
        print(f"Adapter: {result['adapter']}", file=stream)
    print(f"Target vulnerability: {result.get('target_vulnerability_id') or 'UNKNOWN'}", file=stream)
    print(f"Package: {result.get('package') or 'UNKNOWN'} {result.get('original_version') or '?'} -> {result.get('recommended_version') or '?'}", file=stream)
    print(f"Patch: {'APPLIED' if result.get('patch_applied') else result.get('status', 'NOT_APPLIED')}", file=stream)
    print(f"Changed files: {', '.join(result.get('changed_files', [])) or 'None'}", file=stream)
    print(f"Summary: {result.get('patch_summary', '')}", file=stream)
    if result.get("error"):
        print(f"Error: {result['error']}", file=stream)
    if result.get("patch_applied"):
        project_path = json.dumps(result.get("project_path", "<project-path>"))
        project_id = result.get("project_id", "<project-id>")
        target = result.get("target_vulnerability_id", "<vulnerability-id>")
        print(
            "Run chainguard verify "
            f"--project-path {project_path} --project-id {project_id} "
            f"--fix-id {result.get('fix_id')} --target-vulnerability-id {target}; "
            "a patch is not a verified fix.",
            file=stream,
        )


if __name__ == "__main__":
    raise SystemExit(main())
