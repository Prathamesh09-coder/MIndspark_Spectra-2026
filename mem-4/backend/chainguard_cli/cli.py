"""Command line entry point for ChainGuard."""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from typing import Sequence, TextIO

from chainguard_cli.client import ApiClient, ApiError


EXIT_OK = 0
EXIT_VERIFICATION_FAILED = 1
EXIT_NOT_IMPLEMENTED = 3
EXIT_API_ERROR = 4

_PLACEHOLDER_COMMANDS = (
    "scan",
    "findings",
    "dependencies",
    "attack-paths",
    "what-if",
    "fix",
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="chainguard", description="ChainGuard security workflow CLI")
    parser.add_argument(
        "--api-url",
        default=os.getenv("CHAINGUARD_API_URL", "http://127.0.0.1:8000"),
        help="ChainGuard API base URL (default: %(default)s)",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    for name in _PLACEHOLDER_COMMANDS:
        commands.add_parser(name, help=f"{name} (not implemented yet)")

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

    if args.command in _PLACEHOLDER_COMMANDS:
        print(f"chainguard {args.command}: not implemented yet", file=stderr)
        return EXIT_NOT_IMPLEMENTED

    client = client or ApiClient(args.api_url)
    try:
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


if __name__ == "__main__":
    raise SystemExit(main())
