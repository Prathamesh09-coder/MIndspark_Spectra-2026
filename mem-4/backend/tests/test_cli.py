import io
import json

from chainguard_cli.cli import (
    EXIT_API_ERROR,
    EXIT_NOT_IMPLEMENTED,
    EXIT_OK,
    EXIT_VERIFICATION_FAILED,
    main,
)
from chainguard_cli.client import ApiError


class FakeApiClient:
    def __init__(self, response=None, error=None):
        self.response = response or {}
        self.error = error
        self.calls = []

    def post(self, path, payload):
        self.calls.append(("POST", path, payload))
        if self.error:
            raise self.error
        return self.response

    def get(self, path):
        self.calls.append(("GET", path))
        if self.error:
            raise self.error
        return self.response


def test_verify_displays_all_statuses_for_verified_fixed():
    api = FakeApiClient(
        {
            "verification_id": "v-1",
            "patch_applied": True,
            "build": {"status": "PASS"},
            "tests": {"status": "PASS"},
            "owasp_rescan": {"status": "PASS"},
            "conditions": {
                "vulnerability_resolved": True,
                "no_unacceptable_regression": True,
            },
            "status": "VERIFIED_FIXED",
        }
    )
    stdout, stderr = io.StringIO(), io.StringIO()

    code = main(
        [
            "verify",
            "--project-path", ".",
            "--project-id", "p-1",
            "--fix-id", "fix-success",
            "--target-vulnerability-id", "GHSA-1",
            "--verification-id", "v-1",
            "--diff-id", "d-1",
        ],
        client=api,
        stdout=stdout,
        stderr=stderr,
    )

    assert code == EXIT_OK
    method, path, payload = api.calls[0]
    assert (method, path) == ("POST", "/api/verification/run")
    assert payload["verification_id"] == "v-1"
    assert payload["project_id"] == "p-1"
    assert payload["fix_id"] == "fix-success"
    assert payload["target_vulnerability_id"] == "GHSA-1"
    for status in (
        "Patch: APPLIED",
        "Build: PASS",
        "Tests: PASS",
        "OWASP: PASS",
        "Vulnerability: RESOLVED",
        "Regression: NO UNACCEPTABLE REGRESSION",
        "Verification: VERIFIED_FIXED",
    ):
        assert status in stdout.getvalue()
    assert not stderr.getvalue()


def test_verify_failure_displays_status_and_returns_nonzero():
    api = FakeApiClient(
        {
            "verification_id": "v-2",
            "patch_applied": True,
            "build": {"status": "FAIL"},
            "tests": {"status": "SKIPPED"},
            "owasp_rescan": {"status": "ERROR"},
            "conditions": {
                "vulnerability_resolved": False,
                "no_unacceptable_regression": False,
            },
            "status": "VERIFICATION_FAILED",
        }
    )
    stdout = io.StringIO()
    code = main(
        [
            "verify", "--project-path", ".", "--project-id", "p-1", "--fix-id", "fix-regression",
            "--target-vulnerability-id", "GHSA-1",
        ],
        client=api,
        stdout=stdout,
        stderr=io.StringIO(),
    )
    assert code == EXIT_VERIFICATION_FAILED
    assert api.calls[0][2]["verification_id"]
    assert api.calls[0][2]["diff_id"]
    assert "Build: FAIL" in stdout.getvalue()
    assert "Verification: VERIFICATION_FAILED" in stdout.getvalue()


def test_receipt_gets_existing_receipt_contract():
    api = FakeApiClient(
        {
            "verification_id": "v-1",
            "receipt_id": "r-1",
            "finding": {
                "vulnerability_id": "GHSA-1",
                "package": "lodash",
                "original_version": "4.17.15",
                "fixed_version": "4.17.21",
            },
            "build_status": "PASS",
            "tests_status": "PASS",
            "owasp_rescan_status": "PASS",
            "vulnerabilities_before": 1,
            "vulnerabilities_after": 0,
            "attack_paths_before": 1,
            "attack_paths_after": 0,
            "verification_status": "VERIFIED_FIXED",
        }
    )
    stdout = io.StringIO()

    code = main(["receipt", "v-1"], client=api, stdout=stdout, stderr=io.StringIO())

    assert code == EXIT_OK
    assert api.calls == [("GET", "/api/receipts/v-1")]
    assert "Trust Receipt: r-1" in stdout.getvalue()
    assert "GHSA-1 in lodash 4.17.15 -> 4.17.21" in stdout.getvalue()
    assert "Verification: VERIFIED_FIXED" in stdout.getvalue()


def test_receipt_supports_json_output():
    api = FakeApiClient({"verification_id": "v-1", "receipt_id": "r-1"})
    stdout = io.StringIO()

    code = main(["receipt", "v-1", "--json"], client=api, stdout=stdout, stderr=io.StringIO())

    assert code == EXIT_OK
    assert json.loads(stdout.getvalue())["receipt_id"] == "r-1"


def test_receipt_missing_verification_id_returns_nonzero():
    api = FakeApiClient(error=ApiError('API returned HTTP 404: {"detail":"Receipt not found"}'))
    stderr = io.StringIO()

    code = main(["receipt", "missing-id"], client=api, stdout=io.StringIO(), stderr=stderr)

    assert code == EXIT_API_ERROR
    assert api.calls == [("GET", "/api/receipts/missing-id")]
    assert "404" in stderr.getvalue()


def test_receipt_requires_verification_id_argument():
    try:
        main(["receipt"], stdout=io.StringIO(), stderr=io.StringIO())
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("receipt without a verification ID should fail argument parsing")


def test_api_errors_and_placeholders_have_distinct_exit_codes():
    stderr = io.StringIO()
    code = main(
        ["receipt", "missing"],
        client=FakeApiClient(error=ApiError("not found")),
        stdout=io.StringIO(),
        stderr=stderr,
    )
    assert code == EXIT_API_ERROR
    assert "not found" in stderr.getvalue()

    stderr = io.StringIO()
    code = main(["scan"], stdout=io.StringIO(), stderr=stderr)
    assert code == EXIT_NOT_IMPLEMENTED
    assert "not implemented yet" in stderr.getvalue()


def test_help_is_available_for_root_and_commands(capsys):
    for args, expected in ((["--help"], "usage: chainguard"), (["verify", "--help"], "--project-path"), (["receipt", "--help"], "verification_id")):
        try:
            main(args)
        except SystemExit as exc:
            assert exc.code == 0
        assert expected in capsys.readouterr().out
