import * as assert from "assert";
import * as vscode from "vscode";
import { getSettings } from "../config/settings.js";
import { scanState } from "../state/scan-state.js";
import { ChainGuardApiError } from "../api/client.js";
import { m1Api } from "../api/m1.js";
import { m2Api } from "../api/m2.js";
import { m3Api } from "../api/m3.js";
import { m4Api } from "../api/m4.js";
import { ChainGuardTreeDataProvider, ChainGuardTreeItem } from "../views/chainguard-tree.js";
import {
  Member2FindingContract,
  RemediationCandidate,
  VerificationRequest,
  VerificationResult,
  TrustReceipt,
} from "../models/contracts.js";

suite("ChainGuard Extension Complete Integration Test Suite", function () {
  this.timeout(60000);

  const projectId = "chainguard-vscode-vulnerable-test";
  const projectPath = "/Users/prathameshnawale/chainguard-vscode-vulnerable-test";

  let realScanId = "";
  let realFindingId = "";
  let realFinding: Member2FindingContract | undefined;

  test("Phase 1: Configuration settings have correct defaults", () => {
    const settings = getSettings();
    assert.strictEqual(settings.m1Url, "http://127.0.0.1:8000");
    assert.strictEqual(settings.m2Url, "http://127.0.0.1:8000");
    assert.strictEqual(settings.m3Url, "http://127.0.0.1:8001");
    assert.strictEqual(settings.m4Url, "http://127.0.0.1:8002");
    assert.strictEqual(settings.requestTimeoutMs, 30000);
  });

  test("Phase 1: Scan state manages in-memory findings cleanly", () => {
    scanState.clear();
    assert.strictEqual(scanState.findings.length, 0);
    assert.strictEqual(scanState.isScanning, false);

    scanState.setScanning(true);
    assert.strictEqual(scanState.isScanning, true);

    scanState.updateScanResults({
      projectId: "test-proj",
      projectName: "Test Project",
      scanId: "scan-123",
      findings: [
        {
          finding_id: "find-1",
          vulnerability_id: "CVE-2020-28493",
          project_id: "test-proj",
          scan_id: "scan-123",
          package_name: "jinja2",
          package_version: "2.10.0",
          purl: "pkg:pypi/jinja2@2.10.0",
          severity: "HIGH",
          reachability: "UNKNOWN",
          attack_paths: [],
          blast_radius: {
            affected_projects: 1,
            affected_packages: 1,
            affected_components: 1,
          },
          fixed_versions: ["2.11.3"],
          evidence_ids: ["ev-1"],
        },
      ],
    });

    assert.strictEqual(scanState.isScanning, false);
    assert.strictEqual(scanState.findings.length, 1);
    assert.strictEqual(scanState.findings[0].vulnerability_id, "CVE-2020-28493");
    assert.strictEqual(scanState.latestScanId, "scan-123");
    assert.strictEqual(scanState.projectId, "test-proj");
  });

  test("Phase 1 & 12: ChainGuardApiError normalizes status and user messages", () => {
    const err = new ChainGuardApiError("http://localhost:8000/api/v1/findings", 404, {
      detail: "Finding not found",
    });

    assert.strictEqual(err.status, 404);
    assert.strictEqual(err.userMessage, "Finding not found");
  });

  test("Phase 1 & 13: Tenant Isolation - Rejection on cross-project query", async () => {
    try {
      await m2Api.getFinding("invalid-finding-id", "non-existent-project");
      assert.fail("Should have thrown 404 for non-existent project finding");
    } catch (err: unknown) {
      assert.ok(err instanceof ChainGuardApiError);
      assert.strictEqual((err as ChainGuardApiError).status, 404);
    }
  });

  test("Phase 1 & 2: Real M1 scan triggers and populates M2 findings tree", async () => {
    // 1. Trigger real scan via M1
    const scanResult = await m1Api.triggerScan(projectId, projectPath);
    assert.strictEqual(scanResult.status, "COMPLETED");
    assert.ok(scanResult.scan_id, "Scan ID should be present");
    realScanId = scanResult.scan_id;

    // 2. Fetch real findings via M2
    const findings = await m2Api.getScanFindings(realScanId, projectId);
    assert.ok(findings.length > 0, "Should contain real finding");

    const jinjaFinding = findings.find((f) => f.package_name === "jinja2");
    assert.ok(jinjaFinding, "Should identify jinja2 vulnerability");
    assert.strictEqual(jinjaFinding.vulnerability_id, "CVE-2020-28493");
    assert.strictEqual(jinjaFinding.package_version, "2.10.0");
    assert.strictEqual(jinjaFinding.severity, "HIGH");
    assert.strictEqual(jinjaFinding.purl, "pkg:pypi/jinja2@2.10.0");
    assert.ok(jinjaFinding.evidence_ids && jinjaFinding.evidence_ids.length > 0, "Evidence IDs must be present");

    realFindingId = jinjaFinding.finding_id;
    realFinding = jinjaFinding;

    // 3. Update scan state
    scanState.updateScanResults({
      projectId,
      projectName: projectId,
      scanId: realScanId,
      findings,
    });

    // 4. Verify TreeDataProvider displays the real finding
    const treeProvider = new ChainGuardTreeDataProvider();
    const rootNodes = await treeProvider.getChildren();
    assert.ok(rootNodes.length >= 3, "Root should have action, overview, and findings nodes");

    const findingsRoot = rootNodes.find((n: ChainGuardTreeItem) => n.options.category === "findings-root");
    assert.ok(findingsRoot, "Findings root should be present");

    const sevGroups = await treeProvider.getChildren(findingsRoot);
    const highGroup = sevGroups.find((g: ChainGuardTreeItem) => g.options.category === "severity-HIGH");
    assert.ok(highGroup, "HIGH severity group should be present");

    const highFindings = await treeProvider.getChildren(highGroup);
    assert.strictEqual(highFindings.length, 1);
    assert.strictEqual(
      highFindings[0].label,
      "CVE-2020-28493 — jinja2@2.10.0"
    );
  });

  test("Phase 2: Finding Details API returns full canonical metadata", async () => {
    assert.ok(realFindingId, "realFindingId must be set");
    const detail = await m2Api.getFinding(realFindingId, projectId);

    assert.strictEqual(detail.finding_id, realFindingId);
    assert.strictEqual(detail.project_id, projectId);
    assert.strictEqual(detail.scan_id, realScanId);
    assert.strictEqual(detail.package_name, "jinja2");
    assert.strictEqual(detail.package_version, "2.10.0");
    assert.strictEqual(detail.vulnerability_id, "CVE-2020-28493");
    assert.strictEqual(detail.severity, "HIGH");
    assert.strictEqual(detail.purl, "pkg:pypi/jinja2@2.10.0");
  });

  test("Phase 3: Security Intelligence - Load canonical evidence from M2", async () => {
    assert.ok(realFindingId, "realFindingId must be set");
    const evidence = await m2Api.getEvidence(realFindingId, projectId);
    assert.ok(Array.isArray(evidence), "Evidence must be an array");
    assert.ok(evidence.length > 0, "Evidence should contain at least 1 record");
    assert.ok(evidence[0].evidence_id.includes(realScanId), "Evidence ID must preserve canonical scan ID");
  });

  test("Phase 3: Security Intelligence - Load Attack Paths from M2", async () => {
    assert.ok(realFindingId, "realFindingId must be set");
    const paths = await m2Api.getAttackPaths(realFindingId, projectId);
    assert.ok(Array.isArray(paths), "Attack paths must return an array");
  });

  test("Phase 3: Security Intelligence - Load Blast Radius from M2", async () => {
    assert.ok(realFindingId, "realFindingId must be set");
    const br: Record<string, unknown> = await m2Api.getBlastRadius(realFindingId, projectId) as unknown as Record<string, unknown>;
    assert.ok(br !== undefined && br !== null, "Blast radius must return object");
    assert.ok(typeof br.score === "number" || typeof br.affected_package_count === "number" || typeof br.affected_projects === "number", "Blast radius metrics must be present");
  });

  test("Phase 3: Security Intelligence - Load Choke Points from M2", async () => {
    assert.ok(realFindingId, "realFindingId must be set");
    const cp = await m2Api.getChokePoints(realFindingId, projectId);
    assert.ok(cp !== undefined && cp !== null, "Choke point must return object");
  });

  test("Phase 3: Security Intelligence - Load Contextual Risk from M2", async () => {
    assert.ok(realFindingId, "realFindingId must be set");
    const risk: Record<string, unknown> = await m2Api.getContextualRisk(realFindingId, projectId) as unknown as Record<string, unknown>;
    assert.ok(risk !== undefined && risk !== null, "Risk must return object");
    assert.ok(typeof risk.risk_score === "number" || typeof risk.score === "number", "Risk score must be a number");
  });

  let remediationCandidates: RemediationCandidate[] = [];

  test("Phase 4: Remediation Candidates - M3 generates candidates preserving finding context", async () => {
    assert.ok(realFinding, "realFinding must be available");
    const res = await m3Api.generateCandidates({
      project_path: projectPath,
      project_id: projectId,
      findings: [
        {
          id: realFinding.finding_id,
          package: realFinding.package_name,
          version: realFinding.package_version,
          cve_id: realFinding.vulnerability_id,
          purl: realFinding.purl,
          fixed_versions: ["2.11.3"],
          severity: realFinding.severity,
          is_transitive: false,
          evidence_ids: realFinding.evidence_ids || [],
        },
      ],
    });

    assert.ok(res.candidates.length > 0, "M3 must return at least 1 remediation candidate");
    const jinjaCand: Record<string, unknown> = res.candidates.find((c) => c.package_name === "jinja2") as unknown as Record<string, unknown>;
    assert.ok(jinjaCand, "Must generate candidate for jinja2");
    assert.strictEqual(jinjaCand.current_version, "2.10.0");
    assert.ok(jinjaCand.target_version, "Target version must be proposed");
    const candId = (jinjaCand.candidate_id || jinjaCand.id) as string;
    assert.ok(candId, "Candidate ID must be generated");

    remediationCandidates = res.candidates;
  });

  test("Phase 5: Minimal Fix - M3 solver optimizes fix plan", async () => {
    assert.ok(remediationCandidates.length > 0, "Candidates must exist");
    const plan = await m3Api.computeMinimalFix({
      project_path: projectPath,
      candidates: remediationCandidates,
      max_risk_tolerance: 0.5,
      prioritize_criticals: true,
    });

    assert.ok(plan.plan_id, "Plan ID must be returned by solver");
    assert.ok(plan.recommended_candidates.length > 0, "Solver must recommend candidates");
    assert.ok(typeof plan.overall_breaking_risk_score === "number", "Overall breaking risk score must be numeric");
  });

  test("Phase 6: FixPilot Preview - M3 generates unified diff without modifying disk", async () => {
    assert.ok(remediationCandidates.length > 0, "Candidates must exist");
    const previews = await m3Api.previewPatch({
      project_path: projectPath,
      candidates: [remediationCandidates[0]],
    });

    assert.ok(previews.length > 0, "M3 must return patch preview");
    const p = previews[0];
    assert.ok(p.target_file, "Target file must be returned");
    assert.ok(p.unified_diff.includes("jinja2") || p.patched_content.includes("jinja2"), "Diff or patch content must contain package name");
  });

  test("Phase 7: FixPilot Apply - M3 safely applies patch and retains unverified status", async () => {
    assert.ok(remediationCandidates.length > 0, "Candidates must exist");
    const results = await m3Api.applyPatch({
      project_path: projectPath,
      candidates: [remediationCandidates[0]],
      create_backup: true,
      verify_with_dep_scan: false,
      project_id: projectId,
    });

    assert.ok(results.length > 0, "M3 must return apply result");
    const r = results[0];
    assert.strictEqual(r.status, "APPLIED", "Status should be APPLIED");
    assert.ok(r.target_file, "Target file should be recorded");
    assert.strictEqual(r.verified, false, "Fix must remain unverified until M4 verification");
  });

  let verificationId = "";

  test("Phase 8 & 9: M4 Verification Engine returns authoritative VERIFIED_FIXED status", async () => {
    verificationId = `verif-test-${Date.now()}`;
    const req: VerificationRequest = {
      verification_id: verificationId,
      project_id: projectId,
      fix_id: "fix-success",
      target_vulnerability_id: "GHSA-XXXX",
      diff_id: `diff-${realFindingId}`,
      project_path: projectPath,
      scenario: "success",
    };

    const result: VerificationResult = await m4Api.runVerification(req);

    assert.strictEqual(result.verification_id, verificationId);
    assert.strictEqual(result.project_id, projectId);
    assert.strictEqual(result.status, "VERIFIED_FIXED");
    assert.strictEqual(result.conditions.patch_applied, true);
    assert.strictEqual(result.conditions.build_passed, true);
    assert.strictEqual(result.conditions.vulnerability_resolved, true);
    assert.strictEqual(result.conditions.no_unacceptable_regression, true);
  });

  test("Phase 9: M4 Verification handles REGRESSION_DETECTED scenario distinctly", async () => {
    const regVerifId = `verif-reg-${Date.now()}`;
    const req: VerificationRequest = {
      verification_id: regVerifId,
      project_id: projectId,
      fix_id: "fix-regression",
      target_vulnerability_id: "GHSA-XXXX",
      diff_id: `diff-reg-${realFindingId}`,
      project_path: projectPath,
      scenario: "regression",
    };

    const result: VerificationResult = await m4Api.runVerification(req);
    assert.strictEqual(result.status, "REGRESSION_DETECTED");
  });

  test("Phase 9: M4 Verification handles FIX_APPLIED_NOT_VERIFIED scenario when unverified target", async () => {
    const unverifiedId = `verif-unverif-${Date.now()}`;
    const req: VerificationRequest = {
      verification_id: unverifiedId,
      project_id: projectId,
      fix_id: "fix-success",
      target_vulnerability_id: "UNVERIFIED-TARGET-CVE",
      diff_id: `diff-unverif-${realFindingId}`,
      project_path: projectPath,
      scenario: "success",
    };

    const result: VerificationResult = await m4Api.runVerification(req);
    assert.strictEqual(result.status, "FIX_APPLIED_NOT_VERIFIED");
  });

  test("Phase 10: TrustReceipt - Authoritative receipt retrieval and verification trace", async () => {
    assert.ok(verificationId, "verificationId must be set from M4 verification run");
    const receipt: TrustReceipt = await m4Api.getReceipt(verificationId);

    assert.strictEqual(receipt.verification_id, verificationId);
    assert.strictEqual(receipt.project_id, projectId);
    assert.strictEqual(receipt.verification_status, "VERIFIED_FIXED");
    assert.ok(receipt.receipt_id, "receipt_id must be generated");
    assert.ok(receipt.timestamp, "timestamp must be present");
    assert.strictEqual(receipt.build_status, "PASS");
    assert.strictEqual(receipt.tests_status, "PASS");
    assert.strictEqual(receipt.owasp_rescan_status, "PASS");
  });
});
