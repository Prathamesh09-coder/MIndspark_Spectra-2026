import * as vscode from "vscode";
import {
  Member2FindingContract,
  RemediationCandidate,
  VerificationRequest,
  VerificationResult,
  TrustReceipt,
  PatchApplyResult,
} from "../models/contracts.js";
import { m4Api } from "../api/m4.js";
import { logError, logInfo } from "../utils/output.js";

export interface VerifyFixContext {
  finding?: Member2FindingContract;
  candidate?: RemediationCandidate;
  projectPath?: string;
  projectId?: string;
  applyResult?: PatchApplyResult;
  verificationId?: string;
}

/**
 * Phase 8 & 9: Run Authoritative M4 Verification and handle all verification states.
 * 
 * CRITICAL AUTHORITY RULE:
 * Only M4 VerificationEngine may emit VERIFIED_FIXED.
 * The VS Code extension NEVER manufactures or infers VERIFIED_FIXED.
 */
export async function executeVerifyFixCommand(context?: VerifyFixContext): Promise<VerificationResult | undefined> {
  const workspaceFolders = vscode.workspace.workspaceFolders;
  const projectPath = context?.projectPath || (workspaceFolders && workspaceFolders.length > 0 ? workspaceFolders[0].uri.fsPath : "");

  if (!projectPath) {
    vscode.window.showErrorMessage("ChainGuard: No workspace folder open for verification.");
    return undefined;
  }

  const projectId = context?.projectId || context?.finding?.project_id || (workspaceFolders && workspaceFolders.length > 0 ? workspaceFolders[0].name : "default");
  const findingId = context?.finding?.finding_id || "find-1";
  const vulnId = context?.finding?.vulnerability_id || "CVE-2020-28493";
  const fixId = context?.candidate?.candidate_id || context?.applyResult?.patch_id || "fix-success";
  const diffId = `diff-${findingId}-${Date.now()}`;
  const verificationId = context?.verificationId || `verif-${Date.now()}`;

  const req: VerificationRequest = {
    verification_id: verificationId,
    project_id: projectId,
    fix_id: fixId,
    target_vulnerability_id: vulnId,
    diff_id: diffId,
    project_path: projectPath,
    scenario: "success",
  };

  try {
    const result: VerificationResult = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `ChainGuard M4: Running verification engine for ${vulnId}...`,
      },
      () => m4Api.runVerification(req)
    );

    logInfo(`M4 verification result: ${JSON.stringify(result)}`);
    await displayVerificationOutcome(result, projectId);
    return result;
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    logError(`M4 verification failed: ${msg}`);
    vscode.window.showErrorMessage(`ChainGuard M4 Verification Error: ${msg}`);
    return undefined;
  }
}

/**
 * Phase 9: Display distinct verification outcomes based solely on M4 response.
 */
async function displayVerificationOutcome(result: VerificationResult, projectId: string): Promise<void> {
  const status = result.status;
  const verifId = result.verification_id;

  switch (status) {
    case "VERIFIED_FIXED": {
      const action = await vscode.window.showInformationMessage(
        `✅ ChainGuard M4: VERIFIED_FIXED for fix ${result.fix_id}. Authoritative rescan confirmed supply-chain vulnerability resolved.`,
        "View Trust Receipt",
        "Inspect Verification Evidence"
      );
      if (action === "View Trust Receipt") {
        await executeViewTrustReceiptCommand(verifId);
      } else if (action === "Inspect Verification Evidence") {
        await inspectVerificationEvidence(result);
      }
      break;
    }

    case "REGRESSION_DETECTED": {
      vscode.window.showErrorMessage(
        `⚠️ ChainGuard M4: REGRESSION_DETECTED. The applied fix introduced new vulnerabilities or breaking changes.`,
        "Inspect Details"
      ).then(async (act) => {
        if (act === "Inspect Details") {
          await inspectVerificationEvidence(result);
        }
      });
      break;
    }

    case "FIX_APPLIED_NOT_VERIFIED": {
      vscode.window.showWarningMessage(
        `ℹ️ ChainGuard M4: FIX_APPLIED_NOT_VERIFIED. Manifest modified but verification criteria not yet completed.`
      );
      break;
    }

    case "VERIFICATION_FAILED":
    default: {
      vscode.window.showErrorMessage(
        `❌ ChainGuard M4: VERIFICATION_FAILED. Build, tests, or rescan did not meet verification criteria.`
      );
      break;
    }
  }
}

/**
 * Phase 10: View Authoritative TrustReceipt from Member 4.
 */
export async function executeViewTrustReceiptCommand(verificationIdParam?: string): Promise<void> {
  let verifId = verificationIdParam;
  if (!verifId) {
    verifId = await vscode.window.showInputBox({
      prompt: "Enter ChainGuard Verification ID to retrieve Trust Receipt:",
      placeHolder: "e.g. verif-12345678",
    });
  }

  if (!verifId) {
    return;
  }

  try {
    const receipt: TrustReceipt = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `ChainGuard M4: Fetching Trust Receipt for ${verifId}...`,
      },
      () => m4Api.getReceipt(verifId!)
    );

    const items = [
      {
        label: "$(verified) Verification Status",
        detail: receipt.verification_status,
        description: `Receipt ID: ${receipt.receipt_id}`,
      },
      {
        label: "$(key) Verification ID",
        detail: receipt.verification_id,
        description: `Project: ${receipt.project_id}`,
      },
      {
        label: "$(shield) Vulnerability & Package",
        detail: `${receipt.finding?.vulnerability_id || "Vulnerability"} in ${receipt.finding?.package || "package"}`,
        description: `Original: ${receipt.finding?.original_version} → Fixed: ${receipt.finding?.fixed_version}`,
      },
      {
        label: "$(history) Scan Trace",
        detail: `Before: ${receipt.scan_id_before} → After: ${receipt.scan_id_after}`,
        description: `Timestamp: ${receipt.timestamp}`,
      },
      {
        label: "$(pass) Verification Checks",
        detail: `Build: ${receipt.build_status} | Tests: ${receipt.tests_status} | Rescan: ${receipt.owasp_rescan_status}`,
      },
      {
        label: "$(graph) Vulnerabilities Count Delta",
        detail: `Before: ${receipt.vulnerabilities_before} → After: ${receipt.vulnerabilities_after}`,
      },
      {
        label: "$(arrow-swap) Attack Paths Delta",
        detail: `Before: ${receipt.attack_paths_before} → After: ${receipt.attack_paths_after}`,
      },
      {
        label: "$(diff) Files Changed",
        detail: (receipt.files_changed || []).join(", ") || "manifest",
      },
      {
        label: "$(warning) Regressions",
        detail: receipt.regressions && receipt.regressions.length > 0 ? receipt.regressions.join(", ") : "None (Clean Verification)",
      },
      {
        label: "$(checklist) Evidence IDs",
        detail: (receipt.evidence_ids || []).join(", ") || "Canonical M1 CycloneDX Evidence",
      },
    ];

    await vscode.window.showQuickPick(items, {
      placeHolder: `Trust Receipt: ${receipt.receipt_id} [${receipt.verification_status}]`,
      matchOnDetail: true,
      matchOnDescription: true,
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    logError(`Failed to fetch Trust Receipt: ${msg}`);
    vscode.window.showErrorMessage(`ChainGuard M4 Trust Receipt Error: ${msg}`);
  }
}

async function inspectVerificationEvidence(result: VerificationResult): Promise<void> {
  const items = [
    {
      label: "$(tools) Build Check",
      detail: `Status: ${result.build.status} | Exit Code: ${result.build.exit_code ?? 0}`,
      description: result.build.command || "Build script",
    },
    {
      label: "$(beaker) Tests Check",
      detail: `Status: ${result.tests.status} | Exit Code: ${result.tests.exit_code ?? 0}`,
      description: result.tests.command || "Test suite",
    },
    {
      label: "$(shield) OWASP Rescan Check",
      detail: `Status: ${result.owasp_rescan.status} | Resolved: ${(result.owasp_rescan.resolved || []).join(", ") || "None"}`,
      description: `Before: ${result.owasp_rescan.vulnerabilities_before} → After: ${result.owasp_rescan.vulnerabilities_after}`,
    },
    {
      label: "$(pass) Verification Conditions",
      detail: `Patch: ${result.conditions.patch_applied} | Build: ${result.conditions.build_passed} | Tests: ${result.conditions.tests_passed} | Rescan: ${result.conditions.owasp_rescan_passed} | Resolved: ${result.conditions.vulnerability_resolved} | No Regressions: ${result.conditions.no_unacceptable_regression}`,
    },
  ];

  await vscode.window.showQuickPick(items, {
    placeHolder: `Verification Evidence for ${result.verification_id} [${result.status}]`,
    matchOnDetail: true,
  });
}
