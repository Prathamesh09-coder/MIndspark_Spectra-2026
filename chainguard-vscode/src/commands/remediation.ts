import * as vscode from "vscode";
import { scanState } from "../state/scan-state.js";
import {
  Member2FindingContract,
  RemediationCandidate,
  CandidateGenerationResponse,
  MinimalFixPlan,
  PatchPreview,
  PatchApplyResult,
} from "../models/contracts.js";
import { m3Api } from "../api/m3.js";
import { logError, logInfo } from "../utils/output.js";

/**
 * Phase 4: Find Remediation Candidates via Member 3.
 */
export async function executeFindRemediationCommand(findingParam?: Member2FindingContract): Promise<void> {
  const finding = findingParam || (await selectFinding());
  if (!finding) {
    return;
  }

  const workspaceFolders = vscode.workspace.workspaceFolders;
  if (!workspaceFolders || workspaceFolders.length === 0) {
    vscode.window.showErrorMessage("ChainGuard: No open workspace folder found for remediation.");
    return;
  }

  const projectPath = workspaceFolders[0].uri.fsPath;
  const projectId = finding.project_id || scanState.projectId || workspaceFolders[0].name;

  try {
    const res: CandidateGenerationResponse = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `ChainGuard M3: Generating remediation candidates for ${finding.package_name}...`,
      },
      () =>
        m3Api.generateCandidates({
          project_path: projectPath,
          project_id: projectId,
          findings: [
            {
              id: finding.finding_id,
              package: finding.package_name,
              version: finding.package_version,
              cve_id: finding.vulnerability_id,
              purl: finding.purl,
              fixed_versions: finding.fixed_versions || [],
              severity: finding.severity,
              is_transitive: false,
              evidence_ids: finding.evidence_ids || [],
            },
          ],
        })
    );

    if (!res.candidates || res.candidates.length === 0) {
      vscode.window.showInformationMessage(
        `ChainGuard M3: No remediation candidates available for ${finding.package_name}@${finding.package_version}.`
      );
      return;
    }

    await displayRemediationCandidates(finding, res.candidates, projectPath, projectId);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    logError(`Failed to generate remediation candidates: ${msg}`);
    vscode.window.showErrorMessage(`ChainGuard M3 Remediation Error: ${msg}`);
  }
}

async function selectFinding(): Promise<Member2FindingContract | undefined> {
  const findings = scanState.findings;
  if (findings.length === 0) {
    vscode.window.showInformationMessage("No findings available. Run 'ChainGuard: Scan Workspace' first.");
    return undefined;
  }

  const items = findings.map((f) => ({
    label: `${f.vulnerability_id} — ${f.package_name}@${f.package_version}`,
    description: `Severity: ${f.severity}`,
    detail: f.why_it_matters || f.description || "",
    finding: f,
  }));

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: "Select finding to find remediation for:",
  });

  return selected?.finding;
}

async function displayRemediationCandidates(
  finding: Member2FindingContract,
  candidates: RemediationCandidate[],
  projectPath: string,
  projectId: string
): Promise<void> {
  interface CandidateQuickPickItem extends vscode.QuickPickItem {
    candidate?: RemediationCandidate;
    action?: string;
  }

  const items: CandidateQuickPickItem[] = [
    {
      label: "$(symbol-misc) Compute Minimal-Fix Plan",
      detail: "Run Member 3 Minimal-Fix Solver to optimize risk tolerance and breaking change impact",
      action: "minimalFix",
    },
    ...candidates.map((c) => {
      const candId = c.candidate_id || c.id || "cand-1";
      const strat = c.strategy || c.semver_impact || "upgrade";
      const riskScore = c.breaking_change_risk_score !== undefined ? `${(c.breaking_change_risk_score * 10).toFixed(1)}/10` : "LOW";

      return {
        label: `$(package) Upgrade ${c.package_name}: ${c.current_version} → ${c.target_version} [${strat}]`,
        description: `Risk: ${riskScore} | Confidence: ${c.confidence !== undefined ? `${(c.confidence * 100).toFixed(0)}%` : "N/A"}`,
        detail: `Candidate ID: ${candId} | CVE: ${c.cve_id || finding.vulnerability_id} | Manifest: ${c.manifest_path || "requirements.txt"}`,
        candidate: c,
      };
    }),
  ];

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: `Remediation Candidates (${candidates.length} available) for ${finding.package_name}`,
    matchOnDescription: true,
    matchOnDetail: true,
  });

  if (!selected) {
    return;
  }

  if (selected.action === "minimalFix") {
    await executeMinimalFixWorkflow(finding, candidates, projectPath, projectId);
  } else if (selected.candidate) {
    await handleCandidateSelection(finding, selected.candidate, projectPath, projectId);
  }
}

/**
 * Phase 5: Minimal Fix Solver Workflow via Member 3.
 */
async function executeMinimalFixWorkflow(
  finding: Member2FindingContract,
  candidates: RemediationCandidate[],
  projectPath: string,
  projectId: string
): Promise<void> {
  try {
    const plan: MinimalFixPlan = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: "ChainGuard M3: Computing optimal Minimal-Fix Plan...",
      },
      () =>
        m3Api.computeMinimalFix({
          project_path: projectPath,
          candidates,
          max_risk_tolerance: 0.5,
          prioritize_criticals: true,
        })
    );

    const recommended = plan.recommended_candidates || [];
    const selectedCount = recommended.length;
    const totalAddressed = plan.total_vulnerabilities_addressed || selectedCount;

    const planItems = [
      {
        label: "$(check) Preview Minimal Fix Plan",
        detail: `Recommended ${selectedCount} candidate(s) addressing ${totalAddressed} vulnerability(ies)`,
        action: "previewPlan",
      },
      {
        label: "$(dashboard) Overall Breaking Risk Score",
        detail: `${(plan.overall_breaking_risk_score * 10).toFixed(1)}/10`,
      },
      {
        label: "$(info) Tradeoff Notes",
        detail: (plan.tradeoff_notes || []).join("; ") || "Optimal minimal patch set calculated.",
      },
      ...recommended.map((c) => ({
        label: `$(pass) Selected: ${c.package_name}@${c.current_version} → ${c.target_version}`,
        detail: `Candidate ID: ${c.candidate_id || c.id} | CVE: ${c.cve_id}`,
        action: undefined,
      })),
    ];

    const pick = await vscode.window.showQuickPick(planItems, {
      placeHolder: `Minimal Fix Plan: Addresses ${totalAddressed} vulnerability(ies) with risk ${plan.overall_breaking_risk_score.toFixed(2)}`,
      matchOnDetail: true,
    });

    if (pick && pick.action === "previewPlan" && recommended.length > 0) {
      await executeFixPilotPreview(finding, recommended, projectPath, projectId);
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    logError(`Minimal Fix solver failed: ${msg}`);
    vscode.window.showErrorMessage(`ChainGuard M3 Solver Error: ${msg}`);
  }
}

async function handleCandidateSelection(
  finding: Member2FindingContract,
  candidate: RemediationCandidate,
  projectPath: string,
  projectId: string
): Promise<void> {
  const actions = [
    {
      label: "$(eye) Preview Fix (Diff Only)",
      detail: `Generate unified diff preview for ${candidate.package_name}@${candidate.target_version} without modifying disk`,
      action: "preview",
    },
    {
      label: "$(check) Apply Fix with Backup",
      detail: `Apply ${candidate.package_name}@${candidate.target_version} to manifest and require M4 verification`,
      action: "apply",
    },
    {
      label: "$(lightbulb) Explain Candidate",
      detail: "View structured explanation and verification instructions from Member 3",
      action: "explain",
    },
  ];

  const choice = await vscode.window.showQuickPick(actions, {
    placeHolder: `Candidate: ${candidate.package_name} ${candidate.current_version} → ${candidate.target_version}`,
    matchOnDetail: true,
  });

  if (!choice) {
    return;
  }

  if (choice.action === "preview") {
    await executeFixPilotPreview(finding, [candidate], projectPath, projectId);
  } else if (choice.action === "apply") {
    await executeFixPilotApply(finding, [candidate], projectPath, projectId);
  } else if (choice.action === "explain") {
    await executeExplainCandidate(candidate);
  }
}

/**
 * Phase 6: FixPilot Preview (Unified Diff without disk modification).
 */
export async function executeFixPilotPreview(
  finding: Member2FindingContract,
  candidates: RemediationCandidate[],
  projectPath: string,
  projectId: string
): Promise<void> {
  try {
    const previews: PatchPreview[] = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: "ChainGuard M3 FixPilot: Generating patch preview...",
      },
      () =>
        m3Api.previewPatch({
          project_path: projectPath,
          candidates,
        })
    );

    if (!previews || previews.length === 0) {
      vscode.window.showInformationMessage("ChainGuard FixPilot: No patch diff generated.");
      return;
    }

    const preview = previews[0];
    const candidate = candidates[0];
    const diffContent = preview.unified_diff || `--- ${preview.target_file} (before)\n+++ ${preview.target_file} (proposed)\n- ${candidate.package_name}==${candidate.current_version}\n+ ${candidate.package_name}==${candidate.target_version}\n`;

    const diffDoc = await vscode.workspace.openTextDocument({
      content: diffContent,
      language: "diff",
    });
    await vscode.window.showTextDocument(diffDoc, { preview: true, viewColumn: vscode.ViewColumn.Beside });

    const applyConfirm = await vscode.window.showInformationMessage(
      `FixPilot Preview: Upgrade ${candidate.package_name} in ${preview.target_file}. Apply this patch to workspace?`,
      "Apply Fix",
      "Cancel"
    );

    if (applyConfirm === "Apply Fix") {
      await executeFixPilotApply(finding, candidates, projectPath, projectId);
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    logError(`FixPilot preview failed: ${msg}`);
    vscode.window.showErrorMessage(`ChainGuard FixPilot Preview Error: ${msg}`);
  }
}

/**
 * Phase 7: Apply Fix via Member 3 (Leaves state as UNVERIFIED until M4 verification).
 */
export async function executeFixPilotApply(
  finding: Member2FindingContract,
  candidates: RemediationCandidate[],
  projectPath: string,
  projectId: string
): Promise<void> {
  const confirm = await vscode.window.showWarningMessage(
    `Apply ${candidates.length} fix candidate(s) to workspace manifests? An automatic backup will be created.`,
    { modal: true },
    "Confirm Apply Fix"
  );

  if (confirm !== "Confirm Apply Fix") {
    return;
  }

  try {
    const results: PatchApplyResult[] = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: "ChainGuard M3 FixPilot: Applying patch to workspace...",
      },
      () =>
        m3Api.applyPatch({
          project_path: projectPath,
          candidates,
          create_backup: true,
          verify_with_dep_scan: false,
          project_id: projectId,
        })
    );

    const firstResult = results[0];
    logInfo(`FixPilot patch applied: ${JSON.stringify(firstResult)}`);

    const candidate = candidates[0];

    const action = await vscode.window.showInformationMessage(
      `Fix Applied [NOT VERIFIED]: Patch applied to ${firstResult?.target_file || "manifest"}. Authoritative M4 verification is required.`,
      "Verify Fix with M4",
      "View Finding"
    );

    if (action === "Verify Fix with M4") {
      await vscode.commands.executeCommand("chainguard.verifyFix", {
        finding,
        candidate,
        projectPath,
        projectId,
        applyResult: firstResult,
      });
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    logError(`FixPilot patch apply failed: ${msg}`);
    vscode.window.showErrorMessage(`ChainGuard FixPilot Apply Error: ${msg}`);
  }
}

async function executeExplainCandidate(candidate: RemediationCandidate): Promise<void> {
  try {
    const exp = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `ChainGuard M3: Explaining fix candidate ${candidate.candidate_id || candidate.id}...`,
      },
      () =>
        m3Api.explainCandidate({
          candidate,
        })
    );

    const items = [
      {
        label: "$(package) Summary",
        detail: exp.summary || `Upgrade ${candidate.package_name} to ${candidate.target_version}`,
      },
      {
        label: "$(info) Why This Fix",
        detail: exp.why_this_fix || "Resolves supply-chain vulnerability.",
      },
      {
        label: "$(warning) Potential Breakages",
        detail: (exp.potential_breakages || []).join("; ") || "None detected",
      },
      {
        label: "$(checklist) Verification Steps",
        detail: (exp.verification_steps || []).join("; ") || "Run M4 verification rescan.",
      },
      {
        label: "$(history) Rollback Guidance",
        detail: exp.rollback_guidance || "Restore from automated backup file.",
      },
    ];

    await vscode.window.showQuickPick(items, {
      placeHolder: `Remediation Explanation: ${candidate.package_name}@${candidate.target_version}`,
      matchOnDetail: true,
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    logError(`Explain candidate failed: ${msg}`);
    vscode.window.showErrorMessage(`ChainGuard M3 Explain Error: ${msg}`);
  }
}
