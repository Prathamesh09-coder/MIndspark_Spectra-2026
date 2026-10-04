import * as vscode from "vscode";
import { scanState } from "../state/scan-state.js";
import { Member2FindingContract } from "../models/contracts.js";
import { m2Api } from "../api/m2.js";
import { logError, logInfo } from "../utils/output.js";

function getSeverityIcon(severity: string): string {
  switch (severity?.toUpperCase()) {
    case "CRITICAL":
      return "$(error)";
    case "HIGH":
      return "$(warning)";
    case "MEDIUM":
      return "$(info)";
    case "LOW":
      return "$(circle-filled)";
    default:
      return "$(shield)";
  }
}

function formatField(value: unknown): string {
  if (value === undefined || value === null || value === "" || (Array.isArray(value) && value.length === 0)) {
    return "Not available";
  }
  if (Array.isArray(value)) {
    return value.join(", ");
  }
  return String(value);
}

export async function executeShowFindingsCommand(): Promise<void> {
  const findings = scanState.findings;

  if (findings.length === 0) {
    if (scanState.isScanning) {
      vscode.window.showInformationMessage("ChainGuard scan is currently running. Please wait...");
      return;
    }

    const action = await vscode.window.showInformationMessage(
      "No ChainGuard findings available. Run a workspace scan first.",
      "Scan Workspace"
    );
    if (action === "Scan Workspace") {
      vscode.commands.executeCommand("chainguard.scanWorkspace");
    }
    return;
  }

  interface FindingQuickPickItem extends vscode.QuickPickItem {
    finding: Member2FindingContract;
  }

  const items: FindingQuickPickItem[] = findings.map((f) => {
    const icon = getSeverityIcon(f.severity);
    const reachability = f.reachability || f.reachability_status;
    const reachabilityBadge = reachability ? `[${reachability}]` : "";
    const riskScore = f.contextual_risk_score !== undefined ? `Risk: ${f.contextual_risk_score}/10` : "";

    return {
      label: `${icon} ${f.vulnerability_id} — ${f.package_name}@${f.package_version}`,
      description: `Severity: ${f.severity} ${reachabilityBadge} ${riskScore}`.trim(),
      detail: f.why_it_matters || f.contextual_risk?.explanation || f.description || "Supply-chain dependency vulnerability detected.",
      finding: f,
    };
  });

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: `ChainGuard Findings (${findings.length} total) — Select to view detailed security intelligence`,
    matchOnDescription: true,
    matchOnDetail: true,
  });

  if (selected) {
    await executeViewFindingDetailCommand(selected.finding);
  }
}

export async function executeViewFindingDetailCommand(finding: Member2FindingContract): Promise<void> {
  const projectId = finding.project_id || scanState.projectId || "default";

  interface FindingActionItem extends vscode.QuickPickItem {
    action?: string;
  }

  const cvssVal = finding.cvss_score ?? finding.cvss;
  const reachabilityVal = finding.reachability || finding.reachability_status;

  const detailItems: FindingActionItem[] = [
    // --- Actions ---
    {
      label: "$(tools) Find Remediation",
      detail: "Search for automated minimal fixes and patch candidates via Member 3 Remediation Engine",
      action: "findRemediation",
    },
    {
      label: "$(shield) Load Canonical Evidence",
      detail: "View underlying SBOM and vulnerability disclosure evidence records from Member 2 / M1",
      action: "loadEvidence",
    },
    {
      label: "$(graph) Load Attack Paths",
      detail: "Analyze deterministic attack graph paths leading to this dependency",
      action: "loadAttackPaths",
    },
    {
      label: "$(radio-tower) Load Blast Radius",
      detail: "Evaluate impact radius across projects, packages, and components",
      action: "loadBlastRadius",
    },
    {
      label: "$(sign-in) Load Choke Point Status",
      detail: "Check if this package represents a structural Single Point of Failure",
      action: "loadChokePoints",
    },
    {
      label: "$(flame) Load Contextual Risk Assessment",
      detail: "Inspect multi-factor risk tier, score, and contributing factors",
      action: "loadRisk",
    },
    {
      label: "$(sparkle) Ask ChainGuard AI Analyst",
      detail: "Query Vectorless RAG grounded reasoning for this finding",
      action: "askAI",
    },
    // --- Canonical Metadata Fields (Phase 2) ---
    {
      label: "$(tag) Vulnerability ID",
      detail: formatField(finding.vulnerability_id),
      description: "Canonical CVE / advisory identifier",
    },
    {
      label: "$(key) Finding ID",
      detail: formatField(finding.finding_id),
      description: "Unique finding identifier",
    },
    {
      label: "$(folder) Project ID",
      detail: formatField(finding.project_id),
      description: "Tenant / Project identifier",
    },
    {
      label: "$(file-binary) Scan ID",
      detail: formatField(finding.scan_id),
      description: "Authoritative scan identifier",
    },
    {
      label: "$(package) Package Name",
      detail: formatField(finding.package_name),
      description: "Component name",
    },
    {
      label: "$(versions) Package Version",
      detail: formatField(finding.package_version),
      description: "Installed package version",
    },
    {
      label: "$(library) Ecosystem",
      detail: formatField(finding.ecosystem),
      description: "Package manager / ecosystem",
    },
    {
      label: "$(link) PURL",
      detail: formatField(finding.purl),
      description: "Package Uniform Resource Locator",
    },
    {
      label: "$(alert) Severity",
      detail: formatField(finding.severity),
      description: "Severity rating",
    },
    {
      label: "$(symbol-numeric) CVSS",
      detail: formatField(cvssVal !== undefined && cvssVal !== null ? (finding.cvss_vector ? `${cvssVal} (${finding.cvss_vector})` : String(cvssVal)) : null),
      description: "CVSS score and vector",
    },
    {
      label: "$(eye) Reachability Status",
      detail: formatField(reachabilityVal),
      description: "Code path reachability analysis",
    },
    {
      label: "$(dashboard) Reachability Confidence",
      detail: formatField(finding.reachability_confidence !== undefined && finding.reachability_confidence !== null ? `${finding.reachability_confidence * 100}%` : null),
      description: "Reachability confidence level",
    },
    {
      label: "$(source-control) Source",
      detail: formatField(finding.source),
      description: "Origin scanner / feed",
    },
    {
      label: "$(info) Description",
      detail: formatField(finding.description),
      description: "Vulnerability summary",
    },
    {
      label: "$(lightbulb) Recommendation",
      detail: formatField(finding.recommendation),
      description: "Vendor remediation advice",
    },
    {
      label: "$(warning) Affected Versions",
      detail: formatField(finding.affected_versions),
      description: "Known vulnerable version constraints",
    },
    {
      label: "$(pass) Fixed Versions",
      detail: formatField(finding.fixed_versions),
      description: "Upstream patched releases",
    },
    {
      label: "$(checklist) Evidence IDs",
      detail: formatField(finding.evidence_ids),
      description: "Canonical evidence identifiers",
    },
    {
      label: "$(list-tree) Dependency Paths",
      detail: formatField(finding.dependency_paths),
      description: "Manifest dependency paths",
    },
  ];

  const selected = await vscode.window.showQuickPick(detailItems, {
    placeHolder: `Finding: [${finding.severity}] ${finding.vulnerability_id} in ${finding.package_name}@${finding.package_version}`,
    matchOnDetail: true,
    matchOnDescription: true,
  });

  if (!selected || !selected.action) {
    return;
  }

  switch (selected.action) {
    case "findRemediation":
      await vscode.commands.executeCommand("chainguard.findRemediation", finding);
      break;

    case "loadEvidence":
      await executeLoadEvidence(finding, projectId);
      break;

    case "loadAttackPaths":
      await executeLoadAttackPaths(finding, projectId);
      break;

    case "loadBlastRadius":
      await executeLoadBlastRadius(finding, projectId);
      break;

    case "loadChokePoints":
      await executeLoadChokePoints(finding, projectId);
      break;

    case "loadRisk":
      await executeLoadRisk(finding, projectId);
      break;

    case "askAI":
      await executeAskAI(finding, projectId);
      break;
  }
}

async function executeLoadEvidence(finding: Member2FindingContract, projectId: string): Promise<void> {
  try {
    const evidence = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `ChainGuard: Loading evidence for ${finding.vulnerability_id}...`,
      },
      () => m2Api.getEvidence(finding.finding_id, projectId)
    );

    if (!evidence || evidence.length === 0) {
      vscode.window.showInformationMessage(`No evidence items returned by Member 2 for finding ${finding.finding_id}.`);
      return;
    }

    const items = evidence.map((e) => ({
      label: `$(file-binary) ${e.evidence_id}`,
      description: `Source: ${e.source} | PURL: ${e.purl}`,
      detail: `Scan: ${e.scan_id} | Time: ${e.timestamp}`,
    }));

    await vscode.window.showQuickPick(items, {
      placeHolder: `Canonical Evidence (${evidence.length} items) for ${finding.vulnerability_id}`,
      matchOnDetail: true,
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    logError(`Failed to load evidence for ${finding.finding_id}: ${msg}`);
    vscode.window.showErrorMessage(`ChainGuard: Failed to load evidence: ${msg}`);
  }
}

async function executeLoadAttackPaths(finding: Member2FindingContract, projectId: string): Promise<void> {
  try {
    const paths = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `ChainGuard: Analyzing attack paths for ${finding.vulnerability_id}...`,
      },
      () => m2Api.getAttackPaths(finding.finding_id, projectId)
    );

    if (!paths || paths.length === 0) {
      vscode.window.showInformationMessage(`No attack paths found leading to ${finding.package_name}.`);
      return;
    }

    const items = paths.map((p, idx) => ({
      label: `$(graph) Path #${idx + 1}: ${p.entry_point} → ${p.vulnerable_package}`,
      description: `Component: ${p.component}`,
      detail: `Steps: ${p.steps.join(" → ")}`,
    }));

    await vscode.window.showQuickPick(items, {
      placeHolder: `Attack Paths (${paths.length} detected) for ${finding.vulnerability_id}`,
      matchOnDetail: true,
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    logError(`Failed to load attack paths for ${finding.finding_id}: ${msg}`);
    vscode.window.showErrorMessage(`ChainGuard: Failed to load attack paths: ${msg}`);
  }
}

async function executeLoadBlastRadius(finding: Member2FindingContract, projectId: string): Promise<void> {
  try {
    const br = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `ChainGuard: Calculating blast radius for ${finding.vulnerability_id}...`,
      },
      () => m2Api.getBlastRadius(finding.finding_id, projectId)
    );

    if (!br) {
      vscode.window.showInformationMessage(`Blast radius calculation unavailable for ${finding.finding_id}.`);
      return;
    }

    const items = [
      {
        label: "$(folder) Affected Projects",
        detail: String(br.affected_projects),
      },
      {
        label: "$(package) Affected Packages",
        detail: String(br.affected_packages),
      },
      {
        label: "$(symbol-structure) Affected Components",
        detail: String(br.affected_components),
      },
      {
        label: "$(dashboard) Blast Radius Score",
        detail: br.score !== undefined ? `${br.score}/100` : "Not available",
      },
      {
        label: "$(info) Description",
        detail: br.description || "Supply-chain impact calculation completed.",
      },
    ];

    await vscode.window.showQuickPick(items, {
      placeHolder: `Blast Radius Assessment for ${finding.vulnerability_id} (${finding.package_name})`,
      matchOnDetail: true,
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    logError(`Failed to calculate blast radius for ${finding.finding_id}: ${msg}`);
    vscode.window.showErrorMessage(`ChainGuard: Failed to calculate blast radius: ${msg}`);
  }
}

async function executeLoadChokePoints(finding: Member2FindingContract, projectId: string): Promise<void> {
  try {
    const cp = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `ChainGuard: Checking choke point status for ${finding.package_name}...`,
      },
      () => m2Api.getChokePoints(finding.finding_id, projectId)
    );

    if (!cp) {
      vscode.window.showInformationMessage(`Choke point data unavailable for ${finding.package_name}.`);
      return;
    }

    const isChoke = cp.is_single_point_of_failure || cp.is_choke_point;
    const items = [
      {
        label: isChoke ? "$(error) Choke Point Status: CRITICAL BOTTLENECK" : "$(pass) Choke Point Status: STANDARD NODE",
        detail: isChoke
          ? "This component is a structural Single Point of Failure in the supply-chain graph."
          : "Not identified as a structural bottleneck.",
      },
      {
        label: "$(dashboard) Impact Score",
        detail: cp.impact_score !== undefined ? `${cp.impact_score}/10` : "Not available",
      },
      {
        label: "$(list-unordered) Affected Dependents Count",
        detail: cp.affected_dependencies_count !== undefined ? String(cp.affected_dependencies_count) : "0",
      },
      {
        label: "$(symbol-class) Dependent Packages",
        detail: cp.affected_dependencies && cp.affected_dependencies.length > 0 ? cp.affected_dependencies.join(", ") : "None",
      },
    ];

    await vscode.window.showQuickPick(items, {
      placeHolder: `Choke Point Analysis: ${finding.package_name}`,
      matchOnDetail: true,
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    logError(`Failed to load choke points for ${finding.finding_id}: ${msg}`);
    vscode.window.showErrorMessage(`ChainGuard: Failed to check choke points: ${msg}`);
  }
}

async function executeLoadRisk(finding: Member2FindingContract, projectId: string): Promise<void> {
  try {
    const risk = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `ChainGuard: Evaluating contextual risk for ${finding.vulnerability_id}...`,
      },
      () => m2Api.getContextualRisk(finding.finding_id, projectId)
    );

    if (!risk) {
      vscode.window.showInformationMessage(`Contextual risk unavailable for ${finding.vulnerability_id}.`);
      return;
    }

    const items = [
      {
        label: "$(flame) Contextual Risk Tier",
        detail: risk.tier ? risk.tier.replace(/_/g, " ") : "Not available",
      },
      {
        label: "$(dashboard) Risk Score",
        detail: risk.score !== undefined ? `${risk.score}/10` : "Not available",
      },
      {
        label: "$(info) Explanation",
        detail: risk.explanation || "Not available",
      },
      {
        label: "$(pass) Assessment Confidence",
        detail: risk.confidence || "Not available",
      },
      {
        label: "$(list-ordered) Contributing Factors",
        detail: risk.contributing_factors && risk.contributing_factors.length > 0 ? risk.contributing_factors.join("; ") : "Not available",
      },
    ];

    await vscode.window.showQuickPick(items, {
      placeHolder: `Contextual Risk Prioritization for ${finding.vulnerability_id}`,
      matchOnDetail: true,
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    logError(`Failed to evaluate contextual risk for ${finding.finding_id}: ${msg}`);
    vscode.window.showErrorMessage(`ChainGuard: Failed to evaluate contextual risk: ${msg}`);
  }
}

async function executeAskAI(finding: Member2FindingContract, projectId: string): Promise<void> {
  const question = await vscode.window.showInputBox({
    prompt: `Ask ChainGuard AI Analyst about ${finding.vulnerability_id} (${finding.package_name}):`,
    placeHolder: "e.g., Why is this vulnerability reachable and what is the blast radius?",
    value: "Why is this vulnerability risky and what is the recommended fix?",
  });

  if (!question) {
    return;
  }

  await vscode.window.withProgress(
    {
      location: vscode.ProgressLocation.Notification,
      title: `ChainGuard: Querying Vectorless RAG AI for ${finding.vulnerability_id}...`,
    },
    async () => {
      try {
        const aiRes = await m2Api.askAnalyst(finding.finding_id, question, projectId);
        vscode.window.showInformationMessage(
          `ChainGuard AI [${aiRes.validation_state}]: ${aiRes.answer}`,
          { modal: true }
        );
      } catch (aiErr: unknown) {
        const msg = aiErr instanceof Error ? aiErr.message : String(aiErr);
        logError(`ChainGuard AI query failed: ${msg}`);
        vscode.window.showErrorMessage(`ChainGuard AI query failed: ${msg}`);
      }
    }
  );
}
