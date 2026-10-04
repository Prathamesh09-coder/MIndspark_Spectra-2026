import * as vscode from "vscode";
import { executeScanCommand } from "./commands/scan.js";
import { executeShowFindingsCommand, executeViewFindingDetailCommand } from "./commands/findings.js";
import { executeFindRemediationCommand } from "./commands/remediation.js";
import { executeVerifyFixCommand, executeViewTrustReceiptCommand, VerifyFixContext } from "./commands/verification.js";
import { ChainGuardTreeDataProvider } from "./views/chainguard-tree.js";
import { logInfo } from "./utils/output.js";
import { scanState } from "./state/scan-state.js";
import { Member2FindingContract } from "./models/contracts.js";

export function activate(context: vscode.ExtensionContext): void {
  logInfo("ChainGuard Security Intelligence extension activating...");

  // 1. Initialize TreeDataProvider
  const treeDataProvider = new ChainGuardTreeDataProvider();
  const treeView = vscode.window.registerTreeDataProvider("chainguard.findingsView", treeDataProvider);
  context.subscriptions.push(treeView);

  // 2. Initialize Status Bar item
  const statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusBarItem.command = "chainguard.scanWorkspace";
  statusBarItem.text = "$(shield) ChainGuard";
  statusBarItem.tooltip = "Click to run ChainGuard Software Supply-Chain Security Scan";
  statusBarItem.show();
  context.subscriptions.push(statusBarItem);

  // Update status bar text dynamically when scanning or findings change
  scanState.onDidChange(() => {
    if (scanState.isScanning) {
      statusBarItem.text = "$(sync~spin) ChainGuard: Scanning...";
      statusBarItem.tooltip = "ChainGuard scan in progress...";
    } else {
      const count = scanState.findings.length;
      if (count > 0) {
        const criticals = scanState.findings.filter((f) => f.severity === "CRITICAL").length;
        statusBarItem.text = `$(shield) ChainGuard: ${count} findings${criticals > 0 ? ` (${criticals} Crit)` : ""}`;
        statusBarItem.tooltip = `ChainGuard: ${count} supply-chain vulnerabilities found. Click to rescan.`;
      } else {
        statusBarItem.text = "$(shield) ChainGuard";
        statusBarItem.tooltip = "Click to run ChainGuard Software Supply-Chain Security Scan";
      }
    }
  });

  // 3. Register Commands
  const scanCmd = vscode.commands.registerCommand("chainguard.scanWorkspace", async () => {
    await executeScanCommand();
  });

  const showFindingsCmd = vscode.commands.registerCommand("chainguard.showFindings", async () => {
    await executeShowFindingsCommand();
  });

  const viewFindingDetailCmd = vscode.commands.registerCommand(
    "chainguard.viewFindingDetail",
    async (finding?: Member2FindingContract) => {
      if (finding) {
        await executeViewFindingDetailCommand(finding);
      } else {
        await executeShowFindingsCommand();
      }
    }
  );

  const findRemediationCmd = vscode.commands.registerCommand(
    "chainguard.findRemediation",
    async (finding?: Member2FindingContract) => {
      await executeFindRemediationCommand(finding);
    }
  );

  const verifyFixCmd = vscode.commands.registerCommand(
    "chainguard.verifyFix",
    async (ctx?: VerifyFixContext) => {
      await executeVerifyFixCommand(ctx);
    }
  );

  const viewTrustReceiptCmd = vscode.commands.registerCommand(
    "chainguard.viewTrustReceipt",
    async (verifId?: string) => {
      await executeViewTrustReceiptCommand(verifId);
    }
  );

  const refreshViewCmd = vscode.commands.registerCommand("chainguard.refreshView", () => {
    treeDataProvider.refresh();
  });

  context.subscriptions.push(
    scanCmd,
    showFindingsCmd,
    viewFindingDetailCmd,
    findRemediationCmd,
    verifyFixCmd,
    viewTrustReceiptCmd,
    refreshViewCmd
  );

  logInfo("ChainGuard Security Intelligence extension successfully activated.");
}

export function deactivate(): void {
  logInfo("ChainGuard Security Intelligence extension deactivated.");
}
