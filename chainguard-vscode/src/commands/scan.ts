import * as vscode from "vscode";
import { getActiveWorkspaceContext } from "../utils/workspace";
import { m2Api } from "../api/m2";
import { m1Api } from "../api/m1";
import { scanState } from "../state/scan-state";
import { logError, logInfo } from "../utils/output";
import { ChainGuardApiError } from "../api/client";

export async function executeScanCommand(): Promise<void> {
  const ws = getActiveWorkspaceContext();
  if (!ws) {
    vscode.window.showWarningMessage("Please open a workspace before running a ChainGuard scan.");
    return;
  }

  logInfo(`Starting workspace scan for project "${ws.projectName}" (ID: ${ws.projectId}) at: ${ws.rootPath}`);
  scanState.setScanning(true);

  try {
    await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: "ChainGuard: Scanning workspace dependencies...",
        cancellable: false,
      },
      async (progress) => {
        progress.report({ increment: 20, message: "Triggering M1 OWASP dependency scan..." });

        // 1. Trigger authoritative M1 scan
        const triggerResult = await m1Api.triggerScan(ws.projectId, ws.rootPath);
        const realScanId = triggerResult.scan_id;
        logInfo(`Scan triggered successfully: scan_id="${realScanId}", status="${triggerResult.status}"`);

        // 2. Handle async scan if applicable (poll until completed)
        let currentStatus = triggerResult.status;
        let scanDetails;

        if (currentStatus === "IN_PROGRESS" || currentStatus === "START_SCAN") {
          progress.report({ increment: 20, message: `Scan in progress (ID: ${realScanId}). Waiting for completion...` });
          
          const maxAttempts = 60;
          let attempts = 0;
          while (attempts < maxAttempts && (currentStatus === "IN_PROGRESS" || currentStatus === "START_SCAN")) {
            await new Promise((resolve) => setTimeout(resolve, 1000));
            attempts++;
            try {
              scanDetails = await m1Api.getScan(realScanId, ws.projectId);
              currentStatus = scanDetails.status;
            } catch (pollErr) {
              logInfo(`Polling scan ${realScanId} (attempt ${attempts}/${maxAttempts}): ${pollErr instanceof Error ? pollErr.message : String(pollErr)}`);
            }
          }

          if (currentStatus === "FAILED") {
            throw new Error(`Scan execution failed on backend for scan ${realScanId}.`);
          }
        } else {
          try {
            scanDetails = await m1Api.getScan(realScanId, ws.projectId);
          } catch {
            // scanDetails is optional metadata
          }
        }

        progress.report({ increment: 40, message: "Querying Member 2 security intelligence & findings..." });

        // 3. Query Member 2 for scan findings
        const findings = await m2Api.getScanFindings(realScanId, ws.projectId);

        progress.report({ increment: 20, message: "Normalizing canonical evidence..." });

        // 4. Update scan state with canonical IDs
        scanState.updateScanResults({
          projectId: ws.projectId,
          projectName: ws.projectName,
          scanId: realScanId,
          scan: scanDetails,
          findings,
        });

        const criticals = findings.filter((f) => f.severity === "CRITICAL").length;
        const highs = findings.filter((f) => f.severity === "HIGH").length;

        logInfo(
          `Scan completed successfully. scan_id="${realScanId}", findings=${findings.length} (Critical: ${criticals}, High: ${highs})`
        );

        if (findings.length === 0) {
          vscode.window.showInformationMessage(
            `ChainGuard: Scan completed for ${ws.projectName} (Scan ID: ${realScanId}). 0 vulnerabilities found. Dependency tree is clean!`
          );
        } else {
          vscode.window.showInformationMessage(
            `ChainGuard scan completed. Found ${findings.length} vulnerabilities (${criticals} Critical, ${highs} High). Scan ID: ${realScanId}`,
            "Show Findings"
          ).then((selection) => {
            if (selection === "Show Findings") {
              vscode.commands.executeCommand("chainguard.showFindings");
            }
          });
        }
      }
    );
  } catch (err: unknown) {
    let message = "ChainGuard backend is unavailable. Check that the ChainGuard services are running.";
    if (err instanceof ChainGuardApiError) {
      message = err.userMessage;
    } else if (err instanceof Error) {
      message = err.message;
    }

    scanState.setError(message);
    logError(`Scan failed: ${message}`, err);
    vscode.window.showErrorMessage(`ChainGuard: ${message}`);
  }
}
