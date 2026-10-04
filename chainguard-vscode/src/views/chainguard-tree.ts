import * as vscode from "vscode";
import { scanState } from "../state/scan-state";
import { Member2FindingContract, SeverityLevel } from "../models/contracts";

export class ChainGuardTreeItem extends vscode.TreeItem {
  constructor(
    public readonly label: string,
    public readonly collapsibleState: vscode.TreeItemCollapsibleState,
    public readonly options: {
      description?: string;
      tooltip?: string;
      iconPath?: vscode.ThemeIcon;
      contextValue?: string;
      command?: vscode.Command;
      finding?: Member2FindingContract;
      category?: string;
    } = {}
  ) {
    super(label, collapsibleState);
    this.description = options.description;
    this.tooltip = options.tooltip;
    this.iconPath = options.iconPath;
    this.contextValue = options.contextValue;
    this.command = options.command;
  }
}

export class ChainGuardTreeDataProvider implements vscode.TreeDataProvider<ChainGuardTreeItem> {
  private _onDidChangeTreeData: vscode.EventEmitter<ChainGuardTreeItem | undefined | null | void> =
    new vscode.EventEmitter<ChainGuardTreeItem | undefined | null | void>();
  readonly onDidChangeTreeData: vscode.Event<ChainGuardTreeItem | undefined | null | void> =
    this._onDidChangeTreeData.event;

  constructor() {
    scanState.onDidChange(() => {
      this.refresh();
    });
  }

  refresh(): void {
    this._onDidChangeTreeData.fire();
  }

  getTreeItem(element: ChainGuardTreeItem): vscode.TreeItem {
    return element;
  }

  async getChildren(element?: ChainGuardTreeItem): Promise<ChainGuardTreeItem[]> {
    if (!element) {
      return this.getRootNodes();
    }

    if (element.options.category === "overview") {
      return this.getOverviewDetails();
    }

    if (element.options.category === "findings-root") {
      return this.getSeverityGroupNodes();
    }

    if (element.options.category?.startsWith("severity-")) {
      const sev = element.options.category.replace("severity-", "") as SeverityLevel;
      return this.getFindingsForSeverity(sev);
    }

    return [];
  }

  private getRootNodes(): ChainGuardTreeItem[] {
    const isScanning = scanState.isScanning;
    const findings = scanState.findings;
    const hasScan = Boolean(scanState.latestScanId || findings.length > 0);

    const items: ChainGuardTreeItem[] = [];

    // 1. Scan Action / Status node
    if (isScanning) {
      items.push(
        new ChainGuardTreeItem("Scanning Workspace...", vscode.TreeItemCollapsibleState.None, {
          description: "Analyzing supply-chain...",
          iconPath: new vscode.ThemeIcon("sync~spin"),
        })
      );
    } else {
      items.push(
        new ChainGuardTreeItem("Scan Workspace", vscode.TreeItemCollapsibleState.None, {
          description: hasScan ? `Last scan: ${scanState.lastScanTime ? new Date(scanState.lastScanTime).toLocaleTimeString() : "Recent"}` : "Click to scan dependencies",
          iconPath: new vscode.ThemeIcon("shield"),
          command: {
            command: "chainguard.scanWorkspace",
            title: "Scan Workspace",
          },
        })
      );
    }

    // 2. Security Overview node
    if (hasScan) {
      const criticals = findings.filter((f) => f.severity === "CRITICAL").length;
      const highs = findings.filter((f) => f.severity === "HIGH").length;

      items.push(
        new ChainGuardTreeItem(
          `Security Overview (${scanState.projectName || "Workspace"})`,
          vscode.TreeItemCollapsibleState.Expanded,
          {
            description: `${findings.length} findings (${criticals} Crit, ${highs} High)`,
            iconPath: new vscode.ThemeIcon("dashboard"),
            category: "overview",
          }
        )
      );

      // 3. Findings category node
      items.push(
        new ChainGuardTreeItem(
          `Vulnerabilities & Findings`,
          vscode.TreeItemCollapsibleState.Expanded,
          {
            description: `${findings.length} Total`,
            iconPath: new vscode.ThemeIcon("bug"),
            category: "findings-root",
          }
        )
      );
    } else if (scanState.lastError) {
      items.push(
        new ChainGuardTreeItem("Scan Error", vscode.TreeItemCollapsibleState.None, {
          description: scanState.lastError,
          iconPath: new vscode.ThemeIcon("error"),
        })
      );
    } else {
      items.push(
        new ChainGuardTreeItem("No Scan Results", vscode.TreeItemCollapsibleState.None, {
          description: "Run 'Scan Workspace' to identify vulnerabilities",
          iconPath: new vscode.ThemeIcon("info"),
        })
      );
    }

    return items;
  }

  private getOverviewDetails(): ChainGuardTreeItem[] {
    const findings = scanState.findings;
    const criticals = findings.filter((f) => f.severity === "CRITICAL").length;
    const highs = findings.filter((f) => f.severity === "HIGH").length;
    const mediums = findings.filter((f) => f.severity === "MEDIUM").length;
    const lows = findings.filter((f) => f.severity === "LOW").length;

    return [
      new ChainGuardTreeItem(`Project: ${scanState.projectName || "default"}`, vscode.TreeItemCollapsibleState.None, {
        description: `ID: ${scanState.projectId || "default"}`,
        iconPath: new vscode.ThemeIcon("project"),
      }),
      new ChainGuardTreeItem(`Scan ID: ${scanState.latestScanId || "N/A"}`, vscode.TreeItemCollapsibleState.None, {
        iconPath: new vscode.ThemeIcon("file-binary"),
      }),
      new ChainGuardTreeItem(`Critical Vulnerabilities: ${criticals}`, vscode.TreeItemCollapsibleState.None, {
        iconPath: new vscode.ThemeIcon("error", new vscode.ThemeColor("errorForeground")),
      }),
      new ChainGuardTreeItem(`High Vulnerabilities: ${highs}`, vscode.TreeItemCollapsibleState.None, {
        iconPath: new vscode.ThemeIcon("warning", new vscode.ThemeColor("editorWarning.foreground")),
      }),
      new ChainGuardTreeItem(`Medium Vulnerabilities: ${mediums}`, vscode.TreeItemCollapsibleState.None, {
        iconPath: new vscode.ThemeIcon("info", new vscode.ThemeColor("editorInfo.foreground")),
      }),
      new ChainGuardTreeItem(`Low Vulnerabilities: ${lows}`, vscode.TreeItemCollapsibleState.None, {
        iconPath: new vscode.ThemeIcon("circle-filled"),
      }),
    ];
  }

  private getSeverityGroupNodes(): ChainGuardTreeItem[] {
    const findings = scanState.findings;
    const severities: SeverityLevel[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
    const groups: ChainGuardTreeItem[] = [];

    for (const sev of severities) {
      const count = findings.filter((f) => f.severity === sev).length;
      if (count > 0) {
        let icon: vscode.ThemeIcon;
        if (sev === "CRITICAL") {
          icon = new vscode.ThemeIcon("error", new vscode.ThemeColor("errorForeground"));
        } else if (sev === "HIGH") {
          icon = new vscode.ThemeIcon("warning", new vscode.ThemeColor("editorWarning.foreground"));
        } else if (sev === "MEDIUM") {
          icon = new vscode.ThemeIcon("info", new vscode.ThemeColor("editorInfo.foreground"));
        } else {
          icon = new vscode.ThemeIcon("circle-filled");
        }

        groups.push(
          new ChainGuardTreeItem(
            `${sev} (${count})`,
            vscode.TreeItemCollapsibleState.Expanded,
            {
              category: `severity-${sev}`,
              iconPath: icon,
            }
          )
        );
      }
    }

    return groups;
  }

  private getFindingsForSeverity(severity: SeverityLevel): ChainGuardTreeItem[] {
    const filtered = scanState.findings.filter((f) => f.severity === severity);

    return filtered.map((f) => {
      const reachability = f.reachability ? `[${f.reachability}]` : "";
      const attackPathCount = f.attack_paths?.length ? `(${f.attack_paths.length} paths)` : "";

      return new ChainGuardTreeItem(
        `${f.vulnerability_id} — ${f.package_name}@${f.package_version}`,
        vscode.TreeItemCollapsibleState.None,
        {
          description: `${reachability} ${attackPathCount}`.trim(),
          tooltip: `${f.vulnerability_id}\nPackage: ${f.package_name}@${f.package_version}\nSeverity: ${f.severity}\nReachability: ${f.reachability}\nWhy It Matters: ${f.why_it_matters || f.contextual_risk?.explanation || "N/A"}`,
          iconPath: new vscode.ThemeIcon("flame"),
          command: {
            command: "chainguard.viewFindingDetail",
            title: "View Finding Detail",
            arguments: [f],
          },
        }
      );
    });
  }
}
