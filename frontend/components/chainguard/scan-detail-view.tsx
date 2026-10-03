"use client";

import { ScanDetail, Finding } from "@/lib/mock-data";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { StatusBadge } from "@/components/ui/status-badge";
import { SeverityBadge } from "@/components/ui/severity-badge";
import { Button } from "@/components/ui/button";
import {
  ArrowLeft,
  Clock,
  Activity,
  FileCheck,
  FolderGit2,
  GitCompare,
  Layers,
  ShieldAlert,
  PlayCircle
} from "lucide-react";
import Link from "next/link";
import { formatDateTime } from "@/lib/utils";

interface ScanDetailViewProps {
  scan: ScanDetail;
  findings: Finding[];
}

export function ScanDetailView({ scan, findings }: ScanDetailViewProps) {
  const getStatusExplanation = (status: string, defaultExp?: string) => {
    if (defaultExp) return defaultExp;
    switch (status) {
      case "PARTIAL":
        return "Analysis completed but coverage is incomplete.";
      case "UNAVAILABLE":
        return "Data was not available for this scan context.";
      case "SKIPPED_OFFLINE":
        return "Analysis was intentionally skipped because the scan was offline.";
      case "UNKNOWN":
        return "There is insufficient evidence to determine the result.";
      case "OK":
        return "Analysis completed with authoritative evidence coverage.";
      default:
        return undefined;
    }
  };

  return (
    <div className="space-y-6 max-w-5xl">
      {/* 1. HEADER */}
      <div className="border-b pb-4">
        <Button variant="ghost" size="sm" asChild className="mb-3 -ml-3 text-muted-foreground h-8 text-xs">
          <Link href="/scans">
            <ArrowLeft className="mr-1.5 h-3.5 w-3.5" />
            Back to Scans
          </Link>
        </Button>
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-3">
              <h1 className="text-2xl font-bold font-mono tracking-tight">{scan.id}</h1>
              <StatusBadge status={scan.status} />
              <StatusBadge status={scan.coverage} />
            </div>
            <p className="text-xs text-muted-foreground mt-1">
              Project:{" "}
              <Link
                href={`/dashboard/projects/${scan.projectId}`}
                className="font-medium text-foreground hover:underline"
              >
                {scan.projectName || scan.projectId}
              </Link>
            </p>
          </div>

          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" asChild className="h-8 text-xs">
              <Link href={`/dashboard/projects/${scan.projectId}`}>
                <FolderGit2 className="mr-1.5 h-3.5 w-3.5" />
                Open Project
              </Link>
            </Button>
            <Button variant="secondary" size="sm" disabled className="h-8 text-xs opacity-75 cursor-not-allowed">
              <PlayCircle className="mr-1.5 h-3.5 w-3.5" />
              Run Rescan (Backend)
            </Button>
          </div>
        </div>
      </div>

      {/* 2. TIMING & METADATA GRID */}
      <div className="grid gap-4 md:grid-cols-3">
        <Card className="border-border/70">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
              <Activity className="h-3.5 w-3.5 text-primary" />
              Overall Lifecycle
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            <div className="flex items-center gap-2">
              <StatusBadge status={scan.status} />
            </div>
            <p className="text-xs text-muted-foreground">
              {scan.status === "COMPLETED" && "The scan lifecycle completed successfully."}
              {scan.status === "PARTIAL_SUCCESS" &&
                "The scan partially succeeded. Member 1 completed with partial artifact ingest."}
              {scan.status === "FAILED" && "The scan encountered critical runtime failures."}
              {scan.status === "IN_PROGRESS" && "The scan is actively processing analysis stages."}
            </p>
          </CardContent>
        </Card>

        <Card className="border-border/70">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
              <Clock className="h-3.5 w-3.5 text-primary" />
              Execution Window
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-1.5 text-xs">
            <div className="flex justify-between">
              <span className="text-muted-foreground">Started:</span>
              <span className="font-mono" suppressHydrationWarning>{formatDateTime(scan.startedAt)}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Completed:</span>
              <span className="font-mono" suppressHydrationWarning>
                {scan.completedAt ? formatDateTime(scan.completedAt) : "In Progress"}
              </span>
            </div>
          </CardContent>
        </Card>

        <Card className="border-border/70">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
              <ShieldAlert className="h-3.5 w-3.5 text-primary" />
              Discovered Findings
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold font-mono text-foreground">
              {scan.findingsCount}
            </div>
            <p className="text-xs text-muted-foreground mt-1">
              Correlated vulnerability findings for this scan artifact.
            </p>
          </CardContent>
        </Card>
      </div>

      {/* 3. COVERAGE BREAKDOWN */}
      <Card className="border-border/70">
        <CardHeader className="pb-3 border-b border-border/50">
          <div className="flex items-center justify-between">
            <div>
              <CardTitle className="text-sm font-semibold flex items-center gap-2">
                <Layers className="h-4 w-4 text-primary" />
                Analysis Capabilities & Coverage
              </CardTitle>
              <CardDescription className="text-xs mt-0.5">
                Authoritative coverage reported by Member 1 security scanning engine.
              </CardDescription>
            </div>
            <StatusBadge status={scan.coverage} />
          </div>
        </CardHeader>
        <CardContent className="p-0">
          <div className="divide-y divide-border/60">
            {scan.coverageDetails?.items.map((item, idx) => {
              const explanation = getStatusExplanation(item.status, item.explanation);
              return (
                <div
                  key={idx}
                  className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-3.5 hover:bg-muted/20 text-xs"
                >
                  <div className="font-medium text-foreground">{item.capability}</div>
                  <div className="flex items-center gap-3">
                    {explanation && (
                      <span className="text-[11px] text-muted-foreground max-w-md text-right hidden sm:inline">
                        {explanation}
                      </span>
                    )}
                    <StatusBadge status={item.status} />
                  </div>
                  {explanation && (
                    <div className="text-[11px] text-muted-foreground sm:hidden">{explanation}</div>
                  )}
                </div>
              );
            })}
          </div>
        </CardContent>
      </Card>

      {/* 4. SCAN FINDINGS SUMMARY & TABLE */}
      <Card className="border-border/70">
        <CardHeader className="pb-3 border-b border-border/50">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <CardTitle className="text-sm font-semibold flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-primary" />
                Scan Findings
              </CardTitle>
              <CardDescription className="text-xs mt-0.5">
                Vulnerabilities discovered during this scan.
              </CardDescription>
            </div>

            {/* Compact Severity Breakdown */}
            <div className="flex items-center gap-2 text-xs">
              <span className="px-2 py-0.5 rounded bg-red-500/10 text-red-500 border border-red-500/30 font-mono">
                Critical: {scan.summary?.critical ?? 0}
              </span>
              <span className="px-2 py-0.5 rounded bg-orange-500/10 text-orange-500 border border-orange-500/30 font-mono">
                High: {scan.summary?.high ?? 0}
              </span>
              <span className="px-2 py-0.5 rounded bg-yellow-500/10 text-yellow-600 dark:text-yellow-400 border border-yellow-500/30 font-mono">
                Med: {scan.summary?.medium ?? 0}
              </span>
              <span className="px-2 py-0.5 rounded bg-slate-500/10 text-slate-500 border border-slate-500/30 font-mono">
                Low: {scan.summary?.low ?? 0}
              </span>
            </div>
          </div>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow className="bg-muted/40 hover:bg-muted/40">
                <TableHead className="pl-6 w-[110px]">Severity</TableHead>
                <TableHead className="w-[160px]">Vulnerability</TableHead>
                <TableHead className="w-[180px]">Package</TableHead>
                <TableHead className="w-[140px]">Reachability</TableHead>
                <TableHead className="text-right pr-6">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {findings.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="h-28 text-center text-xs text-muted-foreground">
                    No findings recorded for this scan.
                  </TableCell>
                </TableRow>
              ) : (
                findings.map((f) => (
                  <TableRow key={f.id}>
                    <TableCell className="pl-6">
                      <SeverityBadge severity={f.severity} />
                    </TableCell>
                    <TableCell className="font-mono text-xs font-semibold text-primary">
                      <Link href={`/findings/${f.id}`} className="hover:underline">
                        {f.vulnerabilityId}
                      </Link>
                    </TableCell>
                    <TableCell className="font-mono text-xs text-foreground">
                      {f.package}@{f.version}
                    </TableCell>
                    <TableCell>
                      <StatusBadge status={f.reachability} />
                    </TableCell>
                    <TableCell className="text-right pr-6">
                      <Button variant="ghost" size="sm" asChild className="h-7 text-xs">
                        <Link href={`/findings/${f.id}`}>Details</Link>
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* 5. RAW EVIDENCE & COMPARISON METRICS */}
      <div className="grid gap-4 md:grid-cols-2">
        {/* Raw Evidence Section */}
        <Card className="border-border/70">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <FileCheck className="h-4 w-4 text-primary" />
              Raw Evidence Metadata
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            {scan.rawEvidence ? (
              <div className="space-y-2">
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Raw Result Available:</span>
                  <span className="text-green-500 font-medium">Yes (Ground Truth)</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Source Engine:</span>
                  <span className="font-mono">{scan.rawEvidence.source}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Timestamp:</span>
                  <span className="font-mono" suppressHydrationWarning>
                    {formatDateTime(scan.rawEvidence.timestamp)}
                  </span>
                </div>
                <div className="pt-1">
                  <div className="text-muted-foreground mb-1">Evidence Reference:</div>
                  <div className="font-mono text-[11px] bg-muted/50 p-1.5 rounded border break-all select-all">
                    {scan.rawEvidence.evidenceReference}
                  </div>
                </div>
              </div>
            ) : (
              <p className="text-muted-foreground">
                No raw evidence metadata available for this scan artifact.
              </p>
            )}
          </CardContent>
        </Card>

        {/* Scan Comparison Summary */}
        <Card className="border-border/70">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <GitCompare className="h-4 w-4 text-primary" />
              Scan Comparison
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            {scan.comparison?.hasPreviousScan ? (
              <div className="space-y-2">
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Previous Scan ID:</span>
                  <span className="font-mono">{scan.comparison.previousScanId}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Previous Scan Time:</span>
                  <span className="font-mono" suppressHydrationWarning>
                    {scan.comparison.previousScanTime
                      ? formatDateTime(scan.comparison.previousScanTime)
                      : "-"}
                  </span>
                </div>
                <div className="flex justify-between pt-1 border-t border-border/50">
                  <span className="text-muted-foreground">Findings Delta:</span>
                  <span className="font-mono font-medium">
                    {scan.comparison.previousFindingsCount} → {scan.comparison.currentFindingsCount}{" "}
                    findings
                  </span>
                </div>
              </div>
            ) : (
              <p className="text-muted-foreground">
                Baseline scan: No previous scan record available for comparison in this project.
              </p>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
