"use client";

import { useState } from "react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { formatDateTime } from "@/lib/utils";
import { VerificationResult, VerificationStage } from "@/lib/mock-data";
import {
  ShieldCheck,
  ShieldAlert,
  Clock,
  Terminal,
  FileCheck2,
  ChevronDown,
  ChevronRight,
  Copy,
  Check,
  ArrowRight,
  AlertTriangle,
  RefreshCw,
  GitCommit,
  CheckCircle2,
  XCircle,
  Hash,
  ExternalLink
} from "lucide-react";
import Link from "next/link";

interface VerificationPanelProps {
  verification: VerificationResult;
  findingId?: string;
  showCardWrapper?: boolean;
}

export function VerificationPanel({
  verification,
  findingId,
  showCardWrapper = true,
}: VerificationPanelProps) {
  const [expandedStage, setExpandedStage] = useState<string | null>(null);
  const [copiedReceipt, setCopiedReceipt] = useState(false);
  const [copiedHash, setCopiedHash] = useState(false);

  const toggleStage = (id: string) => {
    setExpandedStage(expandedStage === id ? null : id);
  };

  const copyReceiptJson = () => {
    if (!verification.trustReceipt) return;
    navigator.clipboard.writeText(JSON.stringify(verification.trustReceipt, null, 2));
    setCopiedReceipt(true);
    setTimeout(() => setCopiedReceipt(false), 2000);
  };

  const copyPatchHash = (hash: string) => {
    navigator.clipboard.writeText(hash);
    setCopiedHash(true);
    setTimeout(() => setCopiedHash(false), 2000);
  };

  const getStageStatusBadge = (status: VerificationStage["status"]) => {
    switch (status) {
      case "PASSED":
        return (
          <Badge className="bg-emerald-600/15 text-emerald-700 dark:text-emerald-400 border border-emerald-500/30 text-[10px] font-semibold flex items-center gap-1">
            <CheckCircle2 className="h-3 w-3" />
            PASSED
          </Badge>
        );
      case "FAILED":
        return (
          <Badge variant="destructive" className="text-[10px] font-semibold flex items-center gap-1">
            <XCircle className="h-3 w-3" />
            FAILED
          </Badge>
        );
      case "RUNNING":
        return (
          <Badge className="bg-blue-600/15 text-blue-700 dark:text-blue-400 border border-blue-500/30 text-[10px] font-semibold flex items-center gap-1">
            <RefreshCw className="h-3 w-3 animate-spin" />
            RUNNING
          </Badge>
        );
      case "SKIPPED":
        return (
          <Badge variant="secondary" className="text-[10px] font-medium text-muted-foreground">
            SKIPPED
          </Badge>
        );
      case "PENDING":
      default:
        return (
          <Badge variant="outline" className="text-[10px] font-mono text-muted-foreground">
            PENDING
          </Badge>
        );
    }
  };

  const content = (
    <div className="space-y-6">
      {/* 1. TOP STATUS BANNER */}
      {verification.overallStatus === "VERIFIED" ? (
        <div className="p-4 rounded-lg bg-emerald-500/10 border border-emerald-500/30 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="p-2 rounded-full bg-emerald-500/20 text-emerald-600 dark:text-emerald-400 mt-0.5">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="font-semibold text-foreground text-sm">
                  Verified Fix
                </span>
                <Badge className="bg-emerald-600 text-white font-mono text-[10px] tracking-wide">
                  MEMBER 4 VERIFIED
                </Badge>
              </div>
              <p className="text-xs text-muted-foreground mt-0.5">
                Target fix for <strong className="text-foreground font-mono">{verification.targetPackage}</strong> ({verification.currentVersion} → {verification.targetVersion}) has passed automated build, test suites, and OWASP dep-scan rescan with 0 regressions.
              </p>
            </div>
          </div>
          <div className="text-right text-[11px] text-muted-foreground shrink-0" suppressHydrationWarning>
            <div>Verified at:</div>
            <div className="font-mono text-foreground font-medium">
              {formatDateTime(verification.completedAt)}
            </div>
          </div>
        </div>
      ) : verification.overallStatus === "FAILED" ? (
        <div className="p-4 rounded-lg bg-destructive/10 border border-destructive/30 space-y-2">
          <div className="flex items-start gap-3">
            <div className="p-2 rounded-full bg-destructive/20 text-destructive mt-0.5">
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="font-semibold text-destructive text-sm">
                  Verification Failed
                </span>
                <Badge variant="destructive" className="font-mono text-[10px]">
                  FAILED AT: {verification.failedStage || "STAGE"}
                </Badge>
              </div>
              <p className="text-xs text-foreground/90 mt-1">
                {verification.failureReason || "The candidate fix caused regression or build errors in the sandbox."}
              </p>
              <div className="text-[11px] text-muted-foreground mt-1">
                Security Rule: This proposed fix cannot be applied without resolving test regressions.
              </div>
            </div>
          </div>
        </div>
      ) : (
        <div className="p-4 rounded-lg bg-blue-500/10 border border-blue-500/30 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <RefreshCw className="h-5 w-5 text-blue-500 animate-spin" />
            <div>
              <div className="font-semibold text-foreground text-sm flex items-center gap-2">
                Sandbox Verification In Progress
                <Badge variant="outline" className="text-[10px] font-mono">
                  RUNNING
                </Badge>
              </div>
              <p className="text-xs text-muted-foreground">
                Member 4 isolated container is currently validating package {verification.targetPackage}@{verification.targetVersion}.
              </p>
            </div>
          </div>
          <div className="text-right text-[11px] text-muted-foreground" suppressHydrationWarning>
            Started: {formatDateTime(verification.startedAt)}
          </div>
        </div>
      )}

      {/* 2. FOUR VERIFICATION STAGES */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
            <FileCheck2 className="h-3.5 w-3.5 text-primary" />
            Verification Stages (Member 4 Sandbox)
          </h4>
          <span className="text-[11px] text-muted-foreground font-mono">
            {verification.stages.filter(s => s.status === "PASSED").length} / {verification.stages.length} Passed
          </span>
        </div>

        <div className="grid grid-cols-1 gap-2.5">
          {verification.stages.map((stage) => {
            const isExpanded = expandedStage === stage.id;
            return (
              <div
                key={stage.id}
                className="rounded-md border border-border/70 bg-card overflow-hidden transition-colors"
              >
                <button
                  type="button"
                  onClick={() => toggleStage(stage.id)}
                  className="w-full px-3.5 py-2.5 flex items-center justify-between text-left hover:bg-muted/40 transition-colors gap-2"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    {isExpanded ? (
                      <ChevronDown className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                    )}
                    <div className="font-medium text-xs text-foreground font-mono">
                      {stage.name}
                    </div>
                    {stage.details && (
                      <span className="text-[11px] text-muted-foreground truncate hidden sm:inline">
                        — {stage.details}
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2.5 shrink-0">
                    {stage.durationMs !== undefined && (
                      <span className="text-[11px] font-mono text-muted-foreground flex items-center gap-1">
                        <Clock className="h-3 w-3" />
                        {(stage.durationMs / 1000).toFixed(1)}s
                      </span>
                    )}
                    {getStageStatusBadge(stage.status)}
                  </div>
                </button>

                {isExpanded && (
                  <div className="px-3.5 py-3 border-t border-border/60 bg-muted/20 space-y-2">
                    {stage.details && (
                      <div className="text-xs text-foreground/90 font-medium">
                        {stage.details}
                      </div>
                    )}
                    {stage.logsSnippet ? (
                      <div className="rounded bg-black/90 p-3 font-mono text-[11px] text-emerald-400 overflow-x-auto space-y-1 border border-border/40">
                        <div className="text-[10px] text-muted-foreground uppercase tracking-wider pb-1 border-b border-white/10 flex items-center justify-between">
                          <span className="flex items-center gap-1">
                            <Terminal className="h-3 w-3 text-primary" />
                            Execution Log
                          </span>
                          <span className="text-zinc-500">Container: Alpine-Node20</span>
                        </div>
                        <pre className="whitespace-pre-wrap leading-relaxed">
                          {stage.logsSnippet}
                        </pre>
                      </div>
                    ) : (
                      <div className="text-xs text-muted-foreground italic">
                        No console logs recorded for this stage.
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* 3. BEFORE / AFTER SECURITY DIFF */}
      <div className="space-y-3">
        <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
          <Hash className="h-3.5 w-3.5 text-primary" />
          Security Diff (Before vs. After Rescan)
        </h4>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {/* Before Diff Box */}
          <div className="p-3.5 rounded-md border border-border/70 bg-card space-y-2">
            <div className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
              Before Candidate Fix
            </div>
            <div className="flex items-center gap-3">
              <div className="font-mono text-xl font-bold text-foreground">
                {verification.diff.vulnerabilitiesBefore.total}
              </div>
              <div className="text-xs text-muted-foreground">Total Vulnerabilities</div>
            </div>
            <div className="flex flex-wrap gap-1.5 pt-1 text-[11px] font-mono">
              <span className="bg-destructive/15 text-destructive border border-destructive/20 px-2 py-0.5 rounded">
                Critical: {verification.diff.vulnerabilitiesBefore.critical}
              </span>
              <span className="bg-orange-500/15 text-orange-600 dark:text-orange-400 border border-orange-500/20 px-2 py-0.5 rounded">
                High: {verification.diff.vulnerabilitiesBefore.high}
              </span>
              <span className="bg-amber-500/15 text-amber-600 dark:text-amber-400 border border-amber-500/20 px-2 py-0.5 rounded">
                Med: {verification.diff.vulnerabilitiesBefore.medium}
              </span>
              <span className="bg-blue-500/15 text-blue-600 dark:text-blue-400 border border-blue-500/20 px-2 py-0.5 rounded">
                Low: {verification.diff.vulnerabilitiesBefore.low}
              </span>
            </div>
          </div>

          {/* After Diff Box */}
          <div className="p-3.5 rounded-md border border-border/70 bg-card space-y-2">
            <div className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
              After Candidate Fix (Rescan)
            </div>
            <div className="flex items-center gap-3">
              <div className="font-mono text-xl font-bold text-emerald-600 dark:text-emerald-400">
                {verification.diff.vulnerabilitiesAfter.total}
              </div>
              <div className="text-xs text-muted-foreground">Total Vulnerabilities</div>
            </div>
            <div className="flex flex-wrap gap-1.5 pt-1 text-[11px] font-mono">
              <span className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20 px-2 py-0.5 rounded">
                Critical: {verification.diff.vulnerabilitiesAfter.critical}
              </span>
              <span className="bg-muted px-2 py-0.5 rounded border border-border/50 text-muted-foreground">
                High: {verification.diff.vulnerabilitiesAfter.high}
              </span>
              <span className="bg-muted px-2 py-0.5 rounded border border-border/50 text-muted-foreground">
                Med: {verification.diff.vulnerabilitiesAfter.medium}
              </span>
              <span className="bg-muted px-2 py-0.5 rounded border border-border/50 text-muted-foreground">
                Low: {verification.diff.vulnerabilitiesAfter.low}
              </span>
            </div>
          </div>
        </div>

        {/* Resolved list */}
        {verification.diff.resolved.length > 0 && (
          <div className="p-3 rounded-md bg-emerald-500/5 border border-emerald-500/20 space-y-1.5">
            <div className="text-[11px] font-semibold text-emerald-700 dark:text-emerald-400 flex items-center gap-1.5">
              <CheckCircle2 className="h-3.5 w-3.5" />
              Resolved Vulnerabilities ({verification.diff.resolved.length}):
            </div>
            <div className="space-y-1 pl-5">
              {verification.diff.resolved.map((res, i) => (
                <div key={i} className="text-xs font-mono text-foreground flex items-center gap-2">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                  {res}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Introduced regressions list (crucial!) */}
        {verification.diff.introduced.length > 0 ? (
          <div className="p-3 rounded-md bg-destructive/10 border border-destructive/30 space-y-1.5">
            <div className="text-[11px] font-semibold text-destructive flex items-center gap-1.5">
              <AlertTriangle className="h-3.5 w-3.5" />
              Security Regressions Detected ({verification.diff.introduced.length} newly introduced):
            </div>
            <div className="space-y-1 pl-5">
              {verification.diff.introduced.map((intro, i) => (
                <div key={i} className="text-xs font-mono text-destructive flex items-center gap-2">
                  <span className="h-1.5 w-1.5 rounded-full bg-destructive" />
                  {intro}
                </div>
              ))}
            </div>
          </div>
        ) : (
          <div className="text-[11px] text-muted-foreground flex items-center gap-1 px-1">
            <CheckCircle2 className="h-3 w-3 text-emerald-500" />
            Zero security regressions introduced in dependency lockfile.
          </div>
        )}
      </div>

      {/* 4. TRUST RECEIPT (Authoritative Attestation) */}
      {verification.trustReceipt && (
        <div className="rounded-lg border border-border/80 bg-muted/30 p-4 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2 border-b border-border/60">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
              <span className="text-xs font-bold uppercase tracking-wider text-foreground">
                Authoritative Trust Receipt
              </span>
              <Badge variant="outline" className="text-[10px] font-mono">
                Member 4 Attestation
              </Badge>
            </div>
            <Button
              variant="outline"
              size="sm"
              onClick={copyReceiptJson}
              className="h-7 text-[11px] font-mono gap-1.5"
            >
              {copiedReceipt ? (
                <>
                  <Check className="h-3 w-3 text-emerald-500" />
                  Copied Receipt JSON
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" />
                  Copy Trust Receipt
                </>
              )}
            </Button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div>
              <span className="text-muted-foreground text-[11px]">Receipt Identifier:</span>
              <div className="font-mono text-foreground text-xs break-all font-semibold">
                {verification.trustReceipt.receiptId}
              </div>
            </div>
            <div>
              <span className="text-muted-foreground text-[11px]">Verified Timestamp:</span>
              <div className="font-mono text-foreground text-xs" suppressHydrationWarning>
                {formatDateTime(verification.trustReceipt.verifiedAt)}
              </div>
            </div>
            <div>
              <span className="text-muted-foreground text-[11px]">Base Scan Ref:</span>
              <div>
                <Link
                  href={`/scans/${verification.trustReceipt.baseScanId}`}
                  className="font-mono text-primary hover:underline text-xs inline-flex items-center gap-1"
                >
                  {verification.trustReceipt.baseScanId}
                  <ExternalLink className="h-3 w-3" />
                </Link>
              </div>
            </div>
            <div>
              <span className="text-muted-foreground text-[11px]">Rescan Ref:</span>
              <div className="font-mono text-foreground text-xs">
                {verification.trustReceipt.rescanId}
              </div>
            </div>
          </div>

          {/* Patch Hash */}
          <div className="pt-2 border-t border-border/50">
            <div className="flex items-center justify-between text-[11px] text-muted-foreground mb-1">
              <span className="flex items-center gap-1">
                <GitCommit className="h-3 w-3 text-primary" />
                Deterministic Patch Hash (SHA-256):
              </span>
              <button
                type="button"
                onClick={() => copyPatchHash(verification.trustReceipt!.patchHash)}
                className="text-primary hover:underline flex items-center gap-1 font-mono text-[10px]"
              >
                {copiedHash ? "Copied" : "Copy Hash"}
              </button>
            </div>
            <code className="block bg-background px-2.5 py-1.5 rounded border border-border/60 font-mono text-[11px] text-foreground break-all">
              {verification.trustReceipt.patchHash}
            </code>
          </div>

          {/* Evidence References */}
          <div className="pt-2 border-t border-border/50">
            <div className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider mb-1.5">
              Underlying Evidence Provenance:
            </div>
            <div className="space-y-1">
              {verification.trustReceipt.evidenceIds.map((evId, i) => (
                <div
                  key={i}
                  className="font-mono text-[11px] bg-background/80 px-2 py-1 rounded border border-border/40 text-muted-foreground flex items-center justify-between"
                >
                  <span className="truncate">{evId}</span>
                  <Badge variant="outline" className="text-[9px] shrink-0 font-mono ml-2">
                    CycloneDX
                  </Badge>
                </div>
              ))}
            </div>
          </div>

          <div className="pt-1 text-[11px] text-muted-foreground/80 font-mono italic">
            Signed by: {verification.trustReceipt.engine}
          </div>
        </div>
      )}
    </div>
  );

  if (!showCardWrapper) {
    return content;
  }

  return (
    <Card className="border-border/70">
      <CardHeader className="pb-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-primary" />
              Member 4 Sandbox Verification & Trust Receipt
            </CardTitle>
            <CardDescription className="text-xs">
              Automated build, test execution, OWASP dep-scan rescan, and cryptographic attestation.
            </CardDescription>
          </div>
          <Badge
            variant={
              verification.overallStatus === "VERIFIED"
                ? "default"
                : verification.overallStatus === "FAILED"
                ? "destructive"
                : "secondary"
            }
            className="text-[10px] font-mono tracking-wide w-fit"
          >
            {verification.overallStatus}
          </Badge>
        </div>
      </CardHeader>
      <CardContent>{content}</CardContent>
    </Card>
  );
}
