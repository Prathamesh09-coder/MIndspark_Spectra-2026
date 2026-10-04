"use client";

import { RemediationPlan, RemediationStatus, FixCandidate } from "@/lib/mock-data";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Wrench,
  ArrowRight,
  GitBranch,
  ShieldCheck,
  CheckCircle2,
  FileCode2,
  AlertTriangle,
  Zap,
  Sparkles,
  ExternalLink
} from "lucide-react";
import Link from "next/link";

interface RemediationPanelProps {
  remediation: RemediationPlan;
  findingId: string;
}

export function RemediationPanel({ remediation, findingId }: RemediationPanelProps) {
  const getStatusBadge = (status: RemediationStatus) => {
    switch (status) {
      case "VERIFIED":
        return (
          <Badge
            variant="outline"
            className="text-green-500 border-green-500/50 bg-green-500/10 font-mono text-[11px]"
          >
            VERIFIED FIX
          </Badge>
        );
      case "AWAITING_VERIFICATION":
        return (
          <Badge
            variant="outline"
            className="text-amber-500 border-amber-500/50 bg-amber-500/10 font-mono text-[11px]"
          >
            AWAITING VERIFICATION
          </Badge>
        );
      case "APPLIED":
        return (
          <Badge
            variant="outline"
            className="text-yellow-600 dark:text-yellow-400 border-yellow-500/50 bg-yellow-500/10 font-mono text-[11px]"
          >
            APPLIED (UNVERIFIED)
          </Badge>
        );
      case "SELECTED":
        return (
          <Badge
            variant="outline"
            className="text-purple-500 border-purple-500/50 bg-purple-500/10 font-mono text-[11px]"
          >
            SELECTED
          </Badge>
        );
      case "SUGGESTED":
      default:
        return (
          <Badge
            variant="outline"
            className="text-blue-500 border-blue-500/50 bg-blue-500/10 font-mono text-[11px]"
          >
            SUGGESTED FIX
          </Badge>
        );
    }
  };

  const getCompatibilityBadge = (compatibility: FixCandidate["compatibility"]) => {
    switch (compatibility) {
      case "FULL_COMPATIBLE":
        return (
          <Badge variant="outline" className="text-green-500 border-green-500/40 text-[10px] font-mono">
            Fully Compatible
          </Badge>
        );
      case "BREAKING_CHANGES_UNLIKELY":
        return (
          <Badge variant="outline" className="text-blue-500 border-blue-500/40 text-[10px] font-mono">
            Breaking Changes Unlikely
          </Badge>
        );
      case "POSSIBLE_BREAKING_CHANGES":
      default:
        return (
          <Badge variant="outline" className="text-amber-500 border-amber-500/40 text-[10px] font-mono">
            Possible Breaking Changes
          </Badge>
        );
    }
  };

  return (
    <Card className="border border-border/80 bg-card">
      <CardHeader className="pb-3 border-b border-border/50">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <Wrench className="h-4 w-4 text-primary" />
              Remediation (Member 3 Engine)
            </CardTitle>
            <CardDescription className="text-xs mt-0.5">
              Automated fix recommendations, what-if impact analysis, and verification handoff.
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            {getStatusBadge(remediation.status)}
          </div>
        </div>
      </CardHeader>

      <CardContent className="p-4 space-y-5">
        {/* 1. PRIMARY WORKFLOW HIGHLIGHT */}
        <div className="p-3 bg-muted/40 rounded-lg border border-border/60">
          <div className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider mb-2">
            Suggested Primary Fix:
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div>
              <div className="text-muted-foreground mb-0.5">Current Version</div>
              <div className="font-mono font-medium text-foreground bg-background/80 px-2 py-1 rounded border">
                {remediation.currentVersion || (remediation.minimalFix?.fromVersion ?? "Installed")}
              </div>
            </div>
            <div>
              <div className="text-muted-foreground mb-0.5">Suggested Version</div>
              <div className="font-mono font-medium text-primary bg-background/80 px-2 py-1 rounded border border-primary/40">
                {remediation.suggestedVersion || (remediation.minimalFix?.toVersion ?? "Latest Safe")}
              </div>
            </div>
            <div>
              <div className="text-muted-foreground mb-0.5">Fix Type</div>
              <div className="font-medium text-foreground py-1">
                {remediation.fixType || (remediation.status === "BLOCKED" ? "Major Version Bump (Constraint Blocked)" : "In-Range Safe Bump")}
              </div>
            </div>
            <div>
              <div className="text-muted-foreground mb-0.5">Status</div>
              <div className="py-0.5">
                {getStatusBadge(remediation.status)}
              </div>
            </div>
          </div>
          <div className="mt-2.5 pt-2 border-t border-border/40 text-xs text-muted-foreground">
            <span className="font-medium text-foreground">Expected Impact: </span>
            {remediation.expectedImpact || (remediation.minimalFix?.expectedImprovement ?? "Resolves dependency advisory without regressions.")}
          </div>
        </div>

        {/* 2. CANDIDATE FIXES */}
        {Array.isArray(remediation.candidates) && remediation.candidates.length > 0 && (
          <div className="space-y-2">
            <div className="text-xs font-semibold text-foreground flex items-center gap-1.5">
              <GitBranch className="h-3.5 w-3.5 text-primary" />
              Candidate Fixes (Ranked by Member 3):
            </div>
            <div className="grid gap-2.5">
              {remediation.candidates.map((cand) => (
                <div
                  key={cand.id}
                  className={`p-3 rounded-md border text-xs space-y-1.5 ${
                    cand.isRecommended
                      ? "bg-primary/5 border-primary/40"
                      : "bg-muted/20 border-border/60"
                  }`}
                >
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                    <div className="font-medium text-foreground flex items-center gap-2">
                      <span>{cand.title}</span>
                      {cand.isRecommended && (
                        <Badge variant="secondary" className="text-[10px] bg-primary/10 text-primary border-primary/20">
                          Recommended
                        </Badge>
                      )}
                    </div>
                    {getCompatibilityBadge(cand.compatibility)}
                  </div>

                  <div className="flex items-center gap-2 text-muted-foreground font-mono text-[11px]">
                    <span>{cand.targetPackage}</span>
                    <span>{cand.currentVersion}</span>
                    <ArrowRight className="h-3 w-3" />
                    <span className="text-primary font-semibold">{cand.suggestedVersion}</span>
                  </div>

                  <div className="text-muted-foreground text-[11px]">
                    <span className="font-medium text-foreground">Risk impact: </span>
                    {cand.riskImpact}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* 3. WHAT-IF ANALYSIS */}
        {remediation.whatIf && (
          <div className="space-y-2">
            <div className="text-xs font-semibold text-foreground flex items-center gap-1.5">
              <Sparkles className="h-3.5 w-3.5 text-primary" />
              What-If Remediation Analysis:
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
              <div className="p-2.5 rounded bg-muted/30 border border-border/50 space-y-1">
                <div className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
                  Current State
                </div>
                <div className="text-foreground/90 font-mono text-[11px]">
                  {remediation.whatIf.currentState}
                </div>
              </div>

              <div className="p-2.5 rounded bg-muted/30 border border-border/50 space-y-1">
                <div className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
                  Proposed Change
                </div>
                <div className="text-foreground/90 font-mono text-[11px]">
                  {remediation.whatIf.proposedChange}
                </div>
              </div>

              <div className="p-2.5 rounded bg-green-500/5 border border-green-500/20 space-y-1">
                <div className="text-[11px] font-medium text-green-600 dark:text-green-400 uppercase tracking-wider">
                  Expected Security Effect
                </div>
                <div className="text-foreground/90 text-[11px]">
                  {remediation.whatIf.expectedSecurityEffect}
                </div>
              </div>

              <div className="p-2.5 rounded bg-muted/30 border border-border/50 space-y-1">
                <div className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
                  Potential Impact
                </div>
                <div className="text-foreground/90 text-[11px]">
                  {remediation.whatIf.potentialImpact}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* 4. MINIMAL FIX */}
        {remediation.minimalFix && (
          <div className="p-3 bg-muted/20 rounded-md border border-border/50 text-xs space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-foreground flex items-center gap-1.5">
                <Zap className="h-3.5 w-3.5 text-primary" />
                Minimal Perturbation Fix
              </span>
              <span className="font-mono text-[11px] text-muted-foreground">
                Smallest blast radius
              </span>
            </div>
            <div className="flex items-center gap-2 font-mono text-xs">
              <span>{remediation.minimalFix.package}</span>
              <span>{remediation.minimalFix.fromVersion}</span>
              <ArrowRight className="h-3 w-3 text-muted-foreground" />
              <span className="text-primary font-semibold">{remediation.minimalFix.toVersion}</span>
            </div>
            <p className="text-[11px] text-muted-foreground">
              {remediation.minimalFix.expectedImprovement}
            </p>
          </div>
        )}

        {/* 5. FIXPILOT ACTIONS (Browser-Safe Metadata Only) */}
        {remediation.fixPilot && (
          <div className="p-3 bg-muted/40 rounded-md border border-border/60 text-xs space-y-2">
            <div className="flex items-center justify-between">
              <div className="font-semibold text-foreground flex items-center gap-1.5">
                <FileCode2 className="h-3.5 w-3.5 text-primary" />
                FixPilot Plan
              </div>
              <Badge variant="outline" className="text-[10px] font-mono">
                Verification Required
              </Badge>
            </div>
            <div className="text-muted-foreground">
              Proposed Change: <code className="text-foreground font-mono bg-background px-1.5 py-0.5 rounded border">{remediation.fixPilot.proposedChange}</code>
            </div>
            <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
              <span>Affected Files:</span>
              {remediation.fixPilot.filesAffected.map((f, i) => (
                <span key={i} className="font-mono bg-muted px-1.5 py-0.5 rounded border border-border/40">
                  {f}
                </span>
              ))}
            </div>
            <div className="text-[11px] text-muted-foreground">
              Expected Outcome: <span className="text-foreground">{remediation.fixPilot.expectedResult}</span>
            </div>
          </div>
        )}

        {/* 6. VERIFICATION HANDOFF (Member 4 Bridge) */}
        <div className="pt-3 border-t border-border/50 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="text-xs text-muted-foreground">
            <span className="font-medium text-foreground">Safety Notice: </span>
            A suggested or applied fix is <strong className="text-foreground">not verified</strong> until tested via Member 4 verification.
          </div>
          <Button
            size="sm"
            asChild
            className="h-8 text-xs shrink-0 bg-primary hover:bg-primary/90 text-primary-foreground font-medium flex items-center gap-1.5"
          >
            <Link href={`/verification?findingId=${findingId}`}>
              <ShieldCheck className="h-3.5 w-3.5" />
              Verify Fix (Member 4)
              <ExternalLink className="h-3 w-3 ml-0.5" />
            </Link>
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
