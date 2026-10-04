"use client";

import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { SeverityBadge } from "@/components/ui/severity-badge";
import { StatusBadge } from "@/components/ui/status-badge";
import { EvidencePanel } from "@/components/chainguard/evidence-panel";
import { AskChainGuard } from "@/components/chainguard/ask-chainguard";
import { RemediationPanel } from "@/components/chainguard/remediation-panel";
import { VerificationPanel } from "@/components/chainguard/verification-panel";
import { SecurityTimeline } from "@/components/chainguard/security-timeline";
import { FindingDetail } from "@/lib/mock-data";
import { Badge } from "@/components/ui/badge";
import {
  ArrowRight,
  GitPullRequest,
  Layers,
  Network,
  ShieldAlert,
  Target,
  Zap,
  CheckCircle,
  HelpCircle,
  AlertCircle,
  FileCheck,
  Compass
} from "lucide-react";
import Link from "next/link";

interface FindingDetailViewProps {
  finding: FindingDetail;
  showBackLink?: boolean;
}

export function FindingDetailView({
  finding,
  showBackLink = false,
}: FindingDetailViewProps) {
  const getReachabilityExplanation = (reachability: string) => {
    switch (reachability) {
      case "REACHABLE":
        return "Confirmed reachable execution or import path identified in dependency analysis.";
      case "UNREACHABLE":
        return "Evidence indicates package is not invoked along analyzed application entry points.";
      case "PARTIAL":
        return "Partial reachability evidence detected; full call chain could not be verified.";
      case "UNAVAILABLE":
        return "Reachability analysis unavailable for this package or language ecosystem.";
      case "UNKNOWN":
      default:
        return "Reachability could not be established for this scan. Uncertainty preserved.";
    }
  };

  return (
    <div className="space-y-6">
      {/* 1. HEADER */}
      <div className="border-b pb-4">
        {showBackLink && (
          <div className="mb-2">
            <Link
              href="/findings"
              className="text-xs text-muted-foreground hover:text-foreground inline-flex items-center gap-1 font-medium"
            >
              ← Back to Findings
            </Link>
          </div>
        )}
        <div className="flex flex-wrap items-center justify-between gap-3 mb-2">
          <div className="flex items-center gap-3">
            <h2 className="text-2xl font-bold font-mono tracking-tight">
              {finding.vulnerabilityId}
            </h2>
            <SeverityBadge severity={finding.severity} />
            <StatusBadge status={finding.status} />
          </div>
          <div className="text-xs text-muted-foreground font-mono">
            ID: {finding.id}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-2 text-sm text-muted-foreground">
          <div>
            <span className="font-medium text-foreground">Package: </span>
            <span className="font-mono text-xs">{finding.package}</span>
          </div>
          <div>
            <span className="font-medium text-foreground">Version: </span>
            <span className="font-mono text-xs">{finding.version}</span>
          </div>
          <div>
            <span className="font-medium text-foreground">Project: </span>
            <span>{finding.projectName || finding.projectId}</span>
          </div>
        </div>
      </div>

      {/* 2. WHY IT MATTERS */}
      <Card className="border-border/70">
        <CardHeader className="pb-2">
          <div className="flex items-center justify-between">
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-primary" />
              Why It Matters
            </CardTitle>
            <span className="text-[11px] text-muted-foreground bg-muted/60 px-2 py-0.5 rounded">
              Contextual Explanation
            </span>
          </div>
        </CardHeader>
        <CardContent>
          <p className="text-sm text-foreground/90 leading-relaxed">
            {finding.whyItMatters || finding.risk || "Contextual explanation based on available evidence."}
          </p>
        </CardContent>
      </Card>

      {/* 3. REACHABILITY & CONTEXTUAL RISK */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Reachability Card */}
        <Card className="border-border/70">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <Target className="h-4 w-4 text-primary" />
              Reachability State
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            <div className="flex items-center gap-2">
              <StatusBadge status={finding.reachability} />
              <span className="text-xs font-mono text-muted-foreground">
                (Authoritative)
              </span>
            </div>
            <p className="text-xs text-muted-foreground leading-normal">
              {getReachabilityExplanation(finding.reachability)}
            </p>
            {finding.reachability === "UNKNOWN" && (
              <div className="text-[11px] bg-amber-500/10 text-amber-600 dark:text-amber-400 p-2 rounded border border-amber-500/20">
                Notice: UNKNOWN reachability does NOT imply safe or unreachable.
              </div>
            )}
            {finding.reachability === "UNAVAILABLE" && (
              <div className="text-[11px] bg-muted/50 text-muted-foreground p-2 rounded border border-border/50">
                Notice: UNAVAILABLE indicates lack of analysis telemetry, not absence of risk.
              </div>
            )}
          </CardContent>
        </Card>

        {/* Member 2 Contextual Risk Card */}
        <Card className="border-border/70">
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardTitle className="text-sm font-semibold flex items-center gap-2">
                <Layers className="h-4 w-4 text-primary" />
                Contextual Risk (Member 2)
              </CardTitle>
              {finding.contextualRisk && (
                <Badge
                  variant={finding.contextualRisk.tier === "TIER_1_CRITICAL" ? "destructive" : "outline"}
                  className="font-mono text-[11px]"
                >
                  {finding.contextualRisk.tier.replace(/_/g, " ")}
                </Badge>
              )}
            </div>
          </CardHeader>
          <CardContent className="space-y-2">
            <div className="text-xs text-muted-foreground flex items-center gap-2">
              <span>Base Severity: <strong className="text-foreground">{finding.severity}</strong></span>
              <span>•</span>
              <span>
                Risk Score:{" "}
                {finding.contextualRisk ? (
                  <strong className="text-foreground font-mono">{finding.contextualRisk.score}/10</strong>
                ) : (
                  <span className="italic">None</span>
                )}
              </span>
            </div>

            {finding.contextualRisk ? (
              <div className="space-y-2">
                <p className="text-xs text-foreground/90">
                  {finding.contextualRisk.explanation}
                </p>
                {finding.contextualRisk.contributingFactors.length > 0 && (
                  <div className="pt-1">
                    <div className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider mb-1">
                      Contributing Factors:
                    </div>
                    <ul className="text-xs space-y-1 text-muted-foreground">
                      {finding.contextualRisk.contributingFactors.map((factor, i) => (
                        <li key={i} className="flex items-start gap-1.5">
                          <span className="text-primary">•</span>
                          <span>{factor}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            ) : (
              <div className="py-2 text-xs text-muted-foreground italic">
                Contextual risk is unavailable for this finding.
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* 4. ATTACK PATH */}
      <Card className="border-border/70 overflow-hidden shadow-sm">
        <CardHeader className="pb-3 bg-muted/20 border-b border-border/40">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <GitPullRequest className="h-4 w-4 text-primary" />
              <CardTitle className="text-sm font-semibold">
                Potential Attack Path & Dependency Chain
              </CardTitle>
            </div>
            <div className="flex items-center gap-2">
              {finding.attackPath && finding.attackPath.steps && (
                <Badge variant="outline" className="text-[11px] font-mono border-primary/30 text-primary bg-primary/5">
                  Tree Depth: {Math.max(1, finding.attackPath.steps.length - 1)} Hops
                </Badge>
              )}
              {finding.attackPath?.confidence !== undefined && (
                <Badge variant="outline" className="text-[11px] font-mono border-muted-foreground/30 text-muted-foreground">
                  {(finding.attackPath.confidence * 100).toFixed(0)}% Graph Confidence
                </Badge>
              )}
              <span className="text-[11px] text-muted-foreground font-mono hidden sm:inline">
                Member 2 Graph Analysis
              </span>
            </div>
          </div>
          <CardDescription className="text-xs text-muted-foreground mt-1">
            Structural call-graph exposure showing how a weakness deep in the dependency tree reaches the application entry point.
          </CardDescription>
        </CardHeader>

        <CardContent className="pt-4 space-y-4">
          {finding.attackPath && finding.attackPath.steps.length > 0 ? (
            <div className="space-y-4">
              {/* Visual Multi-Hop Dependency Flow */}
              <div className="p-3.5 bg-muted/30 rounded-lg border border-border/50">
                <div className="text-[11px] font-semibold text-muted-foreground uppercase tracking-wider mb-2.5 flex items-center gap-1.5">
                  <Network className="h-3.5 w-3.5 text-primary" />
                  Exposure Chain (Entry Point → Dependency Hops → Target Weakness):
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                  {finding.attackPath.steps.map((step, idx) => {
                    const isFirst = idx === 0;
                    const isLast = idx === finding.attackPath!.steps.length - 1;
                    const isMiddle = !isFirst && !isLast;

                    return (
                      <div key={idx} className="flex items-center gap-2.5">
                        <div
                          className={`flex flex-col px-3 py-2 rounded-md border text-xs font-mono transition-all ${
                            isFirst
                              ? "bg-primary/10 border-primary/30 text-primary font-semibold shadow-xs"
                              : isLast
                              ? "bg-red-500/10 border-red-500/40 text-red-500 font-bold shadow-xs"
                              : "bg-background border-border/70 text-foreground"
                          }`}
                        >
                          <span className="text-[10px] text-muted-foreground uppercase tracking-tight mb-0.5">
                            {isFirst
                              ? "1. Application Entry"
                              : isLast
                              ? `Target Weakness`
                              : `${idx + 1}. Transitive Level ${idx}`}
                          </span>
                          <span className="truncate max-w-[240px]" title={step}>
                            {step}
                          </span>
                        </div>

                        {!isLast && (
                          <div className="flex flex-col items-center justify-center text-muted-foreground px-0.5">
                            <span className="text-[9px] font-mono text-muted-foreground/75 uppercase">
                              {isFirst ? "imports" : "depends"}
                            </span>
                            <ArrowRight className="h-4 w-4 text-primary shrink-0" />
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Contextual Narrative Explanation */}
              {finding.attackPath.explanation && (
                <div className="text-xs bg-muted/20 p-3 rounded-md border border-border/40 text-muted-foreground leading-relaxed space-y-1">
                  <div className="font-semibold text-foreground text-[11px] uppercase tracking-wider flex items-center gap-1">
                    <ShieldAlert className="h-3.5 w-3.5 text-amber-500" />
                    Path Reachability & Exposure Context:
                  </div>
                  <p>{finding.attackPath.explanation}</p>
                </div>
              )}

              {/* Metadata Footer */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between text-xs text-muted-foreground gap-2 pt-1 border-t border-border/40">
                <div className="space-x-1">
                  <span>Entry Point:</span>
                  <span className="font-mono text-foreground font-medium">{finding.attackPath.entryPoint}</span>
                  <span>→ Vulnerable Package:</span>
                  <span className="font-mono text-foreground font-medium">{finding.attackPath.vulnerablePackage}</span>
                </div>
                {finding.evidenceId && (
                  <span className="text-[11px] text-primary flex items-center gap-1 font-mono">
                    <FileCheck className="h-3.5 w-3.5" />
                    Backed by Canonical Evidence: {finding.evidenceId.split(":").slice(0, 2).join(":")}
                  </span>
                )}
              </div>
            </div>
          ) : (
            <div className="text-xs text-muted-foreground py-3 flex items-center gap-2">
              <span className="italic">Attack path could not be determined.</span>
              <span className="text-[11px] text-muted-foreground/75">
                (Absence of an identified attack path does not constitute proof of safety.)
              </span>
            </div>
          )}
        </CardContent>
      </Card>

      {/* 5. BLAST RADIUS & CHOKE POINTS */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Blast Radius Card */}
        <Card className="border-border/70">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <Network className="h-4 w-4 text-primary" />
              Blast Radius Summary
            </CardTitle>
          </CardHeader>
          <CardContent>
            {finding.blastRadius ? (
              <div className="space-y-2">
                <div className="grid grid-cols-3 gap-2.5 text-center">
                  <div className="bg-muted/40 p-2 rounded border border-border/40">
                    <div className="text-lg font-bold font-mono">
                      {finding.blastRadius.affectedProjects}
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      Projects
                    </div>
                  </div>
                  <div className="bg-muted/40 p-2 rounded border border-border/40">
                    <div className="text-lg font-bold font-mono">
                      {finding.blastRadius.affectedPackages}
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      Packages
                    </div>
                  </div>
                  <div className="bg-muted/40 p-2 rounded border border-border/40">
                    <div className="text-lg font-bold font-mono">
                      {finding.blastRadius.affectedComponents}
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      Components
                    </div>
                  </div>
                </div>
                {finding.blastRadius.description && (
                  <p className="text-xs text-muted-foreground mt-1">
                    {finding.blastRadius.description}
                  </p>
                )}
              </div>
            ) : (
              <div className="text-xs text-muted-foreground py-2">
                <span className="italic">Blast radius data is not available for this finding.</span>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Choke Points Card */}
        <Card className="border-border/70">
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardTitle className="text-sm font-semibold flex items-center gap-2">
                <Compass className="h-4 w-4 text-primary" />
                Choke Points
              </CardTitle>
              {finding.chokePoints && finding.chokePoints.length > 0 && (
                <Badge variant="outline" className="text-red-500 border-red-500/50 bg-red-500/10 font-mono text-[11px]">
                  Single Point of Failure
                </Badge>
              )}
            </div>
          </CardHeader>
          <CardContent>
            {finding.chokePoints && finding.chokePoints.length > 0 ? (
              <div className="space-y-2">
                {finding.chokePoints.map((cp, idx) => (
                  <div key={idx} className="p-2.5 bg-muted/40 rounded border border-border/50 text-xs space-y-1">
                    <div className="flex justify-between font-mono font-medium">
                      <span>{cp.package}</span>
                      <span className="text-amber-500">Impact: {cp.impactScore}/10</span>
                    </div>
                    <div className="text-muted-foreground">
                      Bottleneck for <strong className="text-foreground">{cp.affectedDependenciesCount}</strong> downstream dependencies:
                    </div>
                    <div className="flex flex-wrap gap-1 pt-0.5">
                      {cp.affectedDependencies.map((dep, dIdx) => (
                        <span key={dIdx} className="font-mono text-[10px] bg-muted px-1.5 py-0.5 rounded border border-border/40">
                          {dep}
                        </span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-xs text-muted-foreground py-2 italic">
                No choke points detected in the direct dependency subgraph.
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* 6. JEV (Joint Evaluation Value) - VERIFICATION NEEDED */}
      {finding.jevVerification && finding.jevVerification.needed && (
        <Card className="border-amber-500/30 bg-amber-500/5">
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardTitle className="text-sm font-semibold flex items-center gap-2 text-amber-600 dark:text-amber-400">
                <AlertCircle className="h-4 w-4" />
                Verification Needed (JEV Adaptive Router)
              </CardTitle>
              <Badge variant="outline" className="text-amber-600 dark:text-amber-400 border-amber-500/40 text-[11px] font-mono">
                Depth: {finding.jevVerification.retrievalDepth ?? 1}
              </Badge>
            </div>
            <CardDescription className="text-xs text-muted-foreground">
              Reason: {finding.jevVerification.reason}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {/* Known facts */}
              <div className="space-y-1">
                <div className="font-medium text-[11px] text-muted-foreground uppercase tracking-wider flex items-center gap-1">
                  <CheckCircle className="h-3 w-3 text-green-500" />
                  Known Evidence Facts:
                </div>
                <ul className="space-y-1 pl-3 list-disc text-muted-foreground">
                  {finding.jevVerification.knownFacts.map((fact, i) => (
                    <li key={i}>{fact}</li>
                  ))}
                </ul>
              </div>

              {/* Unknowns */}
              <div className="space-y-1">
                <div className="font-medium text-[11px] text-muted-foreground uppercase tracking-wider flex items-center gap-1">
                  <HelpCircle className="h-3 w-3 text-amber-500" />
                  Preserved Unknowns:
                </div>
                <ul className="space-y-1 pl-3 list-disc text-muted-foreground">
                  {finding.jevVerification.unknowns.map((unk, i) => (
                    <li key={i}>{unk}</li>
                  ))}
                </ul>
              </div>
            </div>

            {/* Required Verification */}
            {finding.jevVerification.requiredVerification.length > 0 && (
              <div className="pt-2 border-t border-amber-500/20">
                <div className="text-[11px] font-medium text-amber-600 dark:text-amber-400 uppercase tracking-wider mb-1">
                  Required Verification Checklist:
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {finding.jevVerification.requiredVerification.map((req, i) => (
                    <span key={i} className="text-[11px] bg-background/80 px-2 py-0.5 rounded border border-border/60">
                      ☐ {req}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* 7. ASK CHAIN GUARD */}
      <AskChainGuard
        findingId={finding.id}
        initialAnalysis={finding.aiAnalysis}
      />

      {/* 8. REMEDIATION (Member 3 Engine) */}
      {finding.remediation && (
        <RemediationPanel
          remediation={finding.remediation}
          findingId={finding.id}
        />
      )}

      {/* 9. MEMBER 4 VERIFICATION */}
      {finding.verification && (
        <VerificationPanel
          verification={finding.verification}
          findingId={finding.id}
        />
      )}

      {/* 10. SECURITY AUDIT TIMELINE */}
      {finding.timeline && finding.timeline.length > 0 && (
        <SecurityTimeline
          events={finding.timeline}
          title={`Security Audit Timeline (${finding.vulnerabilityId})`}
        />
      )}

      {/* 11. CANONICAL EVIDENCE PANEL */}
      <EvidencePanel evidence={finding.evidence} />
    </div>
  );
}
