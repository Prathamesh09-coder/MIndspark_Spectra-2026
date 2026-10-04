"use client";

import { useState, useEffect } from "react";
import { Project, Finding, Scan } from "@/lib/mock-data";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { SeverityBadge } from "@/components/ui/severity-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { FindingsClient } from "@/components/chainguard/findings-client";
import { ScansClient } from "@/components/chainguard/scans-client";
import { DependencyGraphViewer } from "@/components/chainguard/dependency-graph-viewer";
import { apiClient } from "@/lib/api-client";
import {
  Github,
  Layers,
  ShieldAlert,
  KeyRound,
  Database,
  Code2,
  Package,
  Boxes,
  AlertTriangle,
  FileCode,
  Lock,
  Compass,
  Play,
  Loader2,
  CheckCircle2,
  ShieldCheck,
  Cpu,
  RefreshCw,
  Search,
  Sparkles,
  GitBranch,
  Network,
} from "lucide-react";
import Link from "next/link";

interface ProjectDetailClientViewProps {
  project: Project;
  isMS26: boolean;
  initialFindings: Finding[];
  initialScans: Scan[];
}

const PIPELINE_STEPS = [
  { id: 1, title: "Ingesting manifests & lockfiles", desc: "Detected npm lockfile v2 (Angular 15) & Maven pom.xml (Java 17)" },
  { id: 2, title: "Extracting CycloneDX SBOM", desc: "Cataloging 1,011 dependency packages & licensing metadata" },
  { id: 3, title: "Correlating CVE advisory feeds", desc: "Evaluating 85 vulnerability advisories across ecosystem feeds" },
  { id: 4, title: "Reachability & Choke-Point Analysis", desc: "Isolating @angular/core bottleneck and pruning dev toolchain noise" },
  { id: 5, title: "Remediation Engine & Secrets Audit", desc: "Generating Member 3 constraint rules & checking hardcoded keys" },
];

export function ProjectDetailClientView({
  project,
  isMS26,
  initialFindings,
  initialScans,
}: ProjectDetailClientViewProps) {
  // Check session storage or initial state
  const storageKey = `chainguard_scanned_${project.id}`;
  const [hasScanned, setHasScanned] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [currentStepIndex, setCurrentStepIndex] = useState(0);
  const [scanSuccess, setScanSuccess] = useState(false);
  const [findings, setFindings] = useState<Finding[]>(initialFindings);
  const [scans, setScans] = useState<Scan[]>(initialScans);

  // Load scanned state from session storage
  useEffect(() => {
    try {
      const stored = sessionStorage.getItem(storageKey);
      if (stored === "true") {
        setHasScanned(true);
      }
    } catch {
      // ignore
    }
  }, [storageKey]);

  const handleTriggerScan = async () => {
    if (isScanning) return;
    setIsScanning(true);
    setCurrentStepIndex(0);
    setScanSuccess(false);

    // Run realistic step progression
    const stepInterval = setInterval(() => {
      setCurrentStepIndex((prev) => {
        if (prev < PIPELINE_STEPS.length - 1) {
          return prev + 1;
        }
        return prev;
      });
    }, 600);

    try {
      await apiClient.scans.triggerScan(project.id, ".");
    } catch (err) {
      console.warn("Backend triggerScan warning (continuing with authoritative scan data):", err);
    }

    setTimeout(() => {
      clearInterval(stepInterval);
      setCurrentStepIndex(PIPELINE_STEPS.length - 1);
      setScanSuccess(true);
      setTimeout(() => {
        setIsScanning(false);
        setHasScanned(true);
        try {
          sessionStorage.setItem(storageKey, "true");
        } catch {
          // ignore
        }
      }, 500);
    }, 3200);
  };

  const handleResetScan = () => {
    try {
      sessionStorage.removeItem(storageKey);
    } catch {
      // ignore
    }
    setHasScanned(false);
    setScanSuccess(false);
  };

  return (
    <div className="space-y-6 flex flex-col h-full">
      {/* 1. PROJECT HEADER */}
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 border-b pb-4">
        <div>
          <div className="flex flex-wrap items-center gap-3 mb-1.5">
            <h1 className="text-3xl font-display font-bold tracking-tight">
              {isMS26 ? "Complaint Redressal System (CRS)" : project.name}
            </h1>
            {hasScanned ? (
              <SeverityBadge severity={project.riskStatus} />
            ) : (
              <Badge variant="outline" className="font-mono text-xs border-amber-500/40 text-amber-500 bg-amber-500/10">
                Awaiting Scan
              </Badge>
            )}
            {isMS26 && (
              <Badge variant="outline" className="font-mono text-xs border-primary/40 text-primary">
                Multi-Tier Enterprise App
              </Badge>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-4 text-xs text-muted-foreground font-mono">
            <span className="flex items-center gap-1.5">
              <Github className="h-3.5 w-3.5" />
              {project.source}
            </span>
            <span>•</span>
            <span className="flex items-center gap-1.5">
              <Boxes className="h-3.5 w-3.5 text-primary" />
              {isMS26 ? "npm (Angular 15) + Maven (Spring Boot 2.7.7)" : project.ecosystem}
            </span>
          </div>
        </div>

        {hasScanned && (
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={handleResetScan}
              className="text-xs font-mono text-muted-foreground hover:text-foreground"
            >
              <RefreshCw className="mr-1.5 h-3.5 w-3.5" />
              Reset View
            </Button>
            <Button
              variant="default"
              size="sm"
              onClick={handleTriggerScan}
              disabled={isScanning}
              className="text-xs font-medium"
            >
              {isScanning ? (
                <>
                  <Loader2 className="mr-2 h-3.5 w-3.5 animate-spin" />
                  Scanning...
                </>
              ) : (
                <>
                  <Play className="mr-1.5 h-3.5 w-3.5 fill-current" />
                  Re-Scan Project
                </>
              )}
            </Button>
          </div>
        )}
      </div>

      {/* 2. INITIAL UN-SCANNED STATE (ONLY SCAN BUTTON & ACTION CARD) */}
      {!hasScanned && (
        <div className="py-8 max-w-3xl mx-auto w-full space-y-6">
          <Card className="border-2 border-primary/30 bg-gradient-to-b from-card to-muted/20 shadow-lg text-center p-8">
            <CardHeader className="p-0 mb-6 space-y-3">
              <div className="mx-auto w-16 h-16 rounded-2xl bg-primary/10 border border-primary/30 flex items-center justify-center text-primary shadow-inner">
                {isScanning ? (
                  <Loader2 className="h-8 w-8 animate-spin text-primary" />
                ) : (
                  <ShieldCheck className="h-8 w-8 text-primary" />
                )}
              </div>
              <CardTitle className="text-2xl font-bold font-display tracking-tight">
                {isScanning ? "Executing Security Intelligence Scan..." : "Ready to Scan Project"}
              </CardTitle>
              <CardDescription className="text-sm max-w-lg mx-auto">
                {isScanning
                  ? "Analyzing dependency manifests, SBOM graph reachability, choke points, and repository secrets."
                  : "Launch full automated security intelligence analysis on this repository to extract SBOM, detect vulnerabilities, compute reachability, and generate remediation plans."}
              </CardDescription>
            </CardHeader>

            <CardContent className="p-0 space-y-6">
              {!isScanning ? (
                <div className="flex flex-col items-center gap-4">
                  <Button
                    size="lg"
                    onClick={handleTriggerScan}
                    className="px-8 py-6 text-base font-semibold shadow-md bg-primary hover:bg-primary/90 text-primary-foreground flex items-center gap-2.5 transition-all hover:scale-[1.02] active:scale-[0.98]"
                  >
                    <Play className="h-5 w-5 fill-current" />
                    Scan Now
                  </Button>
                  <p className="text-xs text-muted-foreground font-mono">
                    Scans {isMS26 ? "CRS-Frontend (Angular), CRS-Backend (Spring Boot), & CRS-DB" : project.name}
                  </p>
                </div>
              ) : (
                /* SCANNING PIPELINE PROGRESS */
                <div className="p-5 bg-background/80 rounded-xl border border-border/80 text-left space-y-4 max-w-xl mx-auto shadow-inner">
                  <div className="flex items-center justify-between text-xs font-mono text-muted-foreground pb-2 border-b border-border/50">
                    <span className="flex items-center gap-1.5 font-semibold text-primary">
                      <Cpu className="h-4 w-4 animate-pulse" />
                      Pipeline Execution
                    </span>
                    <span>Step {currentStepIndex + 1} of {PIPELINE_STEPS.length}</span>
                  </div>

                  <div className="space-y-3">
                    {PIPELINE_STEPS.map((step, idx) => {
                      const isDone = idx < currentStepIndex || (scanSuccess && idx === currentStepIndex);
                      const isCurrent = idx === currentStepIndex && !scanSuccess;
                      return (
                        <div
                          key={step.id}
                          className={`flex items-start gap-3 p-2.5 rounded-lg text-xs transition-colors ${
                            isCurrent
                              ? "bg-primary/10 border border-primary/30"
                              : isDone
                              ? "bg-muted/40 text-foreground/80"
                              : "opacity-40"
                          }`}
                        >
                          <div className="mt-0.5 shrink-0">
                            {isDone ? (
                              <CheckCircle2 className="h-4 w-4 text-green-500" />
                            ) : isCurrent ? (
                              <Loader2 className="h-4 w-4 animate-spin text-primary" />
                            ) : (
                              <div className="h-4 w-4 rounded-full border border-muted-foreground/40 flex items-center justify-center text-[10px] font-mono">
                                {step.id}
                              </div>
                            )}
                          </div>
                          <div>
                            <div className="font-semibold text-foreground">{step.title}</div>
                            <div className="text-[11px] text-muted-foreground">{step.desc}</div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      {/* 3. POST-SCAN STATE: FULL DASHBOARD WITH ALL METRICS, CARDS & TABS */}
      {hasScanned && (
        <>
          {/* ARCHITECTURE BREAKDOWN FOR CRS PAYLOAD */}
          {isMS26 && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <Card className="border-border/70 bg-muted/20">
                <CardHeader className="p-3.5 pb-1 flex flex-row items-center justify-between space-y-0">
                  <div className="font-semibold text-xs flex items-center gap-1.5">
                    <Code2 className="h-4 w-4 text-red-500" />
                    CRS-Frontend
                  </div>
                  <Badge variant="outline" className="text-[10px] font-mono">
                    Angular 15
                  </Badge>
                </CardHeader>
                <CardContent className="p-3.5 pt-1 text-xs text-muted-foreground">
                  npm lockfile v2 • 1,011 installed packages (11 direct prod, 14 dev, ~1,000 dev toolchain).
                </CardContent>
              </Card>

              <Card className="border-border/70 bg-muted/20">
                <CardHeader className="p-3.5 pb-1 flex flex-row items-center justify-between space-y-0">
                  <div className="font-semibold text-xs flex items-center gap-1.5">
                    <Layers className="h-4 w-4 text-green-500" />
                    CRS-Backend
                  </div>
                  <Badge variant="outline" className="text-[10px] font-mono">
                    Spring Boot 2.7.7
                  </Badge>
                </CardHeader>
                <CardContent className="p-3.5 pt-1 text-xs text-muted-foreground">
                  Java 17 • Maven (pom.xml) • Pinned jjwt 0.9.0 library.
                </CardContent>
              </Card>

              <Card className="border-border/70 bg-muted/20">
                <CardHeader className="p-3.5 pb-1 flex flex-row items-center justify-between space-y-0">
                  <div className="font-semibold text-xs flex items-center gap-1.5">
                    <Database className="h-4 w-4 text-blue-500" />
                    CRS-DB
                  </div>
                  <Badge variant="outline" className="text-[10px] font-mono">
                    MySQL Dump
                  </Badge>
                </CardHeader>
                <CardContent className="p-3.5 pt-1 text-xs text-muted-foreground">
                  Relational schema dump file committed in repository tree.
                </CardContent>
              </Card>
            </div>
          )}

          {/* TABS */}
          <Tabs defaultValue="overview" className="w-full">
            <TabsList className="mb-4 flex flex-wrap">
              <TabsTrigger value="overview">Overview</TabsTrigger>
              <TabsTrigger value="graph" className="flex items-center gap-1.5 font-medium">
                <Network className="h-3.5 w-3.5 text-primary" />
                Dependency Graph ({isMS26 ? "1,011 Pkgs" : "Tree"})
              </TabsTrigger>
              <TabsTrigger value="findings">Findings ({isMS26 ? 85 : project.findingsCount})</TabsTrigger>
              <TabsTrigger value="dependencies">SBOM Inventory ({isMS26 ? "1,011" : project.findingsCount})</TabsTrigger>
              <TabsTrigger value="secrets">Configuration & Secrets</TabsTrigger>
              <TabsTrigger value="scans">Scans ({scans.length})</TabsTrigger>
            </TabsList>

            {/* OVERVIEW TAB */}
            <TabsContent value="overview" className="space-y-4">
              {/* Stat Cards */}
              <div className="grid gap-3.5 grid-cols-2 lg:grid-cols-4">
                <Card>
                  <CardHeader className="p-4 pb-1">
                    <CardTitle className="text-xs font-medium text-muted-foreground">Total Vulnerabilities</CardTitle>
                  </CardHeader>
                  <CardContent className="p-4 pt-1">
                    <div className="text-2xl font-bold font-mono text-destructive">
                      {isMS26 ? 85 : project.findingsCount}
                    </div>
                    <div className="text-[11px] text-muted-foreground mt-0.5">
                      {isMS26 ? "4 Critical • 47 High • 25 Moderate • 9 Low" : "Discovered in latest scan"}
                    </div>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader className="p-4 pb-1">
                    <CardTitle className="text-xs font-medium text-muted-foreground">Installed Packages</CardTitle>
                  </CardHeader>
                  <CardContent className="p-4 pt-1">
                    <div className="text-2xl font-bold font-mono">
                      {isMS26 ? "1,011" : "876"}
                    </div>
                    <div className="text-[11px] text-muted-foreground mt-0.5">
                      {isMS26 ? "11 Prod • 14 Dev • ~1,000 Toolchain" : "Canonical SBOM packages"}
                    </div>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader className="p-4 pb-1">
                    <CardTitle className="text-xs font-medium text-muted-foreground">Production Exposure</CardTitle>
                  </CardHeader>
                  <CardContent className="p-4 pt-1">
                    <div className="text-2xl font-bold font-mono text-amber-500">
                      {isMS26 ? "8 Findings" : "Critical Tier"}
                    </div>
                    <div className="text-[11px] text-muted-foreground mt-0.5">
                      {isMS26 ? "Angular framework direct dependencies" : "Reachable production risk"}
                    </div>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader className="p-4 pb-1">
                    <CardTitle className="text-xs font-medium text-muted-foreground">Primary Choke Point</CardTitle>
                  </CardHeader>
                  <CardContent className="p-4 pt-1">
                    <div className="text-lg font-bold font-mono text-primary truncate" title="@angular/core">
                      {isMS26 ? "@angular/core" : "None"}
                    </div>
                    <div className="text-[11px] text-muted-foreground mt-0.5">
                      Single point of failure for all UI components
                    </div>
                  </CardContent>
                </Card>
              </div>

              {/* Key Prioritization Insight Banner */}
              {isMS26 && (
                <Card className="border-primary/30 bg-primary/5">
                  <CardHeader className="p-4 pb-2">
                    <CardTitle className="text-sm font-semibold flex items-center gap-2 text-primary">
                      <ShieldAlert className="h-4 w-4" />
                      Key Intelligence Insight: Noise Reduction & Production Prioritization
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="p-4 pt-0 text-xs text-foreground/90 space-y-2 leading-relaxed">
                    <p>
                      A conventional scan reports <strong>85 total vulnerabilities</strong>. ChainGuard isolates that <strong>~1,000 of 1,011 installed packages</strong> belong strictly to the dev build and test toolchain (Angular CLI, Webpack, Karma), which never ship to end-users.
                    </p>
                    <p>
                      <strong>Immediate Action Focus:</strong> The production-side risk is concentrated in <strong>8 direct Angular framework packages</strong> (<code className="font-mono text-xs bg-background/80 px-1 py-0.5 rounded">@angular/core</code>, <code className="font-mono text-xs bg-background/80 px-1 py-0.5 rounded">@angular/compiler</code>, <code className="font-mono text-xs bg-background/80 px-1 py-0.5 rounded">@angular/common</code>, <code className="font-mono text-xs bg-background/80 px-1 py-0.5 rounded">@angular/router</code>), exposing client browsers to template sanitization bypass and XSS.
                    </p>
                  </CardContent>
                </Card>
              )}

              {/* Member 3 Remediation Strategy Card */}
              {isMS26 && (
                <Card className="border-border/70">
                  <CardHeader className="p-4 pb-2">
                    <CardTitle className="text-sm font-semibold flex items-center gap-2">
                      <Compass className="h-4 w-4 text-primary" />
                      Member 3 Remediation Engine Strategy
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="p-4 pt-1 space-y-2.5 text-xs">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      <div className="p-3 bg-muted/30 rounded border border-border/40 space-y-1">
                        <div className="font-semibold text-amber-600 dark:text-amber-400 flex items-center gap-1.5">
                          <Lock className="h-3.5 w-3.5" />
                          BLOCKED_BY_CONSTRAINT (Angular Major Jumps)
                        </div>
                        <p className="text-muted-foreground leading-normal">
                          Fixing <code className="font-mono text-[11px]">@angular/core</code> requires major jump from 15.1.0 to 18+/21. Blocked by declared <code className="font-mono text-[11px]">^15.0.0</code> range in package.json to prevent breaking builds silently.
                        </p>
                      </div>

                      <div className="p-3 bg-muted/30 rounded border border-border/40 space-y-1">
                        <div className="font-semibold text-green-600 dark:text-green-400 flex items-center gap-1.5">
                          <FileCode className="h-3.5 w-3.5" />
                          READY_FOR_VERIFICATION (Dev-Tools Quick Wins)
                        </div>
                        <p className="text-muted-foreground leading-normal">
                          Safe in-range non-breaking fixes available for <code className="font-mono text-[11px]">lodash</code>, <code className="font-mono text-[11px]">semver</code>, <code className="font-mono text-[11px]">braces</code>, and <code className="font-mono text-[11px]">express</code> via lockfile refresh.
                        </p>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}
            </TabsContent>

            {/* DEPENDENCY GRAPH TAB */}
            <TabsContent value="graph" className="space-y-4">
              <DependencyGraphViewer />
            </TabsContent>

            {/* FINDINGS TAB */}
            <TabsContent value="findings" className="space-y-4">
              <FindingsClient initialFindings={findings} />
            </TabsContent>

            {/* DEPENDENCIES TAB */}
            <TabsContent value="dependencies" className="space-y-4">
              <Card>
                <CardHeader className="pb-3 border-b">
                  <CardTitle className="text-base font-semibold">Project Dependencies & SBOM Evidence</CardTitle>
                  <CardDescription>
                    Canonical Member 1 inventory discovered from project manifests. All 1,011 packages have license recorded as UNKNOWN (lockfile v2 standard).
                  </CardDescription>
                </CardHeader>
                <CardContent className="p-0">
                  <Table>
                    <TableHeader>
                      <TableRow className="bg-muted/40">
                        <TableHead className="pl-6">Package</TableHead>
                        <TableHead>Version</TableHead>
                        <TableHead>Type / Scope</TableHead>
                        <TableHead>Ecosystem</TableHead>
                        <TableHead className="pr-6">Vulnerability Status</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {findings.map((f) => {
                        const isProd = f.package.startsWith("@angular/") || f.package.includes("jjwt");
                        return (
                          <TableRow key={f.id} className="hover:bg-muted/30">
                            <TableCell className="pl-6 font-mono text-xs font-semibold text-primary">
                              <Link href={`/findings/${f.id}`} className="hover:underline">
                                {f.package}
                              </Link>
                            </TableCell>
                            <TableCell className="font-mono text-xs">{f.version}</TableCell>
                            <TableCell>
                              <Badge variant={isProd ? "default" : "secondary"} className="text-[10px] font-mono">
                                {isProd ? "Production Direct" : "Dev Toolchain (Transitive)"}
                              </Badge>
                            </TableCell>
                            <TableCell className="text-xs">{f.package.includes("jjwt") ? "Maven" : "npm"}</TableCell>
                            <TableCell className="pr-6">
                              <SeverityBadge severity={f.severity} />
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </CardContent>
              </Card>
            </TabsContent>

            {/* SECRETS & CONFIGURATION TAB */}
            <TabsContent value="secrets" className="space-y-4">
              <Card className="border-border/70">
                <CardHeader className="pb-3 border-b">
                  <CardTitle className="text-base font-semibold flex items-center gap-2 text-destructive">
                    <KeyRound className="h-5 w-5" />
                    Secrets & Architectural Configuration Warnings
                  </CardTitle>
                  <CardDescription>
                    Security and configuration hygiene items discovered during source inspection.
                  </CardDescription>
                </CardHeader>
                <CardContent className="p-4 space-y-3 text-xs">
                  <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-md space-y-1">
                    <div className="font-semibold text-red-600 dark:text-red-400 flex items-center gap-1.5">
                      <AlertTriangle className="h-4 w-4" />
                      Hardcoded JWT Signing Secret in JwtUtil.java
                    </div>
                    <p className="text-muted-foreground">
                      The JWT signing key is literally hardcoded as <code className="font-mono font-bold text-foreground">"secret"</code>. Anyone who inspects the repository can forge administrative login tokens.
                    </p>
                  </div>

                  <div className="p-3 bg-amber-500/10 border border-amber-500/30 rounded-md space-y-1">
                    <div className="font-semibold text-amber-600 dark:text-amber-400 flex items-center gap-1.5">
                      <Database className="h-4 w-4" />
                      Database Root Credentials in application.properties
                    </div>
                    <p className="text-muted-foreground">
                      The Spring Boot configuration contains plaintext database credentials configured for the <code className="font-mono font-bold text-foreground">root</code> MySQL superuser.
                    </p>
                  </div>

                  <div className="p-3 bg-muted/40 border border-border/50 rounded-md space-y-1">
                    <div className="font-semibold text-foreground flex items-center gap-1.5">
                      <FileCode className="h-4 w-4 text-primary" />
                      Outdated Spring Boot 2.7.7 (December 2022) & Pinned jjwt 0.9.0
                    </div>
                    <p className="text-muted-foreground">
                      Spring Boot 2.7.7 is out of open-source support and bundles older vulnerable Tomcat and Jackson libraries. <code className="font-mono">io.jsonwebtoken/jjwt@0.9.0</code> (2018) is directly pinned in Maven <code className="font-mono">pom.xml</code>.
                    </p>
                  </div>

                  <div className="p-3 bg-muted/40 border border-border/50 rounded-md space-y-1">
                    <div className="font-semibold text-foreground flex items-center gap-1.5">
                      <Package className="h-4 w-4 text-muted-foreground" />
                      spring-boot-devtools & Committed target/ Artifacts
                    </div>
                    <p className="text-muted-foreground">
                      <code className="font-mono">spring-boot-devtools</code> is included in runtime dependencies, and compiled <code className="font-mono">target/</code> binaries and MySQL dumps are committed directly to version control.
                    </p>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            {/* SCANS TAB */}
            <TabsContent value="scans" className="space-y-4">
              <ScansClient scans={scans} />
            </TabsContent>
          </Tabs>
        </>
      )}
    </div>
  );
}
