"use client";

import { useState, useMemo } from "react";
import { VerificationResult, SecurityTimelineEvent } from "@/lib/mock-data";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  ShieldCheck,
  ShieldAlert,
  Search,
  CheckCircle2,
  XCircle,
  RefreshCw,
  ExternalLink,
  GitCommit,
  Clock,
  ArrowRight,
  Filter
} from "lucide-react";
import Link from "next/link";
import { formatDateTime } from "@/lib/utils";
import { VerificationPanel } from "@/components/chainguard/verification-panel";
import { SecurityTimeline } from "@/components/chainguard/security-timeline";
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
  SheetDescription,
} from "@/components/ui/sheet";
import { TriggerVerificationDialog } from "@/components/chainguard/trigger-verification-dialog";
import { ExportPdfButton } from "@/components/chainguard/export-pdf-button";

interface VerificationClientProps {
  verifications: VerificationResult[];
  timelineEvents: SecurityTimelineEvent[];
  initialFindingId?: string;
}

export function VerificationClient({
  verifications,
  timelineEvents,
  initialFindingId,
}: VerificationClientProps) {
  const [runs, setRuns] = useState<VerificationResult[]>(verifications);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("ALL");
  const [selectedVerif, setSelectedVerif] = useState<VerificationResult | null>(() => {
    if (initialFindingId) {
      return verifications.find((v) => v.findingId === initialFindingId) || verifications[0] || null;
    }
    return verifications[0] || null;
  });
  const [sheetOpen, setSheetOpen] = useState(false);

  const stats = useMemo(() => {
    const verified = runs.filter((v) => v.overallStatus === "VERIFIED").length;
    const failed = runs.filter((v) => v.overallStatus === "FAILED").length;
    const inProgress = runs.filter((v) => v.overallStatus === "IN_PROGRESS").length;
    return {
      total: runs.length,
      verified,
      failed,
      inProgress,
    };
  }, [runs]);

  const filteredVerifications = useMemo(() => {
    return runs.filter((v) => {
      const matchesSearch =
        v.targetPackage.toLowerCase().includes(search.toLowerCase()) ||
        v.findingId.toLowerCase().includes(search.toLowerCase()) ||
        (v.trustReceipt?.receiptId.toLowerCase() || "").includes(search.toLowerCase());

      const matchesStatus =
        statusFilter === "ALL" || v.overallStatus === statusFilter;

      return matchesSearch && matchesStatus;
    });
  }, [runs, search, statusFilter]);

  const selectedTimeline = useMemo(() => {
    if (!selectedVerif) return [];
    return timelineEvents.filter((e) => e.findingId === selectedVerif.findingId);
  }, [selectedVerif, timelineEvents]);

  const handleRowClick = (verif: VerificationResult) => {
    setSelectedVerif(verif);
    // On mobile viewports, open sheet
    if (typeof window !== "undefined" && window.innerWidth < 1024) {
      setSheetOpen(true);
    }
  };

  return (
    <div className="space-y-6">
      {/* 1. HEADER */}
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4">
        <div>
          <h1 className="text-3xl font-display font-bold tracking-tight">
            Verification & Attestation
          </h1>
          <p className="text-muted-foreground mt-1 text-sm">
            Member 4 automated sandbox validation, rescan diffs, and cryptographic trust receipts.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <ExportPdfButton projectId="sample-1" projectName="sample-1" />
          <TriggerVerificationDialog
            initialFindingId={initialFindingId}
            onVerificationComplete={(newRes) => {
              setRuns((prev) => [newRes, ...prev]);
              setSelectedVerif(newRes);
            }}
          />
          <Badge className="bg-emerald-600/15 text-emerald-700 dark:text-emerald-400 border border-emerald-500/30 text-xs px-2.5 py-1">
            <ShieldCheck className="h-3.5 w-3.5 mr-1" />
            {stats.verified} Verified
          </Badge>
          {stats.failed > 0 && (
            <Badge variant="destructive" className="text-xs px-2.5 py-1">
              <XCircle className="h-3.5 w-3.5 mr-1" />
              {stats.failed} Failed
            </Badge>
          )}
          {stats.inProgress > 0 && (
            <Badge className="bg-blue-600/15 text-blue-700 dark:text-blue-400 border border-blue-500/30 text-xs px-2.5 py-1">
              <RefreshCw className="h-3.5 w-3.5 mr-1 animate-spin" />
              {stats.inProgress} In Progress
            </Badge>
          )}
        </div>
      </div>

      {/* 2. STATS CARDS */}
      <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
        <Card className="p-3.5">
          <div className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
            Total Verifications
          </div>
          <div className="text-2xl font-bold font-mono text-foreground mt-1">
            {stats.total}
          </div>
        </Card>
        <Card className="p-3.5 border-emerald-500/30 bg-emerald-500/5">
          <div className="text-[11px] font-medium text-emerald-700 dark:text-emerald-400 uppercase tracking-wider">
            Verified Fixes
          </div>
          <div className="text-2xl font-bold font-mono text-emerald-700 dark:text-emerald-400 mt-1">
            {stats.verified}
          </div>
        </Card>
        <Card className="p-3.5 border-destructive/30 bg-destructive/5">
          <div className="text-[11px] font-medium text-destructive uppercase tracking-wider">
            Failed (Regressions)
          </div>
          <div className="text-2xl font-bold font-mono text-destructive mt-1">
            {stats.failed}
          </div>
        </Card>
        <Card className="p-3.5 border-blue-500/30 bg-blue-500/5">
          <div className="text-[11px] font-medium text-blue-600 dark:text-blue-400 uppercase tracking-wider">
            In Sandbox Run
          </div>
          <div className="text-2xl font-bold font-mono text-blue-600 dark:text-blue-400 mt-1">
            {stats.inProgress}
          </div>
        </Card>
      </div>

      {/* 3. FILTERS & SEARCH */}
      <div className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input
            placeholder="Search by package, finding ID, receipt ID..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="pl-9 h-9 text-xs"
          />
        </div>
        <div className="flex items-center gap-1.5 overflow-x-auto">
          {["ALL", "VERIFIED", "FAILED", "IN_PROGRESS"].map((st) => (
            <Button
              key={st}
              variant={statusFilter === st ? "default" : "outline"}
              size="sm"
              onClick={() => setStatusFilter(st)}
              className="h-9 text-xs font-mono"
            >
              {st === "IN_PROGRESS" ? "IN PROGRESS" : st}
            </Button>
          ))}
        </div>
      </div>

      {/* 4. MAIN SPLIT VIEW (LIST + DRILLDOWN) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left Column: Verification Runs Table */}
        <div className="lg:col-span-6 space-y-4">
          <Card>
            <CardHeader className="border-b pb-3">
              <div className="flex items-center justify-between">
                <CardTitle className="text-sm font-semibold">
                  Verification Runs
                </CardTitle>
                <span className="text-xs text-muted-foreground font-mono">
                  {filteredVerifications.length} runs
                </span>
              </div>
            </CardHeader>
            <CardContent className="p-0">
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow className="bg-muted/40 hover:bg-muted/40">
                      <TableHead className="pl-4 text-xs">Target Fix</TableHead>
                      <TableHead className="text-xs">Finding</TableHead>
                      <TableHead className="text-xs">Status</TableHead>
                      <TableHead className="text-xs">Stages</TableHead>
                      <TableHead className="text-right pr-4 text-xs">Action</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredVerifications.length === 0 ? (
                      <TableRow>
                        <TableCell
                          colSpan={5}
                          className="h-32 text-center text-muted-foreground text-xs"
                        >
                          No verification runs matching criteria.
                        </TableCell>
                      </TableRow>
                    ) : (
                      filteredVerifications.map((v) => {
                        const isSelected = selectedVerif?.id === v.id;
                        const passedCount = v.stages.filter((s) => s.status === "PASSED").length;

                        return (
                          <TableRow
                            key={v.id}
                            onClick={() => handleRowClick(v)}
                            className={`cursor-pointer transition-colors hover:bg-muted/40 ${
                              isSelected ? "bg-muted/60 font-medium" : ""
                            }`}
                          >
                            <TableCell className="pl-4">
                              <div className="font-mono text-xs font-semibold text-foreground">
                                {v.targetPackage}
                              </div>
                              <div className="font-mono text-[11px] text-muted-foreground flex items-center gap-1">
                                <span>{v.currentVersion}</span>
                                <ArrowRight className="h-2.5 w-2.5" />
                                <span className="text-primary">{v.targetVersion}</span>
                              </div>
                            </TableCell>

                            <TableCell>
                              <Link
                                href={`/findings/${v.findingId}`}
                                onClick={(e) => e.stopPropagation()}
                                className="font-mono text-xs text-primary hover:underline inline-flex items-center gap-1"
                              >
                                {v.findingId}
                                <ExternalLink className="h-2.5 w-2.5" />
                              </Link>
                            </TableCell>

                            <TableCell>
                              {v.overallStatus === "VERIFIED" ? (
                                <Badge className="bg-emerald-600/15 text-emerald-700 dark:text-emerald-400 border border-emerald-500/30 text-[10px] font-mono">
                                  VERIFIED
                                </Badge>
                              ) : v.overallStatus === "FAILED" ? (
                                <Badge variant="destructive" className="text-[10px] font-mono">
                                  FAILED
                                </Badge>
                              ) : (
                                <Badge className="bg-blue-600/15 text-blue-700 dark:text-blue-400 border border-blue-500/30 text-[10px] font-mono">
                                  RUNNING
                                </Badge>
                              )}
                            </TableCell>

                            <TableCell className="text-xs font-mono text-muted-foreground">
                              {v.overallStatus === "FAILED" ? (
                                <span className="text-destructive font-medium">
                                  Failed: {v.failedStage}
                                </span>
                              ) : (
                                <span>{passedCount}/{v.stages.length} Passed</span>
                              )}
                            </TableCell>

                            <TableCell className="text-right pr-4">
                              <Button
                                size="sm"
                                variant={isSelected ? "default" : "outline"}
                                className="h-7 text-xs font-mono px-2.5"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleRowClick(v);
                                }}
                              >
                                Inspect
                              </Button>
                            </TableCell>
                          </TableRow>
                        );
                      })
                    )}
                  </TableBody>
                </Table>
              </div>
            </CardContent>
          </Card>

          {/* Timeline Summary Box */}
          {selectedTimeline.length > 0 && (
            <SecurityTimeline
              events={selectedTimeline}
              title={`Audit Timeline: ${selectedVerif?.findingId || "Finding"}`}
              description="Sequential audit trail from scan discovery to verification resolution."
            />
          )}
        </div>

        {/* Right Column: Full Verification Details Panel (Desktop) */}
        <div className="lg:col-span-6 hidden lg:block space-y-4">
          {selectedVerif ? (
            <VerificationPanel
              verification={selectedVerif}
              findingId={selectedVerif.findingId}
            />
          ) : (
            <Card className="p-8 text-center text-muted-foreground text-sm">
              Select a verification run from the list to view stage logs, security diff, and trust receipt.
            </Card>
          )}
        </div>
      </div>

      {/* Mobile Sheet for Verification Details */}
      <Sheet open={sheetOpen} onOpenChange={setSheetOpen}>
        <SheetContent side="right" className="w-full sm:max-w-xl overflow-y-auto">
          <SheetHeader className="pb-4 border-b">
            <SheetTitle className="text-base font-bold font-mono">
              Verification Details: {selectedVerif?.targetPackage}
            </SheetTitle>
            <SheetDescription className="text-xs">
              Automated build, test execution, rescan diff, and Trust Receipt.
            </SheetDescription>
          </SheetHeader>
          <div className="py-4">
            {selectedVerif && (
              <VerificationPanel
                verification={selectedVerif}
                findingId={selectedVerif.findingId}
                showCardWrapper={false}
              />
            )}
          </div>
        </SheetContent>
      </Sheet>
    </div>
  );
}
