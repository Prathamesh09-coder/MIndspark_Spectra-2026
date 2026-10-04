"use client";

import { useState } from "react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ShieldCheck, Loader2, CheckCircle2, AlertCircle, Play } from "lucide-react";
import { runVerification } from "@/lib/services";
import { VerificationResult } from "@/lib/mock-data";

interface TriggerVerificationDialogProps {
  initialFindingId?: string;
  onVerificationComplete: (result: VerificationResult) => void;
}

export function TriggerVerificationDialog({
  initialFindingId,
  onVerificationComplete,
}: TriggerVerificationDialogProps) {
  const [open, setOpen] = useState(false);
  const [projectId, setProjectId] = useState("demo-project-1");
  const [vulnId, setVulnId] = useState(initialFindingId || "CVE-2026-97689");
  const [fixId, setFixId] = useState("cand-1");
  const [scenario, setScenario] = useState<"success" | "regression">("success");
  const [loading, setLoading] = useState(false);
  const [stageProgress, setStageProgress] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!vulnId.trim()) {
      setError("Please provide a target vulnerability ID.");
      return;
    }

    setLoading(true);
    setError(null);
    setStageProgress("Initializing Member 4 sandbox workspace...");

    try {
      setStageProgress("Running automated build & package patch...");
      await new Promise((r) => setTimeout(r, 600));

      setStageProgress("Executing test suites in sandbox...");
      await new Promise((r) => setTimeout(r, 600));

      setStageProgress("Executing OWASP dep-scan rescan & security diff...");
      const result = await runVerification({
        project_path: ".",
        project_id: projectId.trim(),
        fix_id: fixId.trim(),
        target_vulnerability_id: vulnId.trim(),
        scenario,
      });

      setStageProgress(`Completed: Status ${result.overallStatus}`);
      await new Promise((r) => setTimeout(r, 400));

      onVerificationComplete(result);
      setOpen(false);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
      setStageProgress(null);
    }
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button className="bg-primary text-primary-foreground hover:bg-primary/90 text-xs font-medium">
          <Play className="mr-1.5 h-3.5 w-3.5 fill-current" />
          Trigger Verification
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={handleRun}>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-base">
              <ShieldCheck className="h-5 w-5 text-primary" />
              Trigger Member 4 Sandbox Verification
            </DialogTitle>
            <DialogDescription className="text-xs">
              Execute isolated multi-stage verification: sandbox build, test suite execution, OWASP dep-scan rescan, security diff calculation, and cryptographic Trust Receipt generation.
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-4">
            {error && (
              <div className="p-3 text-xs bg-destructive/10 border border-destructive/20 text-destructive rounded-md flex items-start gap-2">
                <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            {stageProgress && (
              <div className="p-3 text-xs bg-primary/10 border border-primary/20 text-foreground rounded-md flex items-center gap-2 animate-pulse font-mono">
                <Loader2 className="h-4 w-4 shrink-0 animate-spin text-primary" />
                <span>{stageProgress}</span>
              </div>
            )}

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="verif-project" className="text-xs font-medium">
                  Project ID
                </Label>
                <Input
                  id="verif-project"
                  value={projectId}
                  onChange={(e) => setProjectId(e.target.value)}
                  disabled={loading}
                  className="font-mono text-xs"
                />
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="verif-fix-id" className="text-xs font-medium">
                  Fix Candidate ID
                </Label>
                <Input
                  id="verif-fix-id"
                  value={fixId}
                  onChange={(e) => setFixId(e.target.value)}
                  disabled={loading}
                  className="font-mono text-xs"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="verif-vuln-id" className="text-xs font-medium">
                Target Vulnerability ID (CVE / Advisory)
              </Label>
              <Input
                id="verif-vuln-id"
                value={vulnId}
                onChange={(e) => setVulnId(e.target.value)}
                disabled={loading}
                className="font-mono text-xs"
              />
            </div>

            <div className="space-y-1.5">
              <Label className="text-xs font-medium">
                Sandbox Test Scenario
              </Label>
              <div className="grid grid-cols-2 gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => setScenario("success")}
                  disabled={loading}
                  className={`p-2.5 rounded-md border text-left transition-colors ${
                    scenario === "success"
                      ? "border-primary bg-primary/10 font-semibold text-foreground"
                      : "border-border text-muted-foreground hover:bg-muted/40"
                  }`}
                >
                  <div className="flex items-center gap-1.5 mb-0.5">
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />
                    Success Scenario
                  </div>
                  <div className="text-[10px] text-muted-foreground">
                    Build & tests pass; 0 regressions.
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setScenario("regression")}
                  disabled={loading}
                  className={`p-2.5 rounded-md border text-left transition-colors ${
                    scenario === "regression"
                      ? "border-destructive bg-destructive/10 font-semibold text-destructive"
                      : "border-border text-muted-foreground hover:bg-muted/40"
                  }`}
                >
                  <div className="flex items-center gap-1.5 mb-0.5">
                    <AlertCircle className="h-3.5 w-3.5 text-destructive" />
                    Regression Scenario
                  </div>
                  <div className="text-[10px] text-muted-foreground">
                    Simulates test failure / regression.
                  </div>
                </button>
              </div>
            </div>
          </div>

          <DialogFooter className="flex items-center gap-2 justify-end">
            <Button
              type="button"
              variant="outline"
              onClick={() => setOpen(false)}
              disabled={loading}
              size="sm"
              className="text-xs"
            >
              Cancel
            </Button>
            <Button
              type="submit"
              disabled={loading}
              size="sm"
              className="text-xs font-medium"
            >
              {loading ? (
                <>
                  <Loader2 className="mr-2 h-3.5 w-3.5 animate-spin" />
                  Verifying...
                </>
              ) : (
                "Run Verification"
              )}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
