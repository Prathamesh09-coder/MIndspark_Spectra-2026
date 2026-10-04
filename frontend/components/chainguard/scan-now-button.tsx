"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { Play, Loader2, CheckCircle2, AlertCircle } from "lucide-react";
import { triggerProjectScan } from "@/lib/services";

interface ScanNowButtonProps {
  projectId: string;
  projectSource?: string;
  className?: string;
}

export function ScanNowButton({ projectId, projectSource = ".", className }: ScanNowButtonProps) {
  const router = useRouter();
  const [loading, setLoading] = useState(false);
  const [statusText, setStatusText] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleScan = async () => {
    setLoading(true);
    setError(null);
    setStatusText("Initiating OWASP dep-scan via Member 1...");

    try {
      setStatusText("Running dep-scan analysis & evidence normalization...");
      const result = await triggerProjectScan(projectId, projectSource);
      setStatusText(`Scan ${result.scan_id.slice(0, 8)} completed! Refreshing...`);
      setTimeout(() => {
        router.refresh();
        setStatusText(null);
      }, 1500);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      setStatusText(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex flex-col items-end gap-1.5">
      <div className="flex items-center gap-2">
        {error && (
          <span className="text-xs text-destructive flex items-center gap-1 font-mono">
            <AlertCircle className="h-3.5 w-3.5 shrink-0" />
            {error}
          </span>
        )}
        {statusText && (
          <span className="text-xs text-muted-foreground flex items-center gap-1 font-mono animate-pulse">
            {statusText.includes("completed") ? (
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
            ) : (
              <Loader2 className="h-3.5 w-3.5 animate-spin text-primary shrink-0" />
            )}
            {statusText}
          </span>
        )}
        <Button
          onClick={handleScan}
          disabled={loading}
          variant="default"
          size="sm"
          className={className}
        >
          {loading ? (
            <>
              <Loader2 className="mr-2 h-3.5 w-3.5 animate-spin" />
              Scanning...
            </>
          ) : (
            <>
              <Play className="mr-2 h-3.5 w-3.5" />
              Scan Now
            </>
          )}
        </Button>
      </div>
    </div>
  );
}
