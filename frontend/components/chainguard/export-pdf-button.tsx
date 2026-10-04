"use client";

import { useState } from "react";
import { Button } from "@/components/ui/button";
import { FileDown, Loader2, CheckCircle2, AlertCircle } from "lucide-react";
import { downloadProjectAuditPdf } from "@/lib/services";

interface ExportPdfButtonProps {
  projectId: string;
  projectName?: string;
  variant?: "default" | "outline" | "secondary" | "ghost";
  size?: "default" | "sm" | "lg" | "icon";
  className?: string;
}

export function ExportPdfButton({
  projectId,
  projectName,
  variant = "outline",
  size = "default",
  className,
}: ExportPdfButtonProps) {
  const [loading, setLoading] = useState(false);
  const [success, setSuccess] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleExport = async () => {
    setLoading(true);
    setError(null);
    setSuccess(false);

    try {
      await downloadProjectAuditPdf(projectId);
      setSuccess(true);
      setTimeout(() => setSuccess(false), 3000);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Failed to export PDF";
      setError(msg);
      setTimeout(() => setError(null), 4000);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="inline-flex flex-col items-end gap-1">
      <Button
        variant={variant}
        size={size}
        onClick={handleExport}
        disabled={loading}
        className={className}
        title={`Export Audit Report for ${projectName || projectId} in PDF`}
      >
        {loading ? (
          <>
            <Loader2 className="mr-2 h-4 w-4 animate-spin text-primary" />
            <span>Generating PDF...</span>
          </>
        ) : success ? (
          <>
            <CheckCircle2 className="mr-2 h-4 w-4 text-emerald-500" />
            <span>Downloaded</span>
          </>
        ) : (
          <>
            <FileDown className="mr-2 h-4 w-4" />
            <span>Export Audit PDF</span>
          </>
        )}
      </Button>
      {error && (
        <span className="flex items-center text-xs text-destructive gap-1 animate-in fade-in">
          <AlertCircle className="h-3 w-3" />
          {error}
        </span>
      )}
    </div>
  );
}
