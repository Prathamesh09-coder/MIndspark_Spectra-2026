"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { Play, Loader2, CheckCircle2 } from "lucide-react";
import { apiClient } from "@/lib/api-client";

interface ProjectScanButtonProps {
  projectId: string;
  projectName?: string;
}

export function ProjectScanButton({ projectId, projectName }: ProjectScanButtonProps) {
  const [isScanning, setIsScanning] = useState(false);
  const [scanSuccess, setScanSuccess] = useState<string | null>(null);
  const router = useRouter();

  const handleScan = async () => {
    if (isScanning) return;
    setIsScanning(true);
    setScanSuccess(null);

    try {
      const res = await apiClient.scans.triggerScan(projectId, ".");
      if (res && res.scan_id) {
        setScanSuccess(res.scan_id);
        router.refresh();
        setTimeout(() => {
          router.push(`/dashboard/scans/${res.scan_id}`);
        }, 1200);
      }
    } catch (err) {
      console.error("Failed to trigger scan:", err);
      alert(`Scan failed: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setIsScanning(false);
    }
  };

  return (
    <Button
      variant="default"
      onClick={handleScan}
      disabled={isScanning}
      className="relative transition-all"
    >
      {isScanning ? (
        <>
          <Loader2 className="mr-2 h-4 w-4 animate-spin text-primary-foreground" />
          <span>Running Pipeline...</span>
        </>
      ) : scanSuccess ? (
        <>
          <CheckCircle2 className="mr-2 h-4 w-4 text-emerald-400" />
          <span>Scan Complete!</span>
        </>
      ) : (
        <>
          <Play className="mr-2 h-4 w-4" />
          <span>Scan Now</span>
        </>
      )}
    </Button>
  );
}
