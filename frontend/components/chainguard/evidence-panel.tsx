import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Evidence } from "@/lib/mock-data";
import { FileCheck, ShieldAlert } from "lucide-react";
import { formatDateTime } from "@/lib/utils";

interface EvidencePanelProps {
  evidence?: Evidence | null;
  className?: string;
}

export function EvidencePanel({ evidence, className }: EvidencePanelProps) {
  if (!evidence) {
    return (
      <Card className={`border-dashed bg-muted/20 ${className || ""}`}>
        <CardContent className="p-6 text-center text-sm text-muted-foreground flex flex-col items-center justify-center gap-2">
          <ShieldAlert className="h-6 w-6 text-muted-foreground/60" />
          <p>No evidence is available for this finding.</p>
          <p className="text-xs text-muted-foreground/75">
            Evidence establishes canonical provenance and grounding across scan artifacts.
          </p>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className={`border border-border/80 bg-card ${className || ""}`}>
      <CardHeader className="bg-muted/30 pb-3 pt-4 border-b border-border/50">
        <div className="flex items-center justify-between">
          <CardTitle className="text-sm font-semibold flex items-center gap-2 tracking-tight">
            <FileCheck className="h-4 w-4 text-primary" />
            Why does ChainGuard believe this?
          </CardTitle>
          <span className="text-xs text-muted-foreground font-mono">
            Canonical Evidence
          </span>
        </div>
      </CardHeader>
      <CardContent className="p-5">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-y-4 gap-x-6 text-sm">
          <div>
            <div className="text-xs font-medium text-muted-foreground mb-1 uppercase tracking-wider">
              Evidence ID
            </div>
            <div className="font-mono text-xs break-all bg-muted/40 p-1.5 rounded border border-border/40 select-all">
              {evidence.id}
            </div>
          </div>

          <div>
            <div className="text-xs font-medium text-muted-foreground mb-1 uppercase tracking-wider">
              Source
            </div>
            <div className="font-mono text-xs text-foreground font-medium">
              {evidence.source}
            </div>
          </div>

          <div>
            <div className="text-xs font-medium text-muted-foreground mb-1 uppercase tracking-wider">
              Scan ID
            </div>
            <div className="font-mono text-xs text-foreground">
              {evidence.scanId}
            </div>
          </div>

          <div>
            <div className="text-xs font-medium text-muted-foreground mb-1 uppercase tracking-wider">
              Project
            </div>
            <div className="text-sm text-foreground">
              {evidence.projectName || evidence.projectId}
            </div>
          </div>

          <div>
            <div className="text-xs font-medium text-muted-foreground mb-1 uppercase tracking-wider">
              Package
            </div>
            <div className="font-mono text-xs text-foreground font-medium">
              {evidence.package}
            </div>
          </div>

          {evidence.version && (
            <div>
              <div className="text-xs font-medium text-muted-foreground mb-1 uppercase tracking-wider">
                Version
              </div>
              <div className="font-mono text-xs text-foreground">
                {evidence.version}
              </div>
            </div>
          )}

          <div>
            <div className="text-xs font-medium text-muted-foreground mb-1 uppercase tracking-wider">
              Vulnerability
            </div>
            <div className="font-mono text-xs text-foreground font-semibold">
              {evidence.vulnerabilityId}
            </div>
          </div>

          <div>
            <div className="text-xs font-medium text-muted-foreground mb-1 uppercase tracking-wider">
              Timestamp
            </div>
            <div className="font-mono text-xs text-muted-foreground" suppressHydrationWarning>
              {formatDateTime(evidence.timestamp)}
            </div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
