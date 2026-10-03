"use client";

import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { SecurityTimelineEvent } from "@/lib/mock-data";
import { formatDateTime } from "@/lib/utils";
import {
  History,
  Activity,
  Brain,
  Wrench,
  GitBranch,
  PlayCircle,
  ShieldCheck,
  ShieldAlert,
  CheckCircle2,
  FileText,
  Clock
} from "lucide-react";

interface SecurityTimelineProps {
  events: SecurityTimelineEvent[];
  title?: string;
  description?: string;
  showCardWrapper?: boolean;
}

export function SecurityTimeline({
  events,
  title = "Security Audit Timeline",
  description = "Chronological audit trail of scan discovery, risk evaluation, remediation, and verification.",
  showCardWrapper = true,
}: SecurityTimelineProps) {
  const getEventIcon = (eventType: SecurityTimelineEvent["eventType"], status: SecurityTimelineEvent["status"]) => {
    switch (eventType) {
      case "SCAN_DISCOVERY":
        return <Activity className="h-3.5 w-3.5 text-blue-500" />;
      case "RISK_ANALYZED":
        return <Brain className="h-3.5 w-3.5 text-amber-500" />;
      case "REMEDIATION_PROPOSED":
        return <Wrench className="h-3.5 w-3.5 text-primary" />;
      case "FIX_APPLIED":
        return <GitBranch className="h-3.5 w-3.5 text-indigo-500" />;
      case "VERIFICATION_RUN":
        return <PlayCircle className="h-3.5 w-3.5 text-sky-500" />;
      case "VERIFICATION_RESULT":
        return status === "SUCCESS" ? (
          <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
        ) : (
          <ShieldAlert className="h-3.5 w-3.5 text-destructive" />
        );
      case "STATUS_CHANGED":
        return <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />;
      default:
        return <Clock className="h-3.5 w-3.5 text-muted-foreground" />;
    }
  };

  const getStatusBadgeVariant = (status: SecurityTimelineEvent["status"]) => {
    switch (status) {
      case "CRITICAL":
        return "destructive";
      case "WARNING":
        return "secondary";
      case "SUCCESS":
        return "default";
      case "INFO":
      default:
        return "outline";
    }
  };

  const content = (
    <div className="relative pl-6 space-y-6 before:absolute before:left-2.5 before:top-2 before:bottom-2 before:w-0.5 before:bg-border/70">
      {events.map((evt, idx) => (
        <div key={evt.id || idx} className="relative group">
          {/* Circle indicator on timeline line */}
          <div className="absolute -left-6 top-1 flex items-center justify-center w-5 h-5 rounded-full bg-background border border-border/80 shadow-xs ring-4 ring-background">
            {getEventIcon(evt.eventType, evt.status)}
          </div>

          <div className="rounded-md border border-border/60 bg-card p-3.5 space-y-2 hover:border-border transition-colors">
            {/* Header: Title + Actor + Timestamp */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1.5">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="font-semibold text-xs text-foreground">
                  {evt.title}
                </span>
                <Badge
                  variant={getStatusBadgeVariant(evt.status)}
                  className="text-[9px] uppercase font-mono px-1.5 py-0"
                >
                  {evt.eventType.replace(/_/g, " ")}
                </Badge>
              </div>
              <div className="text-[11px] font-mono text-muted-foreground" suppressHydrationWarning>
                {formatDateTime(evt.timestamp)}
              </div>
            </div>

            {/* Description */}
            <p className="text-xs text-muted-foreground leading-relaxed">
              {evt.description}
            </p>

            {/* Metadata & Actor */}
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1.5 border-t border-border/40 text-[11px]">
              <div className="text-muted-foreground">
                Engine: <strong className="text-foreground font-mono">{evt.actor}</strong>
              </div>

              {evt.metadata && Object.keys(evt.metadata).length > 0 && (
                <div className="flex flex-wrap gap-1 font-mono text-[10px]">
                  {Object.entries(evt.metadata).map(([k, v]) => (
                    <span
                      key={k}
                      className="bg-muted px-1.5 py-0.5 rounded text-muted-foreground border border-border/40"
                    >
                      {k}: <span className="text-foreground font-medium">{String(v)}</span>
                    </span>
                  ))}
                </div>
              )}
            </div>

            {/* Evidence Link */}
            {evt.evidenceReference && (
              <div className="text-[11px] font-mono text-muted-foreground bg-muted/30 px-2 py-1 rounded border border-border/30 flex items-center gap-1.5">
                <FileText className="h-3 w-3 text-primary shrink-0" />
                <span className="truncate">Evidence: {evt.evidenceReference}</span>
              </div>
            )}
          </div>
        </div>
      ))}
    </div>
  );

  if (!showCardWrapper) {
    return content;
  }

  return (
    <Card className="border-border/70">
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between">
          <div>
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <History className="h-4 w-4 text-primary" />
              {title}
            </CardTitle>
            <CardDescription className="text-xs">
              {description}
            </CardDescription>
          </div>
          <Badge variant="outline" className="text-[10px] font-mono">
            {events.length} Events
          </Badge>
        </div>
      </CardHeader>
      <CardContent>{content}</CardContent>
    </Card>
  );
}
