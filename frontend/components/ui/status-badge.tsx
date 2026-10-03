import { Badge } from "@/components/ui/badge";

export type AllowedBadgeStatus =
  | "OK"
  | "REACHABLE"
  | "UNREACHABLE"
  | "PARTIAL"
  | "UNAVAILABLE"
  | "SKIPPED_OFFLINE"
  | "UNKNOWN"
  | "COMPLETED"
  | "PARTIAL_SUCCESS"
  | "FAILED"
  | "IN_PROGRESS"
  | "OPEN"
  | "RESOLVED"
  | "IGNORED";

interface StatusBadgeProps {
  status: AllowedBadgeStatus | string;
  className?: string;
}

export function StatusBadge({ status, className }: StatusBadgeProps) {
  switch (status) {
    case "REACHABLE":
      return (
        <Badge
          variant="outline"
          className={`text-red-500 border-red-500/50 bg-red-500/10 font-mono text-xs ${className || ""}`}
        >
          REACHABLE
        </Badge>
      );
    case "UNREACHABLE":
      return (
        <Badge
          variant="outline"
          className={`text-emerald-500 border-emerald-500/50 bg-emerald-500/10 font-mono text-xs ${className || ""}`}
        >
          UNREACHABLE
        </Badge>
      );
    case "PARTIAL":
    case "PARTIAL_SUCCESS":
      return (
        <Badge
          variant="outline"
          className={`text-amber-500 border-amber-500/50 bg-amber-500/10 font-mono text-xs ${className || ""}`}
        >
          {status}
        </Badge>
      );
    case "UNKNOWN":
    case "UNAVAILABLE":
    case "SKIPPED_OFFLINE":
      return (
        <Badge
          variant="outline"
          className={`text-muted-foreground border-muted-foreground/30 bg-muted/40 font-mono text-xs ${className || ""}`}
        >
          {status}
        </Badge>
      );
    case "OK":
    case "COMPLETED":
    case "RESOLVED":
      return (
        <Badge
          variant="outline"
          className={`text-green-500 border-green-500/50 bg-green-500/10 font-mono text-xs ${className || ""}`}
        >
          {status}
        </Badge>
      );
    case "FAILED":
    case "OPEN":
      return (
        <Badge
          variant="outline"
          className={`text-red-500 border-red-500/50 bg-red-500/10 font-mono text-xs ${className || ""}`}
        >
          {status}
        </Badge>
      );
    case "IN_PROGRESS":
      return (
        <Badge
          variant="outline"
          className={`text-blue-500 border-blue-500/50 bg-blue-500/10 font-mono text-xs ${className || ""}`}
        >
          {status}
        </Badge>
      );
    case "IGNORED":
      return (
        <Badge
          variant="outline"
          className={`text-slate-400 border-slate-600 bg-slate-800/20 font-mono text-xs ${className || ""}`}
        >
          IGNORED
        </Badge>
      );
    default:
      return (
        <Badge variant="outline" className={`font-mono text-xs ${className || ""}`}>
          {status}
        </Badge>
      );
  }
}
