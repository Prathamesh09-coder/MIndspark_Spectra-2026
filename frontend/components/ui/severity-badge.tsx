import { Badge } from "@/components/ui/badge";

interface SeverityBadgeProps {
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "OK";
}

export function SeverityBadge({ severity }: SeverityBadgeProps) {
  switch (severity) {
    case "CRITICAL":
      return <Badge variant="destructive">Critical</Badge>;
    case "HIGH":
      return <Badge variant="destructive" className="bg-orange-500 hover:bg-orange-600">High</Badge>;
    case "MEDIUM":
      return <Badge variant="default" className="bg-yellow-500 hover:bg-yellow-600 text-black">Medium</Badge>;
    case "LOW":
      return <Badge variant="secondary">Low</Badge>;
    case "OK":
      return <Badge variant="outline" className="text-green-500 border-green-500">OK</Badge>;
    default:
      return <Badge variant="outline">{severity}</Badge>;
  }
}
