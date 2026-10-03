"use client";

import { useState, useMemo } from "react";
import { Finding, FindingDetail } from "@/lib/mock-data";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { SeverityBadge } from "@/components/ui/severity-badge";
import { StatusBadge } from "@/components/ui/status-badge";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
  SheetDescription,
} from "@/components/ui/sheet";
import { FindingDetailView } from "@/components/chainguard/finding-detail-view";
import { Search, ShieldAlert, ArrowUpDown } from "lucide-react";
import { getFinding } from "@/lib/services";

interface FindingsClientProps {
  initialFindings: Finding[];
}

export function FindingsClient({ initialFindings }: FindingsClientProps) {
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [statusFilter, setStatusFilter] = useState<string>("ALL");
  const [selectedFinding, setSelectedFinding] = useState<FindingDetail | null>(null);
  const [isSheetOpen, setIsSheetOpen] = useState(false);
  const [isLoadingDetail, setIsLoadingDetail] = useState(false);

  const filteredFindings = useMemo(() => {
    return initialFindings.filter((finding) => {
      const matchesSearch =
        search === "" ||
        finding.vulnerabilityId.toLowerCase().includes(search.toLowerCase()) ||
        finding.package.toLowerCase().includes(search.toLowerCase()) ||
        (finding.projectName &&
          finding.projectName.toLowerCase().includes(search.toLowerCase()));

      const matchesSeverity =
        severityFilter === "ALL" || finding.severity === severityFilter;

      const matchesStatus =
        statusFilter === "ALL" || finding.status === statusFilter;

      return matchesSearch && matchesSeverity && matchesStatus;
    });
  }, [initialFindings, search, severityFilter, statusFilter]);

  const handleRowClick = async (finding: Finding) => {
    setIsLoadingDetail(true);
    setIsSheetOpen(true);
    try {
      const detailed = await getFinding(finding.id);
      setSelectedFinding(detailed || { ...finding, evidence: null });
    } catch {
      setSelectedFinding({ ...finding, evidence: null });
    } finally {
      setIsLoadingDetail(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4">
        <div>
          <h1 className="text-3xl font-display font-bold tracking-tight">Findings</h1>
          <p className="text-muted-foreground mt-1 text-sm">
            Review vulnerabilities across your projects.
          </p>
        </div>
        <div className="text-xs text-muted-foreground font-mono bg-muted/60 px-3 py-1.5 rounded border">
          {filteredFindings.length} of {initialFindings.length} findings displayed
        </div>
      </div>

      <Card>
        <CardHeader className="border-b pb-4">
          <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-4">
            <CardTitle className="text-base font-semibold">Vulnerabilities</CardTitle>

            {/* Simple Filters: Search, Severity, Status */}
            <div className="flex flex-wrap items-center gap-3">
              <div className="relative min-w-[220px] flex-1 sm:flex-initial">
                <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
                <Input
                  type="search"
                  placeholder="Search CVE, package, project..."
                  className="pl-8 h-9 text-xs"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>

              {/* Severity Filter */}
              <Select value={severityFilter} onValueChange={setSeverityFilter}>
                <SelectTrigger className="w-[140px] h-9 text-xs">
                  <SelectValue placeholder="Severity" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="ALL">All Severities</SelectItem>
                  <SelectItem value="CRITICAL">Critical</SelectItem>
                  <SelectItem value="HIGH">High</SelectItem>
                  <SelectItem value="MEDIUM">Medium</SelectItem>
                  <SelectItem value="LOW">Low</SelectItem>
                </SelectContent>
              </Select>

              {/* Status Filter */}
              <Select value={statusFilter} onValueChange={setStatusFilter}>
                <SelectTrigger className="w-[130px] h-9 text-xs">
                  <SelectValue placeholder="Status" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="ALL">All Statuses</SelectItem>
                  <SelectItem value="OPEN">Open</SelectItem>
                  <SelectItem value="RESOLVED">Resolved</SelectItem>
                  <SelectItem value="IGNORED">Ignored</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        </CardHeader>

        <CardContent className="p-0">
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow className="bg-muted/40 hover:bg-muted/40">
                  <TableHead className="pl-6 w-[110px]">Severity</TableHead>
                  <TableHead className="w-[150px]">Vulnerability</TableHead>
                  <TableHead className="w-[180px]">Package</TableHead>
                  <TableHead className="w-[110px]">Version</TableHead>
                  <TableHead className="w-[140px]">Reachability</TableHead>
                  <TableHead className="min-w-[220px]">Risk</TableHead>
                  <TableHead className="w-[100px] text-right pr-6">Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filteredFindings.length === 0 ? (
                  <TableRow>
                    <TableCell
                      colSpan={7}
                      className="h-40 text-center text-muted-foreground"
                    >
                      <div className="flex flex-col items-center justify-center gap-2">
                        <ShieldAlert className="h-6 w-6 text-muted-foreground/60" />
                        <p className="text-sm font-medium">No findings found.</p>
                        <p className="text-xs text-muted-foreground">
                          Try adjusting your search terms or filters.
                        </p>
                      </div>
                    </TableCell>
                  </TableRow>
                ) : (
                  filteredFindings.map((finding) => (
                    <TableRow
                      key={finding.id}
                      onClick={() => handleRowClick(finding)}
                      className="cursor-pointer hover:bg-muted/50 transition-colors"
                    >
                      <TableCell className="pl-6">
                        <SeverityBadge severity={finding.severity} />
                      </TableCell>
                      <TableCell className="font-mono text-xs font-semibold text-primary">
                        {finding.vulnerabilityId}
                      </TableCell>
                      <TableCell className="font-mono text-xs text-foreground">
                        {finding.package}
                      </TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground">
                        {finding.version}
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={finding.reachability} />
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground line-clamp-1 max-w-[280px]">
                        {finding.risk}
                      </TableCell>
                      <TableCell className="text-right pr-6">
                        <StatusBadge status={finding.status} />
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      {/* shadcn Sheet for Quick Finding Detail Inspection */}
      <Sheet open={isSheetOpen} onOpenChange={setIsSheetOpen}>
        <SheetContent
          side="right"
          className="w-full sm:max-w-2xl overflow-y-auto p-6"
        >
          <SheetHeader className="p-0 pb-4 border-b">
            <SheetTitle className="text-base font-semibold">
              Finding Inspection
            </SheetTitle>
            <SheetDescription className="text-xs text-muted-foreground">
              Detailed vulnerability metadata, reachability state, and canonical evidence.
            </SheetDescription>
          </SheetHeader>

          <div className="py-4">
            {isLoadingDetail ? (
              <div className="space-y-4 py-8">
                <div className="h-6 w-48 bg-muted animate-pulse rounded" />
                <div className="h-24 w-full bg-muted animate-pulse rounded" />
                <div className="h-32 w-full bg-muted animate-pulse rounded" />
              </div>
            ) : selectedFinding ? (
              <FindingDetailView finding={selectedFinding} />
            ) : (
              <div className="py-12 text-center text-sm text-muted-foreground">
                Unable to load finding details.
              </div>
            )}
          </div>
        </SheetContent>
      </Sheet>
    </div>
  );
}
