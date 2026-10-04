"use client";

import { Scan } from "@/lib/mock-data";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { StatusBadge } from "@/components/ui/status-badge";
import { Button } from "@/components/ui/button";
import { Activity } from "lucide-react";
import Link from "next/link";
import { formatDateTime } from "@/lib/utils";

interface ScansClientProps {
  scans: Scan[];
}

export function ScansClient({ scans }: ScansClientProps) {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4">
        <div>
          <h1 className="text-3xl font-display font-bold tracking-tight">Scans</h1>
          <p className="text-muted-foreground mt-1 text-sm">
            Track security analysis across your projects.
          </p>
        </div>
        <div className="text-xs text-muted-foreground font-mono bg-muted/60 px-3 py-1.5 rounded border">
          {scans.length} scans recorded
        </div>
      </div>

      <Card>
        <CardHeader className="border-b pb-4">
          <CardTitle className="text-base font-semibold">Security Scans</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow className="bg-muted/40 hover:bg-muted/40">
                  <TableHead className="pl-6 w-[140px]">Scan ID</TableHead>
                  <TableHead className="w-[180px]">Project</TableHead>
                  <TableHead className="w-[180px]">Started</TableHead>
                  <TableHead className="w-[180px]">Completed</TableHead>
                  <TableHead className="w-[140px]">Status</TableHead>
                  <TableHead className="w-[140px]">Coverage</TableHead>
                  <TableHead className="w-[100px]">Findings</TableHead>
                  <TableHead className="text-right pr-6 w-[100px]">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {scans.length === 0 ? (
                  <TableRow>
                    <TableCell
                      colSpan={8}
                      className="h-36 text-center text-muted-foreground"
                    >
                      <div className="flex flex-col items-center justify-center gap-2">
                        <Activity className="h-6 w-6 text-muted-foreground/60" />
                        <p className="text-sm font-medium">No scans yet.</p>
                        <p className="text-xs text-muted-foreground">
                          Scan executions will appear here once executed.
                        </p>
                      </div>
                    </TableCell>
                  </TableRow>
                ) : (
                  scans.map((scan) => (
                    <TableRow key={scan.id} className="hover:bg-muted/40 transition-colors">
                      <TableCell className="pl-6 font-mono text-xs font-semibold text-primary">
                        <Link href={`/scans/${scan.id}`} className="hover:underline">
                          {scan.id}
                        </Link>
                      </TableCell>
                      <TableCell className="text-xs font-medium">
                        <Link
                          href={`/dashboard/projects/${scan.projectId}`}
                          className="hover:underline text-foreground"
                        >
                          {scan.projectName || scan.projectId}
                        </Link>
                      </TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground" suppressHydrationWarning>
                        {formatDateTime(scan.startedAt)}
                      </TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground" suppressHydrationWarning>
                        {scan.completedAt ? formatDateTime(scan.completedAt) : "In Progress"}
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={scan.status} />
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={scan.coverage} />
                      </TableCell>
                      <TableCell className="font-mono text-xs font-medium">
                        {scan.findingsCount}
                      </TableCell>
                      <TableCell className="text-right pr-6">
                        <Button variant="ghost" size="sm" asChild className="h-7 text-xs">
                          <Link href={`/scans/${scan.id}`}>Details</Link>
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
