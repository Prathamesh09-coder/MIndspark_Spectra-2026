import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { SeverityBadge } from "@/components/ui/severity-badge";
import { StatusBadge } from "@/components/ui/status-badge";
import { getDashboardStats, getFindings, getScans, getProject, getProjects } from "@/lib/services";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { ArrowRight, Activity, ShieldAlert, CheckCircle2 } from "lucide-react";
import { formatDateTime } from "@/lib/utils";

export default async function DashboardPage() {
  const stats = await getDashboardStats();
  const scans = await getScans();
  const projects = await getProjects();
  const cleanProjectsCount = projects.filter((p) => p.findingsCount === 0).length;
  const latestScan = scans[0];
  const projectForScan = latestScan ? await getProject(latestScan.projectId) : null;
  const findings = await getFindings();
  const priorityFindings = findings.slice(0, 3); // top 3

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-3xl font-display font-bold tracking-tight">Security Overview</h1>
        <p className="text-muted-foreground mt-2">Understand your software supply-chain security at a glance.</p>
      </div>

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Critical Findings</CardTitle>
            <ShieldAlert className="h-4 w-4 text-destructive" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{stats.critical}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">High Findings</CardTitle>
            <ShieldAlert className="h-4 w-4 text-orange-500" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{stats.high}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Medium Findings</CardTitle>
            <ShieldAlert className="h-4 w-4 text-yellow-500" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{stats.medium}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Clean Projects</CardTitle>
            <CheckCircle2 className="h-4 w-4 text-green-500" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{cleanProjectsCount}</div>
            <p className="text-xs text-muted-foreground mt-1">{cleanProjectsCount} of {projects.length} clean</p>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-7">
        <Card className="lg:col-span-4">
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Priority Findings</CardTitle>
              <CardDescription>Most critical vulnerabilities demanding immediate action.</CardDescription>
            </div>
            <Button variant="ghost" size="sm" asChild>
              <Link href="/dashboard/findings">View All <ArrowRight className="ml-2 h-4 w-4" /></Link>
            </Button>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Severity</TableHead>
                  <TableHead>Vulnerability</TableHead>
                  <TableHead>Package</TableHead>
                  <TableHead>Reachability</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {priorityFindings.map((finding) => (
                  <TableRow key={finding.id}>
                    <TableCell><SeverityBadge severity={finding.severity} /></TableCell>
                    <TableCell className="font-medium">{finding.vulnerabilityId}</TableCell>
                    <TableCell className="font-mono text-xs">{finding.package}@{finding.version}</TableCell>
                    <TableCell><StatusBadge status={finding.reachability} /></TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        <Card className="lg:col-span-3">
          <CardHeader>
            <CardTitle>Latest Scan</CardTitle>
            <CardDescription>Results from the most recent analysis.</CardDescription>
          </CardHeader>
          <CardContent>
            {latestScan ? (
              <div className="space-y-4">
                <div className="flex justify-between items-center pb-4 border-b">
                  <div className="text-sm text-muted-foreground">Project</div>
                  <div className="font-medium">{projectForScan?.name || latestScan.projectId}</div>
                </div>
                <div className="flex justify-between items-center pb-4 border-b">
                  <div className="text-sm text-muted-foreground">Status</div>
                  <StatusBadge status={latestScan.status} />
                </div>
                <div className="flex justify-between items-center pb-4 border-b">
                  <div className="text-sm text-muted-foreground">Coverage</div>
                  <StatusBadge status={latestScan.coverage} />
                </div>
                <div className="flex justify-between items-center pb-4 border-b">
                  <div className="text-sm text-muted-foreground">Completed At</div>
                  <div className="text-sm" suppressHydrationWarning>{formatDateTime(latestScan.completedAt)}</div>
                </div>
                <Button className="w-full" variant="outline" asChild>
                  <Link href={`/dashboard/scans/${latestScan.id}`}>View Scan Details</Link>
                </Button>
              </div>
            ) : (
              <div className="text-center py-6 text-muted-foreground">
                No scans available.
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
