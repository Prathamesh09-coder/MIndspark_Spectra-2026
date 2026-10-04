import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { SeverityBadge } from "@/components/ui/severity-badge";
import { StatusBadge } from "@/components/ui/status-badge";
import { getProject, getFindings, getScans } from "@/lib/services";
import { FindingsClient } from "@/components/chainguard/findings-client";
import { ScansClient } from "@/components/chainguard/scans-client";
import { ScanNowButton } from "@/components/chainguard/scan-now-button";
import { ExportPdfButton } from "@/components/chainguard/export-pdf-button";
import { Badge } from "@/components/ui/badge";
import { Github } from "lucide-react";
import Link from "next/link";
import { notFound } from "next/navigation";

export default async function ProjectDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const project = await getProject(id);
  
  if (!project) {
    notFound();
  }

  const projectFindings = await getFindings(id);
  const projectScans = await getScans(id);

  // Group findings into unique SBOM dependencies
  const severityRank: Record<string, number> = {
    LOW: 1,
    MEDIUM: 2,
    HIGH: 3,
    CRITICAL: 4,
  };

  const dependencyMap = new Map<string, {
    package: string;
    version: string;
    ecosystem: string;
    findings: typeof projectFindings;
    highestSeverity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  }>();

  for (const finding of projectFindings) {
    const key = `${finding.package}@${finding.version}`;
    if (!dependencyMap.has(key)) {
      dependencyMap.set(key, {
        package: finding.package,
        version: finding.version,
        ecosystem: project.ecosystem,
        findings: [],
        highestSeverity: finding.severity,
      });
    }
    const entry = dependencyMap.get(key)!;
    entry.findings.push(finding);
    if ((severityRank[finding.severity] || 0) > (severityRank[entry.highestSeverity] || 0)) {
      entry.highestSeverity = finding.severity;
    }
  }

  const dependencies = Array.from(dependencyMap.values()).sort(
    (a, b) => (severityRank[b.highestSeverity] || 0) - (severityRank[a.highestSeverity] || 0)
  );

  return (
    <div className="space-y-8 flex flex-col h-full">
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4">
        <div>
          <div className="flex items-center gap-3 mb-2">
            <h1 className="text-3xl font-display font-bold tracking-tight">{project.name}</h1>
            <SeverityBadge severity={project.riskStatus} />
          </div>
          <div className="flex items-center gap-2 text-sm text-muted-foreground font-mono">
            <Github className="h-4 w-4" />
            {project.source}
          </div>
        </div>
        <div className="flex items-center gap-3">
          <ExportPdfButton projectId={project.id} projectName={project.name} />
          <ScanNowButton projectId={project.id} projectSource={project.source} />
        </div>
      </div>

      <Tabs defaultValue="overview" className="w-full">
        <TabsList className="mb-4">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="findings">Findings ({project.findingsCount})</TabsTrigger>
          <TabsTrigger value="dependencies">Dependencies ({dependencies.length})</TabsTrigger>
          <TabsTrigger value="scans">Scans</TabsTrigger>
        </TabsList>
        
        <TabsContent value="overview" className="space-y-4">
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground">Ecosystem</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold">{project.ecosystem}</div>
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground">Total Findings</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold">{project.findingsCount}</div>
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground">Latest Scan</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-lg font-medium">
                  {project.latestScanTime ? new Date(project.latestScanTime).toLocaleDateString() : "Never"}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
        
        <TabsContent value="findings" className="space-y-4">
          <FindingsClient initialFindings={projectFindings} />
        </TabsContent>
        
        <TabsContent value="dependencies" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-base font-semibold">Project Dependencies & SBOM Evidence</CardTitle>
              <CardDescription>
                Canonical Member 1 inventory discovered from project manifests ({dependencies.length} unique packages).
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Package</TableHead>
                    <TableHead>Version</TableHead>
                    <TableHead>Ecosystem</TableHead>
                    <TableHead>Identified Vulnerabilities</TableHead>
                    <TableHead>Highest Severity</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {dependencies.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} className="text-center py-6 text-muted-foreground">
                        No vulnerable dependencies detected. Dependency tree is clean.
                      </TableCell>
                    </TableRow>
                  ) : (
                    dependencies.map((dep) => (
                      <TableRow key={`${dep.package}@${dep.version}`}>
                        <TableCell className="font-mono text-sm font-semibold">{dep.package}</TableCell>
                        <TableCell className="font-mono text-xs">{dep.version}</TableCell>
                        <TableCell>{dep.ecosystem}</TableCell>
                        <TableCell>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge variant="outline" className="text-xs font-mono font-medium">
                              {dep.findings.length} {dep.findings.length === 1 ? "CVE" : "CVEs"}
                            </Badge>
                            {dep.findings.map((f) => (
                              <Link
                                key={f.id}
                                href={`/dashboard/findings/${f.id}`}
                                className="inline-flex items-center text-xs font-mono px-2 py-0.5 rounded bg-muted hover:bg-muted/80 text-foreground transition-colors border"
                              >
                                {f.vulnerabilityId || f.id}
                              </Link>
                            ))}
                          </div>
                        </TableCell>
                        <TableCell>
                          <SeverityBadge severity={dep.highestSeverity} />
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>
        
        <TabsContent value="scans" className="space-y-4">
          <ScansClient scans={projectScans} />
        </TabsContent>
      </Tabs>
    </div>
  );
}
