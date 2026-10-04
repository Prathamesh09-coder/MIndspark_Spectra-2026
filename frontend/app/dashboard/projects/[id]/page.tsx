import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { SeverityBadge } from "@/components/ui/severity-badge";
import { StatusBadge } from "@/components/ui/status-badge";
import { getProject, getFindings, getScans } from "@/lib/services";
import { FindingsClient } from "@/components/chainguard/findings-client";
import { ScansClient } from "@/components/chainguard/scans-client";
import { Button } from "@/components/ui/button";
import { Play, Github } from "lucide-react";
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
        <div className="flex gap-2">
          <Button variant="default">
            <Play className="mr-2 h-4 w-4" />
            Scan Now
          </Button>
        </div>
      </div>

      <Tabs defaultValue="overview" className="w-full">
        <TabsList className="mb-4">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="findings">Findings ({project.findingsCount})</TabsTrigger>
          <TabsTrigger value="dependencies">Dependencies</TabsTrigger>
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
                Canonical Member 1 inventory discovered from project manifests.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Package</TableHead>
                    <TableHead>Version</TableHead>
                    <TableHead>Ecosystem</TableHead>
                    <TableHead>Vulnerability Status</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {projectFindings.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={4} className="text-center py-6 text-muted-foreground">
                        No vulnerable dependencies detected. Dependency tree is clean.
                      </TableCell>
                    </TableRow>
                  ) : (
                    projectFindings.map((f) => (
                      <TableRow key={f.id}>
                        <TableCell className="font-mono text-xs font-semibold">{f.package}</TableCell>
                        <TableCell className="font-mono text-xs">{f.version}</TableCell>
                        <TableCell>{project.ecosystem}</TableCell>
                        <TableCell>
                          <SeverityBadge severity={f.severity} />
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
