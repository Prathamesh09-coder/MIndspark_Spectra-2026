import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { SeverityBadge } from "@/components/ui/severity-badge";
import { getProjects } from "@/lib/services";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { Search, FolderGit2 } from "lucide-react";
import { Input } from "@/components/ui/input";
import { formatDateTime } from "@/lib/utils";

import { AddProjectDialog } from "@/components/chainguard/add-project-dialog";

export default async function ProjectsPage() {
  const projects = await getProjects();

  return (
    <div className="space-y-8 flex flex-col h-full">
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4">
        <div>
          <h1 className="text-3xl font-display font-bold tracking-tight">Projects</h1>
          <p className="text-muted-foreground mt-2">Manage and monitor your repositories.</p>
        </div>
        <AddProjectDialog />
      </div>

      <Card className="flex-1">
        <CardHeader className="flex flex-row items-center justify-between border-b pb-4">
          <CardTitle>All Projects</CardTitle>
          <div className="relative w-64">
            <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              type="search"
              placeholder="Search projects..."
              className="pl-8"
            />
          </div>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="pl-6">Project Name</TableHead>
                <TableHead>Ecosystem</TableHead>
                <TableHead>Latest Scan</TableHead>
                <TableHead>Findings</TableHead>
                <TableHead>Risk Status</TableHead>
                <TableHead className="text-right pr-6">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {projects.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="h-48 text-center">
                    <div className="flex flex-col items-center justify-center">
                      <div className="text-lg font-medium">No projects yet.</div>
                      <div className="text-sm text-muted-foreground mt-1">Projects will appear here after they are added to ChainGuard.</div>
                    </div>
                  </TableCell>
                </TableRow>
              ) : (
                projects.map((project) => (
                  <TableRow key={project.id}>
                    <TableCell className="pl-6 font-medium">
                      <Link href={`/dashboard/projects/${project.id}`} className="hover:underline">
                        {project.name}
                      </Link>
                      <div className="text-xs text-muted-foreground font-mono mt-1">{project.source}</div>
                    </TableCell>
                    <TableCell>{project.ecosystem}</TableCell>
                    <TableCell suppressHydrationWarning>
                      {project.latestScanTime ? formatDateTime(project.latestScanTime) : "Never"}
                    </TableCell>
                    <TableCell>{project.findingsCount}</TableCell>
                    <TableCell><SeverityBadge severity={project.riskStatus} /></TableCell>
                    <TableCell className="text-right pr-6">
                      <Button variant="outline" size="sm" asChild>
                        <Link href={`/dashboard/projects/${project.id}`}>View</Link>
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
