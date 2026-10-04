import { getProject, getFindings, getScans } from "@/lib/services";
import { ProjectDetailClientView } from "@/components/chainguard/project-detail-client-view";
import { notFound } from "next/navigation";

export default async function ProjectDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const project = await getProject(id);

  if (!project) {
    notFound();
  }

  const isMS26 =
    project.id.toLowerCase().includes("ms26") ||
    project.id.toLowerCase().includes("cybersecurity-payload") ||
    project.name.toLowerCase().includes("ms26") ||
    project.name.toLowerCase().includes("cybersecurity-payload");

  const projectFindings = await getFindings(id);
  const projectScans = await getScans(id);

  return (
    <ProjectDetailClientView
      project={project}
      isMS26={isMS26}
      initialFindings={projectFindings}
      initialScans={projectScans}
    />
  );
}
