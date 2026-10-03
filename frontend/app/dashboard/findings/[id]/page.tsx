import { getFinding } from "@/lib/services";
import { FindingDetailView } from "@/components/chainguard/finding-detail-view";
import { notFound } from "next/navigation";

export default async function DashboardFindingDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const finding = await getFinding(id);

  if (!finding) {
    notFound();
  }

  return (
    <div className="max-w-4xl mx-auto py-2">
      <FindingDetailView finding={finding} showBackLink={true} />
    </div>
  );
}
