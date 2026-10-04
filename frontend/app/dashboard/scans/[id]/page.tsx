import { getScan, getScanFindings } from "@/lib/services";
import { ScanDetailView } from "@/components/chainguard/scan-detail-view";
import { notFound } from "next/navigation";

export default async function DashboardScanDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const scan = await getScan(id);

  if (!scan) {
    notFound();
  }

  const findings = await getScanFindings(id);

  return <ScanDetailView scan={scan} findings={findings} />;
}
