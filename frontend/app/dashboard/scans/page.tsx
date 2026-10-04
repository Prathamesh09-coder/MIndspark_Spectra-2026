import { getScans } from "@/lib/services";
import { ScansClient } from "@/components/chainguard/scans-client";

export default async function DashboardScansPage() {
  const scans = await getScans();

  return <ScansClient scans={scans} />;
}
