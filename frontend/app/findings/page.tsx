import { getFindings } from "@/lib/services";
import { FindingsClient } from "@/components/chainguard/findings-client";

export default async function FindingsPage() {
  const findings = await getFindings();

  return <FindingsClient initialFindings={findings} />;
}
