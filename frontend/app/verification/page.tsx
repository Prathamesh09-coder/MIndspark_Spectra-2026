import { getVerifications, getSecurityTimeline } from "@/lib/services";
import { VerificationClient } from "@/components/chainguard/verification-client";

export default async function VerificationPage({
  searchParams,
}: {
  searchParams: Promise<{ findingId?: string }>;
}) {
  const params = await searchParams;
  const verifications = await getVerifications();
  const timelineEvents = await getSecurityTimeline();

  return (
    <VerificationClient
      verifications={verifications}
      timelineEvents={timelineEvents}
      initialFindingId={params?.findingId}
    />
  );
}
