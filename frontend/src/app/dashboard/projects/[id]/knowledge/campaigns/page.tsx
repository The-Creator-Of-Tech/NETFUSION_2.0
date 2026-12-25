import { auth } from "@/lib/auth";
import { redirect } from "next/navigation";
import { Suspense } from "react";
import CampaignsClient from "@/components/knowledge/CampaignsClient";

interface Props { params: Promise<{ id: string }> }

export default async function CampaignsPage({ params: promisedParams }: Props) {
  const params=await promisedParams;
  const session = await auth();
  if (!session?.user?.id) redirect("/login");
  return (
    <Suspense>
      <CampaignsClient projectId={params.id} />
    </Suspense>
  );
}
