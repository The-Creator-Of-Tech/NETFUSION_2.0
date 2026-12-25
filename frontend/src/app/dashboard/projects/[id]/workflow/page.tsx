import { auth } from "@/lib/auth";
import { redirect } from "next/navigation";
import { Suspense } from "react";
import WorkflowDashboardClient from "@/components/workflow/WorkflowDashboardClient";

interface Props { params: Promise<{ id: string }> }

export default async function WorkflowPage({ params: promisedParams }: Props) {
  const params=await promisedParams;
  const session = await auth();
  if (!session?.user?.id) redirect("/login");
  return (
    <Suspense>
      <WorkflowDashboardClient projectId={params.id} />
    </Suspense>
  );
}
