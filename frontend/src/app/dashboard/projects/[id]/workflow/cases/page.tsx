import { auth } from "@/lib/auth";
import { redirect } from "next/navigation";
import { Suspense } from "react";
import CaseFlowClient from "@/components/workflow/CaseFlowClient";

interface Props { params: Promise<{ id: string }> }

export default async function CasesPage({ params: promisedParams }: Props) {
  const params=await promisedParams;
  const session = await auth();
  if (!session?.user?.id) redirect("/login");
  return (
    <Suspense>
      <CaseFlowClient projectId={params.id} />
    </Suspense>
  );
}
