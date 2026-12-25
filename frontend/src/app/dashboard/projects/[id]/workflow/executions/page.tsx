import { auth } from "@/lib/auth";
import { redirect } from "next/navigation";
import { Suspense } from "react";
import ExecutionPlaybookPickerClient from "@/components/workflow/ExecutionPlaybookPickerClient";

interface Props { params: Promise<{ id: string }> }

export default async function ExecutionsIndexPage({ params: promisedParams }: Props) {
  const params=await promisedParams;
  const session = await auth();
  if (!session?.user?.id) redirect("/login");
  return (
    <Suspense>
      <ExecutionPlaybookPickerClient projectId={params.id} />
    </Suspense>
  );
}
