import { auth } from "@/lib/auth";
import { redirect } from "next/navigation";
import { Suspense } from "react";
import PlaybooksClient from "@/components/workflow/PlaybooksClient";

interface Props { params: Promise<{ id: string }> }

export default async function PlaybooksPage({ params: promisedParams }: Props) {
  const params=await promisedParams;
  const session = await auth();
  if (!session?.user?.id) redirect("/login");
  return (
    <Suspense>
      <PlaybooksClient projectId={params.id} />
    </Suspense>
  );
}
