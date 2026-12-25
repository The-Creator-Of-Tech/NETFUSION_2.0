import { auth } from "@/lib/auth";
import { redirect } from "next/navigation";
import { Suspense } from "react";
import CveClient from "@/components/knowledge/CveClient";

interface Props { params: Promise<{ id: string }> }

export default async function CvePage({ params: promisedParams }: Props) {
  const params=await promisedParams;
  const session = await auth();
  if (!session?.user?.id) redirect("/login");
  return (
    <Suspense>
      <CveClient projectId={params.id} />
    </Suspense>
  );
}
