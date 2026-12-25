import { auth } from "@/lib/auth";
import { redirect } from "next/navigation";
import { Suspense } from "react";
import IocClient from "@/components/knowledge/IocClient";

interface Props { params: Promise<{ id: string }> }

export default async function IocPage({ params: promisedParams }: Props) {
  const params=await promisedParams;
  const session = await auth();
  if (!session?.user?.id) redirect("/login");
  return (
    <Suspense>
      <IocClient projectId={params.id} />
    </Suspense>
  );
}
