import { auth } from "@/lib/auth";
import { redirect } from "next/navigation";
import TrafficPanel from "@/components/project/TrafficPanel";

interface Props {
  params: Promise<{ id: string }>;
}

export default async function ProjectTrafficPage({ params: promisedParams }: Props) {
  const params=await promisedParams;
  const session = await auth();
  if (!session?.user?.id) redirect("/login");

  return <TrafficPanel projectId={params.id} />;
}
