import { requireProjectPage } from "@/lib/project-page-access";
import { prisma } from "@/lib/prisma";
import ScansPageClient from "@/components/ScansPageClient";

export const dynamic = "force-dynamic";

interface Props {
  params: Promise<{ id: string }>;
}

export default async function ProjectScansPage({ params: promisedParams }: Props) {
  const params=await promisedParams;
  const {role} = await requireProjectPage(params.id);

  // Pre-fetch scan history so there's no client-side loading flash
  const scans = await prisma.scan.findMany({
    where: { projectId: params.id },
    orderBy: { createdAt: "desc" },
  });

  const serialized = scans.map((s) => ({
    id:        s.id,
    target:    s.target,
    results:   s.results as { target: string; profile?: string; ports: { port: number; state: string; service: string }[] },
    createdAt: s.createdAt.toISOString(),
  }));

  return (
    <ScansPageClient
      projectId={params.id}
      editable={role!=="VIEWER"}
      offline={process.env.NETFUSION_LAUNCH_PROFILE==="offline"}
      initialScans={serialized}
    />
  );
}
