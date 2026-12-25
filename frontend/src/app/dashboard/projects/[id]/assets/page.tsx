import { requireProjectPage } from "@/lib/project-page-access";
import { prisma } from "@/lib/prisma";
import { redirect } from "next/navigation";
import { Suspense } from "react";
import AssetsClient from "@/components/assets/AssetsClient";

interface Props {
  params: Promise<{ id: string }>;
}

export default async function AssetsPage({ params: promisedParams }: Props) {
  const params=await promisedParams;
  const {session,role} = await requireProjectPage(params.id);

  const assets = await prisma.asset.findMany({
    where: { projectId: params.id },
    include: { _count: { select: { findings: true } } },
    orderBy: { createdAt: "desc" },
  });

  const serialized = assets.map((a) => ({
    ...a,
    tags: Array.isArray(a.tags) ? (a.tags as string[]) : [],
    createdAt: a.createdAt.toISOString(),
    updatedAt: a.updatedAt.toISOString(),
  }));

  return (
    <Suspense>
      <AssetsClient projectId={params.id} initialAssets={serialized} />
    </Suspense>
  );
}
