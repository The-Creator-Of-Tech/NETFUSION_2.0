import { requireProjectPage } from "@/lib/project-page-access";
import { prisma } from "@/lib/prisma";
import { redirect } from "next/navigation";
import NotesClient from "@/components/notes/NotesClient";

interface Props {
  params: Promise<{ id: string }>;
}

export default async function NotesPage({ params: promisedParams }: Props) {
  const params=await promisedParams;
  const {session,role} = await requireProjectPage(params.id);

  const note = await prisma.note.findFirst({
    where: { projectId: params.id },
    include: {
      author: { select: { id: true, name: true } },
    },
    orderBy: { updatedAt: "desc" },
  });

  const serialized = note
    ? {
        id: note.id,
        content: note.content,
        updatedAt: note.updatedAt.toISOString(),
        author: note.author,
      }
    : null;

  return <NotesClient projectId={params.id} initialNote={serialized} editable={role!=="VIEWER"} />;
}
