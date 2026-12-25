import { prisma } from "./prisma";
export type ProjectRole = "OWNER" | "ANALYST" | "VIEWER";
export async function projectRole(projectId: string, userId: string): Promise<ProjectRole | null> {
  const project = await prisma.project.findUnique({
    where: { id: projectId },
    select: { ownerId: true, members: { where: { userId }, select: { role: true } } },
  });
  if (!project) return null;
  if (project.ownerId === userId) return "OWNER";
  return project.members[0]?.role ?? null;
}
export function canAccessProject(role: ProjectRole | null, operation: "read" | "write" | "owner"): boolean {
  return role !== null && (operation === "read" || (operation === "write" && role !== "VIEWER") || (operation === "owner" && role === "OWNER"));
}
export async function guardProject(projectId: string, userId: string, operation: "read" | "write" | "owner" = "read") {
  return canAccessProject(await projectRole(projectId,userId), operation);
}
