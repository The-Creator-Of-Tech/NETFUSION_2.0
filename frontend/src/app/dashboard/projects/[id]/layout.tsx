import { prisma } from "@/lib/prisma";
import { redirect } from "next/navigation";
import ProjectShell from "@/components/project/ProjectShell";
import { requireProjectPage } from "@/lib/project-page-access";
export default async function ProjectLayout({children,params}:{children:React.ReactNode;params:Promise<{id:string}>}){
 const {id}=await params;const {session,role}=await requireProjectPage(id);
 const project=await prisma.project.findUnique({where:{id},select:{id:true,name:true,description:true}});
 if(!project)redirect("/dashboard?error=not_found");
 return <ProjectShell project={project} currentUser={{id:session.user.id,name:session.user.name??"",role:session.user.role??"ANALYST",projectRole:role}}>{children}</ProjectShell>;
}
