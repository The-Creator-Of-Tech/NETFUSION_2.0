import { auth } from "@/lib/auth";
import { projectRole } from "@/lib/project-access";
import { redirect } from "next/navigation";
export async function requireProjectPage(projectId:string){
 const session=await auth();
 if(!session?.user?.id)redirect("/login");
 const role=await projectRole(projectId,session.user.id);
 if(!role)redirect("/dashboard?error=access_denied");
 return {session,role};
}
