import { auth } from "@/lib/auth";
import { guardProject } from "@/lib/project-access";
export async function retiredCapability(projectId:string,detail:string){
 const session=await auth();
 if(!session?.user?.id)return Response.json({error:"Unauthorized"},{status:401});
 if(!await guardProject(projectId,session.user.id))return Response.json({error:"Forbidden"},{status:403});
 return Response.json({error:detail,code:"CAPABILITY_UNAVAILABLE"},{status:410,headers:{"Cache-Control":"no-store"}});
}
