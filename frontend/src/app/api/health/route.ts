import { NextResponse } from "next/server";
import { auth } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { authorizeAgent, scopedFetch } from "@/lib/agent-gateway";

export async function GET() {
 const session=await auth();if(!session?.user?.id)return NextResponse.json({error:"Unauthorized"},{status:401});
 const health: Record<string,"healthy"|"unhealthy"|"unknown">={database:"unhealthy",backend:"unknown",captureAgent:"unknown",aiProviders:"unknown",repositoryServer:"unknown"};
 try { await prisma.$queryRaw`SELECT 1`;health.database="healthy";health.repositoryServer="healthy"; }catch{}
 try {
   const projectId=process.env.NETFUSION_PROJECT_ID;
   if(projectId){
     const scope=await authorizeAgent(projectId,session.user.id);
     const response=await scopedFetch("/health",scope,{signal:AbortSignal.timeout(3000)});
     health.backend=response.ok?"healthy":"unhealthy";
     // Liveness alone cannot attest packet capture or provider connectivity.
   }
 }catch{health.backend="unhealthy";}
 return NextResponse.json(health,{headers:{"Cache-Control":"no-store"}});
}
