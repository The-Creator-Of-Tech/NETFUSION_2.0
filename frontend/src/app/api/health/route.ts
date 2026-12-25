import { NextResponse } from "next/server";
import { auth } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { authorizeAgent, GatewayError, scopedFetch } from "@/lib/agent-gateway";
import { applyReadiness, emptyHealth } from "@/lib/readiness";

export async function GET(){
 const session=await auth();
 if(!session?.user?.id)return NextResponse.json({error:"Unauthorized"},{status:401});
 let health=emptyHealth();
 try {await prisma.$queryRaw`SELECT 1`;health.database="healthy";}catch{health.database="unhealthy";}
 const id=process.env.NETFUSION_PROJECT_ID;
 if(id){
  try{
   const scope=await authorizeAgent(id,session.user.id);
   const response=await scopedFetch("/health/readiness",scope,{signal:AbortSignal.timeout(5000)});
   health=applyReadiness(health,response.ok,await response.json().catch(()=>null));
   // Do not confuse installed capture tools or readiness with an active sensor or AI provider.
  }catch(err){
   // A user who cannot access the configured project cannot observe collector health.
   health.backend=err instanceof GatewayError&&[403,409].includes(err.status)?"unknown":"unhealthy";
  }
 }
 return NextResponse.json(health,{headers:{"Cache-Control":"no-store"}});
}
