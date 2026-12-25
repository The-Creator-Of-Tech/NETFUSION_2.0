import { authorizeAgent, boundedBody, gatewayFailure, GatewayError, rejectCrossOrigin, scopedFetch } from "@/lib/agent-gateway";
import { guardProject } from "@/lib/project-access";
import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/lib/auth";
import { prisma, addTimelineEvent } from "@/lib/prisma";

// ── Auth guard: member OR owner ────────────────────────────────────────────────


// GET /api/projects/[id]/scans — list all scans for a project
export async function GET(
  _req: NextRequest,
  { params: promisedParams }: { params: Promise<{ id: string }> }
) {
  const params=await promisedParams;
  const session = await auth();
  if (!session?.user?.id)
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  if (!(await guardProject(params.id, session.user.id)))
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });

  const scans = await prisma.scan.findMany({    
    where: { projectId: params.id },
    orderBy: { createdAt: "desc" },
  });

  return NextResponse.json({ scans });
}

// Execute a collector-scoped scan and persist only the collector's response.
export async function POST(req:NextRequest,{params}:{params:Promise<{id:string}>}) {
 const {id}=await params;
 try {
   const session=await auth();if(!session?.user?.id)throw new GatewayError(401,"Unauthorized");
   rejectCrossOrigin(req);
   const scope=await authorizeAgent(id,session.user.id,"POST");
   let body:any;
   try{body=JSON.parse(new TextDecoder().decode(await boundedBody(req,8192)));}catch{throw new GatewayError(400,"Invalid scan request");}
   if(body.results!==undefined || typeof body.target!=="string" || body.target.length>255 || typeof body.profile!=="string")throw new GatewayError(400,"Specify an authorized target and scan profile; browser results not accepted");
   const response=await scopedFetch("/scan",scope,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({target:body.target.trim(),profile:body.profile}),signal:AbortSignal.any([req.signal,AbortSignal.timeout(120_000)])});
   if(!response.ok){const error=await response.json().catch(()=>({}));return NextResponse.json({error:error.detail||error.error||"Collector scan failed"},{status:response.status});}
   const result=await response.json();
   if(!result || !Array.isArray(result.ports))throw new GatewayError(502,"Collector returned invalid scan data");
   const scan=await prisma.$transaction(async tx=>{
     const scan=await tx.scan.create({data:{target:body.target.trim(),results:result,projectId:id}});
     await tx.timelineEntry.create({data:{projectId:id,userId:session.user.id,source:"nmap",action:"Authorized collector scan recorded",metadata:{scanId:scan.id,provenance:"collector_response"}}});
     return scan;
   });
   // Open ports are observations, not automatically verified vulnerabilities.
   return NextResponse.json({scan},{status:201});
 }catch(err){return gatewayFailure(err);}
}
