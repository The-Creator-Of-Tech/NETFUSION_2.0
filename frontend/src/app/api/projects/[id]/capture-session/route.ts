import { authorizeAgent, GatewayError, gatewayFailure, rejectCrossOrigin, scopedFetch } from "@/lib/agent-gateway";
import { guardProject } from "@/lib/project-access";
import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/lib/auth";
import { prisma } from "@/lib/prisma";



export async function GET(
  req: NextRequest,
  { params: promisedParams }: { params: Promise<{ id: string }> }
) {
  const params=await promisedParams;
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  if (!(await guardProject(params.id, session.user.id))) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  try {
    const captureSession = await prisma.captureSession.findUnique({
      where: { projectId: params.id },
    });

    if (captureSession) {
      const trafficIntel = (captureSession.trafficIntelligence as any) || {};
      const mappedSession = {
        ...captureSession,
        total_packets: trafficIntel.total_packets ?? null,
        protocols: trafficIntel.protocols ?? null,
        conversations: trafficIntel.conversations ?? null,
        conversation_count: trafficIntel.conversation_count ?? null,
        top_sources: trafficIntel.top_sources ?? null,
        top_destinations: trafficIntel.top_destinations ?? null,
        packets: trafficIntel.packets ?? null,
        // Ensure lifecycle fields are always present in response
        captureStatus: captureSession.captureStatus ?? "idle",
        captureComplete: captureSession.captureComplete ?? false,
        captureStartedAt: captureSession.captureStartedAt ?? null,
        captureStoppedAt: captureSession.captureStoppedAt ?? null,
      };
      return NextResponse.json({ session: mappedSession });
    }

    return NextResponse.json({ session: captureSession });
  } catch (error) {
    console.error("Failed to get capture session:", error);
    return NextResponse.json({ error: "Internal server error" }, { status: 500 });
  }
}

// The scoped collector is the source of capture observations.
export async function PUT(req:NextRequest,{params: promisedParams}:{params:Promise<{id:string}>}) {
  const params=await promisedParams;
 try {
  const session=await auth();if(!session?.user?.id)throw new GatewayError(401,"Unauthorized");
  rejectCrossOrigin(req);
  const scope=await authorizeAgent(params.id,session.user.id,"PUT");
  const response=await scopedFetch(`/capture/session/${encodeURIComponent(params.id)}`,scope,{signal:AbortSignal.timeout(15000)});
  if(!response.ok)throw new GatewayError(502,"Collector snapshot unavailable");
  const raw=await response.json();
  if(!raw || raw.session===null || raw.captureStatus==="idle")throw new GatewayError(409,"No recorded capture session");
  const snapshot=raw.session && typeof raw.session==="object" ? {...raw,...raw.session} : raw;
  if(snapshot.projectId && snapshot.projectId!==params.id)throw new GatewayError(409,"Collector scope mismatch");
  const analysis=snapshot.liveAnalysis || snapshot.trafficIntelligence || snapshot.analysis || {};
  const arrays=(value: unknown,max=1000)=>Array.isArray(value)?value.slice(0,max):[];
  const count=Number(analysis.total_packets ?? snapshot.total_packets ?? 0);
  const data={
   alerts:arrays(snapshot.alerts),iocs:arrays(snapshot.iocs),timeline:arrays(snapshot.timeline),mitre:arrays(snapshot.mitre),
   riskRanking:arrays(snapshot.riskRanking),executiveReport:"",
   trafficIntelligence:{provenance:"collector_snapshot",observedAt:new Date().toISOString(),
     total_packets:Number.isFinite(count)&&count>=0 ? count : 0,protocols:analysis.protocols||{},conversations:arrays(analysis.conversations),
     conversation_count:Number(analysis.conversation_count || 0),top_sources:arrays(analysis.top_sources),top_destinations:arrays(analysis.top_destinations),
     packets:arrays(snapshot.packets||analysis.packets),liveSummary:typeof snapshot.liveSummary==="string"?snapshot.liveSummary.slice(0,20000):""},
   captureStatus:["running","stopped","analyzing"].includes(snapshot.captureStatus)?snapshot.captureStatus:"stopped",
   captureComplete:snapshot.captureComplete===true,
  };
  const stored=await prisma.captureSession.upsert({where:{projectId:params.id},create:{projectId:params.id,...data},update:data});
  return NextResponse.json({session:{...stored,...data.trafficIntelligence}});
 } catch(err){return gatewayFailure(err);}
}
export async function DELETE(_req:NextRequest,{params: promisedParams}:{params:Promise<{id:string}>}) {
  const params=await promisedParams;
 const session=await auth();if(!session?.user?.id)return NextResponse.json({error:"Unauthorized"},{status:401});
 if(!(await guardProject(params.id,session.user.id,"owner")))return NextResponse.json({error:"Forbidden"},{status:403});
 return NextResponse.json({error:"Evidence deletion disabled in the pilot; retain investigation records."},{status:409});
}
