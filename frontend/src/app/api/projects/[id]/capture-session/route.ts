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

// Mutable capture snapshots are retired; recorded historical data remains readable.
export async function PUT(req:NextRequest,{params}:{params:Promise<{id:string}>}) {
 const session=await auth();if(!session?.user?.id)return NextResponse.json({error:"Unauthorized"},{status:401});
 try{rejectCrossOrigin(req);await authorizeAgent((await params).id,session.user.id,"PUT");return NextResponse.json({error:"Mutable capture snapshots are unavailable; use Evidence Workbench or Telemetry."},{status:410});}catch(err){return gatewayFailure(err);}
}
export async function DELETE(_req:NextRequest,{params: promisedParams}:{params:Promise<{id:string}>}) {
  const params=await promisedParams;
 const session=await auth();if(!session?.user?.id)return NextResponse.json({error:"Unauthorized"},{status:401});
 if(!(await guardProject(params.id,session.user.id,"owner")))return NextResponse.json({error:"Forbidden"},{status:403});
 return NextResponse.json({error:"Evidence deletion disabled in the pilot; retain investigation records."},{status:409});
}
