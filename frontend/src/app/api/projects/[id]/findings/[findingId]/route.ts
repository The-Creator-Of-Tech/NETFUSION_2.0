import { GatewayError, gatewayFailure, readBoundedJson } from "@/lib/agent-gateway";
import { guardProject } from "@/lib/project-access";
import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/lib/auth";
import { prisma, addTimelineEvent } from "@/lib/prisma";
import { Severity } from "@prisma/client";



const VALID_SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

// PUT /api/projects/[id]/findings/[findingId]
export async function PUT(
  req: NextRequest,
  { params: promisedParams }: { params: Promise<{ id: string; findingId: string }> }
) {
  const params=await promisedParams;
  const session = await auth();
  if (!session?.user?.id)
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  if (!(await guardProject(params.id, session.user.id, "write")))
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });

  try {
    const body = await readBoundedJson(req);
    const { assetId, type, severity, description } = body;

    if (severity && !VALID_SEVERITIES.includes(severity as Severity)) {
      return NextResponse.json({ error: "Invalid severity" }, { status: 400 });
    }

    if (assetId && !(await prisma.asset.findFirst({ where: { id: assetId, projectId: params.id }, select: { id: true } }))) return NextResponse.json({ error: "Invalid asset for project" }, { status: 400 });
    const finding = await prisma.finding.update({
      where: { id: params.findingId, projectId: params.id },
      data: {
        ...(assetId && { assetId }),
        ...(type && { type: type.trim() }),
        ...(severity && { severity: severity as Severity }),
        ...(description && { description: description.trim() }),
      },
      include: {
        asset: { select: { id: true, ip: true, hostname: true, type: true } },
      },
    });

    // Timeline
    await addTimelineEvent({
      projectId: params.id,
      userId: session.user.id,
      action: `Finding [${finding.severity}] ${finding.type} was updated`,
      model: "Finding",
      operation: "update",
      recordId: finding.id,
    });

    return NextResponse.json({ finding });
  } catch (error) {
    if (error instanceof GatewayError) return gatewayFailure(error);
    console.error("Update finding error:", error);
    return NextResponse.json({ error: "Internal server error" }, { status: 500 });
  }
}

// DELETE /api/projects/[id]/findings/[findingId]
export async function DELETE(
  _req: NextRequest,
  { params: promisedParams }: { params: Promise<{ id: string; findingId: string }> }
) {
  const params=await promisedParams;
  const session = await auth();
  if (!session?.user?.id)
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  if (!(await guardProject(params.id, session.user.id, "write")))
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });

  try {
    await prisma.finding.delete({ where: { id: params.findingId, projectId: params.id } });

    // Timeline
    await addTimelineEvent({
      projectId: params.id,
      userId: session.user.id,
      action: `A finding was removed`,
      model: "Finding",
      operation: "delete",
      recordId: params.findingId,
    });

    return NextResponse.json({ success: true });
  } catch (error) {
    if (error instanceof GatewayError) return gatewayFailure(error);
    console.error("Delete finding error:", error);
    return NextResponse.json({ error: "Internal server error" }, { status: 500 });
  }
}
