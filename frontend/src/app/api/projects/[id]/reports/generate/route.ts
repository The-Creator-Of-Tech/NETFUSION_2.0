import { GatewayError, gatewayFailure, readBoundedJson } from "@/lib/agent-gateway";
import { guardProject } from "@/lib/project-access";
import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { renderReport } from "netfusion-report-runtime";
import type { ReportData, AiContent } from "@/lib/pdf/reportTemplate";
import { track } from "@/lib/analytics";



function stripHtml(html: string) {
  return html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
}

// POST /api/projects/[id]/reports/generate
export async function POST(
  req: NextRequest,
  { params: promisedParams }: { params: Promise<{ id: string }> }
) {
  const params=await promisedParams;
  const session = await auth();
  if (!session?.user?.id)
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  if (!(await guardProject(params.id, session.user.id, "write")))
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });

  try {
    const body = await readBoundedJson(req);
    const {
      title,
      sections = ["executiveSummary", "assetInventory", "findingsBySeverity", "recommendations", "timeline"],
      dateFrom,
      dateTo,
    } = body as {
      title: string;
      sections: string[];
      dateFrom?: string;
      dateTo?: string;
    };

    if (!title?.trim())
      return NextResponse.json({ error: "Title is required" }, { status: 400 });

    // ── Fetch all project data ─────────────────────────────────────────────────
    const dateFilter = {
      ...(dateFrom ? { gte: new Date(dateFrom) } : {}),
      ...(dateTo   ? { lte: new Date(dateTo)   } : {}),
    };
    const hasDateFilter = dateFrom || dateTo;

    const [project, assets, findings, note, timeline, user] = await Promise.all([
      prisma.project.findUnique({
        where: { id: params.id },
        select: { name: true, description: true },
      }),
      prisma.asset.findMany({
        where: { projectId: params.id },
        include: { _count: { select: { findings: true } } },
        orderBy: { createdAt: "desc" },
      }),
      prisma.finding.findMany({
        where: {
          projectId: params.id,
          ...(hasDateFilter ? { createdAt: dateFilter } : {}),
        },
        include: { asset: { select: { ip: true, hostname: true, type: true } } },
        orderBy: { createdAt: "desc" },
      }),
      prisma.note.findFirst({
        where: { projectId: params.id },
        select: { content: true },
      }),
      prisma.timelineEntry.findMany({
        where: {
          projectId: params.id,
          ...(hasDateFilter ? { createdAt: dateFilter } : {}),
        },
        include: { user: { select: { name: true } } },
        orderBy: { createdAt: "desc" },
        take: 50,
      }),
      prisma.user.findUnique({
        where: { id: session.user.id },
        select: { name: true },
      }),
    ]);

    if (!project)
      return NextResponse.json({ error: "Project not found" }, { status: 404 });

    // Deterministic report from persisted rows. No external disclosure or invented AI conclusions.
    const severityCounts = ["CRITICAL","HIGH","MEDIUM","LOW","INFO"].reduce(
      (acc, severity)=>({...acc,[severity]:findings.filter(f=>f.severity===severity).length}),{} as Record<string,number>);
    const aiContent: AiContent = {
      executiveSummary: `Evidence-only report: ${findings.length} recorded findings and ${assets.length} inventory assets. Missing or stale telemetry does not establish safety. Findings are recorded observations, not independently verified vulnerabilities.`,
      keyFindings: findings.slice(0,50).map(f=>({severity:f.severity,title:f.type,description:f.description,recommendation:"Analyst verification required; no automatic action."})),
      assetSummary: `${assets.length} inventory records. Inventory membership does not establish that an asset was scanned.`,
      recommendations: findings.length ? [{priority:"MEDIUM",title:"Review recorded findings",description:"Verify each finding against authorized source evidence; triage by business context."}] : [],
      riskLevel: "UNASSESSED",
    };

    // ── Build report data ──────────────────────────────────────────────────────
    const now = new Date().toISOString();

    const reportData: ReportData = {
      title: title.trim(),
      projectName: project.name,
      generatedAt: now,
      generatedBy: user?.name ?? "Unknown",
      sections,
      assets: assets.map((a) => ({
        ip:           a.ip,
        hostname:     a.hostname,
        type:         a.type,
        tags:         Array.isArray(a.tags) ? (a.tags as string[]) : [],
        findingCount: a._count.findings,
      })),
      findings: findings.map((f) => ({
        type:        f.type,
        severity:    f.severity,
        description: f.description,
        assetLabel:  f.asset.ip ?? f.asset.hostname ?? f.asset.type,
      })),
      timeline: timeline.map((e) => ({
        action:    e.action,
        createdAt: e.createdAt.toISOString(),
        userName:  e.user?.name ?? null,
      })),
      noteText: note ? stripHtml(note.content).slice(0, 1000) : "",
      ai: aiContent,
    };

    // ── Render PDF ─────────────────────────────────────────────────────────────
    // Cross the framework boundary with plain report data only. The external
    // runtime creates every React element using React-PDF's locked React peer.
    const pdfBuffer = await renderReport(reportData);

    // ── Save report record ─────────────────────────────────────────────────────
    const savedReport=await prisma.report.create({
      data: {
        title: title.trim(),
        projectId: params.id,
        generatedById: session.user.id,
        sections,
        aiContent: aiContent as object,
        riskLevel: aiContent.riskLevel,
      },
    });

    await track("report_generated", { userId: session.user.id, projectId: params.id });

    // ── Return PDF ─────────────────────────────────────────────────────────────
    const filename = `${project.name.replace(/[^a-z0-9]/gi, "_")}_report_${Date.now()}.pdf`;

    return new Response(new Uint8Array(pdfBuffer), {
      status: 200,
      headers: {
        "Content-Type":        "application/pdf",
        "Content-Disposition": `attachment; filename="${filename}"`,
        "Content-Length":      pdfBuffer.byteLength.toString(),
        "X-NetFusion-Report-Id": savedReport.id,
      },
    });
  } catch (error) {
    if (error instanceof GatewayError) return gatewayFailure(error);
    console.error("Report generation error:", error);
    return NextResponse.json({ error: "Failed to generate report" }, { status: 500 });
  }
}
