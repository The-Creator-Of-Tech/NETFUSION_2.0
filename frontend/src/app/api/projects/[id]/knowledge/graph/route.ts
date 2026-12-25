import { NextRequest, NextResponse } from 'next/server';
import { auth } from '@/lib/auth';
import { prisma } from '@/lib/prisma';

import { authorizeAgent, scopedFetch, gatewayFailure } from '@/lib/agent-gateway';

interface GraphNode {
  id: string;
  type: 'asset' | 'finding' | 'ioc' | 'mitre' | 'threat_actor' | 'campaign' | 'cve';
  label: string;
  metadata?: Record<string, any>;
}

interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label?: string;
  weight?: number;
}

// ── Helper: fetch one FastAPI v2 knowledge endpoint ──────────────────────────
async function fetchFastAPI(path: string, scope: Awaited<ReturnType<typeof authorizeAgent>>): Promise<any[]> {
  try {
    const res = await scopedFetch(path, scope, {
      method: 'GET',
      headers: { 'Content-Type': 'application/json' },
      cache: 'no-store',
    });
    if (!res.ok) return [];
    const data = await res.json();
    const raw = data.data ?? data.techniques ?? data.records ?? data.actors ?? data.campaigns ?? data;
    return Array.isArray(raw) ? raw : [];
  } catch {
    return [];
  }
}

export async function GET(
  _req: NextRequest,
  { params: promisedParams }: { params: Promise<{ id: string }> }
) {
  const params=await promisedParams;
  const session = await auth();
  if (!session?.user?.id) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const project = await prisma.project.findUnique({
    where: { id: params.id },
    select: {
      ownerId: true,
      members: { select: { userId: true } },
      assets: { select: { id: true, ip: true, hostname: true, type: true } },
      findings: { select: { id: true, type: true, severity: true, assetId: true, description: true } },
      captureSession: {
        select: {
          iocs: true,
          mitre: true,
          trafficIntelligence: true,
          attackStory: true,
          alerts: true,
        },
      },
    },
  });

  if (!project) return NextResponse.json({ error: 'Project not found' }, { status: 404 });

  const isOwner = project.ownerId === session.user.id;
  const isMember = project.members.some((m) => m.userId === session.user.id);
  if (!isOwner && !isMember) return NextResponse.json({ error: 'Forbidden' }, { status: 403 });

  // ── Fan out to all FastAPI v2 knowledge endpoints in parallel ───────────────
  const pid = params.id;
  let scope; try { scope=await authorizeAgent(params.id,session.user.id); } catch(err){return gatewayFailure(err);}
  const [fapiMitre, fapiIoc, fapiCve, fapiThreats, fapiCampaigns] = await Promise.all([
    fetchFastAPI(`/api/v2/knowledge/mitre/?project_id=${pid}`, scope),
    fetchFastAPI(`/api/v2/knowledge/ioc/?project_id=${pid}`, scope),
    fetchFastAPI(`/api/v2/knowledge/cve/?project_id=${pid}`, scope),
    fetchFastAPI(`/api/v2/knowledge/threat?project_id=${pid}`, scope),
    fetchFastAPI(`/api/v2/knowledge/campaign?project_id=${pid}`, scope),
  ]);

  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  let edgeCounter = 0;

  const nodeMap = new Map<string, GraphNode>();

  const addNode = (n: GraphNode) => {
    if (!nodeMap.has(n.id)) {
      nodeMap.set(n.id, n);
      nodes.push(n);
    }
  };

  const addEdge = (source: string, target: string, label: string, weight = 1) => {
    if (nodeMap.has(source) && nodeMap.has(target)) {
      const exists = edges.some(e => e.source === source && e.target === target && e.label === label);
      if (!exists) {
        edges.push({ id: `e_${edgeCounter++}`, source, target, label, weight });
      }
    }
  };

  // ── 1. Assets (from Prisma) ──────────────────────────────────────────────────
  project.assets.forEach((a) => {
    addNode({
      id: `asset_${a.id}`,
      type: 'asset',
      label: a.ip ?? a.hostname ?? a.id,
      metadata: { ip: a.ip, hostname: a.hostname, assetType: a.type },
    });
  });

  // ── 2. Findings (from Prisma) ────────────────────────────────────────────────
  project.findings.forEach((f) => {
    const nodeId = `finding_${f.id}`;
    addNode({
      id: nodeId,
      type: 'finding',
      label: f.type,
      metadata: { severity: f.severity, description: f.description },
    });
    if (f.assetId) {
      addEdge(`asset_${f.assetId}`, nodeId, 'has_finding');
    }
  });

  // ── 3. MITRE Techniques ──────────────────────────────────────────────────────
  let mitreArr: any[] = fapiMitre;
  if (mitreArr.length === 0) {
    const rawMitre = project.captureSession?.mitre;
    mitreArr = Array.isArray(rawMitre)
      ? rawMitre
      : rawMitre && (rawMitre as any).techniques
      ? (rawMitre as any).techniques
      : [];
  }

  const seenMitre = new Set<string>();
  const mitreNodeIds: string[] = [];
  mitreArr.forEach((t) => {
    const tid = t.mitreId ?? t.id ?? t.techniqueId ?? '';
    const name = t.name ?? t.technique ?? '';
    if (!tid || seenMitre.has(tid)) return;
    seenMitre.add(tid);
    const nodeId = `mitre_${tid}`;
    mitreNodeIds.push(nodeId);
    addNode({
      id: nodeId,
      type: 'mitre',
      label: `${tid}: ${name}`,
      metadata: { tactic: t.tactic, severity: t.severity, description: t.description },
    });
  });

  // ── 4. IOCs ──────────────────────────────────────────────────────────────────
  let iocArr: any[] = fapiIoc;
  if (iocArr.length === 0) {
    const rawIocs = project.captureSession?.iocs;
    iocArr = Array.isArray(rawIocs) ? rawIocs : [];
  }

  const iocNodeIds: string[] = [];
  iocArr.forEach((ioc, i) => {
    const value = ioc.value ?? ioc.indicator ?? ioc.ioc ?? `ioc_${i}`;
    const nodeId = `ioc_${i}`;
    iocNodeIds.push(nodeId);
    addNode({
      id: nodeId,
      type: 'ioc',
      label: value,
      metadata: {
        type: ioc.iocType ?? ioc.type,
        severity: ioc.severity,
        source: ioc.source ?? ioc.matchedRule,
      },
    });
  });

  // ── 5. CVEs ──────────────────────────────────────────────────────────────────
  let cveArr: any[] = fapiCve;
  if (cveArr.length === 0) {
    const alerts = project.captureSession?.alerts;
    const ti = project.captureSession?.trafficIntelligence as any;
    const seen = new Set<string>();
    const tmp: any[] = [];
    if (Array.isArray(alerts)) {
      alerts.forEach((a: any) => {
        const id = a.cve ?? a.cveId ?? a.cve_id ?? '';
        if (id && !seen.has(id)) { seen.add(id); tmp.push({ id, severity: a.severity }); }
      });
    }
    if (ti?.cves && Array.isArray(ti.cves)) {
      ti.cves.forEach((c: any) => {
        const id = c.id ?? c.cve_id ?? '';
        if (id && !seen.has(id)) { seen.add(id); tmp.push(c); }
      });
    }
    cveArr = tmp;
  }

  const seenCve = new Set<string>();
  const cveNodeIds: string[] = [];
  cveArr.forEach((c) => {
    const id = c.cveId ?? c.id ?? c.cve_id ?? '';
    if (!id || seenCve.has(id)) return;
    seenCve.add(id);
    const nodeId = `cve_${id}`;
    cveNodeIds.push(nodeId);
    addNode({
      id: nodeId,
      type: 'cve',
      label: id,
      metadata: { severity: c.severity, description: c.description, cvssScore: c.cvssScore },
    });
  });

  // ── 6. Threat Actors ─────────────────────────────────────────────────────────
  let threatArr: any[] = fapiThreats;
  if (threatArr.length === 0) {
    const ti = project.captureSession?.trafficIntelligence as any;
    threatArr = ti?.threatActors && Array.isArray(ti.threatActors) ? ti.threatActors : [];
  }

  const threatNodeIds: string[] = [];
  threatArr.forEach((actor: any, i: number) => {
    const actorId = `threat_${i}`;
    threatNodeIds.push(actorId);
    const name = actor.threatName ?? actor.name ?? `Actor ${i}`;
    addNode({
      id: actorId,
      type: 'threat_actor',
      label: name,
      metadata: { riskLevel: actor.riskLevel ?? actor.severity },
    });
  });

  // ── 7. Campaigns ─────────────────────────────────────────────────────────────
  let campaignArr: any[] = fapiCampaigns;
  if (campaignArr.length === 0) {
    const ti = project.captureSession?.trafficIntelligence as any;
    campaignArr = ti?.campaigns && Array.isArray(ti.campaigns) ? ti.campaigns : [];
  }

  const campaignNodeIds: string[] = [];
  campaignArr.forEach((c: any, i: number) => {
    const campaignId = `campaign_${i}`;
    campaignNodeIds.push(campaignId);
    const name = c.name ?? `Campaign ${i}`;
    addNode({
      id: campaignId,
      type: 'campaign',
      label: name,
      metadata: { status: c.status, severity: c.severity },
    });
  });

  // No inferred attribution without explicit evidence links.
  return NextResponse.json({ nodes, edges });
}
