import { authorizeAgent, scopedFetch, gatewayFailure, rejectCrossOrigin, boundedBody } from "@/lib/agent-gateway";
import { NextRequest, NextResponse } from 'next/server';
import { auth } from '@/lib/auth';
import { TimelineService } from '@/lib/timeline';
import { proxyWorkflow, buildBackendUrl } from '../_proxy';

interface Params { params: Promise<{ id: string }> }

export async function GET(req: NextRequest, { params: promisedParams }: Params) {
  const params=await promisedParams;
  return proxyWorkflow(req, params.id);
}

// POST /api/projects/[id]/workflow/automations — trigger an automation
// Forward to FastAPI then record a timeline event immediately.
export async function POST(req: NextRequest, { params: promisedParams }: Params) {
  const params=await promisedParams;
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  let bodyText: string;
  try { rejectCrossOrigin(req); bodyText = new TextDecoder().decode(await boundedBody(req, 2*1024*1024)); } catch(err) { const failure=gatewayFailure(err); return new NextResponse(failure.body,{status:failure.status,headers:failure.headers}); }

  let backendUrl: string;
  let upstreamResponse: Response;
  try {
    backendUrl=buildBackendUrl(req,params.id);
    rejectCrossOrigin(req);
    const scope=await authorizeAgent(params.id,session.user.id,req.method);
    upstreamResponse = await scopedFetch(backendUrl, scope, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: bodyText,
      cache: 'no-store',
    });
  } catch (err) {
    const failure=gatewayFailure(err);
    return new NextResponse(failure.body,{status:failure.status,headers:failure.headers});
  }

  const contentType = upstreamResponse.headers.get('content-type') ?? 'application/json';
  const responseText = await upstreamResponse.text();

  if (upstreamResponse.ok) {
    try {
      const data = JSON.parse(responseText);
      const automation = data?.automation ?? data;
      const executionId: string = automation?.id ?? 'unknown';
      const automationName: string = automation?.name ?? 'Automation';
      const trigger: string = automation?.trigger ?? 'manual';

      await TimelineService.automationTriggered(
        params.id,
        session.user.id,
        automationName,
        trigger,
        executionId
      );
    } catch {
      // Swallow — timeline write must never break the response
    }
  }

  return new NextResponse(responseText, {
    status: upstreamResponse.status,
    headers: { 'Content-Type': contentType },
  });
}
