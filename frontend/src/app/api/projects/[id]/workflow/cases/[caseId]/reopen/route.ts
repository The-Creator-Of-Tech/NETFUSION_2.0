import { authorizeAgent, scopedFetch, gatewayFailure, rejectCrossOrigin, boundedBody } from "@/lib/agent-gateway";
import { NextRequest, NextResponse } from 'next/server';
import { auth } from '@/lib/auth';
import { TimelineService } from '@/lib/timeline';
import { buildBackendUrl } from '../../../_proxy';

interface Params { params: Promise<{ id: string; caseId: string }> }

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
    return NextResponse.json({ error: 'Backend unavailable', detail: String(err) }, { status: 502 });
  }

  const contentType = upstreamResponse.headers.get('content-type') ?? 'application/json';
  const responseText = await upstreamResponse.text();

  if (upstreamResponse.ok) {
    try {
      const data = JSON.parse(responseText);
      const caseObj = data?.case ?? data?.case_flow ?? data;
      await TimelineService.caseStatusChanged(
        params.id,
        session.user.id,
        caseObj?.title ?? `Case ${params.caseId}`,
        params.caseId,
        'reopened'
      );
    } catch { /* swallow */ }
  }

  return new NextResponse(responseText, {
    status: upstreamResponse.status,
    headers: { 'Content-Type': contentType },
  });
}
