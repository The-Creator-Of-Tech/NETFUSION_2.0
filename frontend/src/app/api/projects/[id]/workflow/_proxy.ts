/**
 * Shared proxy helper for all workflow routes.
 *
 * Every workflow Next.js route is a thin auth-guarded forwarder to the FastAPI
 * backend at NEXT_PUBLIC_AGENT_URL/api/v2/workflow/*.  No schema translation,
 * no Prisma access, no mock data — just forward and return.
 */
import { NextRequest, NextResponse } from 'next/server';
import { auth } from '@/lib/auth';

import { authorizeAgent, scopedFetch, forwardedResponse, gatewayFailure, GatewayError, rejectCrossOrigin, boundedBody } from '@/lib/agent-gateway';

/**
 * Maps Next.js workflow path segments to their correct FastAPI equivalents.
 * Only the first path segment after /workflow is rewritten; sub-paths are
 * preserved verbatim so dynamic segments (IDs, actions) pass through unchanged.
 *
 * Frontend path segment  →  FastAPI path segment
 * ─────────────────────────────────────────────
 * automations            →  automation
 * cases                  →  case-flow
 */
const WORKFLOW_PATH_REWRITES: Record<string, string> = {
  automations: 'automation',
  cases: 'case-flow',
};

/**
 * Build the backend URL by replacing the Next.js prefix
 * `/api/projects/<id>/workflow/...` with the FastAPI prefix
 * `/api/v2/workflow/...` and appending the original query string.
 *
 * The `projectId` is forwarded as a `project_id` query param so the backend
 * can scope results even on endpoints that don't embed it in the path.
 */
export function buildBackendUrl(req: NextRequest, projectId: string): string {
  const url = new URL(req.url);

  // Strip the Next.js-specific prefix up to and including /workflow
  // e.g. /api/projects/abc/workflow/playbooks/xyz  →  /playbooks/xyz
  const match = url.pathname.match(/\/workflow(\/.*)?$/);
  const workflowPath = match?.[1] ?? '/';

  // Rewrite the first path segment if a mapping exists.
  // e.g. /automations/abc/stop  →  /automation/abc/stop
  //      /cases/xyz/tasks       →  /case-flow/xyz/tasks
  const rewrittenPath = workflowPath.replace(
    /^\/([^/]+)(\/.*)?$/,
    (_, segment, rest = '') => {
      const mapped = WORKFLOW_PATH_REWRITES[segment] ?? segment;
      return `/${mapped}${rest}`;
    },
  );

  // Preserve any existing query params and add project_id
  const qs = new URLSearchParams(url.searchParams);
  if (qs.getAll('project_id').some(value=>value!==projectId) || qs.getAll('projectId').some(value=>value!==projectId)) throw new GatewayError(400,'Project mismatch');
  qs.set('project_id', projectId);

  return `/api/v2/workflow${rewrittenPath}?${qs.toString()}`;
}

/**
 * Forward a request to FastAPI and return the response transparently.
 * Auth is verified before calling — returns 401 if no session.
 */
export async function proxyWorkflow(req: NextRequest, projectId: string, init?: RequestInit): Promise<NextResponse> {
  try {
    const session=await auth();
    if(!session?.user?.id) throw new GatewayError(401,"Unauthorized");
    rejectCrossOrigin(req);
    const scope=await authorizeAgent(projectId,session.user.id,req.method);
    if(!/\/workflow\/cases(?:\/|$)/.test(new URL(req.url).pathname))throw new GatewayError(410,"Legacy automation, playbooks, rules and execution statistics are paused pending verification. Manual investigation cases remain supported.");
    const bytes=await boundedBody(req,2*1024*1024);
    const upstream=await scopedFetch(buildBackendUrl(req,projectId),scope,{method:req.method, headers:{"Content-Type":"application/json"},...init,...(bytes?{body:new TextDecoder().decode(bytes)}:{})});
    const result=forwardedResponse(upstream);
    return new NextResponse(result.body,{status:result.status,headers:result.headers});
  }catch(err){const result=gatewayFailure(err);return new NextResponse(result.body,{status:result.status,headers:result.headers});}
}
