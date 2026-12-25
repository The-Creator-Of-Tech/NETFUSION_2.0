import { NextRequest } from 'next/server';
import { proxyWorkflow } from '../../_proxy';

interface Params { params: Promise<{ id: string }> }

/**
 * GET /api/projects/:id/workflow/playbooks/statistics
 *
 * Proxies to FastAPI:
 *   GET /api/v2/workflow/playbooks/statistics
 */
export async function GET(req: NextRequest, { params: promisedParams }: Params) {
  const params=await promisedParams;
  return proxyWorkflow(req, params.id);
}
