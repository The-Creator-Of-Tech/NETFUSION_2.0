import { NextRequest } from 'next/server';
import { proxyWorkflow } from '../../../_proxy';

interface Params { params: Promise<{ id: string; automationId: string }> }

export async function GET(req: NextRequest, { params: promisedParams }: Params) {
  const params=await promisedParams;
  return proxyWorkflow(req, params.id);
}
