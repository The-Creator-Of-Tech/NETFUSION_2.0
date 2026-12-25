import { NextRequest } from 'next/server';
import { proxyWorkflow } from '../../_proxy';

interface Params { params: Promise<{ id: string; caseId: string }> }

export async function GET(req: NextRequest, { params: promisedParams }: Params) {
  const params=await promisedParams;
  return proxyWorkflow(req, params.id);
}

export async function PATCH(req: NextRequest, { params: promisedParams }: Params) {
  const params=await promisedParams;
  return proxyWorkflow(req, params.id);
}

export async function DELETE(req: NextRequest, { params: promisedParams }: Params) {
  const params=await promisedParams;
  return proxyWorkflow(req, params.id);
}
