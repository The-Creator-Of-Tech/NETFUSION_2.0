import { NextRequest } from 'next/server';
import { proxyWorkflow } from '../../../../_proxy';

interface Params { params: Promise<{ id: string; caseId: string; noteId: string }> }

export async function DELETE(req: NextRequest, { params: promisedParams }: Params) {
  const params=await promisedParams;
  return proxyWorkflow(req, params.id);
}
