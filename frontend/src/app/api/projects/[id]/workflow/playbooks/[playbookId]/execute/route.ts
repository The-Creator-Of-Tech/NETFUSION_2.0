import { NextRequest } from 'next/server';
import { proxyWorkflow } from '../../../_proxy';
interface Params { params: Promise<{ id: string; playbookId: string }> }
export async function POST(req:NextRequest,{params}:Params){return proxyWorkflow(req,(await params).id);}
