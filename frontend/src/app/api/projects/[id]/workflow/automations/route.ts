import { NextRequest } from 'next/server';
import { proxyWorkflow } from '../_proxy';
interface Params { params: Promise<{ id: string }> }
export async function POST(req:NextRequest,{params}:Params){return proxyWorkflow(req,(await params).id);}
export async function GET(req:NextRequest,{params}:Params){return proxyWorkflow(req,(await params).id);}
