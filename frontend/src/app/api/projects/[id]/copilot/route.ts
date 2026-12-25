import { NextRequest } from "next/server";
import { auth } from "@/lib/auth";
import { authorizeAgent, boundedBody, forwardedResponse, gatewayFailure, GatewayError, rejectCrossOrigin, scopedFetch } from "@/lib/agent-gateway";
import { checkRateLimit } from "@/lib/rateLimit";

export async function POST(req:NextRequest,{params: promisedParams}:{params:Promise<{id:string}>}) {
  const params=await promisedParams;
  try {
    const session=await auth();
    if(!session?.user?.id)throw new GatewayError(401,"Unauthorized");
    rejectCrossOrigin(req);
    const scope=await authorizeAgent(params.id,session.user.id,req.method);
    const rate=checkRateLimit(session.user.id);
    if(!rate.allowed)throw new GatewayError(429,"Copilot rate limit exceeded");
    const bytes=await boundedBody(req,256*1024);
    let parsed: any;
    try{parsed=JSON.parse(new TextDecoder().decode(bytes));}catch{throw new GatewayError(400,"Invalid JSON");}
    if(!Array.isArray(parsed.messages) || parsed.messages.length<1 || parsed.messages.length>20) throw new GatewayError(400,"Invalid messages");
    const question=[...parsed.messages].reverse().find((m:any)=>m && m.role==="user")?.content;
    if(typeof question!=="string" || !question.trim() || question.length>8000)throw new GatewayError(400,"Invalid question");
    // Backend currently supports latest question, not conversation history.
    // Never send browser-supplied telemetry as verified evidence.
    const response=await scopedFetch("/ai/detective",scope,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({projectId:params.id,question:question.trim()}),signal:AbortSignal.any([req.signal,AbortSignal.timeout(120_000)])});
    return forwardedResponse(response);
  }catch(err){return gatewayFailure(err);}
}
