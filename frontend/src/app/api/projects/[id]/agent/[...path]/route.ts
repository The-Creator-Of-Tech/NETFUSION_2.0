import { NextRequest } from "next/server";
import { auth } from "@/lib/auth";
import { authorizeAgent, boundedBody, forwardedResponse, gatewayFailure, GatewayError, rejectCrossOrigin, scopedFetch, validatePayloadScope } from "@/lib/agent-gateway";

const paths = new Set([
  "capture/interfaces","capture/start","capture/stop","capture/analyze","capture/packets","capture/risk-ranking","capture/download","capture/network-graph","capture/packet-details","capture/timeline","capture/traffic-intelligence",
  "pcap/analyze","pcap/packets","pcap/summary","pcap/dns","pcap/findings","pcap/iocs","pcap/packet-details","pcap/follow-stream","pcap/traffic-intelligence",
  "ai/attack-story","ai/device-profile","ai/investigate","ai/investigation-plan","ai/host-assessment","alerts/generate","correlation/analyze","ip/info","ip/reputation","mitre/map","reasoning/attack-chain","reasoning/recommendations","report/executive","report/export-pdf","report/generate","report/pdf"
]);
async function proxy(req: NextRequest, {params: promisedParams}: {params:Promise<{id:string;path:string[]}>}) {
  const params=await promisedParams;
  try {
    const session=await auth();
    if(!session?.user?.id) throw new GatewayError(401,"Unauthorized");
    rejectCrossOrigin(req);
    const scope = await authorizeAgent(params.id,session.user.id,req.method);
    const parts=params.path;
    if(!parts.every(part=>/^[a-zA-Z0-9_.:-]+$/.test(part) && part!=="." && part!=="..")) throw new GatewayError(400,"Invalid collector path");
    const path=parts.join("/");
    const dynamic=path===`capture/session/${params.id}` || /^endpoint\/profile\/[a-zA-Z0-9:.]+$/.test(path) || (req.method==="GET" && (/^intelligence\/graph\/node\/[a-zA-Z0-9_.:-]+(\/neighbors)?$/.test(path) || ["intelligence/graph/subgraph","intelligence/graph/visualization","intelligence/graph/search","intelligence/graph/traverse","intelligence/graph/path","intelligence/graph/statistics"].includes(path)));
    const evidencePath=(req.method==="POST" && path==="evidence/compare") ||
      (req.method==="GET" && (path==="evidence/comparisons" || /^evidence\/compare\/[a-zA-Z0-9_-]{1,128}(\/dispositions)?$/.test(path))) ||
      (req.method==="PUT" && /^evidence\/compare\/[a-zA-Z0-9_-]{1,128}\/dispositions\/[a-zA-Z0-9_-]{1,128}$/.test(path));
    if(!paths.has(path) && !dynamic && !evidencePath) throw new GatewayError(404,"Collector operation unavailable");
    const query=new URL(req.url).search;
    if(path==="intelligence/graph/statistics" && new URL(req.url).searchParams.get("recompute")==="true")throw new GatewayError(403,"Graph rebuild unavailable through read-only route");
    const ct=req.headers.get("content-type") || "";
    const body=await boundedBody(req,ct.includes("multipart/form-data") ? 64*1024*1024 : 2*1024*1024);
    let payload: BodyInit | undefined = body ? body.buffer as ArrayBuffer : undefined;
    if(body && ct.includes("application/json")) {
      try { const decoded=new TextDecoder().decode(body);validatePayloadScope(JSON.parse(decoded),params.id);payload=decoded; }
      catch(err){if(err instanceof GatewayError)throw err;throw new GatewayError(400,"Invalid JSON");}
    }
    const upstream=await scopedFetch("/"+path+query,scope,{method:req.method, headers: ct ? {"Content-Type":ct}:undefined,body:payload,signal:AbortSignal.any([req.signal,AbortSignal.timeout(120_000)])});
    return forwardedResponse(upstream);
  }catch(err){return gatewayFailure(err);}
}
export const GET=proxy; export const POST=proxy; export const PUT=proxy; export const DELETE=proxy; export const PATCH=proxy;
