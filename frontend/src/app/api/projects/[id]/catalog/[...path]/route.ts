import {auth} from "@/lib/auth";
import {authorizeAgent,boundedBody,forwardedResponse,gatewayFailure,GatewayError,rejectCrossOrigin,scopedFetch} from "@/lib/agent-gateway";
const MAX=64*1024*1024;
const categories=new Set(["cve","mitre","actors","campaigns","ioc"]);
const profile=new Set(["nvd-cve","mitre-enterprise","threatfox"]);
const kinds=new Set(["cve","technique","actor","campaign","ioc","software","mitigation","tactic"]);
let intake=false;

async function proxy(req:Request,{params}:{params:Promise<{id:string;path:string[]}>}){
 let reserved=false;
 try{
  const {id,path}=await params;
  const session=await auth();
  if(!session?.user?.id)throw new GatewayError(401,"Unauthorized");
  rejectCrossOrigin(req);
  const scope=await authorizeAgent(id,session.user.id,req.method);
  const upload=req.method==="POST"&&path.length===2&&path[0]==="import"&&profile.has(path[1]);
  const list=req.method==="GET"&&path.length===1&&(categories.has(path[0])||["datasets","search","graph"].includes(path[0]));
  const detail=req.method==="GET"&&path.length===2&&categories.has(path[0])&&/^[A-Za-z0-9.-]{1,200}$/.test(path[1])&&![".",".."].includes(path[1]);
  const download=req.method==="GET"&&path.length===3&&path[0]==="datasets"&&/^[a-f0-9]{64}$/.test(path[1])&&path[2]==="source";
  if(!(upload||list||detail||download))throw new GatewayError(404,"Catalog operation unavailable");
  const p=new URL(req.url).searchParams;
  const allowed=upload?["sha256","acquired_at","reviewed",...(path[1]==="mitre-enterprise"?["release"]:[])]:list&&path[0]!=="datasets"?["q","offset","limit",...(path[0]==="search"?["kind"]:[])]:[];
  for(const [k,v] of p.entries()){
   if(!allowed.includes(k)||p.getAll(k).length!==1||v.length>200)throw new GatewayError(400,"Invalid catalog query");
  }
  const limit=p.get("limit"),offset=p.get("offset"),kind=p.get("kind");
  if(kind!==null&&!kinds.has(kind))throw new GatewayError(400,"Invalid record kind");
  if(limit!==null&&(!/^\d{1,2}$/.test(limit)||+limit<1||+limit>(path[0]==="graph"?30:50)))throw new GatewayError(400,"Invalid limit");
  if(offset!==null&&(!/^\d{1,6}$/.test(offset)||+offset>(path[0]==="graph"?400000:path[0]==="search"?450000:150000)))throw new GatewayError(400,"Invalid offset");
  let body: ArrayBuffer|undefined;
  if(upload){
   if(scope.role==="VIEWER")throw new GatewayError(403,"Project permission denied");
   if(req.headers.get("content-type")?.toLowerCase()!=="application/octet-stream")throw new GatewayError(415,"Raw reviewed catalog file required");
   const acquired=p.get("acquired_at")??"";
   if(!/^[a-f0-9]{64}$/.test(p.get("sha256")??"")||p.get("reviewed")!=="yes"||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(acquired)||!Number.isFinite(Date.parse(acquired))||
      (path[1]==="mitre-enterprise"&&!/^\d{1,3}\.\d{1,3}(?:\.\d{1,3})?$/.test(p.get("release")??"")))
    throw new GatewayError(422,"Reviewed digest, acquisition timestamp and applicable release required");
   if(intake)throw new GatewayError(429,"Catalog import busy");
   intake=true;reserved=true;
   const bytes=await boundedBody(req,MAX);
   if(!bytes?.length)throw new GatewayError(422,"Empty catalog file");
   body=bytes.buffer as ArrayBuffer;
  }
  const query=p.toString();
  const upstream=await scopedFetch("/catalog/"+path.map(encodeURIComponent).join("/")+(query?"?"+query:""),scope,{
    method:req.method,headers:upload?{"Content-Type":"application/octet-stream"}:undefined,body,
    signal:AbortSignal.any([req.signal,AbortSignal.timeout(120_000)])});
  return forwardedResponse(upstream);
 }catch(e){return gatewayFailure(e);}finally{if(reserved)intake=false;}
}
export const GET=proxy;
export const POST=proxy;
