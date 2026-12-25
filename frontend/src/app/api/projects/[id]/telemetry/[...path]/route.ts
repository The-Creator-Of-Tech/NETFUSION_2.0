import { auth } from "@/lib/auth";
import { authorizeAgent,boundedBody,forwardedResponse,gatewayFailure,GatewayError,rejectCrossOrigin,scopedFetch } from "@/lib/agent-gateway";
const hash="[0-9a-f]{64}";
async function proxy(req:Request,{params}:{params:Promise<{id:string;path:string[]}>}){
 try{
  const {id,path}=await params;
  const session=await auth();
  if(!session?.user?.id)throw new GatewayError(401,"Unauthorized");
  rejectCrossOrigin(req);
  const scope=await authorizeAgent(id,session.user.id,req.method);
  const route=path.join("/");
  const read=req.method==="GET"&&(route==="imports"||route==="correlate"||route==="report"||new RegExp("^imports/"+hash+"(?:/line/[1-9][0-9]{0,4})?$").test(route));
  const upload=req.method==="POST"&&route==="import";
  const review=req.method==="PUT"&&new RegExp("^alerts/"+hash+"/review$").test(route);
  if(!read&&!upload&&!review)throw new GatewayError(404,"Telemetry operation unavailable");
  const ct=req.headers.get("content-type")||"";
  if(upload&&!ct.startsWith("multipart/form-data"))throw new GatewayError(415,"Select a JSON Lines log file");
  if(review&&!ct.includes("application/json"))throw new GatewayError(415,"Review requires JSON");
  const input=upload||review?await boundedBody(req,upload?8*1024*1024+65536:8192):undefined;
  const upstream=await scopedFetch("/telemetry/"+route+new URL(req.url).search,scope,{
    method:req.method,headers:ct?{"Content-Type":ct}:undefined,
    body:input?.buffer as ArrayBuffer|undefined,signal:AbortSignal.any([req.signal,AbortSignal.timeout(90_000)])});
  return forwardedResponse(upstream);
 }catch(e){return gatewayFailure(e);}
}
export const GET=proxy;export const POST=proxy;export const PUT=proxy;
