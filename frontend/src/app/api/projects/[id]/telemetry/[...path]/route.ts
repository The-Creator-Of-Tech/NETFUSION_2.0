import { auth } from "@/lib/auth";
import { authorizeAgent,boundedBody,forwardedResponse,gatewayFailure,GatewayError,rejectCrossOrigin,scopedFetch } from "@/lib/agent-gateway";
const hash="[0-9a-f]{64}";
// Before buffering multipart content; one shipped Node process.
let activeUploads=0;
const MAX_UPLOAD_WORKERS=2;
async function proxy(req:Request,{params}:{params:Promise<{id:string;path:string[]}>}){
 let reserved=false;
 try{
  const {id,path}=await params;
  const session=await auth();
  if(!session?.user?.id)throw new GatewayError(401,"Unauthorized");
  rejectCrossOrigin(req);
  const scope=await authorizeAgent(id,session.user.id,req.method);
  const route=path.join("/");
  const read=req.method==="GET"&&(route==="inbox"||route==="imports"||route==="correlate"||route==="report"||route==="pivot"||new RegExp("^imports/"+hash+"(?:/line/[1-9][0-9]{0,4})?$").test(route));
  const upload=req.method==="POST"&&route==="import";
  const review=req.method==="PUT"&&new RegExp("^alerts/"+hash+"/review$").test(route);
  if(!read&&!upload&&!review)throw new GatewayError(404,"Telemetry operation unavailable");
  const ct=req.headers.get("content-type")||"";
  if(upload&&!ct.startsWith("multipart/form-data"))throw new GatewayError(415,"Select a JSON Lines log file");
  if(review&&!ct.includes("application/json"))throw new GatewayError(415,"Review requires JSON");
  if(upload){
   if(activeUploads>=MAX_UPLOAD_WORKERS)throw new GatewayError(429,"Telemetry intake busy; retry shortly");
   activeUploads++;reserved=true;
  }
  const input=upload||review?await boundedBody(req,upload?8*1024*1024+65536:8192):undefined;
  const upstream=await scopedFetch("/telemetry/"+route+new URL(req.url).search,scope,{
    method:req.method,headers:ct?{"Content-Type":ct}:undefined,
    body:input?.buffer as ArrayBuffer|undefined,signal:AbortSignal.any([req.signal,AbortSignal.timeout(90_000)])});
  return forwardedResponse(upstream);
 }catch(e){return gatewayFailure(e);}finally{if(reserved)activeUploads--;}
}
export const GET=proxy;export const POST=proxy;export const PUT=proxy;
