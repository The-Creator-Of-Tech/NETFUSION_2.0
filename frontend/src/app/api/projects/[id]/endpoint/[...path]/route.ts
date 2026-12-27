import {auth} from "@/lib/auth";
import {authorizeAgent,boundedBody,forwardedResponse,gatewayFailure,GatewayError,rejectCrossOrigin,scopedFetch} from "@/lib/agent-gateway";
let uploads=0;
async function proxy(req:Request,{params}:{params:Promise<{id:string;path:string[]}>}){
 let reserved=false;
 try{const {id,path}=await params;const user=(await auth())?.user?.id;if(!user)throw new GatewayError(401,"Unauthorized");
 rejectCrossOrigin(req);const scope=await authorizeAgent(id,user,req.method);const route=path.join("/");
 const read=req.method==="GET"&&(route==="imports"||route==="inbox"||/^imports\/[a-f0-9]{64}(?:\/detections(?:\/[a-f0-9]{64})?)?$/.test(route));
 const write=req.method==="POST"&&route==="import";if(!read&&!write)throw new GatewayError(404,"Endpoint operation unavailable");
 const ct=req.headers.get("content-type")??"";let bytes:Uint8Array|undefined;
 if(write){if(!ct.toLowerCase().startsWith("multipart/form-data;"))throw new GatewayError(415,"Select an XML JSONL export");if(uploads>=2)throw new GatewayError(429,"Endpoint intake busy");uploads++;reserved=true;bytes=await boundedBody(req,8*1024*1024+65536);}
 return forwardedResponse(await scopedFetch("/endpoint/"+route+new URL(req.url).search,scope,{method:req.method,headers:write?{"Content-Type":ct}:undefined,body:bytes?.buffer as ArrayBuffer|undefined,signal:AbortSignal.any([req.signal,AbortSignal.timeout(60000)])}));
 }catch(e){return gatewayFailure(e);}finally{if(reserved)uploads--;}
}
export const GET=proxy;export const POST=proxy;
