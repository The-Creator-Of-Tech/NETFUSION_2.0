import {auth} from "@/lib/auth";
import {authorizeAgent,boundedBody,forwardedResponse,gatewayFailure,GatewayError,rejectCrossOrigin,scopedFetch} from "@/lib/agent-gateway";
let active=0;
async function proxy(req:Request,{params}:{params:Promise<{id:string;path:string[]}>}){
 let reserved=false;
 try{const {id,path}=await params;const actor=(await auth())?.user?.id;if(!actor)throw new GatewayError(401,"Unauthorized");
 rejectCrossOrigin(req);const scope=await authorizeAgent(id,actor,req.method),route=path.join("/");
 const read=req.method==="GET"&&route==="jobs",submit=req.method==="POST"&&route==="submit",process=req.method==="POST"&&/^jobs\/[a-f0-9]{64}\/process$/.test(route);
 if(!read&&!submit&&!process)throw new GatewayError(404,"Queue operation unavailable");
 let data:Uint8Array|undefined;const ct=req.headers.get("content-type")??"";
 if(submit){if(!ct.startsWith("multipart/form-data"))throw new GatewayError(415,"Select a batch");if(active>=2)throw new GatewayError(429,"Intake busy");active++;reserved=true;data=await boundedBody(req,8*1024*1024+65536);}
 return forwardedResponse(await scopedFetch("/ingestion/"+route,scope,{method:req.method,headers:submit?{"Content-Type":ct}:undefined,body:data?.buffer as ArrayBuffer|undefined,signal:AbortSignal.timeout(60000)}));
 }catch(e){return gatewayFailure(e);}finally{if(reserved)active--;}
}
export const GET=proxy;export const POST=proxy;
