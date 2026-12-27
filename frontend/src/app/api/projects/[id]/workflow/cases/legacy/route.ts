import {auth} from "@/lib/auth";
import {authorizeAgent,scopedFetch,GatewayError,gatewayFailure} from "@/lib/agent-gateway";
export async function GET(req:Request,{params}:{params:Promise<{id:string}>}){
 try{
  const {id}=await params;const user=(await auth())?.user?.id;if(!user)throw new GatewayError(401,"Unauthorized");
  const scope=await authorizeAgent(id,user,"GET");
  const page=Number(new URL(req.url).searchParams.get("page")??"1");if(!Number.isSafeInteger(page)||page<1||page>100000)throw new GatewayError(400,"Invalid page");
  const qs=new URLSearchParams({projectId:id,page:String(page),pageSize:"50"});
  const r=await scopedFetch("/api/v2/workflow/case-flow/?"+qs.toString(),scope,{signal:AbortSignal.timeout(10000)});
  if(!r.ok)throw new GatewayError(503,"Legacy archive unavailable");
  const v=await r.json();
  if(v?.success!==true||!Array.isArray(v.data)||v.data.some((row:any)=>row?.projectId!==id))throw new GatewayError(502,"Mismatched archive");
  return Response.json({readOnly:true,records:v.data,pagination:v.metadata?.pagination},{headers:{"Cache-Control":"no-store","Content-Disposition":"attachment; filename=legacy-cases.json"}});
 }catch(e){return gatewayFailure(e);}
}
