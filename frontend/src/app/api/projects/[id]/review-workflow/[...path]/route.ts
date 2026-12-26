import {auth} from "@/lib/auth";
import {authorizeAgent,boundedBody,forwardedResponse,gatewayFailure,GatewayError,rejectCrossOrigin,scopedFetch} from "@/lib/agent-gateway";

const idPattern=/^[a-f0-9]{32}$/;
const list=new Set(["dashboard","evidence","playbooks","rules","automations","executions"]);
function allowed(method:string,path:string[]){
  const [group,id,action,number]=path;
  if(method==="GET")return (path.length===1&&list.has(group))||(path.length===2&&group==="executions"&&idPattern.test(id));
  if(method==="PUT")return path.length===2&&group==="playbooks"&&idPattern.test(id);
  if(method!=="POST")return false;
  if(path.length===1)return ["playbooks","rules","automations"].includes(group);
  if(path.length===2)return group==="rules"&&id==="evaluate";
  if(path.length===3&&idPattern.test(id))return (group==="playbooks"&&action==="approve")||(group==="automations"&&action==="run")||(group==="executions"&&action==="cancel");
  return path.length===4&&group==="executions"&&idPattern.test(id)&&action==="tasks"&&/^(?:[1-9]|1[0-2])$/.test(number);
}
type Context={params:Promise<{id:string,path:string[]}>};
async function route(req:Request,context:Context){
  try{
    const session=await auth();
    if(!session?.user?.id)throw new GatewayError(401,"Authentication required");
    rejectCrossOrigin(req);
    const {id,path}=await context.params;
    const method=req.method;
    const scope=await authorizeAgent(id,session.user.id,method);
    if(!allowed(method,path)||new URL(req.url).search)throw new GatewayError(404,"Workflow route not available");
    if(method==="GET")return forwardedResponse(await scopedFetch("/review-workflow/"+path.join("/"),scope,{method}));
    if(req.headers.get("content-type")?.split(";")[0].trim().toLowerCase()!=="application/json")
      throw new GatewayError(415,"JSON required");
    const bytes=await boundedBody(req,16384);
    let body:string;
    try{
      body=new TextDecoder("utf-8",{fatal:true}).decode(bytes);
      const parsed=JSON.parse(body);
      if(!parsed||typeof parsed!=="object"||Array.isArray(parsed))throw new Error("Object required");
    }catch{throw new GatewayError(400,"Invalid JSON object");}
    return forwardedResponse(await scopedFetch("/review-workflow/"+path.join("/"),scope,{method,headers:{"Content-Type":"application/json"},body}));
  }catch(err){return gatewayFailure(err);}
}
export const GET=route;
export const POST=route;
export const PUT=route;
