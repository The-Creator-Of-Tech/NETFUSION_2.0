import {Prisma} from "@prisma/client";
import {auth} from "@/lib/auth";
import {prisma} from "@/lib/prisma";
import {guardProject} from "@/lib/project-access";
import {boundedBody,rejectCrossOrigin,GatewayError,gatewayFailure} from "@/lib/agent-gateway";
const identity=/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const json=(value:unknown,status=200)=>Response.json(value,{status,headers:{"Cache-Control":"no-store"}});
async function handle(req:Request,{params}:{params:Promise<{id:string}>}){
 try{const {id:projectId}=await params,actor=(await auth())?.user?.id;if(!actor)return json({error:"Unauthorized"},401);
 const write=req.method==="PATCH";if(!await guardProject(projectId,actor,write?"owner":"read"))return json({error:"Forbidden"},403);
 if(!write)return json({records:await prisma.socExpectedSource.findMany({where:{projectId},orderBy:[{siteId:"asc"},{sensorId:"asc"},{source:"asc"}]})});
 rejectCrossOrigin(req);const raw=await boundedBody(req,4096);let v;try{v=JSON.parse(new TextDecoder().decode(raw));}catch{return json({error:"Invalid JSON"},400);}
 if(!v||typeof v!=="object"||Array.isArray(v)||Object.keys(v).some(k=>!["siteId","sensorId","source","cadenceMinutes","enabled","expectedRevision"].includes(k))||typeof v.siteId!=="string"||!identity.test(v.siteId)||typeof v.sensorId!=="string"||!identity.test(v.sensorId)||!["zeek_conn","zeek_dns","suricata_eve","windows_xml"].includes(v.source)||!Number.isSafeInteger(v.cadenceMinutes)||v.cadenceMinutes<1||v.cadenceMinutes>10080||typeof v.enabled!=="boolean"||!Number.isSafeInteger(v.expectedRevision)||v.expectedRevision<0||v.expectedRevision>=2147483647)return json({error:"Invalid source expectation"},400);
 const key={projectId,siteId:v.siteId,sensorId:v.sensorId,source:v.source};
 return await prisma.$transaction(async tx=>{
 const old=await tx.socExpectedSource.findUnique({where:{projectId_siteId_sensorId_source:key}});
 if((old?.revision??0)!==v.expectedRevision)return json({error:"Expectation changed; refresh"},409);
 if(!old&&await tx.socExpectedSource.count({where:{projectId}})>=100)return json({error:"Source registry capacity reached"},409);
 const next={cadenceMinutes:v.cadenceMinutes,enabled:v.enabled,revision:v.expectedRevision+1};
 let record;if(old){const updated=await tx.socExpectedSource.updateMany({where:{...key,revision:v.expectedRevision},data:next});if(updated.count!==1)return json({error:"Expectation changed; refresh"},409);record=await tx.socExpectedSource.findUniqueOrThrow({where:{projectId_siteId_sensorId_source:key}});}else record=await tx.socExpectedSource.create({data:{...key,...next}});
 await tx.timelineEntry.create({data:{projectId,userId:actor,source:"workflow",action:"Expected archive source updated",title:"SOC source expectation",metadata:{...key,...next}}});
 return json({record});
 },{isolationLevel:Prisma.TransactionIsolationLevel.Serializable});
 }catch(e){if(e instanceof GatewayError)return gatewayFailure(e);if(e instanceof Prisma.PrismaClientKnownRequestError&&["P2002","P2034"].includes(e.code))return json({error:"Expectation changed; refresh"},409);return json({error:"Source registry unavailable"},503);}
}
export const GET=handle;export const PATCH=handle;
