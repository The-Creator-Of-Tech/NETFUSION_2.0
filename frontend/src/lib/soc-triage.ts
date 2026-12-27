import {Prisma} from "@prisma/client";
import {auth} from "@/lib/auth";
import {prisma} from "@/lib/prisma";
import {guardProject} from "@/lib/project-access";
import {authorizeAgent,boundedBody,GatewayError,gatewayFailure,rejectCrossOrigin,scopedFetch} from "@/lib/agent-gateway";
import {alertDraftQuery,makeAlertCaseDraft} from "@/lib/alert-case-draft";
import {endpointDraftQuery,makeEndpointCaseDraft} from "@/lib/endpoint-case-draft";
const HASH=/^[a-f0-9]{64}$/;const STATES=["acknowledged","investigating","closed"];
const json=(body:unknown,status=200)=>Response.json(body,{status,headers:{"Cache-Control":"no-store"}});
const fail=(status:number,message:string):never=>{throw new GatewayError(status,message);};
type Parsed={archiveId:string;alertId:string;sourceType:"sensor_alert"|"windows_rule";offset:number;expectedRevision:number;status:string;note:string;linkedCaseId:string|null};
export function parseTriage(v:unknown):Parsed{
 if(!v||typeof v!=="object"||Array.isArray(v))return fail(400,"Invalid queue update");
 const x=v as Record<string,unknown>;
 if(Object.keys(x).some(k=>!["archiveId","alertId","sourceType","offset","expectedRevision","status","note","linkedCaseId"].includes(k))||typeof x.archiveId!=="string"||!HASH.test(x.archiveId)||typeof x.alertId!=="string"||!HASH.test(x.alertId)||(x.sourceType!=="sensor_alert"&&x.sourceType!=="windows_rule")||typeof x.offset!=="number"||!Number.isSafeInteger(x.offset)||x.offset<0||x.offset>25000||x.offset%50!==0||(x.sourceType==="windows_rule"&&x.offset!==0)||typeof x.expectedRevision!=="number"||!Number.isSafeInteger(x.expectedRevision)||x.expectedRevision<0||x.expectedRevision>=2147483647||typeof x.status!=="string"||!STATES.includes(x.status)||typeof x.note!=="string"||x.note.trim().length>2000||(x.status==="closed"&&!x.note.trim())||(x.linkedCaseId!==null&&(typeof x.linkedCaseId!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(x.linkedCaseId))))return fail(400,"Invalid queue fields");
 return {...x,note:x.note.trim()} as Parsed;
}
export async function socTriageRoute(req:Request,projectId:string){
 try{const actor=(await auth())?.user?.id;if(!actor)return json({error:"Unauthorized"},401);
 const write=req.method==="PATCH";if(!await guardProject(projectId,actor,write?"write":"read"))return json({error:"Forbidden"},403);
 if(!write){const keys=new URL(req.url).searchParams.getAll("key");
 if(keys.length>100||new Set(keys).size!==keys.length||keys.some(k=>!/^([a-f0-9]{64}):([a-f0-9]{64})$/.test(k)))return json({error:"Invalid keys"},400);
 const records=keys.length?await prisma.socAlertTriage.findMany({where:{projectId,OR:keys.map(k=>{const [archiveId,alertId]=k.split(":");return {archiveId,alertId};})}}):[];
 return json({records});}
 rejectCrossOrigin(req);const raw=await boundedBody(req,8192);let input:unknown;try{input=JSON.parse(new TextDecoder().decode(raw));}catch{return json({error:"Invalid JSON"},400);}
 const b=parseTriage(input),scope=await authorizeAgent(projectId,actor,"GET"),q=new URLSearchParams({ids:b.archiveId,offset:String(b.offset),limit:"50"});
 const path=b.sourceType==="windows_rule"?"/endpoint/imports/"+b.archiveId+"/detections/"+b.alertId:"/telemetry/correlate?"+q;
 const verified=await scopedFetch(path,scope,{signal:AbortSignal.timeout(15000)});
 if(!verified.ok)return json({error:"Selected evidence could not be verified"},409);
 try{const payload=await verified.json();if(b.sourceType==="windows_rule")makeEndpointCaseDraft(payload,endpointDraftQuery(b.archiveId,b.alertId),projectId);else makeAlertCaseDraft(payload,alertDraftQuery(b.archiveId,b.alertId,String(b.offset)),projectId);}catch{return json({error:"Source provenance mismatch"},409);}
 return await prisma.$transaction(async tx=>{
 if(b.linkedCaseId&&!await tx.manualCase.findFirst({where:{id:b.linkedCaseId,projectId},select:{id:true}}))return fail(404,"Linked case not in this project");
 const key={projectId,archiveId:b.archiveId,alertId:b.alertId},previous=await tx.socAlertTriage.findUnique({where:{projectId_archiveId_alertId:key}});
 if(previous&&previous.sourceType!==b.sourceType)return fail(409,"Source mismatch");
 if((previous?.revision??0)!==b.expectedRevision)return fail(409,"Queue changed; refresh and retry");
 const next={sourceType:b.sourceType,status:b.status,note:b.note,linkedCaseId:b.linkedCaseId,updatedById:actor,revision:b.expectedRevision+1};
 let saved;if(previous){const changed=await tx.socAlertTriage.updateMany({where:{...key,revision:b.expectedRevision},data:next});if(changed.count!==1)return fail(409,"Queue changed");saved=await tx.socAlertTriage.findUniqueOrThrow({where:{projectId_archiveId_alertId:key}});}else saved=await tx.socAlertTriage.create({data:{...key,...next}});
 await tx.timelineEntry.create({data:{projectId,userId:actor,source:"workflow",action:"SOC queue status: "+b.status,title:"Retained source review",investigationId:b.linkedCaseId,metadata:{model:"SocAlertTriage",recordId:saved.id,...key,sourceType:b.sourceType,status:b.status,previousStatus:previous?.status??"new",note:b.note,revision:saved.revision,linkedCaseId:b.linkedCaseId}}});
 return json({record:saved});
 },{isolationLevel:Prisma.TransactionIsolationLevel.Serializable});
 }catch(e){if(e instanceof GatewayError)return gatewayFailure(e);if(e instanceof Prisma.PrismaClientKnownRequestError&&["P2002","P2034"].includes(e.code))return json({error:"Queue changed; refresh"},409);return json({error:"Queue storage or verification unavailable"},503);}
}
