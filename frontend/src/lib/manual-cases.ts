import {randomUUID} from "node:crypto";
import {Prisma,type ManualCase} from "@prisma/client";
import {auth} from "@/lib/auth";
import {prisma} from "@/lib/prisma";
import {guardProject} from "@/lib/project-access";
import {boundedBody,GatewayError,gatewayFailure,rejectCrossOrigin} from "@/lib/agent-gateway";
import type {CaseFlow,CaseNote,CaseTask} from "@/types/api";
import {parseEvidenceDescriptor,resolveCaseEvidence,saveCaseEvidence} from "@/lib/case-evidence";
const STATUSES=["open","in_progress","pending","resolved","closed","reopened"] as const;
const PRIORITIES=["critical","high","medium","low"] as const;
const TASK_STATES=["todo","in_progress","done","skipped"] as const;
type Params={id:string;caseId?:string;taskId?:string;noteId?:string};
type Op="list"|"create"|"read"|"update"|"close"|"reopen"|"tasks"|"notes"|"addTask"|"updateTask"|"addNote";
const json=(v:unknown,status=200)=>Response.json(v,{status,headers:{"Cache-Control":"no-store"}});
const fail=(status:number,message:string):never=>{throw new GatewayError(status,message);};
function text(v:unknown,label:string,max:number,optional=false):string{
 if(optional&&v===undefined)return "";
 if(typeof v!=="string"||(!optional&&!v.trim())||v.trim().length>max)return fail(400,`Invalid ${label}`);
 return v.trim();
}
function enumValue<T extends string>(v:unknown,options:readonly T[],label:string):T{
 if(typeof v!=="string"||!(options as readonly string[]).includes(v))return fail(400,`Invalid ${label}`);return v as T;
}
function fields(body:unknown,allowed:string[]):Record<string,unknown>{
 if(!body||typeof body!=="object"||Array.isArray(body)||Object.keys(body).some(k=>!allowed.includes(k)))return fail(400,"Unsupported case payload");
 return body as Record<string,unknown>;
}
function toCase(r:ManualCase):CaseFlow{
 return {id:r.id,projectId:r.projectId,title:r.title,description:r.description,status:enumValue(r.status,STATUSES,"stored status"),priority:enumValue(r.priority,PRIORITIES,"stored priority"),
 ownerId:r.ownerId,ownerName:r.ownerName,tasks:r.tasks as unknown as CaseTask[],notes:r.notes as unknown as CaseNote[],closedAt:r.closedAt?.toISOString(),createdAt:r.createdAt.toISOString(),updatedAt:r.updatedAt.toISOString()};
}
export async function manualCaseRoute(req:Request,p:Params,op:Op):Promise<Response>{
 try{
  const user=(await auth())?.user?.id;if(!user)return json({error:"Unauthorized"},401);
  const write=!["list","read","tasks","notes"].includes(op);
  if(!await guardProject(p.id,user,write?"write":"read"))return json({error:"Forbidden"},403);
  if(op!=="list"&&op!=="create"&&!p.caseId)return json({error:"Case ID required"},400);
  if(write)rejectCrossOrigin(req);
  const raw=write?await boundedBody(req,65536):undefined;let body:unknown={};
  if(raw?.length){try{body=JSON.parse(new TextDecoder().decode(raw));}catch{return json({error:"Invalid JSON"},400);}}
  if(op==="list"){const rows=await prisma.manualCase.findMany({where:{projectId:p.id},orderBy:[{updatedAt:"desc"},{id:"desc"}]});return json({cases:rows.map(toCase),total:rows.length});}
  if(!write){const row=await prisma.manualCase.findFirst({where:{id:p.caseId,projectId:p.id}});if(!row)return json({error:"Case not found"},404);const c=toCase(row);return json(op==="tasks"?{tasks:c.tasks}:op==="notes"?{notes:c.notes}:c);}
  const createBody=op==="create"?fields(body,["title","description","priority","evidence"]):null;
  const evidenceSnapshot=createBody&&Object.prototype.hasOwnProperty.call(createBody,"evidence")?await resolveCaseEvidence(p.id,user,parseEvidenceDescriptor(createBody.evidence)):null;
  return await prisma.$transaction(async tx=>{
   const actor=await tx.user.findUnique({where:{id:user},select:{name:true}});if(!actor)return json({error:"Unauthorized"},401);
   const now=new Date();let row:ManualCase;let action:string=op;
   if(op==="create"){
    const b=createBody!;
    row=await tx.manualCase.create({data:{projectId:p.id,title:text(b.title,"title",191),description:text(b.description,"description",10000,true),priority:enumValue(b.priority,PRIORITIES,"priority"),ownerId:user,ownerName:actor.name,tasks:[],notes:[]}});
   }else{
    const previous=await tx.manualCase.findFirst({where:{id:p.caseId,projectId:p.id}});
    if(!previous)return json({error:"Case not found"},404);
    const c=toCase(previous);const data:Prisma.ManualCaseUpdateManyMutationInput={updatedAt:new Date(Math.max(now.getTime(),previous.updatedAt.getTime()+1))};
    if(op==="update"||op==="close"||op==="reopen"){
      const b=fields(body,op==="update"?["title","description","status","priority"]:[]);
      if(b.title!==undefined)data.title=text(b.title,"title",191);
      if(b.description!==undefined)data.description=text(b.description,"description",10000,true);
      if(b.priority!==undefined)data.priority=enumValue(b.priority,PRIORITIES,"priority");
      const status=op==="close"?"closed":op==="reopen"?"reopened":b.status===undefined?undefined:enumValue(b.status,STATUSES,"status");
      if(status!==undefined){data.status=status;data.closedAt=status==="closed"?(previous.closedAt??now):null;action=`status:${status}`;}
    }else if(op==="addTask"){
      const b=fields(body,["title","description"]);if(c.tasks.length>=500)return fail(409,"Case task capacity reached");
      const task:CaseTask={id:randomUUID(),title:text(b.title,"task title",191),description:text(b.description,"task description",10000,true),status:"todo",createdAt:now.toISOString(),updatedAt:now.toISOString()};
      data.tasks=[...c.tasks,task] as unknown as Prisma.InputJsonValue;
    }else if(op==="updateTask"){
      const b=fields(body,["title","description","status"]);
      if(!c.tasks.some(t=>t.id===p.taskId))return fail(404,"Task not found");
      data.tasks=c.tasks.map(t=>t.id!==p.taskId?t:{...t,...(b.title!==undefined?{title:text(b.title,"title",191)}:{}),...(b.description!==undefined?{description:text(b.description,"description",10000,true)}:{}),...(b.status!==undefined?{status:enumValue(b.status,TASK_STATES,"task status")}:{}),updatedAt:now.toISOString()}) as unknown as Prisma.InputJsonValue;
    }else if(op==="addNote"){
      const b=fields(body,["content"]);if(c.notes.length>=500)return fail(409,"Case note capacity reached");
      const note:CaseNote={id:randomUUID(),content:text(b.content,"note",10000),authorId:user,authorName:actor.name,createdAt:now.toISOString(),updatedAt:now.toISOString()};
      data.notes=[...c.notes,note] as unknown as Prisma.InputJsonValue;
    }else return fail(405,"Unsupported case operation");
    const changed=await tx.manualCase.updateMany({where:{id:previous.id,projectId:p.id,updatedAt:previous.updatedAt},data});
    if(changed.count!==1)return fail(409,"Case changed; reload before retrying");
    row=await tx.manualCase.findUniqueOrThrow({where:{id:previous.id}});
   }
   await tx.timelineEntry.create({data:{projectId:p.id,userId:user,source:"workflow",action:`Manual case: ${action}`,title:row.title,investigationId:row.id,metadata:{model:"ManualCase",recordId:row.id,operation:action}}});
   if(evidenceSnapshot)await saveCaseEvidence(tx,p.id,row.id,user,evidenceSnapshot);
   return json(toCase(row),op==="create"?201:200);
  },{isolationLevel:Prisma.TransactionIsolationLevel.Serializable});
 }catch(e){if(e instanceof GatewayError)return gatewayFailure(e);if(e instanceof Prisma.PrismaClientKnownRequestError&&e.code==="P2034")return json({error:"Case changed; reload before retrying"},409);return json({error:"Case storage unavailable; no successful save confirmed"},503);}
}

// Retention policy must not reveal route behavior to anonymous or nonmember callers.
export async function rejectCaseDeletion(req:Request,projectId:string):Promise<Response>{
 try{
  const user=(await auth())?.user?.id;
  if(!user)return json({error:"Unauthorized"},401);
  rejectCrossOrigin(req);
  if(!await guardProject(projectId,user,"write"))return json({error:"Forbidden"},403);
  return json({error:"Case history is retained; close cases or mark tasks skipped."},405);
 }catch(e){if(e instanceof GatewayError)return gatewayFailure(e);return json({error:"Case access unavailable"},503);}
}
