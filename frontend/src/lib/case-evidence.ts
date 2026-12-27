import {createHash} from "node:crypto";
import {Prisma,type CaseEvidence} from "@prisma/client";
import {auth} from "@/lib/auth";
import {prisma} from "@/lib/prisma";
import {guardProject} from "@/lib/project-access";
import {authorizeAgent,GatewayError,gatewayFailure,readBoundedJson,rejectCrossOrigin,scopedFetch,type AgentScope} from "@/lib/agent-gateway";
const HASH=/^[a-f0-9]{64}$/, ID=/^[A-Za-z0-9_-]{1,128}$/, SCOPE=/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const MAX_ATTACHMENTS=25,MAX_REFS=12,MAX_EXPORT_REFS=100,MAX_SOURCE=4*1024*1024,MAX_EXPORT=1024*1024;
const fail=(status:number,message:string):never=>{throw new GatewayError(status,message);};
const json=(v:unknown,status=200)=>Response.json(v,{status,headers:{"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
const hash=(text:string)=>createHash("sha256").update(text,"utf8").digest("hex");
function canonical(v:unknown):string {
 if(v===null||typeof v==="string"||typeof v==="boolean"||(typeof v==="number"&&Number.isFinite(v)))return JSON.stringify(v);
 if(Array.isArray(v))return "["+v.map(canonical).join(",")+"]";
 if(v&&typeof v==="object")return "{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+canonical((v as Record<string,unknown>)[k])).join(",")+"}";
 return fail(409,"Invalid evidence snapshot");
}
function object(v:unknown):Record<string,any>{if(!v||typeof v!=="object"||Array.isArray(v))return fail(409,"Invalid source evidence");return v as Record<string,any>;}
const safe=(v:unknown,n:number)=> typeof v==="string"&&v.trim().length>0&&v.length<=n&&!/[\x00-\x1f\x7f]/.test(v)?v:fail(409,"Invalid source field");
const hex=(v:unknown)=>typeof v==="string"&&HASH.test(v)?v:fail(409,"Invalid source digest");
const scopeId=(v:unknown)=>typeof v==="string"&&SCOPE.test(v)?v:fail(409,"Invalid source scope");
const stamp=(v:unknown)=>typeof v==="string"&&v.length<=64&&Number.isFinite(Date.parse(v))?v:fail(409,"Invalid observed time");
export type EvidenceDescriptor={sourceType:"sensor_alert"|"windows_rule";archiveId:string;observationId:string;offset:number};
export function parseEvidenceDescriptor(v:unknown):EvidenceDescriptor {
 if(!v||typeof v!=="object"||Array.isArray(v))return fail(400,"Invalid evidence selection");
 const b=v as Record<string,unknown>;
 if(Object.keys(b).length!==4||Object.keys(b).some(k=>!["sourceType","archiveId","observationId","offset"].includes(k))||(b.sourceType!=="sensor_alert"&&b.sourceType!=="windows_rule")||typeof b.archiveId!=="string"||!HASH.test(b.archiveId)||typeof b.observationId!=="string"||!HASH.test(b.observationId)||typeof b.offset!=="number"||!Number.isSafeInteger(b.offset)||b.offset<0||b.offset>25000||b.offset%50!==0||(b.sourceType==="windows_rule"&&b.offset!==0))return fail(400,"Invalid evidence selection");
 return b as EvidenceDescriptor;
}
type SourceRef={artifactSha256:string;lineNumber:number;lineSha256:string};
export type EvidenceSnapshot=EvidenceDescriptor&{observationLabel:string;sourceRefs:SourceRef[];sourceFormat:"zeek_conn"|"zeek_dns"|"suricata_eve"|"windows_xml";sourceScope:{siteId:string;sensorId:string};observedTime:string;sourceSchema:string;ruleVersion:number|null};
function references(v:unknown,artifact:string,source?:{format:string;siteId:string;sensorId:string}):SourceRef[]{
 if(!Array.isArray(v)||v.length<1||v.length>MAX_REFS)return fail(413,"Evidence reference limit; select a bounded observation");
 const seen=new Set<number>();const refs=v.map(r=>{const o=object(r);if(hex(o.artifact_sha256)!==artifact||(source!==undefined&&(o.source!==source.format||o.site_id!==source.siteId||o.sensor_id!==source.sensorId))||!Number.isSafeInteger(o.line_number)||o.line_number<1||o.line_number>25000||seen.has(o.line_number))return fail(409,"Source reference mismatch");seen.add(o.line_number);return {artifactSha256:artifact,lineNumber:o.line_number as number,lineSha256:hex(o.line_sha256)};});
 return refs.sort((a,b)=>a.lineNumber-b.lineNumber);
}
async function sourceJson(path:string,scope:AgentScope,signal:AbortSignal):Promise<unknown>{
 const r=await scopedFetch(path,scope,{signal});if(!r.ok)return fail(r.status===429||r.status>=500?503:409,"Selected retained evidence could not be verified");
 if(!r.body||!r.headers.get("content-type")?.toLowerCase().startsWith("application/json"))return fail(409,"Invalid source response");
 const reader=r.body.getReader();let total=0;const chunks:Uint8Array[]=[];try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.length;if(total>MAX_SOURCE){await reader.cancel();return fail(413,"Source verification response exceeds limit");}chunks.push(value);}}finally{reader.releaseLock();}
 try{return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks)));}catch{return fail(409,"Invalid source evidence");}
}
export async function resolveCaseEvidence(projectId:string,actor:string,d:EvidenceDescriptor,signal=AbortSignal.timeout(30000)):Promise<EvidenceSnapshot>{
 const scope=await authorizeAgent(projectId,actor,"GET");
 if(d.sourceType==="sensor_alert"){
  const q=new URLSearchParams({ids:d.archiveId,offset:String(d.offset),limit:"50"});const v=object(await sourceJson("/telemetry/correlate?"+q,scope,signal));
  if(!Array.isArray(v.imports)||v.imports.length!==1||!Array.isArray(v.alerts))return fail(409,"Source archive mismatch");
  const m=object(v.imports[0]),a=object(m.artifact);if(m.id!==d.archiveId||m.project_id!==projectId||m.schema_version!=="netfusion-telemetry-v1"||!["zeek_conn","zeek_dns","suricata_eve"].includes(a.source))return fail(409,"Source archive mismatch");
  const e=v.alerts.filter((x:any)=>x?.id===d.observationId);if(e.length!==1||e[0].kind!=="alert"||e[0].site_id!==a.site_id||e[0].sensor_id!==a.sensor_id)return fail(409,"Observation missing or source mismatch");
  const sourceScope={siteId:scopeId(a.site_id),sensorId:scopeId(a.sensor_id)};
  return {...d,observationLabel:safe(object(e[0].attributes).signature,256),sourceRefs:references(e[0].source_refs,hex(a.sha256),{format:a.source,...sourceScope}),sourceFormat:a.source,sourceScope,observedTime:stamp(e[0].event_time),sourceSchema:m.schema_version,ruleVersion:null};
 }
 const v=object(await sourceJson("/endpoint/imports/"+d.archiveId+"/detections/"+d.observationId,scope,signal));
 const meta=object(object(await sourceJson("/endpoint/imports/"+d.archiveId+"?limit=1",scope,signal)).import);
 if(v.archive_id!==d.archiveId||v.mode!=="offline_detection_preview"||meta.id!==d.archiveId||meta.project_id!==projectId||meta.schema!=="netfusion-windows-evt-v1"||v.artifact_sha256!==meta.artifact_sha256||!Array.isArray(v.observations)||v.observations.length!==1)return fail(409,"Source archive mismatch");
 const e=object(v.observations[0]);if(e.id!==d.observationId||e.status!=="review_required"||!Number.isSafeInteger(e.rule_version)||e.rule_version<1||!Array.isArray(e.evidence)||e.event_count!==e.evidence.length||e.evidence.length<1||e.evidence.length>MAX_REFS)return fail(409,"Observation mismatch");
 const ids=e.evidence.map((x:any)=>hex(object(x).event_id));if(new Set(ids).size!==ids.length)return fail(409,"Duplicate source events");
 return {...d,observationLabel:safe(e.name,120),sourceRefs:references(e.evidence.map((x:any)=>object(x).source_ref),hex(meta.artifact_sha256)),sourceFormat:"windows_xml",sourceScope:{siteId:scopeId(meta.site_id),sensorId:scopeId(meta.sensor_id)},observedTime:stamp(e.last_time),sourceSchema:meta.schema,ruleVersion:e.rule_version};
}
async function caseInProject(db:Prisma.TransactionClient|typeof prisma,projectId:string,caseId:string){const row=await db.manualCase.findFirst({where:{id:caseId,projectId},select:{id:true,title:true,description:true}});if(!row)return fail(404,"Case not found");return row;}
export async function saveCaseEvidence(tx:Prisma.TransactionClient,projectId:string,caseId:string,actor:string,snapshot:EvidenceSnapshot):Promise<{record:CaseEvidence;duplicate:boolean}>{
 const authority=await tx.project.findUnique({where:{id:projectId},select:{ownerId:true,members:{where:{userId:actor},select:{role:true}}}});
 if(!authority||(authority.ownerId!==actor&&!authority.members.some(m=>m.role==="OWNER"||m.role==="ANALYST")))return fail(403,"Case evidence write permission changed");
 const {sourceType,archiveId,observationId,offset}=snapshot,key={projectId,caseId,sourceType,archiveId,observationId};const digest=hash(canonical(snapshot));
 const old=await tx.caseEvidence.findFirst({where:key});
 if(old){if(old.offset!==offset||old.snapshotSha256!==digest||hash(canonical(old.snapshot))!==digest)return fail(409,"Stored evidence differs from retained source");return {record:old,duplicate:true};}
 if(await tx.caseEvidence.count({where:{projectId,caseId}})>=MAX_ATTACHMENTS)return fail(409,"Case evidence capacity reached");
 const record=await tx.caseEvidence.create({data:{...key,offset,snapshot:snapshot as unknown as Prisma.InputJsonValue,snapshotSha256:digest,createdById:actor}});
 await tx.timelineEntry.create({data:{projectId,userId:actor,source:"workflow",action:"Attach retained case evidence",title:"Evidence reference attached",investigationId:caseId,metadata:{model:"CaseEvidence",recordId:record.id,sourceType,archiveId,observationId,snapshotSha256:digest}}});
 return {record,duplicate:false};
}
function display(record:CaseEvidence,snapshot:EvidenceSnapshot){return {id:record.id,createdAt:record.createdAt.toISOString(),...snapshot,verification:"source_reverified" as const};}
async function reverify(row:CaseEvidence,projectId:string,caseId:string,actor:string,signal:AbortSignal){
 if(row.projectId!==projectId||row.caseId!==caseId||!HASH.test(row.snapshotSha256)||hash(canonical(row.snapshot))!==row.snapshotSha256)return fail(409,"Stored attachment integrity mismatch");
 const d=parseEvidenceDescriptor({sourceType:row.sourceType,archiveId:row.archiveId,observationId:row.observationId,offset:row.offset});const fresh=await resolveCaseEvidence(projectId,actor,d,signal);
 if(hash(canonical(fresh))!==row.snapshotSha256)return fail(409,"Retained evidence changed or no longer verifiable");
 return display(row,fresh);
}
function selection(v:Record<string,any>){if(Object.keys(v).length!==2||Object.keys(v).some(k=>k!=="attachmentIds"&&k!=="includeNarrative")||!Array.isArray(v.attachmentIds)||v.attachmentIds.length<1||v.attachmentIds.length>MAX_ATTACHMENTS||v.attachmentIds.some((id:any)=>typeof id!=="string"||!ID.test(id))||new Set(v.attachmentIds).size!==v.attachmentIds.length||typeof v.includeNarrative!=="boolean")return fail(400,"Select distinct attached evidence and explicitly choose narrative inclusion");return {attachmentIds:v.attachmentIds as string[],includeNarrative:v.includeNarrative as boolean};}
export async function caseEvidenceRoute(req:Request,p:{id:string;caseId:string},op:"list"|"attach"|"handoff"){
 try{
  const actor=(await auth())?.user?.id;if(!actor)return json({error:"Unauthorized"},401);
  if(!await guardProject(p.id,actor,op==="list"?"read":"write"))return json({error:"Forbidden"},403);
  if(!ID.test(p.caseId))return fail(404,"Case not found");
  if(op!=="list")rejectCrossOrigin(req);
  const c=await caseInProject(prisma,p.id,p.caseId),signal=AbortSignal.timeout(30000);
  if(op==="attach"){
   const descriptor=parseEvidenceDescriptor(await readBoundedJson(req,8192));const snapshot=await resolveCaseEvidence(p.id,actor,descriptor,signal);
   const result=await prisma.$transaction(async tx=>{await caseInProject(tx,p.id,p.caseId);return saveCaseEvidence(tx,p.id,p.caseId,actor,snapshot);},{isolationLevel:Prisma.TransactionIsolationLevel.Serializable});
   return json({attachment:display(result.record,snapshot),duplicate:result.duplicate},result.duplicate?200:201);
  }
  const selected=op==="handoff"?selection(await readBoundedJson(req,8192)):null;
  const rows=await prisma.caseEvidence.findMany({where:{projectId:p.id,caseId:p.caseId,...(selected?{id:{in:selected.attachmentIds}}:{})},orderBy:[{createdAt:"asc"},{id:"asc"}],take:MAX_ATTACHMENTS+1});
  if(rows.length>MAX_ATTACHMENTS)return fail(409,"Case evidence exceeds supported bounds");
  if(selected&&rows.length!==selected.attachmentIds.length)return fail(404,"Selected attachment missing in case");
  const attachments=[];for(const row of rows)attachments.push(await reverify(row,p.id,p.caseId,actor,signal));
  if(!selected)return json({attachments});
  if(attachments.reduce((n,a)=>n+a.sourceRefs.length,0)>MAX_EXPORT_REFS)return fail(413,"Selected export exceeds reference limit");
  if(!await guardProject(p.id,actor,"write"))return fail(403,"Case handoff permission changed");
  const present=await caseInProject(prisma,p.id,p.caseId);
  if(selected.includeNarrative&&(present.title!==c.title||present.description!==c.description))return fail(409,"Case narrative changed; refresh before export");
  const manifest={schemaVersion:1,caseId:p.caseId,generatedAt:new Date().toISOString(),originAuthenticity:"unknown",rawIncluded:false,verificationScope:"hash consistency against separately supplied original artifacts; no source authentication",narrative:selected.includeNarrative?{title:c.title,description:c.description,label:"analyst judgment; not verified truth"}:null,attachments};
  const manifestJson=canonical(manifest),envelope={format:"netfusion-case-handoff-v1",manifestJson,manifestSha256:hash(manifestJson)};const bytes=JSON.stringify(envelope);
  if(Buffer.byteLength(bytes,"utf8")>MAX_EXPORT)return fail(413,"Selected handoff exceeds export limit");
  return new Response(bytes,{headers:{"Content-Type":"application/json","Content-Disposition":"attachment; filename=netfusion-case-handoff.json","Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
 }catch(e){if(e instanceof GatewayError)return gatewayFailure(e);if(e instanceof Prisma.PrismaClientKnownRequestError&&["P2002","P2034"].includes(e.code))return json({error:"Case changed; refresh and retry"},409);return json({error:"Case evidence verification or storage unavailable"},503);}
}
