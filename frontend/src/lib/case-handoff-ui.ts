import type { CaseEvidenceAttachment,CaseEvidenceDescriptor,CaseHandoffEnvelope } from "@/types/api";

const HASH=/^[a-f0-9]{64}$/;
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const invalid=()=>new Error("Case evidence metadata unavailable or invalid.");
const isObject=(value:unknown):value is Record<string,unknown>=>Boolean(value&&typeof value==="object"&&!Array.isArray(value));
const str=(value:unknown):value is string=>typeof value==="string";
const hash=(value:unknown):value is string=>str(value)&&HASH.test(value);
const uuid=(value:unknown):value is string=>str(value)&&UUID.test(value);
const offsetOK=(value:unknown):value is number=>typeof value==="number"&&Number.isSafeInteger(value)&&value>=0&&value<=25000&&value%50===0;

/** Call only after verification of the selected single-archive alert response.
 * A combined correlation offset cannot address a single archive safely.
 */
export function singleArchiveCaseEvidence(refs:{ids:string[];alert:string;offset:number}):CaseEvidenceDescriptor|undefined {
 if(refs.ids.length!==1||!hash(refs.ids[0])||!hash(refs.alert)||!offsetOK(refs.offset))return undefined;
 return {sourceType:"sensor_alert",archiveId:refs.ids[0],observationId:refs.alert,offset:refs.offset};
}
export function endpointCaseEvidence(refs:{archive:string;lead:string}):CaseEvidenceDescriptor {
 if(!hash(refs.archive)||!hash(refs.lead))throw invalid();
 return {sourceType:"windows_rule",archiveId:refs.archive,observationId:refs.lead,offset:0};
}
export function caseEvidencePath(projectId:string,caseId:string,kind:"evidence"|"handoff") {
 return `/api/projects/${encodeURIComponent(projectId)}/workflow/cases/${encodeURIComponent(caseId)}/${kind}`;
}
export function caseEvidenceSourceHref(projectId:string,attachment:CaseEvidenceDescriptor) {
 const base=`/dashboard/projects/${encodeURIComponent(projectId)}`;
 const q=attachment.sourceType==="windows_rule"?new URLSearchParams({archive:attachment.archiveId,lead:attachment.observationId}):new URLSearchParams({ids:attachment.archiveId,alert:attachment.observationId,offset:String(attachment.offset)});
 return base+(attachment.sourceType==="windows_rule"?"/endpoint?":"/telemetry?")+q.toString();
}

/** Only verified, structured references are presented as attachments. Unknown or
 * changed transport data fails closed; no raw record or inferred finding is used.
 */
export function readCaseEvidenceList(value:unknown):CaseEvidenceAttachment[] {
 if(!isObject(value)||!Array.isArray(value.attachments)||value.attachments.length>25)throw invalid();
 const ids=new Set<string>();
 return value.attachments.map((row:unknown)=>{
  if(!isObject(row)||!uuid(row.id)||ids.has(row.id)||!(row.sourceType==="sensor_alert"||row.sourceType==="windows_rule")||!hash(row.archiveId)||!hash(row.observationId)||!offsetOK(row.offset)||(row.sourceType==="windows_rule"&&row.offset!==0)||row.verification!=="source_reverified"||!str(row.observationLabel)||!str(row.createdAt)||!str(row.sourceFormat)||!str(row.observedTime)||!str(row.sourceSchema)||!isObject(row.sourceScope)||!str(row.sourceScope.siteId)||!str(row.sourceScope.sensorId)||!Array.isArray(row.sourceRefs)||row.sourceRefs.length===0||row.sourceRefs.length>12)throw invalid();
  ids.add(row.id);
  const seenLines=new Set<number>();
  const sourceRefs=row.sourceRefs.map((ref:unknown)=>{
   if(!isObject(ref)||!hash(ref.artifactSha256)||!hash(ref.lineSha256)||typeof ref.lineNumber!=="number"||!Number.isSafeInteger(ref.lineNumber)||ref.lineNumber<1||ref.lineNumber>25000)throw invalid();
   if(seenLines.has(ref.lineNumber))throw invalid();
   seenLines.add(ref.lineNumber);
   return {artifactSha256:ref.artifactSha256,lineSha256:ref.lineSha256,lineNumber:ref.lineNumber};
  });
  if(sourceRefs.some(ref=>ref.artifactSha256!==sourceRefs[0].artifactSha256))throw invalid();
  // Retain the supported metadata only, never extra raw or secret fields.
  const ruleVersion=typeof row.ruleVersion==="number"||typeof row.ruleVersion==="string"?row.ruleVersion:null;
  return {id:row.id,sourceType:row.sourceType,archiveId:row.archiveId,observationId:row.observationId,offset:row.offset,createdAt:row.createdAt,observationLabel:row.observationLabel,sourceRefs,sourceFormat:row.sourceFormat,sourceScope:{siteId:row.sourceScope.siteId,sensorId:row.sourceScope.sensorId},observedTime:row.observedTime,sourceSchema:row.sourceSchema,ruleVersion,verification:"source_reverified"};
 });
}
export function buildCaseHandoffSelection(attachments:readonly CaseEvidenceAttachment[],selectedIds:ReadonlySet<string>,includeNarrative=false) {
 const rows=attachments.filter(row=>selectedIds.has(row.id));
 const attachmentIds=rows.map(row=>row.id);
 if(!attachmentIds.length||attachmentIds.length!==selectedIds.size)throw Error("Select one or more verified attachments from this case.");
 if(rows.reduce((count,row)=>count+row.sourceRefs.length,0)>100)throw Error("Selected export exceeds the supported reference limit; select fewer attachments.");
 return {attachmentIds,includeNarrative};
}
/** Preserve the manifest string exactly: the hash covers its UTF-8 bytes, not a
 * parsed or reserialized document. This is integrity checking, not a signature.
 */
export async function readCaseHandoffEnvelope(value:unknown,expected?:{caseId:string;attachmentIds:string[];includeNarrative:boolean;preview?:readonly CaseEvidenceAttachment[]}):Promise<CaseHandoffEnvelope> {
 if(!isObject(value)||value.format!=="netfusion-case-handoff-v1"||!str(value.manifestJson)||!value.manifestJson.length||value.manifestJson.length>1024*1024||!hash(value.manifestSha256))throw Error("Invalid case handoff response.");
 if(!globalThis.crypto?.subtle)throw Error("Manifest integrity verification unavailable in this browser.");
 const digest=await globalThis.crypto.subtle.digest("SHA-256",new TextEncoder().encode(value.manifestJson));
 const hex=Array.from(new Uint8Array(digest),byte=>byte.toString(16).padStart(2,"0")).join("");
 if(hex!==value.manifestSha256)throw Error("Manifest integrity mismatch; no file downloaded.");
 if(expected){
  let manifest:unknown;
  try{manifest=JSON.parse(value.manifestJson);}catch{throw Error("Case handoff manifest is not valid JSON.");}
  if(!isObject(manifest)||Object.keys(manifest).sort().join(",")!=="attachments,caseId,generatedAt,narrative,originAuthenticity,rawIncluded,schemaVersion,verificationScope"||manifest.schemaVersion!==1||manifest.caseId!==expected.caseId||manifest.rawIncluded!==false||manifest.originAuthenticity!=="unknown"||manifest.verificationScope!=="hash consistency against separately supplied original artifacts; no source authentication")throw Error("Unexpected handoff scope; no file downloaded.");
  const rows=readCaseEvidenceList(manifest);
  const originals=manifest.attachments as Record<string,unknown>[];
  const selectedIds=new Set(expected.attachmentIds);
  if(rows.length!==selectedIds.size||rows.some(row=>!selectedIds.has(row.id))||originals.some((r,i)=>Object.keys(r).sort().join(",")!==Object.keys(rows[i]).sort().join(",")||!isObject(r.sourceScope)||Object.keys(r.sourceScope).sort().join(",")!=="sensorId,siteId"||!Array.isArray(r.sourceRefs)||r.sourceRefs.some(ref=>!isObject(ref)||Object.keys(ref).sort().join(",")!=="artifactSha256,lineNumber,lineSha256")))throw Error("Unexpected handoff selection; no file downloaded.");
  if(expected.preview&&rows.some(row=>JSON.stringify(row)!==JSON.stringify(expected.preview!.find(p=>p.id===row.id))))throw Error("Evidence preview changed; refresh before export.");
  if(expected.includeNarrative){const n=manifest.narrative;if(!isObject(n)||Object.keys(n).sort().join(",")!=="description,label,title"||!str(n.title)||!str(n.description)||n.label!=="analyst judgment; not verified truth")throw Error("Unexpected narrative; no file downloaded.");}
  else if(manifest.narrative!==null)throw Error("Narrative inclusion not selected; no file downloaded.");
 }
 return {format:"netfusion-case-handoff-v1",manifestJson:value.manifestJson,manifestSha256:value.manifestSha256};
}
