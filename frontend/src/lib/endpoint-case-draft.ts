const HASH=/^[a-f0-9]{64}$/;
export function endpointDraftQuery(archive:unknown,lead:unknown){
 if(typeof archive!=="string"||!HASH.test(archive)||typeof lead!=="string"||!HASH.test(lead))throw Error("Invalid endpoint reference");
 return {archive,lead};
}
const bounded=(v:unknown,n:number)=>typeof v==="string"&&v.length>0&&v.length<=n?v:null;
export function makeEndpointCaseDraft(value:any,refs:ReturnType<typeof endpointDraftQuery>,project:string){
 if(!value||value.archive_id!==refs.archive||value.mode!=="offline_detection_preview"||!HASH.test(value.artifact_sha256)||!Array.isArray(value.observations))throw Error("Invalid preview");
 const lead=value.observations.find((o:any)=>o?.id===refs.lead);
 const name=bounded(lead?.name,120),rule=bounded(lead?.rule_id,40),computer=bounded(lead?.computer,253),first=bounded(lead?.first_time,50),last=bounded(lead?.last_time,50);
 if(!name||!rule||!computer||!first||!last||!Number.isSafeInteger(lead.rule_version)||lead.rule_version<1||lead.status!=="review_required"||!Array.isArray(lead.evidence)||lead.evidence.length<1||lead.evidence.length>12||lead.event_count!==lead.evidence.length)throw Error("Invalid evidence");
 const ids=new Set<string>();
 const lines=lead.evidence.map((e:any)=>{
 const r=e?.source_ref;
 if(!r||!HASH.test(e.event_id)||ids.has(e.event_id)||r.artifact_sha256!==value.artifact_sha256||!HASH.test(r.line_sha256)||!Number.isSafeInteger(r.line_number)||r.line_number<1)throw Error("Invalid provenance");
 ids.add(e.event_id);return `Event ${e.event_id}; SHA-256 ${r.artifact_sha256}; line ${r.line_number}; line SHA-256 ${r.line_sha256}`;
 });
 const source=`/dashboard/projects/${encodeURIComponent(project)}/endpoint?archive=${refs.archive}&lead=${refs.lead}`;
 return {title:`Review: ${name}`,description:["Analyst case draft from an offline rule. Not a confirmed incident.",`Lead: ${refs.lead}; ${rule} v${lead.rule_version}`,`Reported computer ${computer}; ${first} → ${last}`,...lines,`Source workspace: ${source}`].join("\n"),source};
}
