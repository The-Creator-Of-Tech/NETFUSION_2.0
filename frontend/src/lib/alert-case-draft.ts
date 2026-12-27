const HASH=/^[a-f0-9]{64}$/;
export function alertDraftQuery(ids:unknown,alert:unknown,offset:unknown){
 const a=Array.isArray(ids)?ids:typeof ids==="string"?[ids]:[];
 const off=typeof offset==="string"&&/^\d{1,6}$/.test(offset)?Number(offset):NaN;
 if(a.length<1||a.length>4||new Set(a).size!==a.length||a.some(id=>typeof id!=="string"||!HASH.test(id))||typeof alert!=="string"||!HASH.test(alert)||!Number.isSafeInteger(off)||off>100000)throw Error("Invalid telemetry reference");
 return {ids:a as string[],alert,offset:off};
}
export function makeAlertCaseDraft(value:any,refs:ReturnType<typeof alertDraftQuery>,project:string){
 if(!value||!HASH.test(value.case_id)||!Array.isArray(value.imports)||!Array.isArray(value.alerts)||value.imports.length!==refs.ids.length||value.imports.some((a:any)=>!refs.ids.includes(a.id)))throw Error("Invalid correlation");
 const event=value.alerts.find((a:any)=>a.id===refs.alert);
 if(!event||event.kind!=="alert"||!Array.isArray(event.source_refs)||!event.source_refs.length)throw Error("Alert not in selected sources");
 const sources=event.source_refs.slice(0,12).map((r:any)=>{
  if(!HASH.test(r.artifact_sha256)||!HASH.test(r.line_sha256)||!Number.isSafeInteger(r.line_number)||r.line_number<1||!value.imports.some((a:any)=>a.artifact?.sha256===r.artifact_sha256&&a.artifact?.source===r.source))throw Error("Invalid provenance");
  return `Source: ${r.source}; SHA-256 ${r.artifact_sha256}; line ${r.line_number}; line SHA-256 ${r.line_sha256}`;
 });
 const q=new URLSearchParams(refs.ids.map(id=>["ids",id]));q.set("alert",refs.alert);q.set("offset",String(refs.offset));
 const source=`/dashboard/projects/${encodeURIComponent(project)}/telemetry?${q.toString()}`;
 const signature=typeof event.attributes?.signature==="string"?event.attributes.signature.slice(0,120):"sensor alert";
 const text=(v:unknown)=>typeof v==="string"?v.slice(0,253):"Unknown";
 return {title:`Review: ${signature}`,description:["Analyst case draft from a recorded sensor alert. Not a confirmed incident.",`Alert: ${refs.alert}; correlation: ${value.case_id}`,`Reported signature: ${signature}; observed time: ${text(event.event_time)}`,`Observed flow: ${text(event.src_ip)} → ${text(event.dst_ip)}; site ${text(event.site_id)}; correlation status ${text(event.correlation_status)}`,...sources,`Source workspace: ${source}`].join("\n"),source};
}
