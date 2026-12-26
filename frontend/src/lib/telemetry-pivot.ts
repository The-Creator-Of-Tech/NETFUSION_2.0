export type PivotKind = "ip" | "domain";
export type PivotForm = {site_id:string;kind:PivotKind;value:string;start:string;end:string};
export type PivotQuery = PivotForm;
export type PivotRef = {artifact_sha256:string;line_number:number;line_sha256:string;source:string};
export type PivotEvent = {id:string;kind:string;event_time:string;site_id:string;sensor_id:string;src_ip:string;src_port:number|null;dst_ip:string;dst_port:number|null;transport:string;attributes:Record<string,unknown>;source_refs:PivotRef[]};
export type PivotHit = {import_id:string;event:PivotEvent;matched_fields:string[]};
export type PivotCoverage = {
 overall_complete:false;site_imports:number;matching_imports:number;matched_import_ids:string[];max_offset:number;events_in_window:number;malformed_records:number;unsupported_records:number;blank_records:number;duplicate_records:number;accepted_records:number;first_seen:string|null;last_seen:string|null;
};
export type PivotResult = {query:PivotQuery;hits:PivotHit[];total:number;offset:number;limit:number;searched_imports:number;coverage:PivotCoverage;limitations:string[]};
export const PIVOT_PAGE = 50;
export const PIVOT_PAGE_SIZES = [1,10,25,50] as const;
export const PIVOT_MAX_OFFSET = 25000;
const day = 24*60*60*1000;
const utcInput = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?$/;
const sha = /^[0-9a-f]{64}$/;
const count=(n:unknown):n is number=>typeof n==="number" && Number.isSafeInteger(n) && n>=0;
const dict=(v:unknown):v is Record<string,unknown>=>v!==null && typeof v==="object" && !Array.isArray(v);
export const matchLabels:Record<string,string>={src_ip:"Source IP",dst_ip:"Destination IP",dns_query:"DNS query",dns_answer:"DNS answer"};

function parseUtcInput(s:string){
 if(!utcInput.test(s))throw new Error("Enter a start and end date/time in UTC.");
 const d=new Date(s+"Z");
 if(!Number.isFinite(d.getTime()) || d.toISOString().slice(0,16)!==s.slice(0,16))throw new Error("Enter valid UTC dates.");
 return d;
}
export function validatePivotForm(form:PivotForm):PivotQuery{
 if(!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(form.site_id))throw new Error("Choose an imported site.");
 if(form.kind!=="ip"&&form.kind!=="domain")throw new Error("Choose an exact indicator type.");
 const value=form.value.trim();
 if(!value||value.length>253)throw new Error("Enter one exact IP address or domain.");
 const start=parseUtcInput(form.start),end=parseUtcInput(form.end);
 if(start>=end)throw new Error("End UTC must be after Start UTC.");
 if(end.getTime()-start.getTime()>7*day)throw new Error("Search at most seven days at a time.");
 return {...form,value,start:start.toISOString(),end:end.toISOString()};
}
export function pivotFromAlert(site:string,ip:string,eventTime:string):PivotForm{
 const t=new Date(eventTime).getTime();
 if(!Number.isFinite(t))throw new Error("Alert has no valid observation time for a pivot.");
 const bound=(offset:number)=>new Date(t+offset*60*1000).toISOString().slice(0,23);
 return {site_id:site,kind:"ip",value:ip,start:bound(-15),end:bound(15)};
}
export function pivotUrl(api:string,query:PivotQuery,offset=0,limit:number=PIVOT_PAGE){
 if(!count(offset)||offset>PIVOT_MAX_OFFSET)throw new Error("Refine the time window to see later matches.");
 if(!PIVOT_PAGE_SIZES.some(n=>n===limit))throw new Error("Choose a supported page size.");
 return api+"/pivot?"+new URLSearchParams({...query,offset:String(offset),limit:String(limit)}).toString();
}
export function checkPivotResult(body:unknown,requested:PivotQuery,offset:number,limit:number=PIVOT_PAGE):PivotResult{
 const bad=()=>{throw new Error("Invalid or inconsistent pivot response. No results can be confirmed.");};
 if(!dict(body)||!dict(body.query)||!dict(body.coverage)||!Array.isArray(body.hits)||!Array.isArray(body.limitations))return bad();
 const q=body.query,c=body.coverage;
 if(q.site_id!==requested.site_id||q.kind!==requested.kind||typeof q.value!=="string"||!q.value||typeof q.start!=="string"||typeof q.end!=="string"||new Date(q.start).getTime()!==new Date(requested.start).getTime()||new Date(q.end).getTime()!==new Date(requested.end).getTime())return bad();
 if(body.offset!==offset||!count(body.limit)||body.limit!==limit||!count(body.total)||!count(body.searched_imports)||body.hits.length!==Math.min(limit,Math.max(0,body.total-offset))||!body.limitations.every(v=>typeof v==="string"))return bad();
 if(c.overall_complete!==false||!["site_imports","matching_imports","events_in_window","malformed_records","unsupported_records","blank_records","duplicate_records","accepted_records"].every(k=>count(c[k]))||!["first_seen","last_seen"].every(k=>c[k]===null||(typeof c[k]==="string" && Number.isFinite(Date.parse(c[k] as string)))))return bad();
 if(c.max_offset!==PIVOT_MAX_OFFSET||!Array.isArray(c.matched_import_ids)||c.matched_import_ids.length!==c.matching_imports||!c.matched_import_ids.every(v=>typeof v==="string"&&sha.test(v))||new Set(c.matched_import_ids).size!==c.matched_import_ids.length||c.matched_import_ids.length>body.searched_imports)return bad();
 for(const item of body.hits){
  if(!dict(item)||typeof item.import_id!=="string"||!sha.test(item.import_id)||!c.matched_import_ids.includes(item.import_id)||!dict(item.event)||!Array.isArray(item.matched_fields)||!item.matched_fields.length||!item.matched_fields.every(v=>typeof v==="string" && Object.hasOwn(matchLabels,v)))return bad();
  const e=item.event;
  if(e.site_id!==requested.site_id||typeof e.event_time!=="string"||!Number.isFinite(Date.parse(e.event_time))||Date.parse(e.event_time)<Date.parse(requested.start)||Date.parse(e.event_time)>Date.parse(requested.end)||!["id","kind","sensor_id","src_ip","dst_ip","transport"].every(k=>typeof e[k]==="string")||!dict(e.attributes)||!Array.isArray(e.source_refs)||!e.source_refs.length)return bad();
  if(!e.source_refs.every(r=>dict(r)&&typeof r.artifact_sha256==="string"&&sha.test(r.artifact_sha256)&&typeof r.line_sha256==="string"&&sha.test(r.line_sha256)&&count(r.line_number)&&r.line_number>=1&&r.line_number<=25000&&typeof r.source==="string"))return bad();
 }
 return body as unknown as PivotResult;
}
