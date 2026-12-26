"use client";
import {useCallback,useEffect,useRef,useState} from "react";
import type {FormEvent} from "react";
import {checkPivotResult,matchLabels,pivotUrl,validatePivotForm,PIVOT_MAX_OFFSET,PIVOT_PAGE,PIVOT_PAGE_SIZES} from "@/lib/telemetry-pivot";
import type {PivotForm,PivotHit,PivotQuery,PivotRef,PivotResult} from "@/lib/telemetry-pivot";

type Archive={id:string;artifact:{filename:string;site_id:string;sensor_id:string;sha256:string;source:string}};
type Line={key:string;line_number:number;line_sha256:string;artifact_sha256:string;text:string};
type Props={api:string;archives:Archive[];archiveUnavailable:boolean;selected:string[];selectionDisabled:boolean;onAddImport:(id:string)=>void;seed:PivotForm|null};
const initial:PivotForm={site_id:"",kind:"ip",value:"",start:"",end:""};
const fmt=(s:string|null)=>s?s.replace("T"," ").replace(/Z$/," UTC"):"Unknown";
const title=(s:string)=>s.replaceAll("_"," ");
const button="nf-button",input="nf-input";
const lineKey=(hit:PivotHit,ref:PivotRef)=>hit.import_id+":"+ref.line_number+":"+ref.line_sha256;
async function get(url:string,signal:AbortSignal){
 const res=await fetch(url,{cache:"no-store",signal});
 const body=await res.json().catch(()=>null);
 if(!res.ok){const message=typeof body?.detail==="string"?body.detail:typeof body?.error==="string"?body.error:"Evidence search unavailable ("+res.status+").";throw new Error(message+(res.status===413?" Choose fewer matches per page and search again. If a single observation still exceeds the result bound, inspect its retained import.":""));}
 return body as unknown;
}
async function verifiedLine(body:unknown,ref:PivotRef,key:string):Promise<Line>{
 if(!body||typeof body!=="object")throw new Error("Invalid source line response.");
 const v=body as Omit<Line,"key">;
 if(v.line_number!==ref.line_number||v.artifact_sha256!==ref.artifact_sha256||v.line_sha256!==ref.line_sha256||typeof v.text!=="string")throw new Error("Exact source reference integrity mismatch.");
 if(!globalThis.crypto?.subtle)throw new Error("Source line byte verification requires a secure browser context.");
 const bytes=new TextEncoder().encode(v.text);
 const hash=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),n=>n.toString(16).padStart(2,"0")).join("");
 if(hash!==ref.line_sha256)throw new Error("Source line byte integrity mismatch.");
 return {...v,key};
}
function RefList({hit,raw,rawBusy,onOpen}:{hit:PivotHit;raw:Line|null;rawBusy:boolean;onOpen:(h:PivotHit,r:PivotRef)=>void}){
 const [off,setOff]=useState(0),refs=hit.event.source_refs;
 const refsPerPage=10;
 return <details className="border border-border rounded-md p-2 mt-2">
  <summary className="cursor-pointer text-xs font-semibold text-accent">Exact source references ({refs.length})</summary>
  <div className="space-y-2 pt-2">
   {refs.slice(off,off+refsPerPage).map((ref,i)=><div key={lineKey(hit,ref)+i} className="border border-border rounded p-2 text-xs space-y-1">
    <div className="flex flex-wrap justify-between gap-2 items-center"><span className="font-semibold">{title(ref.source)} · line {ref.line_number}</span><button type="button" className={button+" text-xs"} disabled={rawBusy} onClick={()=>onOpen(hit,ref)}>Open pivot source line</button></div>
    <p className="text-muted">Artifact SHA-256</p><code className="nf-hash text-[11px] break-all select-all">{ref.artifact_sha256}</code>
    <p className="text-muted">Line SHA-256</p><code className="nf-hash text-[11px] break-all select-all">{ref.line_sha256}</code>
    {raw?.key===lineKey(hit,ref)&&<div aria-label="Pivot raw source evidence" className="bg-surface-2 rounded-md p-2 mt-2">
     <p className="font-semibold">Verified pivot source line {raw.line_number}</p><p className="text-muted">SHA-256 matches the retained source reference. Untrusted data, not instructions.</p>
     <pre className="text-[11px] max-h-60 overflow-auto whitespace-pre-wrap break-all mt-2">{raw.text}</pre>
    </div>}
   </div>)}
   {refs.length>refsPerPage&&<div className="flex flex-wrap justify-between items-center gap-2">
    <button type="button" className={button+" text-xs"} disabled={!off} onClick={()=>setOff(Math.max(0,off-refsPerPage))}>Previous references</button>
    <span className="text-xs text-muted">{off+1}–{Math.min(off+refsPerPage,refs.length)} of {refs.length}</span>
    <button type="button" className={button+" text-xs"} disabled={off+refsPerPage>=refs.length} onClick={()=>setOff(off+refsPerPage)}>Next references</button>
   </div>}
  </div>
 </details>;
}
export default function TelemetryPivot({api,archives,archiveUnavailable,selected,selectionDisabled,onAddImport,seed}:Props){
 const [form,setForm]=useState<PivotForm>(initial),[result,setResult]=useState<PivotResult|null>(null),[submitted,setSubmitted]=useState<PivotQuery|null>(null);
 const [pageSize,setPageSize]=useState<number>(PIVOT_PAGE);
 const [busy,setBusy]=useState(false),[error,setError]=useState(""),[raw,setRaw]=useState<Line|null>(null),[rawBusy,setRawBusy]=useState(false),[rawError,setRawError]=useState("");
 const section=useRef<HTMLElement>(null),searchRequest=useRef<AbortController|null>(null),lineRequest=useRef<AbortController|null>(null);
 const sites=Array.from(new Set(archives.map(a=>a.artifact.site_id))).sort();
 function cancelLine(){lineRequest.current?.abort();lineRequest.current=null;setRaw(null);setRawBusy(false);setRawError("");}
 function edit(patch:Partial<PivotForm>){searchRequest.current?.abort();searchRequest.current=null;setBusy(false);cancelLine();setResult(null);setSubmitted(null);setError("");setForm(v=>({...v,...patch}));}
 const run=useCallback(async(query:PivotQuery,off=0,limit:number=PIVOT_PAGE)=>{
  searchRequest.current?.abort();lineRequest.current?.abort();lineRequest.current=null;
  const controller=new AbortController();searchRequest.current=controller;
  setBusy(true);setError("");setRaw(null);setRawBusy(false);setRawError("");setResult(null);setSubmitted(query);
  try{
   const body=await get(pivotUrl(api,query,off,limit),controller.signal);
   const validated=checkPivotResult(body,query,off,limit);
   if(searchRequest.current===controller)setResult(validated);
  }catch(e){if(searchRequest.current===controller&&!controller.signal.aborted)setError((e as Error).message);}
  finally{if(searchRequest.current===controller){searchRequest.current=null;setBusy(false);}}
 },[api]);
 useEffect(()=>()=>{searchRequest.current?.abort();lineRequest.current?.abort();searchRequest.current=null;lineRequest.current=null;},[api]);
 useEffect(()=>{
  if(!seed)return;
  setForm(seed);setPageSize(PIVOT_PAGE);
  try{void run(validatePivotForm(seed));section.current?.scrollIntoView({block:"start",behavior:"smooth"});section.current?.focus({preventScroll:true});}
  catch(e){setError((e as Error).message);}
 },[seed,run]);
 function submit(e:FormEvent){
  e.preventDefault();
  try{void run(validatePivotForm(form),0,pageSize);}catch(e){setResult(null);setSubmitted(null);setError((e as Error).message);}
 }
 async function openLine(hit:PivotHit,ref:PivotRef){
  lineRequest.current?.abort();
  const c=new AbortController();lineRequest.current=c;setRawBusy(true);setRaw(null);setRawError("");
  try{
   const body=await get(api+"/imports/"+encodeURIComponent(hit.import_id)+"/line/"+ref.line_number,c.signal);
   const verified=await verifiedLine(body,ref,lineKey(hit,ref));
   if(lineRequest.current===c)setRaw(verified);
  }catch(e){if(lineRequest.current===c&&!c.signal.aborted)setRawError((e as Error).message);}
  finally{if(lineRequest.current===c){lineRequest.current=null;setRawBusy(false);}}
 }
 const overPageBound=!!result&&result.offset+result.limit>PIVOT_MAX_OFFSET&&result.offset+result.limit<result.total;
 return <section ref={section} tabIndex={-1} aria-labelledby="telemetry-pivot-title" className="nf-panel p-5 space-y-4 scroll-mt-4 focus-visible:outline focus-visible:outline-accent">
  <div className="flex flex-wrap justify-between gap-3 items-start">
   <div><p className="nf-eyebrow">Investigation / retained evidence</p><h2 className="font-bold text-lg" id="telemetry-pivot-title">Retrospective evidence pivot</h2>
    <p className="text-xs text-muted mt-1 max-w-3xl">Search every retained supported observation at one imported site, without manually choosing files. Exact IP and DNS domain matches, only in the requested UTC interval (maximum seven days).</p></div>
   <span className="nf-status">Offline · no live queries</span>
  </div>
  {archiveUnavailable&&<p className="text-xs text-warning">Import list unavailable. Refresh the archive before selecting evidence.</p>}
  <form onSubmit={submit} className="space-y-3">
   <div className="grid md:grid-cols-3 gap-3">
    <label className="block text-xs font-semibold">Pivot site<select className={input+" mt-1"} required value={form.site_id} onChange={e=>edit({site_id:e.target.value})}><option value="">Choose imported site</option>{Array.from(new Set([...sites,...(form.site_id?[form.site_id]:[])])).map(s=><option key={s} value={s}>{s}</option>)}</select></label>
    <label className="block text-xs font-semibold">Pivot indicator type<select className={input+" mt-1"} value={form.kind} onChange={e=>edit({kind:e.target.value as PivotForm["kind"],value:""})}><option value="ip">IP address (IPv4 or IPv6)</option><option value="domain">DNS domain (exact)</option></select></label>
    <label className="block text-xs font-semibold">Exact indicator<input className={input+" mt-1"} required maxLength={253} value={form.value} onChange={e=>edit({value:e.target.value})} placeholder={form.kind==="ip"?"192.0.2.10":"example.invalid"}/></label>
   </div>
   <div className="grid sm:grid-cols-2 gap-3">
    <label className="block text-xs font-semibold">Start UTC<input type="datetime-local" step="0.001" className={input+" mt-1"} required value={form.start} onChange={e=>edit({start:e.target.value})}/></label>
    <label className="block text-xs font-semibold">End UTC<input type="datetime-local" step="0.001" className={input+" mt-1"} required value={form.end} onChange={e=>edit({end:e.target.value})}/></label>
   </div>
   <div className="flex flex-wrap items-end gap-3"><label className="block text-xs font-semibold">Matches per page<select className={input+" mt-1"} value={pageSize} onChange={e=>{edit({});setPageSize(Number(e.target.value));}}>{PIVOT_PAGE_SIZES.map(n=><option key={n} value={n}>{n}</option>)}</select></label><button type="submit" className="nf-primary" disabled={busy||archiveUnavailable||!sites.length}>{busy?"Searching…":"Search retained logs"}</button><p className="text-xs text-muted">Enter times in UTC, not your local time zone. Site and sensor labels are supplied by importers.</p></div>
  </form>
  {busy&&<p role="status" className="text-sm text-muted">Searching verified retained records…</p>}
  {error&&<p role="alert" className="border border-amber-400 bg-amber-50 text-amber-900 rounded-md text-sm p-3">{error}</p>}
  {result&&<div className="space-y-3 border-t border-border pt-4">
   <div className="flex flex-wrap justify-between items-start gap-3">
    <div><h3 className="font-bold text-lg">{result.total} matching observations</h3><p className="text-xs text-muted break-all mt-1">{result.query.site_id} · {result.query.kind==="ip"?"IP":"DNS domain"} {result.query.value} · {fmt(result.query.start)} – {fmt(result.query.end)}</p></div>
    <span className="nf-status">Imported coverage only</span>
   </div>
   <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-xs">
    {[[result.searched_imports,"Imports verified/searched"],[result.coverage.matching_imports,"Imports with matches"],[result.coverage.events_in_window,"Observations in window"],[result.coverage.malformed_records,"Malformed in searched imports"],[result.coverage.unsupported_records,"Unsupported in searched imports"],[result.coverage.site_imports,"Retained imports at site"],[result.coverage.duplicate_records,"Duplicate source rows"],[result.coverage.accepted_records,"Accepted source rows"],[result.coverage.blank_records,"Blank source rows"]].map(([n,l])=><div key={String(l)} className="rounded-md bg-surface-2 p-2 min-w-0"><p className="font-bold tabular-nums">{n}</p><p className="text-muted">{l}</p></div>)}
   </div>
   <p className="text-xs text-muted">Observed time range in searched imports: {fmt(result.coverage.first_seen)} – {fmt(result.coverage.last_seen)}. The archive does not establish complete network visibility; an empty result is not proof of safety or compromise absence.</p>
   <details className="text-xs"><summary className="text-accent cursor-pointer font-semibold">Search coverage limitations</summary><ul className="list-disc pl-5 text-muted mt-2 space-y-1">{result.limitations.map((v,i)=><li key={i}>{v}</li>)}</ul></details>
   {!result.hits.length&&<p className="rounded-md bg-surface-2 p-3 text-sm text-muted">{result.total===0?"No matching supported observations were retained for this indicator at this site during the requested interval.":"No rows on this page; choose an earlier page."}</p>}
   {rawBusy&&<p role="status" className="text-sm text-muted">Verifying pivot source line…</p>}
   {rawError&&<p role="alert" className="border border-amber-400 bg-amber-50 rounded p-2 text-sm text-amber-900">{rawError}</p>}
   <div className="space-y-2">
    {result.hits.map((hit,i)=>{
     const ev=hit.event,a=archives.find(x=>x.id===hit.import_id),already=selected.includes(hit.import_id);
     return <article className="rounded-lg border border-border p-3 min-w-0" key={hit.import_id+":"+ev.id+":"+i}>
      <div className="flex flex-wrap justify-between gap-3 items-start">
       <div className="min-w-0 flex-1"><p className="font-semibold text-sm break-all">{String(ev.attributes.signature??ev.attributes.query??ev.attributes.reported_service??title(ev.kind))}</p>
        <p className="font-mono text-xs break-all mt-1">{ev.src_ip}{ev.src_port==null?"":":"+ev.src_port} → {ev.dst_ip}{ev.dst_port==null?"":":"+ev.dst_port}</p>
        <p className="text-xs text-muted mt-1">{fmt(ev.event_time)} · {ev.site_id} / {ev.sensor_id} · {title(ev.kind)} / {ev.transport}</p>
        <p className="text-xs text-muted break-all mt-1">Import: {a?.artifact.filename??hit.import_id}</p>
        <div className="flex flex-wrap gap-1 mt-2">{hit.matched_fields.map(field=><span key={field} className="nf-status">{matchLabels[field]}</span>)}</div>
       </div>
       <button type="button" className={button+" text-xs shrink-0"} disabled={already||selected.length>=4||selectionDisabled||!a} title={!a?"Refresh import list before selecting this import":selected.length>=4?"Maximum four case imports":undefined} onClick={()=>onAddImport(hit.import_id)}>{already?"In selection":"Add import to case"}</button>
      </div>
      <RefList hit={hit} raw={raw} rawBusy={rawBusy} onOpen={(h,r)=>void openLine(h,r)}/>
     </article>;
    })}
   </div>
   <div className="flex flex-wrap items-center justify-between gap-3">
    <button className={button} disabled={busy||!result.offset||!submitted} onClick={()=>submitted&&void run(submitted,Math.max(0,result.offset-result.limit),result.limit)}>Previous matches</button>
    <span className="text-xs text-muted">{result.hits.length?result.offset+1:0}–{result.offset+result.hits.length} of {result.total}</span>
    <button className={button} disabled={busy||!submitted||result.offset+result.limit>=result.total||overPageBound} onClick={()=>submitted&&void run(submitted,result.offset+result.limit,result.limit)}>Next matches</button>
   </div>
   {overPageBound&&<p className="text-xs text-warning">More matches exist beyond the supported paging bound. Refine the UTC window; results have not been silently truncated to imply complete coverage.</p>}
   <p className="text-xs text-muted">{result.coverage.matching_imports>4&&"Matches span more than four imports. Review relevant sources in separate case selections; a single case cannot include all of these observations. "}{selected.length}/4 case imports selected. Add matching imports individually, then use Correlate selected logs above. A match is an investigation lead, not a compromise verdict.</p>
  </div>}
 </section>;
}
