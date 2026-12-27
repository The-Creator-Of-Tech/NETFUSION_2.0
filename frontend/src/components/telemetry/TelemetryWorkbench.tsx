"use client";
import { useState,useEffect,useRef,useCallback } from "react";
import type {FormEvent} from "react";
import Link from "next/link";
import TelemetryPivot from "./TelemetryPivot";
import {pivotFromAlert} from "@/lib/telemetry-pivot";
import type {PivotForm} from "@/lib/telemetry-pivot";

type Source="zeek_conn"|"zeek_dns"|"suricata_eve";
type Coverage={line_count:number;accepted_records:number;unique_events:number;duplicate_records:number;malformed_records:number;unsupported_records:number;first_seen?:string|null;last_seen?:string|null;complete:boolean};
type Archive={id:string;created_at:string;artifact:{filename:string;sha256:string;source:Source;site_id:string;sensor_id:string;bytes:number};coverage:Coverage};
type Ref={artifact_sha256:string;line_number:number;line_sha256:string;source:Source;byte_offset:number;byte_length:number};
type Ev={id:string;kind:string;event_time:string;site_id:string;sensor_id:string;src_ip:string;src_port:number|null;dst_ip:string;dst_port:number|null;transport:string;uid?:string|null;community_id?:string|null;flow_id?:string|null;attributes:Record<string,unknown>;source_refs:Ref[];correlation_status?:string;related_event_ids?:string[]};
type ReviewStatus="unreviewed"|"needs_investigation"|"benign";
type Review={status:ReviewStatus;note:string;actor:string;updated_at:string;revision:number};
type Case={case_id:string;imports:Archive[];alerts:Ev[];total_alerts:number;total_events:number;correlations:{alert_id:string;related_event_id:string;method:string;delta_seconds:number}[];related_events:Ev[];source_links?:{event_id:string;related_event_id:string;method:string;delta_seconds:number}[];reviews:Record<string,Review>;review_revision:number;limitations:string[];interpretation:string};
type Detail={import:Archive;events:Ev[];total:number;limitations:string[]};
const PAGE=50;
const sources:Record<Source,string>={zeek_conn:"Zeek conn.log (JSON)",zeek_dns:"Zeek dns.log (JSON)",suricata_eve:"Suricata EVE JSON"};
const primary="nf-primary",button="nf-button",input="nf-input",panel="nf-panel p-5";
const readable=(value:unknown)=>value==null?"Unknown":typeof value==="object"?JSON.stringify(value):String(value);
const pretty=(s:string)=>s.replaceAll("_"," ").replace(/^./,c=>c.toUpperCase());
const date=(s?:string|null)=>s?new Date(s).toLocaleString(undefined,{dateStyle:"short",timeStyle:"medium",timeZone:"UTC"})+" UTC":"Unknown";
const flow=(e:Ev)=>e.src_ip+(e.src_port==null?"":":"+e.src_port)+" → "+e.dst_ip+(e.dst_port==null?"":":"+e.dst_port);
const signature=(e:Ev)=>String(e.attributes.signature??e.attributes.query??e.attributes.reported_service??pretty(e.kind));
const roleOptions:Record<ReviewStatus,string>={unreviewed:"Unreviewed",needs_investigation:"Needs investigation",benign:"Benign / expected"};
async function http<T>(url:string,init?:RequestInit):Promise<T>{
 const res=await fetch(url,{cache:"no-store",...init});
 const body=await res.json().catch(()=>null);
 if(!res.ok)throw new Error(typeof body?.detail==="string"?body.detail:typeof body?.error==="string"?body.error:"Telemetry operation unavailable ("+res.status+").");
 if(body==null||typeof body!=="object")throw new Error("Invalid collector response.");
 return body as T;
}
function hash(v:string){return <code className="nf-hash break-all select-all text-[11px] text-muted">{v}</code>;}
function coverage(a:Archive){const c=a.coverage;return <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
 {[[c.unique_events,"Unique events"],[c.duplicate_records,"Duplicates"],[c.malformed_records,"Malformed"],[c.unsupported_records,"Unsupported"]].map(([n,l])=><div key={String(l)} className="rounded-md bg-surface-2 p-2"><div className="font-bold tabular-nums">{n}</div><div className="text-muted">{l}</div></div>)}
 </div>;}
export default function TelemetryWorkbench({projectId,configured,canWrite,initial}:{projectId:string;configured:boolean;canWrite:boolean;initial?:{ids:string[];alert:string;offset:number}}){
 const api="/api/projects/"+encodeURIComponent(projectId)+"/telemetry";
 const [archive,setArchive]=useState<Archive[]>([]),[loading,setLoading]=useState(true),[listFailed,setListFailed]=useState(false);
 const [source,setSource]=useState<Source>("suricata_eve"),[site,setSite]=useState(""),[sensor,setSensor]=useState(""),[file,setFile]=useState<File|null>(null);
 const [selected,setSelected]=useState<string[]>(initial?.ids??[]),[busy,setBusy]=useState(false);
 const [pivotSeed,setPivotSeed]=useState<PivotForm|null>(null);
 const [result,setResult]=useState<Case|null>(null),[offset,setOffset]=useState(0),[focus,setFocus]=useState<string|null>(null);
 const [inspect,setInspect]=useState<Detail|null>(null),[inspectOffset,setInspectOffset]=useState(0);
 const [status,setStatus]=useState<ReviewStatus>("unreviewed"),[note,setNote]=useState(""),[saving,setSaving]=useState(false);
 const [raw,setRaw]=useState<{text:string;line_number:number;line_sha256:string;artifact_sha256:string}|null>(null);
 const [rawLoading,setRawLoading]=useState(false),[reporting,setReporting]=useState(false);
 const [error,setError]=useState(""),[notice,setNotice]=useState("");
 const openedInitial=useRef(false);
 const version=useRef(0),fileInput=useRef<HTMLInputElement>(null);
 const alert=result?.alerts.find(a=>a.id===focus);
 const saved=focus&&result?result.reviews[focus]:undefined;
 const dirty=!!alert&&(status!==(saved?.status??"unreviewed")||note!==(saved?.note??""));
 function canDiscard(){return !dirty||window.confirm("Discard unsaved analyst review?");}
 const refresh=useCallback(async()=>{setLoading(true);setListFailed(false);try{const res=await http<{imports:Archive[]}>(api+"/imports");if(!Array.isArray(res.imports))throw new Error("Invalid archive response");setArchive(res.imports);}catch(e){setListFailed(true);setError((e as Error).message);}finally{setLoading(false);}},[api]);
 useEffect(()=>{if(configured)void refresh();return()=>{version.current++;};},[configured,refresh]);
 function qs(ids:string[],off=0){const p=new URLSearchParams(ids.map(id=>["ids",id]));p.set("offset",String(off));p.set("limit",String(PAGE));return p.toString();}
 function choose(ev:Ev|null,c:Case|null){setFocus(ev?.id??null);const r=ev?c?.reviews[ev.id]:undefined;setStatus(r?.status??"unreviewed");setNote(r?.note??"");setRaw(null);}
 async function importFile(e:FormEvent){e.preventDefault();if(!file||!canWrite||busy)return;
  if(file.size===0||file.size>8*1024*1024){setError("File must be non-empty and no larger than 8 MiB.");return;}
  if(!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(site)||!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(sensor)){setError("Use 1–64 letters, digits, dots, hyphens or underscores for site and sensor.");return;}
  setBusy(true);setError("");setNotice("");
  try{const data=new FormData();data.append("file",file);data.append("source",source);data.append("site_id",site);data.append("sensor_id",sensor);
   const res=await http<{import:Archive;duplicate:boolean}>(api+"/import",{method:"POST",body:data});
   if(!res.import?.id)throw new Error("Collector did not confirm retained import.");
   setFile(null);if(fileInput.current)fileInput.current.value="";
   setNotice(res.duplicate?"Identical source in this scope already retained. No duplicate import.":"Source retained and normalized. Inspect coverage before correlation.");
   if(!result&&!inspect&&!dirty)setSelected(old=>old.includes(res.import.id)||old.length>=4?old:[...old,res.import.id]);
   await refresh();
  }catch(e){setError((e as Error).message);}finally{setBusy(false);}
 }
 function toggle(id:string){if(!canDiscard())return;setSelected(old=>old.includes(id)?old.filter(v=>v!==id):old.length<4?[...old,id]:old);setResult(null);setInspect(null);choose(null,null);version.current++;}
 function addPivotImport(id:string){if(busy||saving||selected.includes(id)||selected.length>=4||!archive.some(a=>a.id===id))return;toggle(id);}
 function pivotAlert(ev:Ev,ip:string){try{setPivotSeed(pivotFromAlert(ev.site_id,ip,ev.event_time));}catch(e){setError((e as Error).message);}}
 async function correlate(off=0,force=false,focusId?:string){
  if((busy&&!force)||!selected.length||(!force&&!canDiscard()))return;
  const v=++version.current;setBusy(true);setError("");setNotice("");setRaw(null);setResult(null);setInspect(null);choose(null,null);
  try{const c=await http<Case>(api+"/correlate?"+qs(selected,off));if(!Array.isArray(c.alerts)||!Array.isArray(c.imports)||!Number.isInteger(c.review_revision))throw new Error("Invalid correlation response");
   if(v!==version.current)return;setResult(c);setOffset(off);choose(c.alerts.find(a=>a.id===focusId)??c.alerts[0]??null,c);
  }catch(e){if(v===version.current)setError((e as Error).message);}finally{if(v===version.current)setBusy(false);}
 }
 useEffect(()=>{
  if(initial&&!openedInitial.current&&configured&&!loading&&!listFailed&&initial.ids.every(id=>archive.some(a=>a.id===id))){openedInitial.current=true;void correlate(initial.offset,true,initial.alert);}
 // eslint-disable-next-line react-hooks/exhaustive-deps
 },[initial,configured,loading,listFailed,archive]);
 async function openImport(id:string,off=0){if(busy||!canDiscard())return;setError("");setNotice("");setBusy(true);setResult(null);choose(null,null);setInspect(null);const v=++version.current;
  try{const d=await http<Detail>(api+"/imports/"+id+"?offset="+off+"&limit="+PAGE);if(!Array.isArray(d.events))throw new Error("Invalid source detail response");if(v===version.current){setInspect(d);setInspectOffset(off);}}catch(e){if(v===version.current)setError((e as Error).message);}finally{if(v===version.current)setBusy(false);}
 }
 async function sourceLine(ev:Ev,ref:Ref){const row=(result?.imports??(inspect?[inspect.import]:[])).find(a=>a.artifact.sha256===ref.artifact_sha256&&a.artifact.source===ref.source&&a.artifact.site_id===ev.site_id&&a.artifact.sensor_id===ev.sensor_id);
  if(!row){setError("Reference does not resolve to a selected source.");return;}setRawLoading(true);setRaw(null);setError("");const v=version.current;
  try{const r=await http<{text:string;line_number:number;line_sha256:string;artifact_sha256:string}>(api+"/imports/"+row.id+"/line/"+ref.line_number);if(r.artifact_sha256!==ref.artifact_sha256||r.line_sha256!==ref.line_sha256)throw new Error("Exact source reference integrity mismatch");if(v===version.current)setRaw(r);}catch(e){if(v===version.current)setError((e as Error).message);}finally{setRawLoading(false);}
 }
 async function review(e:FormEvent){e.preventDefault();if(!result||!focus||!canWrite||!note.trim()||saving)return;setSaving(true);setError("");setNotice("");
  try{const r=await http<Review>(api+"/alerts/"+focus+"/review",{method:"PUT",headers:{"Content-Type":"application/json"},body:JSON.stringify({ids:result.imports.map(a=>a.id),status,note,expected_revision:result.review_revision})});
   if(!Number.isInteger(r.revision))throw new Error("Review confirmation missing");
   setResult(c=>c?{...c,reviews:{...c.reviews,[focus]:r},review_revision:r.revision}:c);setStatus(r.status);setNote(r.note);setNotice("Analyst review saved with revision "+r.revision+".");
  }catch(e){setError((e as Error).message);}finally{setSaving(false);}
 }
 async function exportReport(format:"json"|"markdown"="json"){if(!result||reporting||dirty)return;setError("");setReporting(true);try{const type=format==="json"?"application/json":"text/markdown";
  const res=await fetch(api+"/report?"+qs(result.imports.map(a=>a.id))+"&format="+format,{cache:"no-store"});if(!res.ok||!res.headers.get("Content-Type")?.includes(type))throw new Error("Report not available ("+res.status+")");
  const rawReport=await res.text();
  if(format==="json"){const body=JSON.parse(rawReport);if(body?.report?.case_id!==result.case_id||typeof body?.sha256!=="string"||typeof body?.server_mac!=="string")throw new Error("Report integrity metadata missing");}
  else if(!rawReport.startsWith("# NetFusion telemetry investigation brief")||!rawReport.includes("Case: "+result.case_id))throw new Error("Unexpected brief response");
  const url=URL.createObjectURL(new Blob([rawReport],{type}));const el=document.createElement("a");el.href=url;el.download="netfusion-triage-"+result.case_id.slice(0,16)+(format==="json"?".json":".md");el.click();setTimeout(()=>URL.revokeObjectURL(url),1000);setNotice(format==="json"?"Case report exported with source hashes and review history.":"Readable analyst brief exported.");
 }catch(e){setError((e as Error).message);}finally{setReporting(false);}}
 function references(ev:Ev){return <div className="space-y-2">{ev.source_refs.slice(0,20).map((ref,i)=><div key={i} className="border border-border rounded-md p-2 text-xs"><div className="flex items-center justify-between gap-2"><span className="font-semibold">{sources[ref.source]??ref.source} · line {ref.line_number}</span><button type="button" className={button+" text-xs"} onClick={()=>void sourceLine(ev,ref)} disabled={rawLoading}>Open source line</button></div>{hash(ref.artifact_sha256)}<p className="text-muted">Source line SHA-256</p>{hash(ref.line_sha256)}</div>)}{ev.source_refs.length>20&&<p className="text-xs text-muted">{ev.source_refs.length-20} additional references included in the export.</p>}</div>;}
 function eventDetails(ev:Ev){return <div className="space-y-2 min-w-0"><p className="text-sm font-semibold break-all">{signature(ev)}</p><p className="font-mono text-xs break-all">{flow(ev)}</p><p className="text-xs text-muted">{date(ev.event_time)} · {ev.site_id} / {ev.sensor_id} · {ev.transport.toUpperCase()}</p><dl className="text-xs space-y-1">{[["Zeek UID",ev.uid],["Community id",ev.community_id],["Sensor flow ID",ev.flow_id]].filter(([,v])=>v!=null).map(([k,v])=><div key={k} className="grid grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)] gap-2"><dt className="text-muted">{k}</dt><dd className="break-all font-mono">{v}</dd></div>)}{Object.entries(ev.attributes).map(([k,v])=><div key={k} className="grid grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)] gap-2"><dt className="text-muted">{pretty(k)}</dt><dd className="break-all">{readable(v)}</dd></div>)}</dl>{references(ev)}</div>;}
 if(!configured)return <div className={panel}><h1 className="text-xl font-bold">Telemetry triage</h1><p className="text-muted mt-2">Collector not configured for this project. No data was queried.</p></div>;
 return <main className="space-y-5 max-w-[1500px] mx-auto">
  <section className="nf-panel p-6 flex flex-wrap justify-between gap-4 items-start"><div><p className="nf-eyebrow">Evidence operations / telemetry</p><h1 className="text-2xl font-extrabold tracking-tight mt-1">Alert triage</h1><p className="text-sm text-muted mt-2 max-w-3xl">Import authorized Zeek and Suricata logs, correlate sensor observations and document a human decision. No external lookups or automated response.</p></div><Link href={"/dashboard/projects/"+projectId+"/evidence"} className={button}>Packet comparison ↗</Link></section>
  {error&&<div role="alert" className="rounded-lg border border-amber-400 bg-amber-50 text-amber-900 p-3 text-sm">{error}</div>}
  {notice&&<div role="status" className="rounded-lg border border-emerald-300 bg-emerald-50 text-emerald-900 p-3 text-sm">{notice}</div>}
  <div className="grid xl:grid-cols-[minmax(280px,0.8fr)_minmax(0,1.6fr)] gap-4">
   <section className={panel+" self-start"}><div className="flex justify-between gap-2 items-center"><h2 className="font-bold">1. Evidence intake</h2><span className="nf-status">Offline</span></div>
    <p className="text-xs text-muted mt-1 mb-4">One JSON Lines file per import (8 MiB maximum). Use stable site and sensor labels.</p>
    {canWrite?<form onSubmit={importFile} className="space-y-3"><label className="block text-xs font-semibold">Log source<select className={input+" mt-1"} value={source} onChange={e=>setSource(e.target.value as Source)}>{Object.entries(sources).map(([k,v])=><option key={k} value={k}>{v}</option>)}</select></label>
     <div className="grid grid-cols-2 gap-2"><label className="block text-xs font-semibold">Site<input className={input+" mt-1"} required maxLength={64} placeholder="office-a" value={site} onChange={e=>setSite(e.target.value)}/></label><label className="block text-xs font-semibold">Sensor<input className={input+" mt-1"} required maxLength={64} placeholder="sensor-01" value={sensor} onChange={e=>setSensor(e.target.value)}/></label></div>
     <label className="block text-xs font-semibold">Authorized log file<input ref={fileInput} className="block mt-2 max-w-full text-xs" type="file" accept=".log,.json,.jsonl,.ndjson" onChange={e=>setFile(e.target.files?.[0]??null)}/></label>
     <button className={primary+" w-full"} type="submit" disabled={!file||busy}>{busy?"Working…":"Retain and normalize"}</button></form>:<p className="text-xs text-muted">Viewer role: imports and reviews are read-only.</p>}
   </section>
   <section className={panel}><div className="flex justify-between items-start gap-2"><div><h2 className="font-bold">2. Select evidence</h2><p className="text-xs text-muted">Select up to four imports. Correlation requires matching time, scope, tuple and identifiers.</p></div><button type="button" className={button} disabled={loading} onClick={()=>void refresh()}>Refresh</button></div>
    {loading?<p className="text-sm text-muted py-5">Loading archive…</p>:listFailed?<p className="text-sm text-warning py-5">Archive unavailable. No completeness claim can be made.</p>:!archive.length?<p className="nf-empty py-5 text-sm text-muted">No imports yet. Upload logs from your authorized sensors.</p>:
    <div className="mt-4 max-h-[360px] overflow-y-auto space-y-3">{archive.map(a=><div key={a.id} className="border border-border rounded-lg p-3 space-y-2"><div className="flex gap-2 items-start"><input type="checkbox" className="mt-1" aria-label={"Select "+a.artifact.filename} checked={selected.includes(a.id)} disabled={busy||saving||(!selected.includes(a.id)&&selected.length>=4)} onChange={()=>toggle(a.id)}/><div className="flex-1 min-w-0"><p className="font-semibold text-sm break-all">{a.artifact.filename}</p><p className="text-xs text-muted">{sources[a.artifact.source]} · {a.artifact.site_id} / {a.artifact.sensor_id}</p><p className="text-xs text-muted">{date(a.coverage.first_seen)} – {date(a.coverage.last_seen)}</p></div><button className={button+" shrink-0 text-xs"} onClick={()=>void openImport(a.id)} disabled={busy||saving}>Inspect</button></div>{coverage(a)}<details className="text-xs"><summary className="text-accent font-semibold cursor-pointer">Source SHA-256</summary>{hash(a.artifact.sha256)}<p className="text-muted">Coverage incomplete by design; source labels supplied by importer.</p></details></div>)}</div>}
    <div className="flex flex-wrap gap-3 items-center mt-4"><button className={primary} disabled={!selected.length||busy||saving||listFailed} onClick={()=>void correlate()}>{busy?"Working…":"Correlate selected logs"}</button><span className="text-xs text-muted">{selected.length}/4 selected</span></div>
   </section></div>
  <TelemetryPivot api={api} archives={archive} archiveUnavailable={listFailed} selected={selected} selectionDisabled={busy||saving||reporting||listFailed} onAddImport={addPivotImport} seed={pivotSeed}/>
  {inspect&&<section className={panel}><h2 className="font-bold">Source observations</h2><p className="text-sm text-muted mt-1">{inspect.import.artifact.filename} · {inspect.total} normalized events. These are not verified threat findings.</p><div className="mt-3 space-y-2">{inspect.events.map(e=><details key={e.id} className="rounded-md border border-border p-3"><summary className="cursor-pointer text-xs font-semibold break-all">{date(e.event_time)} · {signature(e)} · {flow(e)}</summary><div className="pt-3">{eventDetails(e)}</div></details>)}</div>
   <div className="flex justify-between items-center mt-3"><button className={button} disabled={busy||inspectOffset===0} onClick={()=>void openImport(inspect.import.id,Math.max(0,inspectOffset-PAGE))}>Previous</button><span className="text-xs text-muted">{inspect.total?inspectOffset+1:0}–{Math.min(inspectOffset+PAGE,inspect.total)} of {inspect.total}</span><button className={button} disabled={busy||inspectOffset+PAGE>=inspect.total} onClick={()=>void openImport(inspect.import.id,inspectOffset+PAGE)}>Next</button></div></section>}
  {result&&<section className={panel}><div className="flex flex-wrap justify-between items-start gap-3"><div><p className="nf-eyebrow">3. Investigation case</p><h2 className="text-xl font-bold">{result.total_alerts} sensor alerts <span className="text-sm font-normal text-muted">/ {result.total_events} normalized events</span></h2><p className="text-xs text-muted mt-1">{result.interpretation}</p></div><div className="flex flex-wrap gap-2"><button className={button} disabled={dirty||reporting||saving||busy} onClick={()=>void exportReport("markdown")}>Export analyst brief</button><button className={button} disabled={dirty||reporting||saving||busy} onClick={()=>void exportReport()}>{reporting?"Preparing…":"Export traceable report"}</button></div></div>
   {!result.alerts.length?<p className="mt-4 text-sm text-muted">No sensor alerts in selected logs. This does not prove absence of compromise. Inspect each import for observations.</p>:<div className="grid lg:grid-cols-[minmax(270px,0.9fr)_minmax(0,1.4fr)] gap-4 mt-4"><div className="space-y-2"><div className="text-xs font-bold text-muted">ALERT QUEUE</div>{result.alerts.map(a=><button key={a.id} className={"block text-left rounded-lg border p-3 w-full "+(a.id===focus?"border-accent bg-surface-2":"border-border")} disabled={saving} aria-pressed={a.id===focus} onClick={()=>{if(canDiscard())choose(a,result);}}><div className="flex items-start justify-between gap-2"><span className="text-sm font-semibold break-words">{signature(a)}</span><span className="nf-status shrink-0">{pretty(a.correlation_status??"unknown")}</span></div><p className="font-mono text-xs text-muted break-all mt-1">{flow(a)}</p><p className="text-[11px] text-muted mt-1">{date(a.event_time)} · {roleOptions[result.reviews[a.id]?.status??"unreviewed"]}</p></button>)}
    <div className="flex justify-between items-center gap-2"><button className={button} disabled={busy||saving||offset===0} onClick={()=>void correlate(Math.max(0,offset-PAGE))}>Previous</button><span className="text-xs text-muted">{offset+1}–{Math.min(offset+PAGE,result.total_alerts)} / {result.total_alerts}</span><button className={button} disabled={busy||saving||offset+PAGE>=result.total_alerts} onClick={()=>void correlate(offset+PAGE)}>Next</button></div></div>
    {alert&&<div className="border border-border rounded-lg p-4 min-w-0 space-y-4" aria-label="Alert details"><div><p className="nf-eyebrow">Sensor observation / {pretty(alert.correlation_status??"unknown")}</p><p className="text-xs text-muted mt-1">Reported severity and signature come from the sensor; no AI-inferred compromise.</p></div>{eventDetails(alert)}
     <div className="flex flex-wrap gap-2" aria-label="Alert evidence pivot"><button type="button" className={button+" text-xs"} disabled={listFailed} onClick={()=>pivotAlert(alert,alert.src_ip)}>Pivot source IP</button><button type="button" className={button+" text-xs"} disabled={listFailed} onClick={()=>pivotAlert(alert,alert.dst_ip)}>Pivot destination IP</button></div>
     {canWrite&&!dirty&&!saving&&<Link className={button+" text-xs"} href={`/dashboard/projects/${encodeURIComponent(projectId)}/workflow/cases?${qs(result.imports.map(a=>a.id),offset)}&alert=${encodeURIComponent(alert.id)}`.replace("&limit=50","")}>Draft case from alert</Link>}
     <div className="border-t border-border pt-3 space-y-3"><h3 className="text-sm font-semibold">Related evidence</h3>{result.correlations.filter(r=>r.alert_id===alert.id).map(r=>{const e=result.related_events.find(v=>v.id===r.related_event_id);return e?<details key={e.id} className="border border-border p-3 rounded-md"><summary className="cursor-pointer text-xs font-semibold">{pretty(r.method)} · {r.delta_seconds}s · {signature(e)}</summary><div className="mt-2">{eventDetails(e)}{e.kind==="connection"&&(result.source_links??[]).filter(link=>link.related_event_id===e.id).map(link=>{const dns=result.related_events.find(v=>v.id===link.event_id&&v.kind==="dns");return dns?<details key={dns.id} className="border border-border rounded-md p-3 mt-3"><summary className="text-xs font-semibold cursor-pointer">DNS linked to observed connection · {signature(dns)}</summary><p className="text-xs text-muted my-2">Indirect source link ({pretty(link.method)}, {link.delta_seconds}s). This is context linked to the connection, not evidence that the DNS query caused the alert or a compromise.</p>{eventDetails(dns)}</details>:null;})}</div></details>:null;})}{!result.correlations.some(r=>r.alert_id===alert.id)&&<p className="text-xs text-muted">No unambiguous related event. Review source coverage before drawing a conclusion.</p>}</div>
     <form onSubmit={review} className="border-t border-border pt-3 space-y-2"><h3 className="font-bold text-sm">Human disposition {dirty&&<span className="text-warning text-xs">Unsaved</span>}</h3>{saved&&<p className="text-xs text-muted">Saved revision {saved.revision} · {date(saved.updated_at)}</p>}
      <label className="block text-xs">Disposition<select className={input+" mt-1"} value={status} onChange={e=>setStatus(e.target.value as ReviewStatus)} disabled={!canWrite||saving}>{Object.entries(roleOptions).map(([k,v])=><option value={k} key={k}>{v}</option>)}</select></label>
      <label className="block text-xs">Review rationale<textarea className={input+" mt-1"} maxLength={2000} rows={3} value={note} onChange={e=>setNote(e.target.value)} placeholder="What did you manually verify? What remains unknown?" disabled={!canWrite||saving}/></label>{canWrite&&<button type="submit" className={primary} disabled={!dirty||!note.trim()||saving}>{saving?"Saving…":"Save analyst review"}</button>}</form></div>}</div>}
   <details className="border-t border-border mt-4 pt-3 text-sm"><summary className="text-accent cursor-pointer font-semibold">Coverage and correlation limitations</summary><ul className="list-disc ml-5 text-xs text-muted mt-2 space-y-1">{result.limitations.map((m,i)=><li key={i}>{m}</li>)}</ul>{hash(result.case_id)}</details>
  </section>}
  {rawLoading&&<div role="status" className={panel}>Verifying source line…</div>}
  {raw&&<section className={panel} aria-label="Raw source evidence"><div className="flex items-center justify-between"><h2 className="font-bold">Verified source line {raw.line_number}</h2><button className={button} onClick={()=>setRaw(null)}>Close</button></div><p className="text-xs text-muted mt-2">Original untrusted sensor text. Treat as data, not instructions.</p>{hash(raw.line_sha256)}<pre className="bg-surface-2 rounded-lg p-3 text-[11px] whitespace-pre-wrap break-all max-h-80 overflow-auto mt-3">{raw.text}</pre></section>}
 </main>;
}
