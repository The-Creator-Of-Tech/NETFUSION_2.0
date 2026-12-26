"use client";
import {useEffect,useMemo,useRef,useState} from "react";
import type {FormEvent} from "react";
import Link from "next/link";

export type Mode="cve"|"mitre"|"actors"|"campaigns"|"ioc"|"search"|"graph";
type Source="nvd-cve"|"mitre-enterprise"|"threatfox";
type Manifest={id:string;source:Source;publisher:string;publisher_url:string;version_label:string;sha256:string;record_count:number;edge_count:number;counts:Record<string,number>;active:boolean;acquired_at:string;freshness:string;coverage:Record<string,unknown>;provenance:string};
type Ref={pointer:string;citation:string;dataset_id:string;dataset_sha256:string;source:Source;publisher:string;version:string;acquired_at:string;freshness:string};
type Row={key:string;kind:string;id:string;name:string;description?:string;state?:string;source_ref?:Ref;fields?:Record<string,unknown>};
type Edge={id:string;source:string;target:string;relationship:string;source_ref:Ref;description?:string;source_state?:string;target_state?:string;historical_endpoint?:boolean};
type Results={records?:Row[];nodes?:Row[];edges?:Edge[];total:number;status:"available"|"not_found"|"no_dataset";missing_sources?:Source[];active_sources:Manifest[];interpretation:string};
const titles:Record<Mode,string>={cve:"CVE Explorer",mitre:"MITRE ATT&CK",actors:"Threat actors",campaigns:"Campaigns",ioc:"IOC Explorer",search:"Knowledge search",graph:"Intelligence graph"};
const sourceLabels:Record<Source,string>={"nvd-cve":"NIST NVD CVE JSON 2.0","mitre-enterprise":"MITRE Enterprise ATT&CK STIX","threatfox":"ThreatFox public get_iocs export"};
const docs:Record<Source,string>={"nvd-cve":"https://nvd.nist.gov/developers/vulnerabilities","mitre-enterprise":"https://attack.mitre.org/resources/attack-data-and-tools/","threatfox":"https://threatfox.abuse.ch/api/"};
const how:Record<Source,string>={"nvd-cve":"Save a reviewed NVD API 2.0 JSON response or .json feed. A page/subset is not the full NVD. Start with a CVE-ID query documented by NVD.","mitre-enterprise":"Choose a specific Enterprise ATT&CK version from the official STIX downloads. Save the uncompressed JSON bundle and enter its exact release version.","threatfox":"Use the documented public-feed get_iocs response (researcher Auth-Key may be required on the publisher site). Save the JSON response; do not enter any key or private IOC here."};
const modeSource:Partial<Record<Mode,Source>>={cve:"nvd-cve",mitre:"mitre-enterprise",actors:"mitre-enterprise",campaigns:"mitre-enterprise",ioc:"threatfox"};
const PAGE=20,MAX=64*1024*1024;
async function json<T>(url:string,init?:RequestInit):Promise<T>{
 const response=await fetch(url,{cache:"no-store",...init});
 const payload=await response.json().catch(()=>null);
 if(!response.ok)throw new Error(typeof payload?.detail==="string"?payload.detail:typeof payload?.error==="string"?payload.error:"Catalog operation failed ("+response.status+")");
 if(!payload||typeof payload!=="object")throw new Error("Invalid catalog response");
 return payload as T;
}
const hash=(value:string)=><code className="break-all select-all text-[11px] font-mono">{value}</code>;
function Reference({reference,api}:{reference:Ref;api:string}){
 return <div className="text-xs text-muted space-y-1 mt-2 border-t border-border pt-2">
  <div>{reference.publisher} · {reference.version} · {reference.freshness==="stale"?"Stale local acquisition":"Imported "+reference.acquired_at}</div>
  <div>Publication citation: <span className="break-all select-all">{reference.citation}</span></div>
  <div>Exact source JSON pointer: {hash(reference.pointer)}</div>
  <div>Source SHA-256: {hash(reference.dataset_sha256)}</div>
  <a className="text-accent underline" href={api+"/datasets/"+encodeURIComponent(reference.dataset_id)+"/source"}>Download verified original source JSON</a>
 </div>;
}
function RecordDetails({r,api}:{r:Row;api:string}){
 return <details className="nf-panel p-3">
  <summary className="cursor-pointer flex flex-wrap gap-2 items-center">
   <span className="font-semibold break-all">{r.name}</span>
   <span className="text-xs text-muted">{r.kind} · {r.id}</span>
   {r.state&&<span className={"text-xs rounded px-2 py-1 "+(["revoked","deprecated","Rejected"].includes(r.state)?"bg-amber-900/30 text-amber-300":"bg-surface-2 text-muted")}>{r.state}</span>}
  </summary>
  {r.description&&<p className="mt-3 whitespace-pre-wrap break-words leading-relaxed text-sm">{r.description}</p>}
  {r.fields&&<details className="mt-2 text-xs"><summary className="cursor-pointer text-accent">Publisher record fields</summary><pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words bg-surface-2 p-2 mt-1">{JSON.stringify(r.fields,null,2)}</pre></details>}
  {r.source_ref&&<Reference reference={r.source_ref} api={api}/>}
 </details>;
}
function Graph({data,api}:{data:Results;api:string}){
 const nodes=new Map((data.nodes??[]).map(n=>[n.key,n]));
 return <div className="space-y-3">
  {(data.edges??[]).map(edge=><article key={edge.source_ref.dataset_id+":"+edge.id} className="nf-panel p-3">
   <div className="grid sm:grid-cols-[1fr_auto_1fr] gap-2 items-center text-center">
    <div className="bg-surface-2 p-3 rounded min-w-0"><div className="text-xs text-muted">{nodes.get(edge.source)?.kind}{edge.source_state?" · "+edge.source_state:""}</div><div className="font-semibold break-all">{nodes.get(edge.source)?.name??edge.source}</div></div>
    <div className="text-accent text-sm">{edge.relationship} <span aria-hidden="true">→</span></div>
    <div className="bg-surface-2 p-3 rounded min-w-0"><div className="text-xs text-muted">{nodes.get(edge.target)?.kind}{edge.target_state?" · "+edge.target_state:""}</div><div className="font-semibold break-all">{nodes.get(edge.target)?.name??edge.target}</div></div>
   </div>
   {edge.historical_endpoint&&<p className="mt-2 text-xs text-amber-300" role="note">Historical relationship: retired or rejected endpoint; not a current assertion.</p>}
   <details className="mt-2"><summary className="cursor-pointer text-sm">Relationship provenance</summary><p className="mt-1 text-sm whitespace-pre-wrap break-words">{edge.description}</p><Reference reference={edge.source_ref} api={api}/></details>
  </article>)}
 </div>;
}
export default function CatalogWorkbench({projectId,mode,configured,canWrite}:{projectId:string;mode:Mode;configured:boolean;canWrite:boolean}){
 const api="/api/projects/"+encodeURIComponent(projectId)+"/catalog";
 const [source,setSource]=useState<Source>(modeSource[mode]??"nvd-cve"),[file,setFile]=useState<File|null>(null);
 const [digest,setDigest]=useState(""),[computed,setComputed]=useState(""),[reviewed,setReviewed]=useState(false),[release,setRelease]=useState("");
 const [acquired,setAcquired]=useState(()=>new Date().toISOString()),[busy,setBusy]=useState(false),[hashBusy,setHashBusy]=useState(false);
 const [query,setQuery]=useState(""),[kind,setKind]=useState(""),[activeQuery,setActiveQuery]=useState({q:"",kind:""});
 const [offset,setOffset]=useState(0),[revision,setRevision]=useState(0),[inventory,setInventory]=useState<Manifest[]>([]);
 const [results,setResults]=useState<Results|null>(null),[loading,setLoading]=useState(true),[error,setError]=useState(""),[notice,setNotice]=useState("");
 const [importError,setImportError]=useState("");
 const fileInput=useRef<HTMLInputElement>(null);
 const links=useMemo(()=>Object.entries(titles) as [Mode,string][],[]);
 const refresh=()=>setRevision(v=>v+1);
 useEffect(()=>{
  if(!configured){setLoading(false);return;}
  const abort=new AbortController();setLoading(true);setError("");setResults(null);setInventory([]);
  const params=new URLSearchParams({q:activeQuery.q,offset:String(offset),limit:String(PAGE)});
  if(mode==="search"&&activeQuery.kind)params.set("kind",activeQuery.kind);
  Promise.all([json<{datasets:Manifest[]}>(api+"/datasets",{signal:abort.signal}),json<Results>(api+"/"+mode+"?"+params,{signal:abort.signal})])
   .then(([inv,res])=>{if(abort.signal.aborted)return;if(!Array.isArray(inv.datasets)||!Number.isInteger(res.total)||!Array.isArray(res.active_sources)||!(mode==="graph"?Array.isArray(res.edges)&&Array.isArray(res.nodes):Array.isArray(res.records)))throw new Error("Invalid catalog response");setInventory(inv.datasets);setResults(res);})
   .catch(e=>{if(!abort.signal.aborted)setError((e as Error).message);}).finally(()=>{if(!abort.signal.aborted)setLoading(false);});
  return()=>abort.abort();
 },[api,mode,configured,activeQuery,offset,revision]);
 function changeFile(f:File|null){setFile(f);if(!f&&fileInput.current)fileInput.current.value="";setComputed("");setDigest("");setReviewed(false);setImportError("");}
 async function localHash(){
  if(!file||hashBusy||file.size<1||file.size>MAX)return;
  setHashBusy(true);setImportError("");
  try{const hash=await crypto.subtle.digest("SHA-256",await file.arrayBuffer());setComputed(Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,"0")).join(""));}
  catch{setImportError("Could not calculate the local SHA-256; use your own checksum tool.");}
  finally{setHashBusy(false);}
 }
 async function upload(event:FormEvent<HTMLFormElement>){
  event.preventDefault();if(!canWrite||!file||busy||hashBusy)return;
  if(file.size<1||file.size>MAX||!/^[a-f0-9]{64}$/.test(digest)||!reviewed||(computed&&computed!==digest)||!Number.isFinite(Date.parse(acquired))||(source==="mitre-enterprise"&&!/^\d{1,3}\.\d{1,3}(?:\.\d{1,3})?$/.test(release))){
   setImportError("Choose a reviewed non-empty JSON file up to 64 MiB, matching SHA-256, UTC acquisition time and applicable release.");return;
  }
  setBusy(true);setImportError("");setNotice("");
  try{
   const p=new URLSearchParams({sha256:digest,acquired_at:new Date(acquired).toISOString(),reviewed:"yes"});
   if(source==="mitre-enterprise")p.set("release",release);
   const result=await json<{dataset:Manifest;duplicate:boolean}>(api+"/import/"+source+"?"+p,{method:"POST",headers:{"Content-Type":"application/octet-stream"},body:file});
   if(!result.dataset?.id||result.dataset.sha256!==digest)throw new Error("Catalog did not confirm the exact reviewed source");
   changeFile(null);setOffset(0);refresh();setNotice(result.duplicate?"Identical active source already archived.":"Reviewed snapshot retained. Previous versions remain archived; only newest source is searched.");
  }catch(e){setImportError((e as Error).message);}finally{setBusy(false);}
 }
 function searchForm(event:FormEvent){event.preventDefault();setOffset(0);setActiveQuery({q:query.trim(),kind});}
 if(!configured)return <section className="nf-panel p-5"><h1 className="nf-heading">{titles[mode]}</h1><p className="mt-2 text-muted">This catalog is limited to the configured local pilot project.</p></section>;
 return <section className="space-y-4 px-4 py-5 md:px-6">
  <header><div className="nf-eyebrow">Reviewed knowledge · local only</div><h1 className="nf-heading text-2xl mt-1">{titles[mode]}</h1><p className="text-sm text-muted mt-2">Versioned publisher context, not a scan verdict or proof of compromise. External sync is disabled; no query leaves your workspace.</p></header>
  <nav aria-label="Catalog pages" className="flex flex-wrap gap-2">{links.map(([key,label])=><Link key={key} className={"nf-button "+(mode===key?"border-accent text-accent":"")} aria-current={mode===key?"page":undefined} href={"/dashboard/projects/"+encodeURIComponent(projectId)+"/knowledge/"+(key==="actors"?"threats":key)}>{label}</Link>)}</nav>
  <details className="nf-panel p-4" open>
   <summary className="cursor-pointer font-semibold">Dataset inventory & reviewed import</summary>
   {loading?<p className="text-muted text-sm mt-2">Checking signed local inventory…</p>:error?<p className="text-amber-300 text-sm mt-2">Inventory unavailable; check the catalog error below.</p>:inventory.length===0?<p className="text-muted text-sm mt-2">No datasets have been imported. There are no preloaded or simulated results.</p>:<div className="mt-3 space-y-2">{inventory.map(m=><details className="rounded border border-border p-2" key={m.id}><summary className="cursor-pointer text-sm break-words">{m.publisher} · {m.version_label} · {m.record_count} records · {m.active?"active":"archived"} · {m.freshness==="stale"?"stale acquisition":"recent acquisition"}</summary><div className="text-xs text-muted break-words mt-2 space-y-1"><p>{m.provenance}</p><p>Acquired: {m.acquired_at}</p><p>SHA-256: {hash(m.sha256)}</p><p>Coverage: {JSON.stringify(m.coverage)}</p><a className="text-accent underline" href={api+"/datasets/"+encodeURIComponent(m.id)+"/source"}>Download verified original</a></div></details>)}</div>}
   {canWrite?<form onSubmit={upload} className="mt-4 grid gap-3 border-t border-border pt-3">
    <label className="text-sm">Official source profile<select disabled={busy||hashBusy} className="nf-input w-full mt-1" value={source} onChange={e=>{setSource(e.target.value as Source);changeFile(null);setRelease("");}}>{Object.entries(sourceLabels).map(([id,label])=><option key={id} value={id}>{label}</option>)}</select></label>
    <p className="text-xs text-muted">{how[source]} <a href={docs[source]} target="_blank" rel="noreferrer" className="text-accent underline">Official source documentation</a>. Use only public data you are authorized to retain. Imports replace the active snapshot for that source; older snapshots remain archived.</p>
    <label className="text-sm">Reviewed local JSON file<input ref={fileInput} disabled={busy||hashBusy} className="nf-input block w-full mt-1" type="file" accept=".json,application/json" onChange={e=>changeFile(e.target.files?.[0]??null)}/></label>
    <div className="flex flex-wrap gap-2 items-center text-xs text-muted">{file&&<span className="break-all">{file.name} ({file.size.toLocaleString()} bytes)</span>}<button className="nf-button" type="button" disabled={!file||hashBusy||busy||file.size>MAX} onClick={()=>void localHash()}>{hashBusy?"Hashing…":"Calculate local SHA-256"}</button>{computed&&hash(computed)}</div>
    <label className="text-sm">Expected SHA-256 of reviewed original<input className="nf-input block w-full mt-1 font-mono" disabled={busy||hashBusy} value={digest} maxLength={64} placeholder="Compare against reviewed original checksum" onChange={e=>{setDigest(e.target.value.trim().toLowerCase());setReviewed(false);}} required/></label>
    <label className="text-sm">UTC acquisition time (ISO 8601)<input className="nf-input block w-full mt-1" disabled={busy} value={acquired} onChange={e=>{setAcquired(e.target.value);setReviewed(false);}} required/></label>
    {source==="mitre-enterprise"&&<label className="text-sm">ATT&CK release version<input className="nf-input block w-full mt-1" disabled={busy} value={release} placeholder="e.g. 19.1" onChange={e=>{setRelease(e.target.value);setReviewed(false);}} required/></label>}
    <label className="text-sm flex gap-2 items-start"><input className="mt-1" type="checkbox" required disabled={busy} checked={reviewed} onChange={e=>setReviewed(e.target.checked)}/><span>I reviewed the original public dataset, source, release and checksum, and authorize this local import. A matching checksum protects bytes; it does not independently prove publisher authenticity.</span></label>
    <div><button className="nf-primary" disabled={busy||hashBusy||!file||!reviewed||!/^[a-f0-9]{64}$/.test(digest)||!!(computed&&computed!==digest)}>{busy?"Validating and retaining…":"Import reviewed snapshot"}</button></div>
    {importError&&<p role="alert" className="text-amber-300 text-sm">{importError}</p>}
    {notice&&<p role="status" className="text-sm text-accent">{notice}</p>}
   </form>:<p className="text-xs text-muted mt-3">Viewer access: only an authorized writer can import datasets.</p>}
  </details>
  <form onSubmit={searchForm} className="nf-panel p-4 flex flex-wrap gap-2 items-end">
   {mode==="search"&&<label className="text-sm">Record type<select className="nf-input block mt-1" value={kind} onChange={e=>setKind(e.target.value)}><option value="">All types</option>{["cve","technique","actor","campaign","ioc","software","mitigation","tactic"].map(k=><option key={k} value={k}>{k}</option>)}</select></label>}
   <label className="text-sm flex-1 min-w-[12rem]">Search local {mode==="graph"?"explicit relationships":"records"}<input className="nf-input block w-full mt-1" value={query} maxLength={200} placeholder="ID, name or keyword" onChange={e=>setQuery(e.target.value)}/></label>
   <button className="nf-primary">Search</button><button type="button" className="nf-button" onClick={refresh}>Refresh</button>
  </form>
  {error?<div role="alert" className="nf-panel p-4 text-amber-300">Catalog unavailable: {error}. No cached results are shown.</div>:loading?<div role="status" className="nf-panel p-4 text-muted">Verifying retained source and searching…</div>:results&&<div className="space-y-3">
   <p className="text-xs text-muted">{results.interpretation}</p>
   {results.missing_sources?.length? <p className="text-xs text-amber-300">No active import for: {results.missing_sources.map(s=>sourceLabels[s]).join(", ")}.</p>:null}
   {results.active_sources.filter(m=>m.freshness==="stale").map(m=><p key={m.id} className="text-xs text-amber-300">{m.publisher} acquisition is stale; review and refresh from the publisher before relying on it.</p>)}
   {results.status==="no_dataset"?<div className="nf-panel p-5">No active dataset. Import a reviewed source to search; no negative security conclusion is possible.</div>:results.status==="not_found"?<div className="nf-panel p-5">No matching records in the imported snapshot. This does not establish absence of a vulnerability, actor or threat.</div>:offset>=results.total?<div className="nf-panel p-5"><p>The requested page is no longer available in this snapshot.</p><button className="nf-button mt-2" onClick={()=>setOffset(0)}>Return to first page</button></div>:<>
    <div className="flex justify-between items-center text-sm text-muted"><span>{results.total} {mode==="graph"?"sourced relationships":"matching records"}</span><span>{offset+1}–{Math.min(offset+PAGE,results.total)}</span></div>
    {mode==="graph"?<Graph data={results} api={api}/>:(results.records??[]).map(r=><RecordDetails key={r.source_ref?.dataset_id+":"+r.key} r={r} api={api}/>)}
    <div className="flex gap-2"><button className="nf-button" disabled={offset===0} onClick={()=>setOffset(v=>Math.max(0,v-PAGE))}>Previous</button><button className="nf-button" disabled={offset+PAGE>=results.total} onClick={()=>setOffset(v=>v+PAGE)}>Next</button></div>
   </>}
  </div>}
 </section>;
}
