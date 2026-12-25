"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import Link from "next/link";
import type { ProjectRole } from "@/lib/project-access";
import { type Artifact, type Comparison, type ComparisonSummary, type Disposition, type Observation, type ObservationSet, type ReviewStatus, evidenceError, filterQueue, labels, parseComparison, parseDispositions, parseSummaries, reviewLabels, textValue } from "@/lib/evidence-workbench";

const MAX_FILE=24*1024*1024;
const panel="rounded-xl border border-border bg-surface p-4";
const muted="text-muted text-xs";
const btn="rounded-lg px-3 py-2 text-xs font-semibold border border-border bg-surface-2 hover:border-accent disabled:opacity-50 disabled:cursor-not-allowed";
const primary="rounded-lg px-4 py-2.5 text-xs font-semibold bg-cyan-600 text-white hover:bg-cyan-500 disabled:opacity-50 disabled:cursor-not-allowed";
const labelText="text-[10px] uppercase tracking-widest font-semibold text-muted";
const control="w-full rounded-lg bg-surface-2 border border-border px-3 py-2 text-sm";
type LoadState="loading"|"ready"|"error";
function pretty(key:string){return key.replace(/_/g," ").replace(/^./,c=>c.toUpperCase());}
function formatDate(value:string){return new Date(value).toLocaleString(undefined,{dateStyle:"medium",timeStyle:"short"});}
async function responseJSON(response:Response){
 const data=await response.json().catch(()=>null);
 if(!response.ok)throw new Error(evidenceError(response.status,data?.error??data?.detail));
 return data;
}
function Hash({value}:{value:string}){return <code className="font-mono text-[11px] break-all text-accent select-all">{value}</code>;}
function ArtifactCard({artifact,title}:{artifact:Artifact,title:string}){
 return <section className={panel}>
   <p className={labelText}>{title}</p>
   <div className="flex items-center justify-between gap-2 mt-2"><p className="font-semibold text-sm break-all">{artifact.filename}</p><span className="text-xs text-muted shrink-0">{artifact.packet_count.toLocaleString()} packets</span></div>
   <p className={muted+" mt-3 mb-1"}>SHA-256 artifact identity</p><Hash value={artifact.sha256}/>
   <details className="mt-3 text-xs"><summary className="cursor-pointer text-accent font-medium">Capture coverage and metadata</summary><dl className="mt-2 space-y-1">{Object.entries(artifact.coverage).map(([key,value])=><div key={key} className="grid grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)] gap-2"><dt className="text-muted">{pretty(key)}</dt><dd className="break-all">{textValue(value)}</dd></div>)}</dl></details>
 </section>;
}
function Metric({name,value,description}:{name:string;value:number|string;description:string}){
 return <div className={panel}><p className={labelText}>{name}</p><p className="text-2xl font-semibold tabular-nums mt-1">{value}</p><p className={muted+" mt-1"}>{description}</p></div>;
}
function EmptyPanel({message}:{message:string}){return <p className="py-8 px-3 text-center text-muted text-sm">{message}</p>;}
function ObservationRows({values,empty}:{values:Record<string,unknown>[],empty:string}){
 return values.length ? <div className="space-y-2">{values.map((row,idx)=><details key={idx} className="bg-surface-2 rounded-lg border border-border p-3 text-xs">
   <summary className="cursor-pointer text-foreground break-all">{Object.entries(row).slice(0,3).map(([k,v])=>`${pretty(k)}: ${textValue(v)}`).join(" · ")}</summary>
   <dl className="mt-2 space-y-1">{Object.entries(row).map(([key,value])=><div key={key} className="grid grid-cols-[minmax(0,1fr)_minmax(0,1.6fr)] gap-2"><dt className="text-muted">{pretty(key)}</dt><dd className="break-all font-mono">{textValue(value)}</dd></div>)}</dl>
 </details>)}</div>:<EmptyPanel message={empty}/>;
}
function FlowObservations({comparison}:{comparison:Comparison}){
 const [snapshot,setSnapshot]=useState<"current"|"baseline">("current");
 const current:ObservationSet=comparison.observations[snapshot];
 return <section className={panel} aria-label="Observed network activity">
  <div className="flex flex-wrap items-center justify-between gap-3 mb-4"><div><h2 className="font-semibold text-sm">Observed assets and flows</h2><p className={muted+" mt-1"}>Captured activity only, not an inventory of the whole network.</p></div><div className="flex gap-1">
  {(["current","baseline"] as const).map(s=><button key={s} className={btn+" "+(snapshot===s?"border-accent text-accent":"")} aria-pressed={snapshot===s} onClick={()=>setSnapshot(s)}>{pretty(s)}</button>)}</div></div>
  <div className="grid lg:grid-cols-3 gap-3">
   <div><h3 className="text-xs font-semibold mb-2">Completed TCP handshakes ({current.services.length})</h3><ObservationRows values={current.services} empty="No completed handshakes recorded."/></div>
   <div><h3 className="text-xs font-semibold mb-2">DNS observations ({current.dns.length})</h3><ObservationRows values={current.dns} empty="No DNS observations recorded."/></div>
   <div><h3 className="text-xs font-semibold mb-2">Unanswered SYNs ({current.pending_syn.length})</h3><ObservationRows values={current.pending_syn} empty="No unanswered SYNs recorded."/></div>
  </div>
  <div className="mt-4 border-t border-border pt-3"><h3 className="text-xs font-semibold mb-2">Observed flow aggregates {current.flows ? `(${current.flows.length})` : ""}</h3>
    {current.flows ? <ObservationRows values={current.flows} empty="No IP flow aggregates recorded."/> : <EmptyPanel message="Flow aggregates not supplied in this record."/>}
  </div>
 </section>;
}
function FindingDetail({finding,disposition,editable,reviewState,onSave,saving}:{finding:Observation,disposition?:Disposition,editable:boolean,reviewState:LoadState,onSave:(status:ReviewStatus,note:string)=>Promise<void>,saving:boolean}){
 const [status,setStatus]=useState<ReviewStatus>(disposition?.status??"unreviewed");
 const [note,setNote]=useState(disposition?.note??"");
 useEffect(()=>{setStatus(disposition?.status??"unreviewed");setNote(disposition?.note??"");},[finding.id,disposition?.status,disposition?.note]);
 const canSave=editable&&reviewState==="ready"&&!saving && (status==="unreviewed"||note.trim().length>=1);
 return <section className={panel+" min-w-0"} aria-label="Selected observation details">
  <div className="flex flex-wrap items-center justify-between gap-2"><p className={labelText}>Selected observation</p><span className={"rounded px-2 py-1 text-[10px] font-bold "+(finding.severity==="review"?"text-amber-300 bg-amber-500/10":"text-cyan-300 bg-cyan-500/10")}>{finding.severity==="review"?"REVIEW":"INFORMATION"}</span></div>
  <h3 className="text-lg font-semibold mt-2">{finding.title}</h3>
  <p className="text-sm text-text-secondary mt-2 leading-relaxed">{finding.explanation}</p>
  <p className={muted+" mt-2"}>Observed, not a confirmed vulnerability or compromise. Capture timestamps are not provided in this record.</p>
  <div className="mt-4"><p className={labelText+" mb-2"}>Grounding evidence</p><div className="space-y-2">{finding.evidence.map((ref,i)=><div key={i} className="rounded-lg p-3 border border-border bg-surface-2"><div className="flex items-center gap-2 text-xs font-semibold mb-2"><span className="text-accent">{pretty(ref.source)} capture</span><span className="text-muted">Frame(s) {ref.frame_numbers.join(", ")}</span></div><Hash value={ref.artifact_sha256}/></div>)}</div></div>
  {Object.keys(finding.details).length>0 && <div className="mt-4"><p className={labelText+" mb-2"}>Recorded attributes</p><dl className="text-xs space-y-2">{Object.entries(finding.details).map(([key,value])=><div key={key} className="grid grid-cols-[minmax(0,1fr)_minmax(0,1.6fr)] gap-3"><dt className="text-muted">{pretty(key)}</dt><dd className="break-words font-mono">{textValue(value)}</dd></div>)}</dl></div>}
  <form className="mt-5 border-t border-border pt-4 space-y-3" onSubmit={e=>{e.preventDefault();if(canSave)void onSave(status,note.trim());}}>
   <p className={labelText}>Analyst disposition</p>
   {reviewState==="error"&&<p className="text-amber-300 text-xs">Review records unavailable. Reopen this comparison before changing a decision.</p>}
   {disposition&&<p className={muted}>Saved by {disposition.actor} · {formatDate(disposition.updated_at)}</p>}
   {!editable&&<p className={muted}>Read-only project role. An analyst or owner can record a disposition.</p>}
   <label className="block text-xs">Disposition<select aria-label="Disposition" className={control+" mt-1"} value={status} onChange={e=>setStatus(e.target.value as ReviewStatus)} disabled={!editable||reviewState!=="ready"||saving}>{(["unreviewed","needs_investigation","benign"] as const).map(value=><option key={value} value={value}>{reviewLabels[value]}</option>)}</select></label>
   <label className="block text-xs">Analyst note<textarea aria-label="Analyst note" className={control+" mt-1 min-h-[80px] resize-y"} value={note} onChange={e=>setNote(e.target.value)} maxLength={2000} placeholder="Explain what you checked and why you chose this disposition." disabled={!editable||reviewState!=="ready"||saving}/></label>
   {editable&&<button className={primary} disabled={!canSave} type="submit">{saving?"Saving…":"Save disposition"}</button>}
   <p className={muted}>Human review is separate from immutable captured evidence. A benign disposition does not prove the network is safe.</p>
  </form>
 </section>;
}
export default function EvidenceWorkbench({projectId,role,configured,initialComparison}:{projectId:string;role:ProjectRole;configured:boolean;initialComparison?:string}){
 const api=`/api/projects/${encodeURIComponent(projectId)}/agent/evidence`;
 const editable=role==="OWNER"||role==="ANALYST";
 const [baseline,setBaseline]=useState<File|null>(null),[current,setCurrent]=useState<File|null>(null);
 const [history,setHistory]=useState<ComparisonSummary[]>([]),[historyState,setHistoryState]=useState<LoadState>("loading");
 const [comparison,setComparison]=useState<Comparison|null>(null),[comparisonState,setComparisonState]=useState<LoadState>("ready");
 const [reviews,setReviews]=useState<Disposition[]>([]),[reviewState,setReviewState]=useState<LoadState>("ready");
 const [selected,setSelected]=useState<string|null>(null),[filter,setFilter]=useState<"all"|"review"|"unreviewed">("all"),[query,setQuery]=useState("");
 const [busy,setBusy]=useState(false),[saving,setSaving]=useState(false),[error,setError]=useState(""),[notice,setNotice]=useState("");
 const version=useRef(0);
 const refreshHistory=useCallback(async()=>{
  setHistoryState("loading");
  try{const data=parseSummaries(await responseJSON(await fetch(api+"/comparisons",{cache:"no-store"})));setHistory(data);setHistoryState("ready");}
  catch(err){setHistoryState("error");setError(err instanceof Error?err.message:"Comparison history unavailable.");}
 },[api]);
 const loadReviews=useCallback(async(comp:Comparison,revision:number)=>{
  setReviewState("loading");
  try{const result=parseDispositions(await responseJSON(await fetch(`${api}/compare/${comp.comparison_id}/dispositions`,{cache:"no-store"})),comp);
   if(revision===version.current){setReviews(result);setReviewState("ready");}}
  catch(err){if(revision===version.current){setReviewState("error");setError(err instanceof Error?err.message:"Analyst review records unavailable.");}}
 },[api]);
 const showComparison=useCallback(async(comp:Comparison,revision:number)=>{
  if(revision!==version.current)return;
  setComparison(comp);setComparisonState("ready");setSelected(comp.findings[0]?.id??null);setReviews([]);setFilter("all");setQuery("");
  if(typeof window!=="undefined"){const location=new URL(window.location.href);location.searchParams.set("comparison",comp.comparison_id);window.history.replaceState(null,"",location);}
  await loadReviews(comp,revision);
 },[loadReviews]);
 const openComparison=useCallback(async(id:string)=>{
  const revision=++version.current;setError("");setNotice("");setComparison(null);setSelected(null);setReviews([]);setComparisonState("loading");
  try{const comp=parseComparison(await responseJSON(await fetch(`${api}/compare/${encodeURIComponent(id)}`,{cache:"no-store"})));
   if(comp.comparison_id!==id)throw new Error("Collector returned mismatched comparison identity.");
   await showComparison(comp,revision);
  }catch(err){if(revision===version.current){setComparisonState("error");setError(err instanceof Error?err.message:"Evidence comparison unavailable.");}}
 },[api,showComparison]);
 useEffect(()=>{if(configured){void refreshHistory();if(initialComparison)void openComparison(initialComparison);}return()=>{version.current++;};},[configured,initialComparison,refreshHistory,openComparison]);
 async function compare(e:FormEvent){
  e.preventDefault();if(!editable||!baseline||!current||busy||!configured)return;
  setError("");setNotice("");if(baseline.size===0||current.size===0){setError("Both packet captures must contain data.");return;}
  if(baseline.size>MAX_FILE||current.size>MAX_FILE){setError("Each capture must be 24 MiB or smaller.");return;}
  const revision=++version.current;setBusy(true);setComparison(null);setReviews([]);setSelected(null);setComparisonState("loading");
  try{
   const data=new FormData();data.append("baseline",baseline);data.append("current",current);
   const result=parseComparison(await responseJSON(await fetch(api+"/compare",{method:"POST",body:data})));
   await showComparison(result,revision);await refreshHistory();if(revision===version.current)setNotice("Comparison saved as immutable evidence.");
  }catch(err){if(revision===version.current){setComparisonState("error");setError(err instanceof Error?err.message:"Capture comparison unavailable.");}}
  finally{setBusy(false);}
 }
 async function saveDisposition(status:ReviewStatus,note:string){
  if(!editable||!comparison||!selected||reviewState!=="ready"||saving)return;
  const revision=version.current;setSaving(true);setError("");setNotice("");
  try{const response=await fetch(`${api}/compare/${comparison.comparison_id}/dispositions/${encodeURIComponent(selected)}`,{method:"PUT",headers:{"Content-Type":"application/json"},body:JSON.stringify({status,note})});
   if(!response.ok)throw new Error(evidenceError(response.status,(await response.json().catch(()=>null))?.error));
   await loadReviews(comparison,revision);if(version.current===revision)setNotice("Review saved. Collector audit history retains revisions.");
  }catch(err){setError(err instanceof Error?err.message:"Disposition could not be saved.");}finally{setSaving(false);}
 }
 const queue=comparison?filterQueue(comparison,reviews,filter,query):[];
 const selectedFinding=comparison?.findings.find(x=>x.id===selected);
 const reviewMap=new Map(reviews.map(x=>[x.finding_id,x]));
 if(!configured)return <main className="p-6 max-w-5xl mx-auto"><h1 className="text-2xl font-bold">Evidence Workbench</h1><div className={panel+" mt-5"} role="status"><h2 className="font-semibold text-amber-300">Collector not configured for this project</h2><p className="mt-2 text-sm text-muted">The pilot accepts captures only in the explicitly configured project. No evidence was accessed or inferred.</p><Link href="/dashboard" className="text-accent mt-3 inline-block text-sm">Back to investigations</Link></div></main>;
 return <main className="max-w-[1500px] mx-auto p-4 md:p-6 space-y-4 text-foreground">
   <header className="flex flex-wrap items-center justify-between gap-3"><div><p className={labelText}>Network investigation / offline evidence</p><h1 className="text-2xl md:text-3xl font-bold mt-1">Evidence Workbench</h1><p className="text-sm text-muted mt-2">Compare two packet captures. Review only changes supported by packet-level observations.</p></div><span className="border border-border rounded-full px-3 py-1 text-xs text-muted">{editable?"Analyst access":"Read-only access"}</span></header>
   <div className="rounded-lg border border-cyan-700/40 bg-cyan-900/10 p-3 text-xs leading-relaxed text-cyan-200"><strong>Scope:</strong> Offline PCAP snapshots only. Missing packets, asymmetric captures and encryption can hide activity. Compromise remains unknown.</div>
   {error&&<div role="alert" className="border border-red-500/30 bg-red-500/10 p-3 rounded-lg text-sm text-red-300">{error}</div>}
   {notice&&<div role="status" className="border border-cyan-500/30 bg-cyan-500/10 p-3 rounded-lg text-xs">{notice}</div>}
   <div className="grid lg:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)] gap-4">
   <section className={panel}><h2 className="font-semibold text-sm">Compare authorized captures</h2>
    <p className={muted+" mt-1"}>Use only captures you are authorized to analyze. Uploaded files remain in the configured collector.</p>
    {editable?<form className="mt-3 space-y-3" onSubmit={compare}>
     <div className="grid sm:grid-cols-2 gap-3">
     <label className="rounded-lg border border-border bg-surface-2 p-3 text-xs font-semibold">Baseline file<input aria-label="Baseline capture" type="file" accept=".pcap,.pcapng" required className="block w-full mt-2 text-xs font-normal file:bg-surface file:text-foreground file:border file:border-border file:rounded file:px-2 file:py-1" onChange={e=>setBaseline(e.target.files?.[0]??null)} disabled={busy}/></label>
     <label className="rounded-lg border border-border bg-surface-2 p-3 text-xs font-semibold">Current file<input aria-label="Current capture" type="file" accept=".pcap,.pcapng" required className="block w-full mt-2 text-xs font-normal file:bg-surface file:text-foreground file:border file:border-border file:rounded file:px-2 file:py-1" onChange={e=>setCurrent(e.target.files?.[0]??null)} disabled={busy}/></label>
     </div><button type="submit" disabled={!baseline||!current||busy} className={primary}>{busy?"Analyzing and recording…":"Compare captures"}</button><span className={muted+" ml-3"}>24 MiB per capture</span>
    </form>:<EmptyPanel message="Read-only access: open recorded comparisons from the history."/>}
   </section>
   <section className={panel}><div className="flex items-center justify-between gap-2"><h2 className="font-semibold text-sm">Recorded comparisons</h2><button className={btn} disabled={historyState==="loading"||busy} onClick={()=>{setError("");void refreshHistory();}}>Refresh</button></div>
   {historyState==="loading"?<EmptyPanel message="Loading recorded comparisons…"/>:historyState==="error"?<EmptyPanel message="History unavailable. No synthetic records displayed."/>:history.length===0?<EmptyPanel message="No comparisons recorded yet."/>:<div className="mt-3 max-h-44 overflow-y-auto space-y-2">{history.map(row=><button key={row.comparison_id} disabled={busy||saving} className={"block text-left w-full rounded-lg border p-2 text-xs "+(comparison?.comparison_id===row.comparison_id?"border-cyan-600 bg-cyan-900/10":"border-border bg-surface-2 hover:border-accent")} onClick={()=>void openComparison(row.comparison_id)}><span className="font-semibold block truncate">{row.baseline&&row.current?`${row.baseline.filename} → ${row.current.filename}`:row.comparison_id}</span><span className={muted}>{formatDate(row.created_at)}{row.findings_count!==undefined?` · ${row.findings_count} observations`:""}</span></button>)}</div>}
   </section>
   </div>
   {comparisonState==="loading"&&<div className={panel}><p role="status" className="text-sm text-accent">Loading immutable comparison…</p></div>}
   {!comparison&&comparisonState==="error"&&<div className={panel}><EmptyPanel message="No valid comparison was returned. Try opening a recorded comparison or retry analysis."/></div>}
   {!comparison&&comparisonState==="ready"&&<div className={panel}><EmptyPanel message="Select two captures or open a recorded comparison to begin. No fabricated findings or risk scores."/></div>}
   {comparison&&<>
    <section className="flex flex-wrap gap-3 items-center justify-between"><div><p className={labelText}>Immutable source record</p><p className="font-mono text-xs break-all">{comparison.comparison_id}</p><p className={muted+" mt-1"}>Recorded {formatDate(comparison.created_at)} · {comparison.engine_version??"Engine version not supplied"}</p></div><div className="flex flex-wrap gap-2"><a className={btn} target="_blank" rel="noreferrer" href={`${api}/compare/${comparison.comparison_id}`}>Open source JSON ↗</a>{reviewState==="ready"?<a className={primary} href={`/api/projects/${encodeURIComponent(projectId)}/evidence-report/${comparison.comparison_id}`}>Export evidence report</a>:<button className={btn} disabled title="Review records must be available to export an accurate report">Export unavailable</button>}</div></section>
    <div className="grid md:grid-cols-2 gap-3"><ArtifactCard title="Baseline capture" artifact={comparison.baseline}/><ArtifactCard title="Current capture" artifact={comparison.current}/></div>
    <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3"><Metric name="Recorded observations" value={comparison.findings.length} description="Deterministic comparison output"/><Metric name="Review indicators" value={comparison.findings.filter(f=>f.severity==="review").length} description="Not confirmed malicious"/><Metric name="Unreviewed" value={reviewState==="ready"?comparison.findings.filter(f=>!reviewMap.has(f.id)||reviewMap.get(f.id)?.status==="unreviewed").length:"Unknown"} description="Human decisions tracked separately"/><Metric name="Compromise status" value="Unknown" description="No confirmed compromise verdict"/></div>
    <section className="grid xl:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)] gap-4"><section className={panel+" min-w-0"} aria-label="Observation queue"><h2 className="font-semibold text-sm">Observation queue</h2><p className={muted+" mt-1"}>Select an observation to inspect exact frames and record a decision.</p><div className="flex flex-wrap gap-2 mt-3">{(["all","review","unreviewed"] as const).map(value=><button key={value} className={btn+" "+(filter===value?"text-accent border-accent":"")} aria-pressed={filter===value} disabled={value==="unreviewed"&&reviewState!=="ready"} onClick={()=>setFilter(value)}>{value==="all"?"All observations":value==="review"?"Review priority":"Unreviewed"}</button>)}</div><input aria-label="Search observations" placeholder="Search by endpoint, DNS, or observation…" value={query} onChange={e=>setQuery(e.target.value)} className={control+" mt-3"}/>
    {queue.length===0?<EmptyPanel message={comparison.findings.length?"No observations match your filters.":"No supported comparison observations recorded. This is not proof of safety."}/>:<div className="mt-3 space-y-2">{queue.map(f=><button key={f.id} onClick={()=>setSelected(f.id)} disabled={saving} aria-pressed={selected===f.id} className={"text-left w-full border rounded-lg p-3 "+(selected===f.id?"border-accent bg-accent/5":"border-border bg-surface-2 hover:border-accent/40")}><div className="flex flex-wrap justify-between gap-2"><span className={"text-[10px] uppercase font-semibold tracking-wide "+(f.severity==="review"?"text-amber-300":"text-cyan-300")}>{f.severity==="review"?"Review":"Information"} · {labels[f.kind]}</span><span className={muted}>{reviewState==="ready"?reviewLabels[reviewMap.get(f.id)?.status??"unreviewed"]:"Review status unknown"}</span></div><p className="font-semibold text-sm mt-1 break-words">{f.title}</p><p className={muted+" mt-1"}>{f.evidence.reduce((n,r)=>n+r.frame_numbers.length,0)} referenced frames</p></button>)}</div>}</section>
    {selectedFinding?<FindingDetail finding={selectedFinding} disposition={reviewMap.get(selectedFinding.id)} editable={editable} reviewState={reviewState} onSave={saveDisposition} saving={saving}/>:<div className={panel}><EmptyPanel message="Select a recorded observation to inspect its evidence."/></div>}</section>
    <FlowObservations comparison={comparison}/>
    <section className={panel}><h2 className="font-semibold text-sm">Coverage limitations</h2><ul className="mt-2 text-xs text-muted leading-relaxed list-disc pl-5 space-y-1">{comparison.limitations.map((item,i)=><li key={i}>{item}</li>)}</ul><p className="mt-3 text-xs text-amber-300">A completed handshake is an observed connection, not a verified service version. An unanswered SYN is not a confirmed listening port. DNS resolution is not evidence of compromise.</p></section>
   </>}
 </main>;
}
