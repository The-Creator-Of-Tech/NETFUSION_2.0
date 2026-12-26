"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import Link from "next/link";
import ConsoleIcon,{IconBox} from "@/components/ConsoleIcon";
import type { ProjectRole } from "@/lib/project-access";
import { type Artifact, type Comparison, type ComparisonSummary, type Disposition, type Observation, type ObservationSet, type ReviewStatus, evidenceError, filterQueue, labels, parseComparison, parseDispositions, parseSummaries, reviewLabels, textValue, timestampLabel } from "@/lib/evidence-workbench";

const MAX_FILE=24*1024*1024;
const QUEUE_PAGE_SIZE=50;
const panel="nf-panel p-5";
const muted="text-muted text-xs";
const btn="nf-button";
const primary="nf-primary";
const labelText="nf-eyebrow";
const control="nf-input";
type LoadState="loading"|"ready"|"error";
function pretty(key:string){return key.replace(/_/g," ").replace(/^./,c=>c.toUpperCase());}
function formatDate(value:string){return new Date(value).toLocaleString(undefined,{dateStyle:"medium",timeStyle:"short"});}
async function responseJSON(response:Response){
 const data=await response.json().catch(()=>null);
 if(!response.ok)throw new Error(evidenceError(response.status,data?.error??data?.detail));
 return data;
}
function Hash({value}:{value:string}){return <code className="font-mono text-[12px] nf-hash text-[#34415b] select-all">{value}</code>;}
function ArtifactCard({artifact,title}:{artifact:Artifact,title:string}){
 return <section className="nf-evidence-artifact">
  <span className="nf-evidence-artifact-icon"><IconBox name="file" small/></span>
  <div className="min-w-0">
    <p className={labelText}>{title}</p>
    <div className="nf-evidence-file-line"><p className="font-extrabold text-sm nf-hash">{artifact.filename}</p><span className="nf-muted tabular-nums">{artifact.packet_count.toLocaleString()} packets</span></div>
    <details className="text-xs"><summary className="cursor-pointer text-accent font-bold">SHA-256 &amp; capture coverage</summary><div className="mt-2"><Hash value={artifact.sha256}/></div><dl className="mt-2 space-y-1 text-xs"><dt className="text-muted">Earliest recorded timestamp</dt><dd className="nf-hash">{timestampLabel(artifact.time_range_ns?.earliest)}</dd><dt className="text-muted">Latest recorded timestamp</dt><dd className="nf-hash">{timestampLabel(artifact.time_range_ns?.latest)}</dd><dt className="text-muted">Capture interfaces</dt><dd className="nf-hash">{artifact.interfaces?.length ? artifact.interfaces.map(i=>`Section ${i.section}, interface ${i.interface} · ${i.link_type===0?"Npcap DLT_NULL (loopback)":"Ethernet"}`).join("; ") : "Not supplied"}</dd></dl><dl className="mt-2 space-y-1">{Object.entries(artifact.coverage).map(([key,value])=><div key={key} className="grid grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)] gap-2"><dt className="text-muted">{pretty(key)}</dt><dd className="nf-hash">{textValue(value)}</dd></div>)}</dl></details>
  </div>
 </section>;
}
function EmptyPanel({message}:{message:string}){return <div className="nf-empty"><IconBox name="evidence"/><p className="text-muted text-sm max-w-md">{message}</p></div>;}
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
type Draft={status:ReviewStatus;note:string};
function FindingDetail({finding,disposition,editable,reviewState,onSave,saving,draft,onDraft}:{finding:Observation,disposition?:Disposition,editable:boolean,reviewState:LoadState,onSave:(status:ReviewStatus,note:string)=>Promise<void>,saving:boolean,draft?:Draft,onDraft:(draft:Draft)=>void}){
 const status=draft?.status??disposition?.status??"unreviewed";
 const note=draft?.note??disposition?.note??"";
 const dirty=Boolean(draft&&(status!==(disposition?.status??"unreviewed")||note!==(disposition?.note??"")));
 const setStatus=(value:ReviewStatus)=>onDraft({status:value,note});
 const setNote=(value:string)=>onDraft({status,note:value});
 const canSave=editable&&reviewState==="ready"&&!saving && (status==="unreviewed"||note.trim().length>=1);
 return <section className="nf-panel nf-evidence-inspector" aria-label="Selected observation details">
  <header className="nf-evidence-inspector-header">
    <div className="flex items-center justify-between gap-2"><p className={labelText}>Observation details</p><span className={"rounded px-2 py-1 text-[10px] font-bold "+(finding.severity==="review"?"nf-review":"nf-status")}>{finding.severity==="review"?"REVIEW":"INFORMATION"}</span></div>
    <h3 className="nf-inspector-title">{finding.title}</h3>
    <p className="text-sm text-text-secondary leading-relaxed">{finding.explanation}</p>
    <p className={muted}>Observed, not a confirmed vulnerability or compromise. Artifact time range and frame references describe captured evidence only.</p>
  </header>
  <div className="nf-evidence-grounding">
    <p className="nf-heading flex items-center gap-2"><ConsoleIcon name="file" width={17} height={17}/> Grounding evidence</p>
    <div className="space-y-2">{finding.evidence.map((ref,i)=><div key={i} className="nf-evidence-reference"><div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs font-semibold"><span className="text-accent">{pretty(ref.source)} capture</span><span className="text-muted">Frame(s) {ref.frame_numbers.join(", ")}</span></div><Hash value={ref.artifact_sha256}/></div>)}</div>
    {Object.keys(finding.details).length>0 && <details><summary className="nf-eyebrow cursor-pointer">Recorded attributes</summary><dl className="text-xs space-y-2 mt-2">{Object.entries(finding.details).map(([key,value])=><div key={key} className="grid grid-cols-[minmax(0,1fr)_minmax(0,1.6fr)] gap-3"><dt className="text-muted">{pretty(key)}</dt><dd className="nf-hash font-mono">{textValue(value)}</dd></div>)}</dl></details>}
  </div>
  <form className="nf-evidence-form nf-evidence-review" onSubmit={e=>{e.preventDefault();if(canSave)void onSave(status,note.trim());}}>
   <div className="flex flex-wrap items-center justify-between gap-2"><p className="nf-heading">Analyst disposition</p>{dirty&&<span className="nf-status nf-review">Unsaved changes</span>}{disposition&&!dirty&&<p className={muted}>Saved by {disposition.actor} · {formatDate(disposition.updated_at)}</p>}</div>
   {reviewState==="error"&&<p className="text-warning text-xs">Review records unavailable. Reopen this comparison before changing a decision.</p>}
   {disposition&&dirty&&<p className={muted}>Saved by {disposition.actor} · {formatDate(disposition.updated_at)}</p>}
   {!editable&&<p className={muted}>Read-only project role. An analyst or owner can record a disposition.</p>}
   <div className="nf-evidence-review-fields">
    <label className="block min-w-0 text-xs">Disposition<select aria-label="Disposition" className={control+" mt-1"} value={status} onChange={e=>setStatus(e.target.value as ReviewStatus)} disabled={!editable||reviewState!=="ready"||saving}>{(["unreviewed","needs_investigation","benign"] as const).map(value=><option key={value} value={value}>{reviewLabels[value]}</option>)}</select></label>
    <label className="block min-w-0 text-xs">Analyst note<textarea aria-label="Analyst note" className={control+" mt-1 min-h-[60px] resize-y"} value={note} onChange={e=>setNote(e.target.value)} maxLength={2000} placeholder="Explain what you checked and why you chose this disposition." disabled={!editable||reviewState!=="ready"||saving}/></label>
   </div>
   <div className="nf-evidence-review-footer">{editable&&<button className={primary} disabled={!canSave} type="submit">{saving?"Saving…":"Save disposition"}</button>}<p className={muted}>Human review is separate from immutable captured evidence. A benign disposition does not prove the network is safe.</p></div>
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
 const [page,setPage]=useState(0);
 const [busy,setBusy]=useState(false),[saving,setSaving]=useState(false),[error,setError]=useState(""),[notice,setNotice]=useState("");
 const version=useRef(0);
 const [drafts,setDrafts]=useState<Record<string,Draft>>({});
 const [showIntake,setShowIntake]=useState(false);
 const [view,setView]=useState<"queue"|"activity"|"coverage">("queue");
 const refreshHistory=useCallback(async()=>{
  setHistoryState("loading");
  try{const data=parseSummaries(await responseJSON(await fetch(api+"/comparisons",{cache:"no-store"})));setHistory(data);setHistoryState("ready");}
  catch(err){setHistoryState("error");setError(err instanceof Error?err.message:"Comparison history unavailable.");}
 },[api]);
 const loadReviews=useCallback(async(comp:Comparison,revision:number)=>{
  setReviewState("loading");
  try{const result=parseDispositions(await responseJSON(await fetch(`${api}/compare/${comp.comparison_id}/dispositions`,{cache:"no-store"})),comp);
   if(revision===version.current){setReviews(result);setReviewState("ready");return true;}}
  catch(err){if(revision===version.current){setReviewState("error");setError(err instanceof Error?err.message:"Analyst review records unavailable.");}}
  return false;
 },[api]);
 const showComparison=useCallback(async(comp:Comparison,revision:number)=>{
  if(revision!==version.current)return;
  setComparison(comp);setComparisonState("ready");setSelected(comp.findings[0]?.id??null);setPage(0);setReviews([]);setFilter("all");setQuery("");setDrafts({});setBaseline(null);setCurrent(null);setView("queue");setShowIntake(false);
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
 function canDiscard(){return Object.keys(drafts).length===0||window.confirm("Discard unsaved review drafts and open another comparison?");}
 async function compare(e:FormEvent){
  e.preventDefault();if(!editable||!baseline||!current||busy||!configured||!canDiscard())return;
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
   const refreshed=await loadReviews(comparison,revision);if(version.current===revision&&refreshed){setDrafts(prev=>{const next={...prev};delete next[selected];return next;});setNotice("Review saved. Collector audit history retains revisions.");}else if(version.current===revision)setNotice("Collector accepted the review, but its refreshed record is unavailable. Reopen to verify.");
  }catch(err){setError(err instanceof Error?err.message:"Disposition could not be saved.");}finally{setSaving(false);}
 }
 useEffect(()=>{if(!Object.keys(drafts).length)return;const warn=(e:BeforeUnloadEvent)=>{e.preventDefault();e.returnValue="";};window.addEventListener("beforeunload",warn);return()=>window.removeEventListener("beforeunload",warn);},[drafts]);
 const queue=comparison?filterQueue(comparison,reviews,filter,query):[];
 const pageCount=Math.max(1,Math.ceil(queue.length/QUEUE_PAGE_SIZE));
 const currentPage=Math.min(page,pageCount-1);
 const visibleQueue=queue.slice(currentPage*QUEUE_PAGE_SIZE,(currentPage+1)*QUEUE_PAGE_SIZE);
 const selectedFinding=comparison?.findings.find(x=>x.id===selected&&queue.some(q=>q.id===x.id));
 useEffect(()=>{if(comparison&&!saving&&!visibleQueue.some(f=>f.id===selected))setSelected(visibleQueue[0]?.id??null);},[comparison,selected,filter,query,reviews,saving,currentPage]); // eslint-disable-line react-hooks/exhaustive-deps
 const reviewMap=new Map(reviews.map(x=>[x.finding_id,x]));
 if(!configured)return <div className="nf-page"><h1 className="text-2xl font-bold">Evidence Workbench</h1><div className={panel+" mt-5"} role="status"><h2 className="font-semibold text-warning">Collector not configured for this project</h2><p className="mt-2 text-sm text-muted">The pilot accepts captures only in the explicitly configured project. No evidence was accessed or inferred.</p><Link href="/dashboard" className="text-accent mt-3 inline-block text-sm">Back to investigations</Link></div></div>;
 return <div className="nf-page nf-evidence-workbench text-foreground">
   <header className="nf-evidence-page-header"><div><p className={labelText}>Offline evidence / Comparison</p><h1 className="nf-title mt-1">Evidence Workbench</h1><p className="text-[15px] text-muted mt-1">Compare authorized captures and review observed changes.</p></div><div className="nf-evidence-actions"><span className="nf-status">{editable?"Analyst access":"Read-only access"}</span>{comparison&&<button className={btn} onClick={()=>setShowIntake(v=>!v)} aria-expanded={showIntake}>{showIntake?"Hide capture intake":"New comparison / history"}</button>}{comparison&&(reviewState==="ready"?<a className={primary} href={`/api/projects/${encodeURIComponent(projectId)}/evidence-report/${comparison.comparison_id}`}>Export evidence report</a>:<button className={btn} disabled>Export unavailable</button>)}</div></header>
   <div className="nf-inline-strip nf-evidence-scope"><ConsoleIcon name="lock" width={17} height={17}/><span><strong className="text-foreground">Scope:</strong> Offline PCAP snapshots only. Missing packets, asymmetric captures and encryption can hide activity. Compromise remains unknown.</span></div>
   {error&&<div role="alert" className="nf-panel p-3 text-danger text-sm">{error}</div>}
   {notice&&!comparison&&<div role="status" className="border-l-2 border-accent bg-surface px-3 py-2 text-xs">{notice}</div>}
   {(!comparison||showIntake)&&<div className="grid lg:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)] gap-4">
   <section className={panel}><h2 className="nf-heading">Compare authorized captures</h2>
    <p className={muted+" mt-1"}>Use only captures you are authorized to analyze. Uploaded files remain in the configured collector.</p>
    {editable?<form className="mt-4 space-y-3" onSubmit={compare}>
      <div className="grid sm:grid-cols-2 gap-3">
      <label className="min-w-0 rounded-xl border border-dashed border-[#a9b2cf] bg-[#f5f5fc] p-4 text-sm font-bold"><span className="flex gap-2 items-center"><ConsoleIcon name="upload" width={17} height={17}/>Baseline file</span><input aria-label="Baseline capture" type="file" accept=".pcap,.pcapng" required className="block w-full mt-2 text-xs font-normal file:bg-white file:text-accent file:font-bold file:border file:border-border file:rounded-lg file:px-3 file:py-2" onChange={e=>setBaseline(e.target.files?.[0]??null)} disabled={busy}/></label>
      <label className="min-w-0 rounded-xl border border-dashed border-[#a9b2cf] bg-[#f5f5fc] p-4 text-sm font-bold"><span className="flex gap-2 items-center"><ConsoleIcon name="upload" width={17} height={17}/>Current file</span><input aria-label="Current capture" type="file" accept=".pcap,.pcapng" required className="block w-full mt-2 text-xs font-normal file:bg-white file:text-accent file:font-bold file:border file:border-border file:rounded-lg file:px-3 file:py-2" onChange={e=>setCurrent(e.target.files?.[0]??null)} disabled={busy}/></label>
      </div><div className="flex flex-wrap items-center gap-3"><button type="submit" disabled={!baseline||!current||busy} className={primary}>{busy?"Analyzing and recording…":"Compare captures"}</button><span className={muted}>24 MiB per capture</span></div>
    </form>:<EmptyPanel message="Read-only access: open recorded comparisons from the history."/>}
   </section>
   <section className={panel}><div className="flex items-center justify-between gap-2"><h2 className="nf-heading">Recorded comparisons</h2><button className={btn} disabled={historyState==="loading"||busy} onClick={()=>{setError("");void refreshHistory();}}>Refresh</button></div>
    {historyState==="loading"?<EmptyPanel message="Loading recorded comparisons…"/>:historyState==="error"?<EmptyPanel message="History unavailable. No synthetic records displayed."/>:history.length===0?<EmptyPanel message="No comparisons recorded yet."/>:<div className="mt-3 max-h-44 overflow-y-auto divide-y divide-border border-y border-border">{history.map(row=><button key={row.comparison_id} disabled={busy||saving} className="block text-left w-full p-3 text-sm hover:bg-surface-hover" onClick={()=>{if(canDiscard())void openComparison(row.comparison_id);}}><span className="font-semibold block break-words">{row.baseline&&row.current?`${row.baseline.filename} → ${row.current.filename}`:row.comparison_id}</span><span className={muted}>{formatDate(row.created_at)}{row.findings_count!==undefined?` · ${row.findings_count} observations`:""}</span></button>)}</div>}
   </section></div>}
   {comparisonState==="loading"&&<div className={panel}><p role="status" className="text-sm text-muted">Loading immutable comparison…</p></div>}
   {!comparison&&comparisonState==="error"&&<div className={panel}><EmptyPanel message="No valid comparison was returned. Try opening a recorded comparison or retry analysis."/></div>}
   {!comparison&&comparisonState==="ready"&&<div className={panel}><div className="nf-empty py-10"><IconBox name="layers"/><h2 className="nf-section-title">No comparison selected</h2><p className="text-muted text-sm max-w-md">Select two captures or open a recorded comparison to begin. No fabricated findings or risk scores.</p></div></div>}
   {comparison&&<>
    {!editable&&!showIntake&&<p className={muted}>Read-only access: open recorded comparisons from the history.</p>}
    <section className="nf-panel nf-evidence-record" aria-label="Comparison metadata">
      <div className="nf-evidence-record-line">
       <div className="flex flex-wrap items-center gap-x-3 gap-y-1"><span className="nf-status">Immutable record</span><span className={muted}>Recorded {formatDate(comparison.created_at)}</span></div>
       {comparison.engine_version !== "netfusion-offline-evidence-v4" && <div role="status" className="nf-inline-strip">Historical decoder {comparison.engine_version??"unknown"}. Earlier versions accepted some inconsistent packet lengths. Re-import the original capture pair for a separate current comparison; this signed historical record and reviews are retained.</div>}
       <div className="nf-evidence-record-tools"><a className="text-sm text-accent font-bold" target="_blank" rel="noreferrer" href={`${api}/compare/${comparison.comparison_id}`}>Open source JSON</a><details className="text-xs min-w-0"><summary className="cursor-pointer text-muted">Comparison identity &amp; engine</summary><p className="nf-hash font-mono mt-2">{comparison.comparison_id}</p><p className={muted}>{comparison.engine_version??"Engine version not supplied"}</p><p className={muted}>Recorded by: {comparison.created_by??"Not supplied"}</p><p className={muted}>Collector signature: {comparison.integrity?.scheme??"Not supplied"}</p>{comparison.integrity&&<><Hash value={comparison.integrity.signature}/><p className={muted}>Collector-provided integrity metadata; this console does not independently verify signatures.</p></>}</details></div>
      </div>
      <div className="nf-evidence-artifacts"><ArtifactCard title="Baseline capture" artifact={comparison.baseline}/><ArtifactCard title="Current capture" artifact={comparison.current}/></div>
      {notice&&<div role="status" className="nf-evidence-record-notice"><span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-accent shrink-0"/>{notice}</div>}
    </section>
    <div className="nf-evidence-toolbar">
      <div className="nf-evidence-metrics"><span><strong className="text-foreground tabular-nums">{comparison.findings.length}</strong> observations</span><span><strong className="text-warning tabular-nums">{comparison.findings.filter(f=>f.severity==="review").length}</strong> review indicators</span><span><strong className="text-foreground tabular-nums">{reviewState==="ready"?comparison.findings.filter(f=>!reviewMap.has(f.id)||reviewMap.get(f.id)?.status==="unreviewed").length:"Unknown"}</strong> unreviewed</span><span>Compromise: <strong className="text-foreground">Unknown</strong></span></div>
      <div className="nf-evidence-tabs">{([["queue","Observation queue"],["activity","Observed activity"],["coverage","Coverage"]] as const).map(([value,label])=><button key={value} className={btn+(view===value?" !bg-[#eeedfa] !border-[#c9c5f4]":"")} aria-pressed={view===value} onClick={()=>setView(value)}>{label}</button>)}</div>
    </div>
    {view==="queue"&&<section className="nf-evidence-split">
      <section className="nf-panel nf-evidence-queue overflow-hidden" aria-label="Observation queue"><div className="nf-evidence-queue-head"><div className="flex items-center justify-between gap-2"><h2 className="nf-heading">Observation queue</h2><span className={muted}>{queue.length?currentPage*QUEUE_PAGE_SIZE+1:0}–{Math.min(queue.length,(currentPage+1)*QUEUE_PAGE_SIZE)} of {queue.length}</span></div><input aria-label="Search observations" placeholder="Search endpoint, DNS, observation…" value={query} onChange={e=>{setQuery(e.target.value);setPage(0);}} className={control}/><div className="nf-evidence-filters">{(["all","review","unreviewed"] as const).map(value=><button key={value} className={btn+" !text-xs "+(filter===value?"!border-[#c9c5f4] !bg-[#eeedfa]":"")} aria-pressed={filter===value} disabled={value==="unreviewed"&&reviewState!=="ready"} onClick={()=>{setFilter(value);setPage(0);}}>{value==="all"?"All observations":value==="review"?"Review priority":"Unreviewed"}</button>)}</div></div>
      {queue.length===0?<EmptyPanel message={comparison.findings.length?"No observations match your filters.":"No supported comparison observations recorded. This is not proof of safety."}/>:<div>{visibleQueue.map(f=><button key={f.id} onClick={()=>setSelected(f.id)} disabled={saving} aria-pressed={selected===f.id} className="nf-queue-row"><div className="nf-evidence-row-meta"><span className={`nf-status ${f.severity==="review"?"nf-review":""}`}>{f.severity==="review"?"Review":"Information"} · {labels[f.kind]}</span><span className={muted}>{reviewState==="ready"?reviewLabels[reviewMap.get(f.id)?.status??"unreviewed"]:"Review status unknown"}</span></div><p className="font-bold text-sm break-words">{f.title}</p><p className={muted+" mt-1"}>{f.evidence.reduce((n,r)=>n+r.frame_numbers.length,0)} referenced frames{drafts[f.id]?" · Draft":""}</p></button>)}</div>}{pageCount>1&&<nav aria-label="Observation pages" className="px-4 py-3 border-t border-border flex items-center justify-between gap-2"><button className={btn} disabled={saving||currentPage===0} onClick={()=>setPage(currentPage-1)}>Previous</button><span className={muted}>Page {currentPage+1} of {pageCount}</span><button className={btn} disabled={saving||currentPage>=pageCount-1} onClick={()=>setPage(currentPage+1)}>Next</button></nav>}</section>
      {selectedFinding?<div className="min-w-0 space-y-3"><FindingDetail finding={selectedFinding} disposition={reviewMap.get(selectedFinding.id)} editable={editable} reviewState={reviewState} onSave={saveDisposition} saving={saving} draft={drafts[selectedFinding.id]} onDraft={draft=>setDrafts(prev=>{const next={...prev};const saved=reviewMap.get(selectedFinding.id);if(draft.status===(saved?.status??"unreviewed")&&draft.note===(saved?.note??""))delete next[selectedFinding.id];else next[selectedFinding.id]=draft;return next;})}/>{editable&&<div className="flex justify-end"><Link className={btn} href={`/dashboard/projects/${encodeURIComponent(projectId)}/workflow/cases?comparison=${encodeURIComponent(comparison.comparison_id)}&finding=${encodeURIComponent(selectedFinding.id)}`}>Draft case from observation</Link></div>}</div>:<div className={panel}><EmptyPanel message="Select a recorded observation to inspect its evidence."/></div>}
    </section>}
    {view==="activity"&&<FlowObservations comparison={comparison}/>}
    {view==="coverage"&&<section className={panel}><h2 className="nf-heading">Coverage limitations</h2><ul className="mt-2 text-sm text-muted leading-relaxed list-disc pl-5 space-y-2">{comparison.limitations.map((item,i)=><li key={i}>{item}</li>)}</ul><p className="mt-3 text-sm text-warning">A completed handshake is an observed connection, not a verified service version. An unanswered SYN is not a confirmed listening port. DNS resolution is not evidence of compromise.</p></section>}
   </>}
 </div>;
}
