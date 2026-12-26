"use client";

import Link from "next/link";
import {cloneElement,useCallback,useEffect,useId,useRef,useState,type FormEvent,type ReactElement} from "react";

type Mode="dashboard"|"playbooks"|"rules"|"automation"|"executions";
type Approval={actor:string,at:string,revision:number,digest:string};
type Playbook={id:string,title:string,revision:number,digest:string,steps:string[],approval:Approval|null};
type Rule={id:string,title:string,kind:string,minimum:number};
type Automation={id:string,title:string,playbook_id:string,revision:number,rule_id:string,approval_digest:string};
type Evidence={comparison_id:string,created_at:string,findings_count:number,engine_version:string,current:{sha256:string,name?:string,filename?:string}};
type Finding={id:string,kind:string,evidence:{artifact_sha256:string;frame_numbers:number[]}[]};
type Preview={rule_id:string,comparison_id:string,engine_version:string,matched:boolean,observed_count:number,minimum:number,source:string,matching_findings:Finding[],evidence_signature:string,baseline_sha256:string,current_sha256:string};
type RunSummary={id:string,playbook_id:string,automation_id:string,playbook_title:string,revision:number,status:string,tasks_total:number,tasks_completed:number,comparison_id:string};
type Audit={seq:number,kind:string,actor:string,role:string,at:string,note?:string,task?:number};
type Execution={id:string,playbook_title:string,revision:number,status:string,current_engine_version:string,approval:Approval,preview:Preview,tasks:{number:number,title:string,status:string,note:string|null}[],events:Audit[]};
type Overview={playbooks:number,approved_playbooks:number,rules:number,automations:number,executions:number,execution_status:Record<string,number>,recent_events:Audit[]};

const titles:Record<Mode,string>={dashboard:"Workflow Center",playbooks:"Playbooks",rules:"Rules",automation:"Automation",executions:"Execution Monitor"};
const kinds=[["all_findings","All observations"],["new_service","Newly observed TCP responder"],["new_dns_resolution","New observed DNS answer"],["dns_failure","DNS response error"],["unanswered_syn","Unanswered SYN"]];
const InputStyle="w-full rounded border border-border bg-surface px-3 py-2 text-sm";
function Field({label,children}:{label:string,children:ReactElement<{id?:string}>}) {
  // Explicitly associate only the label text with the input. A wrapping label
  // around a select can include every dynamic option in its accessible name.
  const id=useId();
  return <div className="text-sm block space-y-1"><label htmlFor={id} className="font-medium block">{label}</label>{cloneElement(children,{id})}</div>;
}
function Digest({children}:{children:string}){return <code className="break-all text-xs">{children}</code>;}
function AuditList({events}:{events:Audit[]}){
  return <ul className="space-y-2">{events.length===0?<li className="text-muted text-sm">No audit events yet.</li>:events.map(event=><li key={event.seq} className="nf-inline-strip p-3 text-sm">
    <p><strong>#{event.seq} · {event.kind.replaceAll("_"," ")}</strong>{event.task? " · Task "+event.task:""}</p>
    <p className="nf-muted break-all">{event.at} · {event.role} · {event.actor}</p>
    {event.note&&<p className="whitespace-pre-wrap break-words mt-1">{event.note}</p>}
  </li>)}</ul>;
}
function PreviewView({preview,currentEngine}:{preview:Preview,currentEngine?:string}){
  return <section className="nf-panel p-4 space-y-2" aria-live="polite">
    <p className="nf-status">{preview.matched?"Threshold met":"Threshold not met"} · {preview.observed_count} observed / {preview.minimum} required</p>
    <p className="text-sm text-muted">Source: {preview.source}. Both archived PCAP hashes and signed comparison were checked. No determination of compromise.</p>
    {currentEngine&&preview.engine_version!==currentEngine&&<p role="status" className="nf-inline-strip p-3 text-sm">Historical decoder {preview.engine_version}; the archived observations were not revalidated with {currentEngine}. Re-import both captures for any new rule evaluation or automation.</p>}
    <p className="text-xs">Comparison <Digest>{preview.comparison_id}</Digest></p>
    <details><summary className="text-sm cursor-pointer">Source references ({preview.matching_findings.length})</summary>
      <p className="text-xs">Baseline <Digest>{preview.baseline_sha256}</Digest></p>
      <p className="text-xs">Current <Digest>{preview.current_sha256}</Digest></p>
      {preview.matching_findings.map(f=><div key={f.id} className="border-t border-border mt-2 pt-2 text-xs">
        <p>{f.kind} · <Digest>{f.id}</Digest></p>
        {f.evidence.map((e,i)=><p key={i}>Frames {e.frame_numbers.join(", ")} · <Digest>{e.artifact_sha256}</Digest></p>)}
      </div>)}
    </details>
  </section>;
}
export default function ReviewWorkflowClient({projectId,mode,role,executionId}:{projectId:string,mode:Mode,role:string,executionId?:string}){
  const endpoint="/api/projects/"+encodeURIComponent(projectId)+"/review-workflow/";
  const base="/dashboard/projects/"+encodeURIComponent(projectId)+"/workflow";
  const editable=role!=="VIEWER";
  const owner=role==="OWNER"||role==="ADMIN";
  const [loading,setLoading]=useState(true),[loadFailed,setLoadFailed]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState(""),[message,setMessage]=useState("");
  const [overview,setOverview]=useState<Overview|null>(null);
  const [playbooks,setPlaybooks]=useState<Playbook[]>([]),[rules,setRules]=useState<Rule[]>([]),[automations,setAutomations]=useState<Automation[]>([]);
  const [evidence,setEvidence]=useState<Evidence[]>([]),[runs,setRuns]=useState<RunSummary[]>([]),[selectedRun,setSelectedRun]=useState(executionId||"");
  const [detail,setDetail]=useState<Execution|null>(null),[preview,setPreview]=useState<Preview|null>(null);
  const [detailError,setDetailError]=useState<{id:string,message:string}|null>(null);
  const [requiredEngine,setRequiredEngine]=useState("");
  const detailLoad=useRef(0);
  const [title,setTitle]=useState(""),[steps,setSteps]=useState(""),[editing,setEditing]=useState<Playbook|null>(null);
  const [ruleKind,setRuleKind]=useState("all_findings"),[minimum,setMinimum]=useState("1"),[ruleId,setRuleId]=useState(""),[comparisonId,setComparisonId]=useState("");
  const [playbookId,setPlaybookId]=useState(""),[automationId,setAutomationId]=useState(""),[note,setNote]=useState("");
  const call=useCallback(async function<T>(path:string,body?:unknown,method="POST"):Promise<T>{
    const response=await fetch(endpoint+path,body===undefined?{cache:"no-store"}:{method,headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
    const result=await response.json();
    if(!response.ok)throw new Error(typeof result.detail==="string"?result.detail:typeof result.error==="string"?result.error:"Workflow request failed ("+response.status+")");
    return result as T;
  },[endpoint]);
  const load=useCallback(async()=>{
    if(mode==="dashboard")setOverview(await call<Overview>("dashboard"));
    if(mode==="playbooks"||mode==="automation")setPlaybooks((await call<{playbooks:Playbook[]}>("playbooks")).playbooks);
    if(mode==="rules"||mode==="automation"){
      const [r,e]=await Promise.all([call<{rules:Rule[]}>("rules"),call<{comparisons:Evidence[],required_engine_version:string}>("evidence")]);
      setRules(r.rules);setEvidence(e.comparisons);setRequiredEngine(e.required_engine_version);
    }
    if(mode==="automation")setAutomations((await call<{automations:Automation[]}>("automations")).automations);
    if(mode==="executions"){
      const sequence=++detailLoad.current;
      const list=(await call<{executions:RunSummary[]}>("executions")).executions;
      if(sequence!==detailLoad.current)return;
      setRuns(list); setDetail(null); setDetailError(null);
      // A corrupt or missing individual record must not conceal unrelated runs.
      // Only render verified detail; ignore late responses from an older selection.
      if(selectedRun){
        try{
          if(!/^[a-f0-9]{32}$/.test(selectedRun))throw new Error("Execution not found");
          const item=await call<Execution>("executions/"+selectedRun);
          if(sequence===detailLoad.current)setDetail(item);
        }catch(err){
          if(sequence===detailLoad.current)setDetailError({id:selectedRun,message:err instanceof Error?err.message:"Execution detail unavailable"});
        }
      }
    }
  },[mode,call,selectedRun]);
  useEffect(()=>{
    let active=true;setLoading(true);setLoadFailed(false);setError("");setDetail(null);
    load().catch(err=>{if(active){setError(String(err.message||err));setLoadFailed(true);}}).finally(()=>{if(active)setLoading(false);});
    return ()=>{active=false;};
  },[load]);
  const perform=async(fn:()=>Promise<unknown>,success:string)=>{
    setBusy(true);setError("");setMessage("");
    try{await fn();setMessage(success);try{await load();setLoadFailed(false);}catch(err){setLoadFailed(true);throw err;}}
    catch(err){
      setError(err instanceof Error?err.message:"Workflow request failed");
      // A stale preview or detail must not falsely look actionable after a failed write.
      setPreview(null);
      if(mode==="executions"){try{await load();setLoadFailed(false);}catch{setLoadFailed(true);}}
    }
    finally{setBusy(false);}
  };
  const beginEdit=(p:Playbook)=>{setEditing(p);setTitle(p.title);setSteps(p.steps.join("\n"));};
  const clearDraft=()=>{setEditing(null);setTitle("");setSteps("");};
  const savePlaybook=(event:FormEvent)=>{event.preventDefault();const input={title,steps:steps.split("\n").map(s=>s.trim()).filter(Boolean)};
    void perform(async()=>{if(editing)await call("playbooks/"+editing.id,{...input,revision:editing.revision},"PUT");else await call("playbooks",input);clearDraft();},"Playbook draft saved. Approval is required for automation.");
  };
  const selectedAutomation=automations.find(a=>a.id===automationId);
  const currentPlaybook=playbooks.find(p=>p.id===playbookId);
  const selectedAutomationPlaybook=playbooks.find(p=>p.id===selectedAutomation?.playbook_id);
  const automationCurrent=Boolean(selectedAutomation&&selectedAutomationPlaybook?.approval&&selectedAutomationPlaybook.revision===selectedAutomation.revision&&selectedAutomationPlaybook.approval.digest===selectedAutomation.approval_digest);
  const selectedRule=mode==="automation"?selectedAutomation?.rule_id:ruleId;
  const previewCurrent=preview&&preview.rule_id===selectedRule&&preview.comparison_id===comparisonId?preview:null;
  const isCurrentEvidence=(item:Evidence)=>Boolean(requiredEngine&&item.engine_version===requiredEngine);
  const currentEvidence=Boolean(evidence.some(item=>item.comparison_id===comparisonId&&isCurrentEvidence(item)));
  const failedDetail=detailError?.id===selectedRun?detailError:null;
  const failedRun=failedDetail?runs.find(run=>run.id===selectedRun):undefined;
  const canCancelFailedRun=editable&&failedRun&&(failedRun.status==="PENDING"||failedRun.status==="IN_PROGRESS");
  const activeTask=detail?.tasks.find(t=>t.status!=="COMPLETED");
  const actionable=detail?.status==="PENDING"||detail?.status==="IN_PROGRESS";
  const nav=[["Workflow Center",""],["Playbooks","/playbooks"],["Rules","/rules"],["Automation","/automation"],["Execution Monitor","/executions"],["Case workspace","/cases"]];
  return <div className="nf-page space-y-5">
    <header><p className="nf-eyebrow mb-2">Human-reviewed investigation workflow</p><h1 className="nf-title">{titles[mode]}</h1>
      <p className="text-muted mt-2">Approved playbook revisions create internal review tasks only. No scripts, network commands, or automated response actions are executed.</p>
      <nav className="flex flex-wrap gap-2 mt-4" aria-label="Review workflow sections">{nav.map(([label,path])=><Link key={label} href={base+path} className="nf-button">{label}</Link>)}</nav>
      <button className="nf-button mt-3" disabled={busy||loading} onClick={()=>{setPreview(null);void perform(async()=>{},"Refreshed verified state.");}}>Refresh</button>
    </header>
    {loading&&<p role="status" className="nf-inline-strip p-3">Loading project workflow…</p>}
    {error&&<p role="alert" className="nf-panel border-red-400 p-3 text-sm">{error}</p>}
    {message&&<p role="status" className="nf-inline-strip p-3">{message}</p>}
    {!loading&&!loadFailed&&mode==="dashboard"&&overview&&<>
      <section className="nf-panel p-5"><h2 className="nf-section-title">Verified stored activity</h2>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mt-4">{[["Playbooks",overview.playbooks],["Approved",overview.approved_playbooks],["Rules",overview.rules],["Automations",overview.automations],["Executions",overview.executions],["Pending",overview.execution_status.PENDING],["In progress",overview.execution_status.IN_PROGRESS],["Completed",overview.execution_status.COMPLETED],["Cancelled",overview.execution_status.CANCELLED]].map(([label,count])=><div key={label} className="nf-inline-strip p-3"><p className="nf-muted">{label}</p><strong className="text-xl">{count}</strong></div>)}</div>
      </section>
      <section className="nf-panel p-5"><h2 className="nf-section-title mb-3">Recent audit events</h2><AuditList events={overview.recent_events}/></section>
    </>}
    {!loading&&!loadFailed&&mode==="playbooks"&&<>
      {editable&&<form onSubmit={savePlaybook} className="nf-panel p-5 space-y-3">
        <h2 className="nf-section-title">{editing?"Revise "+editing.title:"Create a playbook draft"}</h2>
        <Field label="Title"><input className={InputStyle} required maxLength={160} value={title} onChange={e=>setTitle(e.target.value)}/></Field>
        <Field label="Manual task text, one task per line (1–12 tasks)"><textarea rows={5} required className={InputStyle} maxLength={4812} value={steps} onChange={e=>setSteps(e.target.value)} placeholder={"Review referenced frames\nDocument the analyst conclusion"}/></Field>
        <button disabled={busy} className="nf-primary" type="submit">Save {editing?"new revision":"draft"}</button>
        {editing&&<button type="button" className="nf-button ml-2" onClick={clearDraft}>Cancel edit</button>}
      </form>}
      <section className="nf-panel p-5 space-y-3"><h2 className="nf-section-title">Playbooks</h2>
        {playbooks.length===0&&<p className="text-muted">No playbook drafts saved.</p>}
        {playbooks.map(p=><article key={p.id} className="border border-border rounded p-4 space-y-2">
          <h3 className="font-semibold break-words">{p.title} · Revision {p.revision}</h3>
          <p className="nf-status">{p.approval?"Approved":"Approval required"}</p>
          <ol className="list-decimal pl-5 text-sm">{p.steps.map((s,i)=><li key={i} className="break-words whitespace-pre-wrap">{s}</li>)}</ol>
          <p className="text-xs text-muted">Exact revision digest: <Digest>{p.digest}</Digest></p>
          {p.approval&&<p className="text-xs text-muted break-all">Approved by {p.approval.actor} · {p.approval.at}</p>}
          {editable&&<button className="nf-button mr-2" disabled={busy} onClick={()=>beginEdit(p)}>Edit revision</button>}
          {owner&&!p.approval&&<button className="nf-primary" disabled={busy} onClick={()=>void perform(()=>call("playbooks/"+p.id+"/approve",{revision:p.revision,digest:p.digest}),"Exact revision approved.")}>Approve displayed revision</button>}
        </article>)}
      </section>
    </>}
    {!loading&&!loadFailed&&mode==="rules"&&<>
      {editable&&<form className="nf-panel p-5 space-y-3" onSubmit={e=>{e.preventDefault();void perform(async()=>{await call("rules",{title,kind:ruleKind,minimum:Number(minimum)});setTitle("");},"Rule saved.");}}>
        <h2 className="nf-section-title">Create an observation-count rule</h2>
        <Field label="Rule name"><input required maxLength={160} className={InputStyle} value={title} onChange={e=>setTitle(e.target.value)}/></Field>
        <Field label="Observation type"><select className={InputStyle} value={ruleKind} onChange={e=>setRuleKind(e.target.value)}>{kinds.map(([value,label])=><option key={value} value={value}>{label}</option>)}</select></Field>
        <Field label="Minimum matching observations"><input type="number" min={1} max={1000} required className={InputStyle} value={minimum} onChange={e=>setMinimum(e.target.value)}/></Field>
        <button type="submit" disabled={busy} className="nf-primary">Save rule</button>
      </form>}
      <section className="nf-panel p-5 space-y-3"><h2 className="nf-section-title">Saved rules</h2>
        {rules.length===0?<p className="text-muted">No rules saved.</p>:rules.map(r=><div key={r.id} className="nf-inline-strip p-3"><strong>{r.title}</strong> · {kinds.find(([value])=>value===r.kind)?.[1]} ≥ {r.minimum}</div>)}
        {editable&&<form className="space-y-3" onSubmit={e=>{e.preventDefault();setPreview(null);void perform(async()=>setPreview(await call<Preview>("rules/evaluate",{rule_id:ruleId,comparison_id:comparisonId})),"Read-only preview evaluated.");}}>
          <h2 className="nf-section-title">Preview against archived evidence</h2>
          <Field label="Rule"><select required className={InputStyle} value={ruleId} onChange={e=>{setRuleId(e.target.value);setPreview(null);}}><option value="">Choose a rule</option>{rules.map(r=><option key={r.id} value={r.id}>{r.title}</option>)}</select></Field>
          <Field label="Comparison"><select required className={InputStyle} value={comparisonId} onChange={e=>{setComparisonId(e.target.value);setPreview(null);}}><option value="">Choose a comparison</option>{evidence.map(v=><option key={v.comparison_id} value={v.comparison_id} disabled={!isCurrentEvidence(v)}>{v.current.name||v.current.filename||"Capture comparison"} · {v.comparison_id.slice(0,12)} · {v.findings_count} observations{!isCurrentEvidence(v)?" · Re-import required":""}</option>)}</select></Field>
          <Link className="nf-button mr-2" href={base.replace(/\/workflow$/,"/evidence")}>Import a comparison</Link>
          <button type="submit" disabled={busy||!ruleId||!currentEvidence} className="nf-primary">Evaluate without actions</button>
        </form>}
      </section>
      {previewCurrent&&<PreviewView preview={previewCurrent}/>}
    </>}
    {!loading&&!loadFailed&&mode==="automation"&&<>
      {editable&&<form className="nf-panel p-5 space-y-3" onSubmit={e=>{e.preventDefault();if(currentPlaybook)void perform(async()=>{await call("automations",{title,playbook_id:playbookId,revision:currentPlaybook.revision,rule_id:ruleId});setTitle("");},"Manual automation configuration saved.");}}>
        <h2 className="nf-section-title">Configure approved internal review automation</h2>
        <Field label="Automation title"><input required maxLength={160} className={InputStyle} value={title} onChange={e=>setTitle(e.target.value)}/></Field>
        <Field label="Approved playbook"><select required className={InputStyle} value={playbookId} onChange={e=>setPlaybookId(e.target.value)}><option value="">Choose approved revision</option>{playbooks.filter(p=>p.approval).map(p=><option value={p.id} key={p.id}>{p.title} · Rev {p.revision}</option>)}</select></Field>
        <Field label="Rule"><select required className={InputStyle} value={ruleId} onChange={e=>setRuleId(e.target.value)}><option value="">Choose rule</option>{rules.map(r=><option key={r.id} value={r.id}>{r.title}</option>)}</select></Field>
        <button type="submit" className="nf-primary" disabled={busy||!currentPlaybook?.approval||!ruleId}>Save configuration</button>
      </form>}
      <section className="nf-panel p-5 space-y-3"><h2 className="nf-section-title">Manual automations</h2>
        {automations.length===0?<p className="text-muted">No automation configurations saved.</p>:automations.map(a=><div key={a.id} className="nf-inline-strip p-3"><strong>{a.title}</strong> · Rev {a.revision} · {playbooks.some(p=>p.id===a.playbook_id&&p.revision===a.revision&&p.approval?.digest===a.approval_digest)?"Approved":"Outdated; configure a new approved revision"}</div>)}
        {editable&&<form className="space-y-3" onSubmit={e=>{e.preventDefault();setPreview(null);if(selectedRule)void perform(async()=>setPreview(await call<Preview>("rules/evaluate",{rule_id:selectedRule,comparison_id:comparisonId})),"Read-only evidence preview evaluated.");}}>
          <Field label="Configuration"><select required className={InputStyle} value={automationId} onChange={e=>{setAutomationId(e.target.value);setPreview(null);}}><option value="">Choose configuration</option>{automations.map(a=><option key={a.id} value={a.id}>{a.title}</option>)}</select></Field>
          <Field label="Archived comparison"><select required className={InputStyle} value={comparisonId} onChange={e=>{setComparisonId(e.target.value);setPreview(null);}}><option value="">Choose comparison</option>{evidence.map(v=><option key={v.comparison_id} value={v.comparison_id} disabled={!isCurrentEvidence(v)}>{v.comparison_id.slice(0,16)} · {v.findings_count} observations{!isCurrentEvidence(v)?" · Re-import required":""}</option>)}</select></Field>
          <button className="nf-primary" type="submit" disabled={busy||!selectedRule||!currentEvidence||!automationCurrent}>Preview verified evidence</button>
          {previewCurrent&&<PreviewView preview={previewCurrent}/>}
          <button className="nf-primary" type="button" disabled={busy||!automationCurrent||!currentEvidence||!previewCurrent||!previewCurrent.matched} onClick={()=>void perform(async()=>{const run=await call<{id:string,reused:boolean}>("automations/"+automationId+"/run",{comparison_id:comparisonId});setSelectedRun(run.id);}, "Internal review tasks persisted (repeat requests reuse the same run).")}>Create pending internal review tasks</button>
          {selectedRun&&<Link href={base+"/executions/"+selectedRun} className="nf-button ml-2">Open execution monitor</Link>}
        </form>}
      </section>
    </>}
    {!loading&&!loadFailed&&mode==="executions"&&<>
      <section className="nf-panel p-5 space-y-3"><h2 className="nf-section-title">Recorded executions</h2>
        {runs.length===0&&<p className="text-muted">No internal executions have been created.</p>}
        {runs.map(r=><button className="nf-button block w-full text-left" key={r.id} disabled={busy} onClick={()=>{setSelectedRun(r.id);setNote("");}}>{r.playbook_title} · Rev {r.revision} · {r.status} · {r.tasks_completed}/{r.tasks_total} tasks</button>)}
      </section>
      {failedDetail&&<section className="nf-panel p-5 space-y-3">
        <h2 className="nf-section-title">Execution detail unavailable</h2>
        <p role="alert" className="text-sm">{failedDetail.message}</p>
        <p className="nf-muted">The selected evidence is unavailable or failed verification. No tasks may be started or recorded complete using this detail. Other executions remain accessible above.</p>
        {canCancelFailedRun&&<form className="space-y-2" onSubmit={e=>{e.preventDefault();void perform(async()=>{await call("executions/"+failedRun.id+"/cancel",{note});setNote("");},"Cancellation recorded without evidence-dependent actions.");}}>
          <Field label="Cancellation note (source unavailable)"><textarea required className={InputStyle} maxLength={1200} rows={4} value={note} onChange={e=>setNote(e.target.value)}/></Field>
          <button type="submit" disabled={busy||!note.trim()} className="nf-button">Cancel remaining tasks without evidence review</button>
        </form>}
      </section>}
      {detail&&detail.id===selectedRun&&<section className="nf-panel p-5 space-y-3">
        <h2 className="nf-section-title">{detail.playbook_title} · Revision {detail.revision}</h2>
        <p className="nf-status">{detail.status} · Analyst-recorded status · No external actions executed</p>
        <p className="text-xs break-all">Approval digest: <Digest>{detail.approval.digest}</Digest> · Actor {detail.approval.actor}</p>
        <PreviewView preview={detail.preview} currentEngine={detail.current_engine_version}/>
        <ol className="space-y-2">{detail.tasks.map(task=><li key={task.number} className="nf-inline-strip p-3"><p><strong>{task.number}. {task.title}</strong> · {task.status}</p>{task.note&&<p className="text-sm whitespace-pre-wrap break-words">Analyst note: {task.note}</p>}</li>)}</ol>
        {editable&&actionable&&activeTask&&<form className="space-y-2" onSubmit={e=>{e.preventDefault();void perform(async()=>{await call("executions/"+detail.id+"/tasks/"+activeTask.number,{action:"complete",note});setNote("");},"Analyst completion recorded.");}}>
          <Field label="Human review note (required for completion or cancellation)"><textarea className={InputStyle} maxLength={1200} rows={4} value={note} onChange={e=>setNote(e.target.value)}/></Field>
          {activeTask.status==="PENDING"&&<button className="nf-primary mr-2" type="button" disabled={busy} onClick={()=>void perform(()=>call("executions/"+detail.id+"/tasks/"+activeTask.number,{action:"start",note}),"Task marked in progress by analyst.")}>Start task {activeTask.number}</button>}
          {activeTask.status==="IN_PROGRESS"&&<button className="nf-primary mr-2" type="submit" disabled={busy||!note.trim()}>Record completed manual task {activeTask.number}</button>}
          <button type="button" className="nf-button" disabled={busy||!note.trim()} onClick={()=>void perform(async()=>{await call("executions/"+detail.id+"/cancel",{note});setNote("");},"Execution cancelled by analyst.")}>Cancel remaining tasks</button>
        </form>}
        <h3 className="nf-section-title">Verified execution audit</h3><AuditList events={detail.events}/>
      </section>}
    </>}
  </div>;
}
