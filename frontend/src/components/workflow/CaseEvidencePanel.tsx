"use client";
import {useEffect,useRef,useState} from "react";
import Link from "next/link";
import {socJson} from "@/lib/soc-json";
import {buildCaseHandoffSelection,caseEvidencePath,caseEvidenceSourceHref,readCaseEvidenceList,readCaseHandoffEnvelope} from "@/lib/case-handoff-ui";
import type {CaseEvidenceAttachment} from "@/types/api";

export default function CaseEvidencePanel({projectId,caseId,editable}:{projectId:string;caseId:string;editable:boolean}){
 const [attachments,setAttachments]=useState<CaseEvidenceAttachment[]|null>(null);
 const [selected,setSelected]=useState<Set<string>>(new Set());
 const [includeNarrative,setIncludeNarrative]=useState(false);
 const [error,setError]=useState("");
 const [exportError,setExportError]=useState("");
 const [notice,setNotice]=useState("");
 const [generation,setGeneration]=useState(0);
 const [exporting,setExporting]=useState(false);
 const inFlight=useRef<AbortController|null>(null);
 useEffect(()=>{
  const controller=new AbortController();
  setAttachments(null);setError("");setExportError("");setNotice("");setSelected(new Set());setIncludeNarrative(false);
  void socJson<unknown>(caseEvidencePath(projectId,caseId,"evidence"),{signal:controller.signal}).then(readCaseEvidenceList).then(rows=>{
   if(!controller.signal.aborted)setAttachments(rows);
  }).catch(e=>{if(!controller.signal.aborted)setError(e instanceof Error?e.message:"Evidence unavailable");});
  return()=>controller.abort();
 },[projectId,caseId,generation]);
 useEffect(()=>()=>inFlight.current?.abort(),[projectId,caseId]);
 function toggle(id:string,checked:boolean){
  setNotice("");setExportError("");setSelected(old=>{const next=new Set(old);if(checked)next.add(id);else next.delete(id);return next;});
 }
 async function download(){
  if(!attachments||!editable||exporting||inFlight.current)return;
  const controller=new AbortController();inFlight.current=controller;setExporting(true);setNotice("");setExportError("");
  try{
   const body=buildCaseHandoffSelection(attachments,selected,includeNarrative);
   const result=await socJson<unknown>(caseEvidencePath(projectId,caseId,"handoff"),{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body),signal:controller.signal});
   const envelope=await readCaseHandoffEnvelope(result,{caseId,...body,preview:attachments});
   if(controller.signal.aborted)return;
   const url=URL.createObjectURL(new Blob([JSON.stringify(envelope,null,2)],{type:"application/json"}));
   const link=document.createElement("a");
   link.href=url;link.download="netfusion-case-handoff.json";document.body.appendChild(link);
   try{link.click();}finally{link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);}
   setNotice("Selected evidence manifest downloaded. Manifest checksum verified.");
  }catch(e){if(!controller.signal.aborted)setExportError(e instanceof Error?e.message:"Case handoff unavailable");}
  finally{if(inFlight.current===controller){inFlight.current=null;if(!controller.signal.aborted)setExporting(false);}}
 }
 return <section aria-label="Case evidence attachments" className="space-y-3 min-w-0 border-t border-border pt-3">
  <div className="flex flex-wrap items-center justify-between gap-2">
   <h2 className="text-sm font-semibold">Case evidence attachments</h2>
   <button type="button" className="nf-button text-xs" disabled={exporting} onClick={()=>setGeneration(n=>n+1)}>Refresh verification</button>
  </div>
  <p className="text-xs text-muted">Source references are separate from editable case narrative. An observation is not a confirmed incident.</p>
  {error?<p role="alert" className="text-danger text-xs">Evidence could not be verified: {error}.</p>:attachments===null?<p role="status" className="text-xs text-muted">Verifying retained source references…</p>:attachments.length===0?<p className="text-xs text-muted">No verified evidence attached. Manual case notes are not source references.</p>:<>
   <ul className="space-y-2">
    {attachments.map(row=><li key={row.id} className="border border-border rounded-lg p-3 space-y-2 text-xs">
     <label className="flex gap-2 items-start">
      {editable&&<input type="checkbox" checked={selected.has(row.id)} disabled={exporting} onChange={e=>toggle(row.id,e.target.checked)} aria-label={`Select attachment ${row.observationLabel} ${row.id}`}/>}
      <span className="font-semibold break-words min-w-0">{row.observationLabel}</span>
     </label>
     <p className="text-muted break-words">{row.sourceFormat} · {row.sourceScope.siteId}/{row.sourceScope.sensorId}</p>
     <p className="text-muted break-words">Observed: {row.observedTime} · {row.sourceSchema}{row.ruleVersion!=null?` · rule ${row.ruleVersion}`:""}</p>
     <p className="text-xs font-semibold">Source reverified · {row.sourceRefs.length} exact source reference{row.sourceRefs.length===1?"":"s"}</p>
     <Link className="text-accent underline" href={caseEvidenceSourceHref(projectId,row)}>Open source evidence</Link>
     <details><summary>Exact hashes and line numbers</summary><ul className="space-y-2 mt-2">{row.sourceRefs.map((ref,i)=><li key={i} className="break-all"><p>Artifact SHA-256: <code>{ref.artifactSha256}</code></p><p>Line {ref.lineNumber} SHA-256: <code>{ref.lineSha256}</code></p></li>)}</ul></details>
    </li>)}
   </ul>
   {editable&&<fieldset className="space-y-2 border-t border-border pt-3" disabled={exporting}>
    <legend className="text-xs font-semibold">Selected evidence handoff</legend>
    <p className="text-xs text-muted">{selected.size} of {attachments.length} attachments selected. Selected references only; this is not a complete case, a finding of source authenticity or a factual conclusion. Coverage and omitted evidence are not established.</p>
    {selected.size>0&&<ul aria-label="Selected attachment preview" className="text-xs list-disc pl-4 space-y-1">
     {attachments.filter(row=>selected.has(row.id)).map(row=><li key={row.id} className="break-words">{row.observationLabel} · {row.sourceScope.siteId}/{row.sourceScope.sensorId} · {row.observedTime}</li>)}
    </ul>}
    <p className="text-xs text-muted">Even metadata-only export can identify sensitive systems. Raw originals are not included; recipients must verify original artifacts separately. This is not a certified chain of custody or a signed report.</p>
    <label className="flex items-start gap-2 text-xs">
     <input type="checkbox" checked={includeNarrative} onChange={e=>{setIncludeNarrative(e.target.checked);setNotice("");}}/>
     <span>Include analyst-entered case narrative (may contain sensitive information).</span>
    </label>
    <button type="button" className="nf-primary w-full" disabled={selected.size===0||exporting} onClick={()=>void download()}>{exporting?"Verifying and preparing manifest…":"Download selected evidence manifest"}</button>
   </fieldset>}
  </>}
  {exportError&&<p role="alert" className="text-danger text-xs">{exportError}</p>}
  {notice&&<p role="status" className="text-xs text-muted">{notice}</p>}
 </section>;
}
