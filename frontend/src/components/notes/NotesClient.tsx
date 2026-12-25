"use client";
import {useEffect,useRef,useState,useCallback} from "react";
import {useEditor,EditorContent} from "@tiptap/react";
import {StarterKit} from "@tiptap/starter-kit";
export interface NoteData{id:string;content:string;updatedAt:string;author:{id:string;name:string};}
interface Props{projectId:string;initialNote:NoteData|null;editable?:boolean}
type LoadState="loading"|"ready"|"error";
export default function NotesClient({projectId,initialNote,editable=true}:Props){
 const [note,setNote]=useState(initialNote),[loadState,setLoadState]=useState<LoadState>("loading"),[message,setMessage]=useState(""),[saving,setSaving]=useState(false),[dirty,setDirty]=useState(false),[conflict,setConflict]=useState(false);
 const revision=useRef<string|null>(initialNote?.updatedAt??null),dirtyRef=useRef(false),savingRef=useRef(false);
 const editor=useEditor({extensions:[StarterKit],immediatelyRender:false,content:initialNote?.content??"",editable:false,
   editorProps:{attributes:{class:"prose-notes min-h-[360px] px-5 py-5 text-sm text-foreground focus-visible:outline-none",role:"textbox","aria-label":"Investigation notes","aria-multiline":"true"}},
   onUpdate(){dirtyRef.current=true;setDirty(true);setMessage("Unsaved draft");}
 });
 const load=useCallback(async()=>{
  if(!editor)return;
  setLoadState("loading");editor.setEditable(false,false);
  try{
   const res=await fetch(`/api/projects/${encodeURIComponent(projectId)}/notes`,{cache:"no-store"});
   if(!res.ok)throw new Error("Notebook storage unavailable. Existing content is shown read-only.");
   const data=await res.json();
   if(!("note" in data)||data.note!==null&&(!data.note||typeof data.note.content!=="string"||typeof data.note.updatedAt!=="string"))throw new Error("Invalid notebook response.");
   const next=data.note as NoteData|null;
   // Do not auto-replace a local draft with remote data.
   if(dirtyRef.current){setConflict(true);setLoadState("ready");setMessage("Unsaved draft retained. Copy it before reloading the latest revision.");return;}
   revision.current=next?.updatedAt??null;setNote(next);editor.commands.setContent(next?.content??"",{emitUpdate:false});setConflict(false);setMessage("");setLoadState("ready");
  }catch(err){setLoadState("error");setMessage(err instanceof Error?err.message:"Notebook storage unavailable.");}
 },[editor,projectId]);
 useEffect(()=>{void load();},[load]);
 useEffect(()=>{editor?.setEditable(editable&&loadState==="ready"&&!conflict,false);},[editor,editable,loadState,conflict]);
 useEffect(()=>{
  const warn=(e:BeforeUnloadEvent)=>{if(dirtyRef.current||savingRef.current){e.preventDefault();e.returnValue="";}};
  const navigation=(e:MouseEvent)=>{const link=(e.target as Element|null)?.closest("a[href]");if(link&&(dirtyRef.current||savingRef.current)&&!window.confirm("Leave this notebook with an unsaved draft?")){e.preventDefault();e.stopPropagation();}};
  window.addEventListener("beforeunload",warn);document.addEventListener("click",navigation,true);return()=>{window.removeEventListener("beforeunload",warn);document.removeEventListener("click",navigation,true);};
 },[]);
 async function save(){
  if(!editor||!editable||loadState!=="ready"||conflict||savingRef.current||!dirtyRef.current)return;
  savingRef.current=true;setSaving(true);setMessage("Saving…");
  const content=editor.getHTML(),expectedUpdatedAt=revision.current;
  try{
   const res=await fetch(`/api/projects/${encodeURIComponent(projectId)}/notes`,{method:"PUT",headers:{"Content-Type":"application/json"},body:JSON.stringify({content,expectedUpdatedAt})});
   const data=await res.json().catch(()=>null);
   if(!res.ok){if(res.status===409||res.status===428)setConflict(true);throw new Error(data?.error??"Save failed. Draft remains unsaved.");}
   if(!data?.note||typeof data.note.updatedAt!=="string")throw new Error("Save unverified. Draft remains unsaved.");
   revision.current=data.note.updatedAt;setNote(data.note);
   const stillDirty=editor.getHTML()!==content;dirtyRef.current=stillDirty;setDirty(stillDirty);setMessage(stillDirty?"Earlier revision saved; current draft unsaved.":"Saved");
  }catch(err){dirtyRef.current=true;setDirty(true);setMessage(err instanceof Error?err.message:"Save failed. Draft remains unsaved.");}
  finally{savingRef.current=false;setSaving(false);}
 }
 function downloadDraft(){if(!editor)return;const blob=new Blob([editor.getText()],{type:"text/plain"});const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download="netfusion-notebook-draft.txt";a.click();URL.revokeObjectURL(url);}
 const canEdit=editable&&loadState==="ready"&&!conflict;
 return <div className="nf-page space-y-5">
  <header className="flex flex-wrap items-center justify-between gap-3"><div><p className="nf-eyebrow">Project notebook</p><h1 className="nf-title">Investigation notes</h1><p className="text-muted mt-2">{note?`Last saved by ${note.author.name} · ${new Date(note.updatedAt).toLocaleString()}`:"No saved notebook revision"}</p></div><div className="flex flex-wrap gap-2"><button className="nf-button" disabled={!editor} onClick={downloadDraft}>Download draft</button>{editable&&<button className="nf-primary" disabled={!canEdit||!dirty||saving} onClick={()=>void save()}>{saving?"Saving…":"Commit notes"}</button>}</div></header>
  {!editable&&<p role="status" className="nf-inline-strip">Read-only project role.</p>}
  {loadState==="loading"&&<p role="status" className="nf-inline-strip">Loading notebook revision…</p>}
  {message&&<div role={loadState==="error"||conflict?"alert":"status"} className={`nf-panel p-4 ${loadState==="error"||conflict?"text-danger":"text-muted"}`}>{message}{loadState==="error"&&!dirty&&<button className="nf-button ml-3" onClick={()=>void load()}>Retry</button>}</div>}
  {conflict&&<p className="nf-inline-strip">Copy or download your draft, then reload the page before editing another revision. No changes were silently merged.</p>}
  <section className="nf-panel overflow-hidden">
   <div className="flex flex-wrap items-center gap-2 px-4 py-3 border-b border-border" aria-label="Formatting">
    {([["Heading","heading"],["Bold","bold"],["Italic","italic"],["Bullets","bulletList"],["Numbered","orderedList"],["Code","codeBlock"]] as const).map(([label,type])=><button key={type} className="nf-button !min-h-[34px] !py-1" aria-label={label} aria-pressed={editor?.isActive(type)??false} disabled={!canEdit||!editor} onMouseDown={e=>e.preventDefault()} onClick={()=>{if(!editor)return;const chain=editor.chain().focus();if(type==="heading")chain.toggleHeading({level:2}).run();else if(type==="bold")chain.toggleBold().run();else if(type==="italic")chain.toggleItalic().run();else if(type==="bulletList")chain.toggleBulletList().run();else if(type==="orderedList")chain.toggleOrderedList().run();else chain.toggleCodeBlock().run();}}>{label}</button>)}
   </div>
   <EditorContent editor={editor}/>
  </section>
  <p className="nf-muted">Notes are analyst-authored records, not captured telemetry or a compromise assessment. Commit explicitly before leaving. Revision checks prevent silent overwrites.</p>
 </div>;
}
