import {useEffect,useCallback,useState,useRef} from "react";
import {request} from "../api/request";
import {Endpoints} from "../api/endpoints";
import type {CaseFlow,CreateCaseRequest,UpdateCaseRequest,AddCaseTaskRequest,AddCaseNoteRequest,UpdateCaseTaskRequest} from "../types/api";
const e=Endpoints.workflow.cases;
export function useCaseFlows(projectId:string,initialCaseId?:string){
 const [data,setData]=useState<{projectId:string;cases:CaseFlow[]}>({projectId,cases:[]}),[selectedId,setSelectedId]=useState<string|null>(null);
 const [loading,setLoading]=useState(true),[error,setError]=useState<string|null>(null),[mutationError,setMutationError]=useState<string|null>(null),[saving,setSaving]=useState(false);
 const epoch=useRef(0),active=useRef(projectId),busy=useRef(false);active.current=projectId;
 const refresh=useCallback(async()=>{const g=++epoch.current;setLoading(true);setError(null);try{const r=await request.get<{cases:CaseFlow[]}>(e.list(projectId));if(active.current===projectId&&epoch.current===g)setData({projectId,cases:r.cases.filter(c=>c.projectId===projectId)});}catch(e){if(active.current===projectId&&g===epoch.current)setError(e instanceof Error?e.message:"Case list unavailable");}finally{if(active.current===projectId&&g===epoch.current)setLoading(false);}},[projectId]);
 useEffect(()=>{setSelectedId(initialCaseId??null);setMutationError(null);void refresh();return()=>{epoch.current++;};},[refresh,initialCaseId]);
 const mutate=useCallback(async(call:()=>Promise<CaseFlow>)=>{
  if(busy.current)throw Error("Case update in progress");busy.current=true;setSaving(true);setMutationError(null);
  try{const row=await call();if(row.projectId!==projectId)throw Error("Mismatched case project");
   if(active.current===projectId){epoch.current++;setLoading(false);setData(old=>({projectId,cases:[row,...(old.projectId===projectId?old.cases.filter(c=>c.id!==row.id):[])]}));}return row;
  }catch(e){if(active.current===projectId)setMutationError(e instanceof Error?e.message:"Case update failed");throw e;}finally{busy.current=false;if(active.current===projectId)setSaving(false);}
 },[projectId]);
 const cases=data.projectId===projectId?data.cases:[];
 return {cases,selected:cases.find(c=>c.id===selectedId)??null,loading:loading||data.projectId!==projectId,error,mutationError,saving,total:cases.length,refresh,
 create:(b:CreateCaseRequest)=>mutate(()=>request.post<CaseFlow>(e.create(projectId),b)),update:(id:string,b:UpdateCaseRequest)=>mutate(()=>request.patch<CaseFlow>(e.update(projectId,id),b)),
 close:(id:string)=>mutate(()=>request.post<CaseFlow>(e.close(projectId,id),{})),reopen:(id:string)=>mutate(()=>request.post<CaseFlow>(e.reopen(projectId,id),{})),
 addTask:(id:string,b:AddCaseTaskRequest)=>mutate(()=>request.post<CaseFlow>(e.tasks.create(projectId,id),b)),updateTask:(id:string,t:string,b:UpdateCaseTaskRequest)=>mutate(()=>request.patch<CaseFlow>(e.tasks.update(projectId,id,t),b)),
 addNote:(id:string,b:AddCaseNoteRequest)=>mutate(()=>request.post<CaseFlow>(e.notes.create(projectId,id),b)),select:(c:CaseFlow|null)=>setSelectedId(c?.projectId===projectId?c.id:null)};
}
