import { requireProjectPage } from "@/lib/project-page-access";
import { Suspense } from "react";
import CaseFlowClient,{type EvidenceCaseDraft} from "@/components/workflow/CaseFlowClient";
import { authorizeAgent,scopedFetch } from "@/lib/agent-gateway";
import {endpointDraftQuery,makeEndpointCaseDraft} from "@/lib/endpoint-case-draft";
import {alertDraftQuery,makeAlertCaseDraft} from "@/lib/alert-case-draft";
import {singleArchiveCaseEvidence,endpointCaseEvidence} from "@/lib/case-handoff-ui";
import { parseComparison,validEvidenceID } from "@/lib/evidence-workbench";
export default async function CasesPage({params,searchParams}:{params:Promise<{id:string}>;searchParams:Promise<{comparison?:string;finding?:string;alert?:string;ids?:string|string[];offset?:string;endpointArchive?:string;endpointLead?:string;case?:string}>}){
 const {id}=await params;const {session,role}=await requireProjectPage(id);const query=await searchParams;
 const initialCaseId=typeof query.case==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(query.case)?query.case:undefined;
 let draftContext:EvidenceCaseDraft|undefined,contextError:string|undefined;
 if(query.endpointArchive||query.endpointLead){
  try{
   if(role==="VIEWER"||query.alert||query.ids||query.comparison||query.finding)throw Error("Invalid selected source");
   const refs=endpointDraftQuery(query.endpointArchive,query.endpointLead);const scope=await authorizeAgent(id,session.user.id,"GET");
   const r=await scopedFetch("/endpoint/imports/"+refs.archive+"/detections/"+refs.lead,scope,{signal:AbortSignal.timeout(15000)});
   if(!r.ok)throw Error("Evidence unavailable");draftContext={...makeEndpointCaseDraft(await r.json(),refs,id),evidence:endpointCaseEvidence(refs)};
  }catch{contextError="Selected Windows lead could not be verified. No case draft created.";}
 }else if(query.alert||query.ids){
  try{
   if(role==="VIEWER"||query.comparison||query.finding)throw Error("Invalid case source");
   const refs=alertDraftQuery(query.ids,query.alert,query.offset);
   const scope=await authorizeAgent(id,session.user.id,"GET");
   const q=new URLSearchParams(refs.ids.map(id=>["ids",id]));q.set("offset",String(refs.offset));q.set("limit","50");
   const r=await scopedFetch("/telemetry/correlate?"+q.toString(),scope,{signal:AbortSignal.timeout(15000)});
   if(!r.ok)throw Error("Telemetry unavailable");
   draftContext={...makeAlertCaseDraft(await r.json(),refs,id),evidence:singleArchiveCaseEvidence(refs)};
  }catch{contextError="Selected alert could not be verified. No case draft created.";}
 }else if(query.comparison||query.finding){
  try{
   if(role==="VIEWER"||!validEvidenceID(query.comparison)||!validEvidenceID(query.finding))throw new Error("Invalid evidence context");
   const scope=await authorizeAgent(id,session.user.id,"GET");
   const response=await scopedFetch(`/evidence/compare/${query.comparison}`,scope,{signal:AbortSignal.timeout(5000)});
   if(!response.ok)throw new Error("Evidence unavailable");
   const comp=parseComparison(await response.json());
   const f=comp.findings.find(item=>item.id===query.finding);
   if(comp.comparison_id!==query.comparison||!f)throw new Error("Evidence identity mismatch");
   const source=`/dashboard/projects/${encodeURIComponent(id)}/evidence?comparison=${encodeURIComponent(comp.comparison_id)}`;
   draftContext={title:`Review: ${f.title}`.slice(0,150),description:[
    "Analyst case draft based on a recorded observation. Not a confirmed incident.",
    f.explanation,
    `Comparison: ${comp.comparison_id}`,
    `Observation: ${f.id}`,
    ...f.evidence.map(ref=>`Artifact (${ref.source}): ${ref.artifact_sha256}; frames ${ref.frame_numbers.join(", ")}`),
    `Source: ${source}`,
   ].join("\n"),source};
  }catch{contextError="The selected evidence could not be verified. No case draft was created; return to the evidence workspace to retry.";}
 }
 return <Suspense>{contextError&&<p role="alert" className="nf-panel p-4 text-danger m-4">{contextError}</p>}<CaseFlowClient key={id+":"+(initialCaseId??"")+":"+(draftContext?.source??"")} initialCaseId={initialCaseId} projectId={id} editable={role!=="VIEWER"} draftContext={draftContext}/></Suspense>;
}
