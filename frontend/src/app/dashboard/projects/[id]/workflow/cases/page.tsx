import { requireProjectPage } from "@/lib/project-page-access";
import { Suspense } from "react";
import CaseFlowClient,{type EvidenceCaseDraft} from "@/components/workflow/CaseFlowClient";
import { authorizeAgent,scopedFetch } from "@/lib/agent-gateway";
import { parseComparison,validEvidenceID } from "@/lib/evidence-workbench";
export default async function CasesPage({params,searchParams}:{params:Promise<{id:string}>;searchParams:Promise<{comparison?:string;finding?:string}>}){
 const {id}=await params;const {session,role}=await requireProjectPage(id);const query=await searchParams;
 let draftContext:EvidenceCaseDraft|undefined,contextError:string|undefined;
 if(query.comparison||query.finding){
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
 return <Suspense>{contextError&&<p role="alert" className="nf-panel p-4 text-danger m-4">{contextError}</p>}<CaseFlowClient projectId={id} editable={role!=="VIEWER"} draftContext={draftContext}/></Suspense>;
}
