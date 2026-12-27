import {requireProjectPage} from "@/lib/project-page-access";
import EndpointEvidence from "@/components/telemetry/EndpointEvidence";
export const dynamic="force-dynamic";
export default async function EndpointPage({params,searchParams}:{params:Promise<{id:string}>;searchParams:Promise<{archive?:string;lead?:string}>}){
 const {id}=await params;const {role}=await requireProjectPage(id),q=await searchParams,hash=/^[a-f0-9]{64}$/;
 const archive=typeof q.archive==="string"&&hash.test(q.archive)?q.archive:"",lead=typeof q.lead==="string"&&hash.test(q.lead)?q.lead:"";
 return <EndpointEvidence key={id+":"+archive+":"+lead} projectId={id} configured={id===process.env.NETFUSION_PROJECT_ID} editable={role!=="VIEWER"} initialArchive={archive} initialLead={lead}/>;
}
