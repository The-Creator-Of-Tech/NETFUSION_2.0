import {requireProjectPage} from "@/lib/project-page-access";
import SocInbox from "@/components/telemetry/SocInbox";
export const dynamic="force-dynamic";
export default async function SocPage({params}:{params:Promise<{id:string}>}){
 const {id}=await params;const {role}=await requireProjectPage(id);
 return <SocInbox key={id} projectId={id} configured={id===process.env.NETFUSION_PROJECT_ID} editable={role!=="VIEWER"} owner={role==="OWNER"}/>;
}
