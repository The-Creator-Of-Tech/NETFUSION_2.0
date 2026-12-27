import {requireProjectPage} from "@/lib/project-page-access";
import IngestionQueue from "@/components/telemetry/IngestionQueue";
export const dynamic="force-dynamic";
export default async function IngestionPage({params}:{params:Promise<{id:string}>}){
 const {id}=await params;const {role}=await requireProjectPage(id);
 return <IngestionQueue projectId={id} configured={id===process.env.NETFUSION_PROJECT_ID} editable={role!=="VIEWER"}/>;
}
