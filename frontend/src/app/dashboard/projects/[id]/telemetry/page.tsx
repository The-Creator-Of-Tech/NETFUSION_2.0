import { auth } from "@/lib/auth";
import { projectRole } from "@/lib/project-access";
import { redirect } from "next/navigation";
import {alertDraftQuery} from "@/lib/alert-case-draft";
import TelemetryWorkbench from "@/components/telemetry/TelemetryWorkbench";
export const dynamic="force-dynamic";
export default async function TelemetryPage({params,searchParams}:{params:Promise<{id:string}>;searchParams:Promise<{ids?:string|string[];alert?:string;offset?:string}>}){
 const {id}=await params;
 const session=await auth();
 if(!session?.user?.id)redirect("/login");
 const role=await projectRole(id,session.user.id);
 if(!role)redirect("/dashboard?error=access_denied");
 const query=await searchParams;let initial;try{initial=alertDraftQuery(query.ids,query.alert,query.offset);}catch{}
 return <TelemetryWorkbench key={id} initial={initial} projectId={id} configured={id===process.env.NETFUSION_PROJECT_ID} canWrite={role!=="VIEWER"}/>;
}
