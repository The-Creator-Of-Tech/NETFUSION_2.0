import { auth } from "@/lib/auth";
import { projectRole } from "@/lib/project-access";
import { redirect } from "next/navigation";
import TelemetryWorkbench from "@/components/telemetry/TelemetryWorkbench";
export const dynamic="force-dynamic";
export default async function TelemetryPage({params}:{params:Promise<{id:string}>}){
 const {id}=await params;
 const session=await auth();
 if(!session?.user?.id)redirect("/login");
 const role=await projectRole(id,session.user.id);
 if(!role)redirect("/dashboard?error=access_denied");
 return <TelemetryWorkbench projectId={id} configured={id===process.env.NETFUSION_PROJECT_ID} canWrite={role!=="VIEWER"}/>;
}
