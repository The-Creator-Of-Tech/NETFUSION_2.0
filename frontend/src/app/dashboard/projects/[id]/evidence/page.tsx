import { auth } from "@/lib/auth";
import { projectRole } from "@/lib/project-access";
import { redirect } from "next/navigation";
import EvidenceWorkbench from "@/components/evidence/EvidenceWorkbench";
import { validEvidenceID } from "@/lib/evidence-workbench";

export const dynamic="force-dynamic";
export default async function EvidencePage({params,searchParams}:{params:Promise<{id:string}>,searchParams:Promise<{comparison?:string}>}){
 const {id}=await params;
 const session=await auth();
 if(!session?.user?.id)redirect("/login");
 const role=await projectRole(id,session.user.id);
 if(!role)redirect("/dashboard?error=access_denied");
 const {comparison}=await searchParams;
 return <EvidenceWorkbench projectId={id} role={role} configured={process.env.NETFUSION_PROJECT_ID===id} initialComparison={validEvidenceID(comparison)?comparison:undefined}/>;
}
