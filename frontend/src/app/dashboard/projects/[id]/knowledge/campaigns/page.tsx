import CatalogWorkbench from "@/components/catalog/CatalogWorkbench";
import {requireProjectPage} from "@/lib/project-page-access";
export const dynamic="force-dynamic";
export default async function Page({params}:{params:Promise<{id:string}>}){
 const {id}=await params;const {role}=await requireProjectPage(id);
 return <CatalogWorkbench projectId={id} mode="campaigns" configured={id===process.env.NETFUSION_PROJECT_ID} canWrite={role!=="VIEWER"}/>;
}
