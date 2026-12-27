import CaptureWorkbenchClient from "@/components/capture/CaptureWorkbenchClient";
import { requireProjectPage } from "@/lib/project-page-access";

export const dynamic = "force-dynamic";
export default async function Page({params, searchParams}:{params:Promise<{id:string}>;searchParams:Promise<{capture?:string}>}){
 const {id}=await params;
 const {role}=await requireProjectPage(id);
 const requested=(await searchParams).capture;
 return <CaptureWorkbenchClient projectId={id} role={role} configured={process.env.NETFUSION_PROJECT_ID===id} offline={process.env.NETFUSION_LAUNCH_PROFILE==="offline"} mode="traffic" initialCapture={typeof requested==="string"&&/^[a-f0-9]{64}$/.test(requested)?requested:undefined}/>;
}
