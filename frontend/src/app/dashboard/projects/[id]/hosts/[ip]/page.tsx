import UnavailableCapability from "@/components/project/UnavailableCapability";
import { requireProjectPage } from "@/lib/project-page-access";
export default async function Page({params}:{params:Promise<{id:string;ip:string}>}){const {id}=await params;await requireProjectPage(id);return <UnavailableCapability projectId={id} title="Legacy host assessment" description="Inferred host risk and mutable packet context are not supported. Inspect observed endpoints in the Evidence Workbench or Telemetry, then document reviewed findings."/>;}
