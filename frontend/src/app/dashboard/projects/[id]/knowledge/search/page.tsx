import UnavailableCapability from "@/components/project/UnavailableCapability";
import { requireProjectPage } from "@/lib/project-page-access";
export default async function Page({params}:{params:Promise<{id:string}>}){const {id}=await params;await requireProjectPage(id);return <UnavailableCapability projectId={id} title="Knowledge search" description="Legacy intelligence search is unavailable; use project search for recorded assets, findings and notes."/>;}
