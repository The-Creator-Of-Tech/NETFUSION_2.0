import UnavailableCapability from "@/components/project/UnavailableCapability";
import { requireProjectPage } from "@/lib/project-page-access";
export default async function Page({params}:{params:Promise<{id:string}>}){const {id}=await params;await requireProjectPage(id);return <UnavailableCapability projectId={id} title="Threat actors" description="Threat actor attribution is unavailable until supported by verified intelligence and analyst review."/>;}
