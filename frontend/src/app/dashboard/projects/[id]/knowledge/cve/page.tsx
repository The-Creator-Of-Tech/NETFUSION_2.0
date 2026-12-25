import UnavailableCapability from "@/components/project/UnavailableCapability";
import { requireProjectPage } from "@/lib/project-page-access";
export default async function Page({params}:{params:Promise<{id:string}>}){const {id}=await params;await requireProjectPage(id);return <UnavailableCapability projectId={id} title="CVE Explorer" description="CVE matching is unavailable until verified service and version evidence is linked to an authoritative advisory. A packet capture alone does not establish a vulnerability."/>;}
