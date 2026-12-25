import UnavailableCapability from "@/components/project/UnavailableCapability";
import { requireProjectPage } from "@/lib/project-page-access";
export default async function Page({params}:{params:Promise<{id:string}>}){const {id}=await params;await requireProjectPage(id);return <UnavailableCapability projectId={id} title="Legacy PCAP Analysis" description="The mutable single-capture workflow cannot guarantee consistent packet and enrichment provenance. Use the immutable Evidence Workbench for capture comparison. Legacy PDF export has been retired."/>;}
