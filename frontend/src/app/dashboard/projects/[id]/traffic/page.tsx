import UnavailableCapability from "@/components/project/UnavailableCapability";
import { requireProjectPage } from "@/lib/project-page-access";
export default async function Page({params}:{params:Promise<{id:string}>}){const {id}=await params;await requireProjectPage(id);return <UnavailableCapability projectId={id} title="Traffic Intelligence" description="The legacy traffic view used mutable collector state. Import authorized telemetry or compare immutable captures to inspect observed activity."/>;}
