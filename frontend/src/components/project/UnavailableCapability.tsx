import Link from "next/link";
import {IconBox} from "@/components/ConsoleIcon";
export default function UnavailableCapability({projectId,title,description}:{projectId:string;title:string;description:string}){
 const base=`/dashboard/projects/${projectId}`;
 return <div className="nf-page space-y-5">
  <header><p className="nf-eyebrow mb-2">Capability status</p><h1 className="nf-title">{title}</h1></header>
  <section className="nf-panel p-6 sm:p-8 max-w-3xl">
   <IconBox name="lock"/><p className="nf-status mt-4">Unavailable in evidence-first operation</p>
   <h2 className="nf-section-title mt-3">This workflow is paused</h2>
   <p className="text-muted mt-2 max-w-2xl">{description}</p>
   <p className="nf-muted mt-2">No telemetry or findings have been inferred, and no automatic response will be executed.</p>
   <div className="flex flex-wrap gap-3 mt-6"><Link className="nf-primary" href={base+"/evidence"}>Open Evidence Workbench</Link><Link className="nf-button" href={base+"/telemetry"}>Open Telemetry</Link><Link className="nf-button" href={base+"/workflow/cases"}>Open case workspace</Link></div>
  </section>
 </div>;
}
