"use client";
import Link from "next/link";
export default function WorkflowDashboardClient({projectId}:{projectId:string}){
 const base=`/dashboard/projects/${projectId}`;
 return <div className="nf-page space-y-5">
  <header><p className="nf-eyebrow mb-2">Investigation workflow</p><h1 className="nf-title">Workflow Center</h1><p className="text-muted mt-2">Review evidence and document human decisions. Automated response is not enabled.</p></header>
  <section className="nf-panel p-6"><h2 className="nf-section-title">Supported workflows</h2><div className="flex flex-wrap gap-3 mt-4"><Link href={base+"/workflow/cases"} className="nf-primary">Case workspace</Link><Link href={base+"/evidence"} className="nf-button">Evidence Workbench</Link><Link href={base+"/telemetry"} className="nf-button">Telemetry</Link></div></section>
  <section className="nf-panel p-6"><h2 className="nf-section-title">Paused capabilities</h2><p className="text-muted mt-2">Playbook execution, automation, rules and execution monitoring are disabled. Counts and success rate are unavailable, not zero.</p><p role="status" className="nf-inline-strip mt-4">Capability unavailable · No automated actions running or inferred.</p></section>
 </div>;
}
