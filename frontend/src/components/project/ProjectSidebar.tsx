"use client";
import Link from "next/link";
import ConsoleIcon,{type IconName} from "@/components/ConsoleIcon";
import { usePathname } from "next/navigation";
import { useEffect,useRef,useState } from "react";

const primary:readonly [string,string,IconName][]=[
 ["Overview","","grid"],["Evidence Workbench","/evidence","evidence"],["Telemetry","/telemetry","pulse"],["SOC Alert Inbox","/soc","pulse"],["Endpoint events","/endpoint","layers"],["Ingestion queue","/ingestion","file"],["Cases","/workflow/cases","folder"],
 ["Assets","/assets","layers"],["Findings","/findings","evidence"],["Timeline","/timeline","clock"],["Notes","/notes","file"],["Reports","/reports","file"],
];
const capture:readonly [string,string,IconName][]=[
 ["Single PCAP Analysis","/pcap","file"],["Live capture","/capture","pulse"],["Traffic intelligence","/traffic","pulse"],
];
const knowledge:readonly [string,string,IconName][]=[
 ["CVE Explorer","/knowledge/cve","evidence"],["MITRE ATT&CK","/knowledge/mitre","layers"],["Threat actors","/knowledge/threats","users"],["Campaigns","/knowledge/campaigns","folder"],
 ["IOC Explorer","/knowledge/ioc","search"],["Intelligence graph","/knowledge/graph","layers"],["Knowledge search","/knowledge/search","search"],
];
const workflow:readonly [string,string,IconName][]=[
 ["Workflow Center","/workflow","grid"],["Playbooks","/workflow/playbooks","file"],["Rules","/workflow/rules","lock"],["Automation","/workflow/automation","pulse"],["Execution monitor","/workflow/executions","clock"],
];
export default function ProjectSidebar({projectId,offline=false}:{projectId:string;offline?:boolean}){
 const pathname=usePathname(),base=`/dashboard/projects/${projectId}`;
 const [mobileOpen,setMobileOpen]=useState(false);
 const menu=useRef<HTMLElement>(null),openButton=useRef<HTMLButtonElement>(null),closeButton=useRef<HTMLButtonElement>(null);
 const close=(restore=true)=>{setMobileOpen(false);if(restore)requestAnimationFrame(()=>openButton.current?.focus());};
 useEffect(()=>{setMobileOpen(false);},[pathname]);
 useEffect(()=>{
  if(!mobileOpen)return;
  closeButton.current?.focus();
  const key=(e:KeyboardEvent)=>{
   if(e.key==="Escape"){e.preventDefault();close();return;}
   if(e.key!=="Tab"||!menu.current)return;
   const focusable=Array.from(menu.current.querySelectorAll<HTMLElement>('a[href],button:not([disabled]),[tabindex="0"]')).filter(el=>el.getClientRects().length>0);
   if(!focusable.length)return;const first=focusable[0],last=focusable[focusable.length-1];
   if(e.shiftKey&&(document.activeElement===first||!menu.current.contains(document.activeElement))){e.preventDefault();last.focus();}
   else if(!e.shiftKey&&(document.activeElement===last||!menu.current.contains(document.activeElement))){e.preventDefault();first.focus();}
  };
  document.addEventListener("keydown",key);return()=>document.removeEventListener("keydown",key);
 },[mobileOpen]);
 function item([label,path,icon]:readonly [string,string,IconName]){
  const active=pathname===base+path;
  // Use a real document link for this private, local project rail: it must
  // remain navigable even during client hydration or a cancelled route prefetch.
  // eslint-disable-next-line @next/next/no-html-link-for-pages
  return <a key={path} href={base+path} onClick={()=>close(false)} aria-current={active?"page":undefined} className="nf-nav-link">
   <ConsoleIcon name={icon} width={18} height={18}/><span className="flex-1">{offline&&path==="/capture"?"Retained capture history":label}</span>
  </a>;
 }
 return <>
  <div className="lg:hidden px-3 py-2 bg-surface border-b border-border flex items-center justify-between">
   <button ref={openButton} className="nf-button" aria-label="Open navigation" aria-expanded={mobileOpen} aria-controls="project-rail" onClick={()=>setMobileOpen(true)}>☰ &nbsp; Project navigation</button>
   <Link href={base+(offline?"/soc":"/telemetry")} className="text-sm text-accent font-bold">{offline?"Observations":"Telemetry"}</Link>
  </div>
  {mobileOpen&&<button tabIndex={-1} className="fixed inset-0 z-40 bg-black/70 lg:hidden" aria-label="Close navigation backdrop" onClick={()=>close()}/>}
  <aside ref={menu} id="project-rail" role={mobileOpen?"dialog":undefined} aria-modal={mobileOpen?true:undefined} aria-label={mobileOpen?"Project navigation menu":undefined} className={`w-[232px] shrink-0 nf-rail flex-col h-full fixed inset-y-0 left-0 z-50 lg:relative lg:z-auto lg:flex ${mobileOpen?"flex":"hidden"}`}>
   <div className="lg:hidden px-3 py-3 flex justify-between border-b border-border"><span className="nf-heading">Project menu</span><button ref={closeButton} aria-label="Close navigation" onClick={()=>close()}>✕</button></div>
   <nav aria-label="Project navigation" className="flex-1 overflow-y-auto px-4 py-6">
    <p className="nf-eyebrow px-3 mb-4">Investigation</p>{primary.map(i=>item(i))}
    <div className="mt-5 pt-4 border-t border-border">{item([offline?"Recorded scans":"Authorized scans","/scans","search"])}</div>
    <div className="mt-5 pt-4 border-t border-border"><p className="nf-eyebrow px-3 mb-2">Capture &amp; traffic</p>{capture.map(i=>item(i))}</div>
    <div className="mt-5 pt-4 border-t border-border"><p className="nf-eyebrow px-3 mb-2">Threat intelligence</p>{knowledge.map(i=>item(i))}</div>
    <div className="mt-5 pt-4 border-t border-border"><p className="nf-eyebrow px-3 mb-2">Reviewed workflows</p>{workflow.map(i=>item(i))}</div>
   </nav>
   <div className="px-3 py-3 border-t border-border">{item(["Settings","/settings","grid"])}</div><div className="px-6 pb-5 nf-muted">Authorized investigations only</div>
  </aside>
 </>;
}
