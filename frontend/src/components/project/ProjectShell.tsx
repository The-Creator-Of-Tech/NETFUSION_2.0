import { signOut } from "@/lib/auth";
import Link from "next/link";
import Brand from "@/components/Brand";
import ProjectSidebar from "./ProjectSidebar";
import ProjectSearch from "./ProjectSearch";
import CopilotToggle from "@/components/copilot/CopilotToggle";
import CopilotWrapper from "@/components/copilot/CopilotWrapper";
import { NetfusionContextProvider } from "@/components/copilot/NetfusionContextProvider";

interface Member {id:string;role:string;user:{id:string;name:string;email:string}}
interface Props {
  project:{id:string;name:string;description:string|null};
  members:Member[];
  currentUser:{id:string;name:string;role:string;projectRole:string};
  stats:{riskScore:number;riskLevel:string;assetsCount:number;findingsCount:number;criticalFindingsCount:number;alertsCount:number;lastActivity:string};
  children:React.ReactNode;
}
export default function ProjectShell({project,currentUser,children}:Props) {
  return <div className="flex flex-col h-[100dvh] bg-background text-foreground overflow-hidden">
    <header className="nf-header px-3 sm:px-6 flex items-center justify-between shrink-0 gap-3 z-20">
      <div className="flex items-center gap-3 min-w-0"><Link href="/dashboard" aria-label="NetFusion investigations"><Brand/></Link>
        <span aria-hidden="true" className="text-muted">/</span><nav aria-label="Breadcrumb" className="flex items-center gap-2 min-w-0"><Link href="/dashboard" className="text-muted hover:text-accent hidden sm:block text-sm font-semibold">Investigations</Link><span aria-hidden="true" className="text-muted hidden sm:block">/</span><span className="font-bold text-sm truncate" title={project.name}>{project.name}</span></nav>
      </div>
      <div className="flex items-center gap-3 shrink-0">
        <div className="hidden xl:block w-52"><ProjectSearch projectId={project.id}/></div>
        <span className="hidden md:inline"><CopilotToggle/></span><span className="nf-status hidden sm:inline" title="Project permission">{currentUser.projectRole}</span>
        <span className="w-8 h-8 rounded-full bg-[#eceafa] text-accent font-extrabold hidden lg:grid place-items-center" aria-hidden="true">{currentUser.name?.trim().charAt(0).toUpperCase()||"N"}</span><span className="text-sm font-semibold hidden lg:block max-w-[120px] truncate">{currentUser.name}</span>
        <form action={async()=>{"use server";await signOut({redirectTo:"/login"});}}><button type="submit" className="nf-button text-xs">Sign out</button></form>
      </div>
    </header>
    <div className="flex flex-1 overflow-hidden flex-col lg:flex-row min-h-0">
      <ProjectSidebar projectId={project.id}/>
      <NetfusionContextProvider><CopilotWrapper projectId={project.id}><main id="project-content" className="flex-1 min-w-0 overflow-y-auto bg-background">{children}</main></CopilotWrapper></NetfusionContextProvider>
    </div>
  </div>;
}
