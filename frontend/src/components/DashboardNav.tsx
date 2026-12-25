import { signOut } from "@/lib/auth";
import Link from "next/link";
import Brand from "./Brand";

export default function DashboardNav({ userName, userRole }: { userName?: string | null; userRole?: string }) {
  return <header className="nf-header px-4 sm:px-8 flex items-center justify-between sticky top-0 z-20 gap-3">
    <Link href="/dashboard" className="flex items-center gap-5"><Brand subtitle/><span className="hidden sm:block text-sm font-semibold text-muted border-l border-border pl-5">Investigations</span></Link>
    <div className="flex items-center gap-3 min-w-0">
      <span className="w-9 h-9 rounded-full bg-[#eceafa] text-accent font-extrabold hidden sm:grid place-items-center" aria-hidden="true">{userName?.trim().charAt(0).toUpperCase()||"N"}</span><span className="text-sm font-semibold truncate hidden sm:block">{userName}</span>
      {userRole&&<span className="nf-status">{userRole}</span>}
      <form action={async()=>{"use server";await signOut({redirectTo:"/login"});}}><button type="submit" className="nf-button">Sign out</button></form>
    </div>
  </header>;
}
