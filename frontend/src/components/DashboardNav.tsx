import { signOut } from "@/lib/auth";
import Link from "next/link";
import Brand from "./Brand";

export default function DashboardNav({ userName, userRole }: { userName?: string | null; userRole?: string }) {
  return <header className="bg-surface border-b border-border h-14 px-4 sm:px-6 flex items-center justify-between sticky top-0 z-20 gap-3">
    <Link href="/dashboard" className="flex items-center gap-5"><Brand subtitle/><span className="hidden sm:block text-xs text-muted border-l border-border pl-5">Investigations</span></Link>
    <div className="flex items-center gap-3 min-w-0">
      <span className="text-sm text-muted truncate hidden sm:block">{userName}</span>
      {userRole&&<span className="nf-status">{userRole}</span>}
      <form action={async()=>{"use server";await signOut({redirectTo:"/login"});}}><button type="submit" className="nf-button">Sign out</button></form>
    </div>
  </header>;
}
