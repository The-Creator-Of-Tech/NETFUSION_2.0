import Brand from "@/components/Brand";
import Link from "next/link";
import RegisterForm from "@/components/RegisterForm";

export const dynamic="force-dynamic";
export default function RegisterPage(){
 const enabled=process.env.NETFUSION_ENABLE_REGISTRATION==="true";
 return <div className="min-h-screen bg-background flex flex-col">
  <header className="h-16 border-b border-border px-6 flex items-center"><Brand subtitle/></header>
  <main className="flex-1 grid place-items-center px-4 py-10"><section className="nf-panel p-6 sm:p-8 w-full max-w-md">
   <p className="nf-eyebrow mb-2">Account access</p><h1 className="nf-title">{enabled?"Create account":"Registration disabled"}</h1>
   {enabled?<><p className="text-muted mt-2 mb-5">Create your own account. Project access still requires authorization.</p><RegisterForm/></>:<p className="text-muted mt-3">Public registration is disabled. Ask your workspace owner to provision an account or send you an authorized invitation.</p>}
   <p className="border-t border-border pt-4 mt-6 text-sm"><Link href="/login" className="text-accent">Back to sign in</Link></p>
  </section></main>
 </div>;
}
