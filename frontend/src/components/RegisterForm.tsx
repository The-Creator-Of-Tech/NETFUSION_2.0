"use client";
import { useState } from "react";
import { useRouter } from "next/navigation";

export default function RegisterForm(){
 const router=useRouter();const [error,setError]=useState(""),[loading,setLoading]=useState(false);
 async function submit(e:React.FormEvent<HTMLFormElement>){
  e.preventDefault();setError("");setLoading(true);
  const data=new FormData(e.currentTarget);
  try{
   const response=await fetch("/api/auth/register",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({name:data.get("name"),email:data.get("email"),password:data.get("password")})});
   const result=await response.json().catch(()=>null);
   if(!response.ok){setError(result?.error??"Registration failed.");return;}
   router.push("/login?registered=true");
  }catch{setError("Registration service unavailable. Try again or contact your workspace owner.");}
  finally{setLoading(false);}
 }
 return <form onSubmit={submit} className="space-y-4">
  <label className="block text-sm">Full name<input name="name" autoComplete="name" required maxLength={128} className="nf-input mt-1"/></label>
  <label className="block text-sm">Email<input name="email" type="email" autoComplete="email" required maxLength={254} className="nf-input mt-1"/></label>
  <label className="block text-sm">Password<input name="password" type="password" autoComplete="new-password" required minLength={12} maxLength={72} className="nf-input mt-1" aria-describedby="password-help"/><span id="password-help" className="nf-muted mt-1 block">12–72 characters.</span></label>
  {error&&<p role="alert" className="nf-status nf-error whitespace-normal">{error}</p>}
  <button className="nf-primary w-full" type="submit" disabled={loading}>{loading?"Creating account…":"Create Account"}</button>
 </form>;
}
