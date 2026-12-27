import {socTriageRoute} from "@/lib/soc-triage";
async function handle(req:Request,{params}:{params:Promise<{id:string}>}){return socTriageRoute(req,(await params).id);}
export const GET=handle;export const PATCH=handle;
