import {caseEvidenceRoute} from "@/lib/case-evidence";
type Context={params:Promise<{id:string;caseId:string}>};
export async function GET(req:Request,ctx:Context){return caseEvidenceRoute(req,await ctx.params,"list");}
export async function POST(req:Request,ctx:Context){return caseEvidenceRoute(req,await ctx.params,"attach");}
