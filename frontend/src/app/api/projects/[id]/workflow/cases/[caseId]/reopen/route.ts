import {manualCaseRoute} from "@/lib/manual-cases";
type Context={params:Promise<{id:string;caseId:string}>};
export async function POST(req:Request,ctx:Context){return manualCaseRoute(req,await ctx.params,"reopen");}
