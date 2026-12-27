import {manualCaseRoute} from "@/lib/manual-cases";
type Context={params:Promise<{id:string;caseId:string}>};
export async function GET(req:Request,ctx:Context){return manualCaseRoute(req,await ctx.params,"notes");}
export async function POST(req:Request,ctx:Context){return manualCaseRoute(req,await ctx.params,"addNote");}
