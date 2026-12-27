import {manualCaseRoute} from "@/lib/manual-cases";
type Context={params:Promise<{id:string}>};
export async function GET(req:Request,ctx:Context){return manualCaseRoute(req,await ctx.params,"list");}
export async function POST(req:Request,ctx:Context){return manualCaseRoute(req,await ctx.params,"create");}
