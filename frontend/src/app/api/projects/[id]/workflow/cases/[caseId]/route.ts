import {manualCaseRoute} from "@/lib/manual-cases";
type Context={params:Promise<{id:string;caseId:string}>};
export async function GET(req:Request,ctx:Context){return manualCaseRoute(req,await ctx.params,"read");}
export async function PATCH(req:Request,ctx:Context){return manualCaseRoute(req,await ctx.params,"update");}
export async function DELETE(){return Response.json({error:"Case history is retained; close cases or mark tasks skipped."},{status:405});}
