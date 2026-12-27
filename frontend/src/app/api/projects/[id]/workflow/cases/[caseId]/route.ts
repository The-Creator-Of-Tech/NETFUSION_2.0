import {manualCaseRoute,rejectCaseDeletion} from "@/lib/manual-cases";
type Context={params:Promise<{id:string;caseId:string}>};
export async function GET(req:Request,ctx:Context){return manualCaseRoute(req,await ctx.params,"read");}
export async function PATCH(req:Request,ctx:Context){return manualCaseRoute(req,await ctx.params,"update");}
export async function DELETE(req:Request,ctx:Context){return rejectCaseDeletion(req,(await ctx.params).id);}
