import {rejectCaseDeletion} from "@/lib/manual-cases";
type Context={params:Promise<{id:string;caseId:string;noteId:string}>};
export async function DELETE(req:Request,ctx:Context){return rejectCaseDeletion(req,(await ctx.params).id);}
