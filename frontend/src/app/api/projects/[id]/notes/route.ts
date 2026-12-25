import { guardProject } from "@/lib/project-access";
import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { boundedBody, rejectCrossOrigin, gatewayFailure } from "@/lib/agent-gateway";
import { Prisma } from "@prisma/client";

export async function GET(_req:NextRequest,{params}:{params:Promise<{id:string}>}){
 const {id}=await params;const session=await auth();
 if(!session?.user?.id)return NextResponse.json({error:"Unauthorized"},{status:401});
 if(!await guardProject(id,session.user.id))return NextResponse.json({error:"Forbidden"},{status:403});
 try{
  const note=await prisma.note.findFirst({where:{projectId:id},include:{author:{select:{id:true,name:true}}},orderBy:{updatedAt:"desc"}});
  return NextResponse.json({note},{headers:{"Cache-Control":"no-store"}});
 }catch{return NextResponse.json({error:"Notebook storage unavailable"},{status:503});}
}
class NotebookConflict extends Error {}
export async function PUT(req:NextRequest,{params}:{params:Promise<{id:string}>}){
 const {id}=await params;const session=await auth();if(!session?.user?.id)return NextResponse.json({error:"Unauthorized"},{status:401});
 if(!await guardProject(id,session.user.id,"write"))return NextResponse.json({error:"Forbidden"},{status:403});
 const userId=session.user.id;
 let body:unknown;
 try{rejectCrossOrigin(req);body=JSON.parse(new TextDecoder().decode(await boundedBody(req,512*1024)));}catch(err){if(err instanceof SyntaxError)return NextResponse.json({error:"Invalid JSON"},{status:400});return gatewayFailure(err);}
 if(!body||typeof body!=="object"||Array.isArray(body))return NextResponse.json({error:"Invalid notebook payload"},{status:400});
 const {content,expectedUpdatedAt}=body as Record<string,unknown>;
 if(typeof content!=="string"||content.length>200_000)return NextResponse.json({error:"Notebook content must be text of at most 200,000 characters"},{status:400});
 if(expectedUpdatedAt!==null&&(typeof expectedUpdatedAt!=="string"||!Number.isFinite(Date.parse(expectedUpdatedAt))))return NextResponse.json({error:"A valid notebook revision is required. Reload before editing."},{status:428});
 try{
  const note=await prisma.$transaction(async(tx)=>{
   const existing=await tx.note.findFirst({where:{projectId:id},orderBy:{updatedAt:"desc"}});
   if((existing?.updatedAt.toISOString()??null)!==expectedUpdatedAt)throw new NotebookConflict();
   let saved;
   if(existing){
    // Conditional update plus serializable transaction prevents silent replacement by another analyst.
    const revision=await tx.note.updateMany({where:{id:existing.id,projectId:id,updatedAt:existing.updatedAt},data:{content,authorId:userId,updatedAt:new Date(Math.max(Date.now(),existing.updatedAt.getTime()+1))}});
    if(revision.count!==1)throw new NotebookConflict();
    saved=await tx.note.findUniqueOrThrow({where:{id:existing.id},include:{author:{select:{id:true,name:true}}}});
   }else{
    saved=await tx.note.create({data:{projectId:id,authorId:userId,content},include:{author:{select:{id:true,name:true}}}});
   }
   await tx.timelineEntry.create({data:{projectId:id,userId,action:existing?"Investigation notes were updated":"Investigation notes were created",source:"note",metadata:{model:"Note",operation:existing?"update":"create",recordId:saved.id}}});
   return saved;
  },{isolationLevel:Prisma.TransactionIsolationLevel.Serializable});
  return NextResponse.json({note},{headers:{"Cache-Control":"no-store"}});
 }catch(err){
  if(err instanceof NotebookConflict||(err instanceof Prisma.PrismaClientKnownRequestError&&err.code==="P2034"))return NextResponse.json({error:"Notebook changed since you loaded it. Copy your draft, then reload to review the latest revision."},{status:409});
  return NextResponse.json({error:"Notebook save failed; your draft remains unsaved."},{status:503});
 }
}
