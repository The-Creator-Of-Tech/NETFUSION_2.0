import { boundedBody, rejectCrossOrigin, gatewayFailure, GatewayError } from "@/lib/agent-gateway";
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import bcrypt from "bcryptjs";

// GET /api/invite/[token]  — validate token (used by the invite page to show info)
export async function GET(
  _req: NextRequest,
  { params: promisedParams }: { params: Promise<{ token: string }> }
) {
  const params=await promisedParams;
  const invite = await prisma.invite.findUnique({
    where: { token: params.token },
    include: { project: { select: { id: true, name: true } } },
  });

  if (!invite) return NextResponse.json({ error: "Invalid invitation" }, { status: 404 });
  if (invite.usedAt) return NextResponse.json({ error: "Invitation already used" }, { status: 410 });
  if (invite.expiresAt < new Date()) return NextResponse.json({ error: "Invitation expired" }, { status: 410 });

  return NextResponse.json({
    email: invite.email,
    role: invite.role,
    projectName: invite.project.name,
    projectId: invite.project.id,
  });
}

export async function POST(req:NextRequest,{params}:{params:Promise<{token:string}>}) {
 try{
  rejectCrossOrigin(req);
  const {token}=await params;
  const body=JSON.parse(new TextDecoder().decode(await boundedBody(req,4096)));
  const result=await prisma.$transaction(async tx=>{
   const invite=await tx.invite.findUnique({where:{token}});
   if(!invite)throw new GatewayError(404,"Invalid invitation");
   if(invite.usedAt || invite.expiresAt<=new Date())throw new GatewayError(410,"Invitation expired or used");
   let user=await tx.user.findUnique({where:{email:invite.email}});
   const isNewUser=!user;
   if(!user){
    if(typeof body.name!=="string"||!body.name.trim()||body.name.length>128||typeof body.password!=="string"||body.password.length<12||Buffer.byteLength(body.password)>72)throw new GatewayError(400,"Name and a password of at least 12 characters are required");
   }
   // Consume only unused token; any subsequent failure rolls back all changes.
   const claimed=await tx.invite.updateMany({where:{id:invite.id,usedAt:null,expiresAt:{gt:new Date()}},data:{usedAt:new Date()}});
   if(claimed.count!==1)throw new GatewayError(410,"Invitation already used");
   if(!user)user=await tx.user.create({data:{name:body.name.trim(),email:invite.email,passwordHash:await bcrypt.hash(body.password,12)}});
   await tx.projectMember.upsert({where:{projectId_userId:{projectId:invite.projectId,userId:user.id}},create:{projectId:invite.projectId,userId:user.id,role:invite.role},update:{}});
   await tx.timelineEntry.create({data:{projectId:invite.projectId,userId:user.id,source:"member",action:"Project invitation accepted",metadata:{role:invite.role}}});
   return {success:true,projectId:invite.projectId,isNewUser};
  });
  return NextResponse.json(result);
 }catch(err){return gatewayFailure(err);}
}
