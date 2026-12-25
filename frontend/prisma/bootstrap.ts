import { PrismaClient } from "@prisma/client";
import bcrypt from "bcryptjs";
const prisma=new PrismaClient();
async function bootstrap(){
 const {NETFUSION_PROJECT_ID:projectId,NETFUSION_OWNER_ID:ownerId,NETFUSION_OWNER_EMAIL:email,NETFUSION_OWNER_PASSWORD:password}=process.env;
 if(!projectId || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(projectId) || !ownerId || !email || !password || password.length<12 || Buffer.byteLength(password)>72) throw new Error("Set a project UUID, owner ID, valid owner email and 12–72 byte owner password");
 const normalized=email.trim().toLowerCase();
 await prisma.$transaction(async tx=>{
  const user=await tx.user.findUnique({where:{id:ownerId}});
  const byEmail=await tx.user.findUnique({where:{email:normalized}});
  if(byEmail && byEmail.id!==ownerId || user && user.email!==normalized)throw new Error("Bootstrap owner conflicts with existing user");
  if(!user)await tx.user.create({data:{id:ownerId,email:normalized,name:"Pilot owner",passwordHash:await bcrypt.hash(password,12),role:"OWNER"}});
  const project=await tx.project.findUnique({where:{id:projectId}});
  if(project && project.ownerId!==ownerId)throw new Error("Project belongs to another owner");
  if(!project)await tx.project.create({data:{id:projectId,name:"NetFusion Pilot",description:"Authorized single-project investigation workspace",ownerId}});
  await tx.projectMember.upsert({where:{projectId_userId:{projectId,userId:ownerId}},create:{projectId,userId:ownerId,role:"OWNER"},update:{role:"OWNER"}});
 });
 console.log("Pilot workspace ready; existing credentials and evidence preserved.");
}
bootstrap().catch(err=>{console.error(err.message);process.exitCode=1;}).finally(()=>prisma.$disconnect());
