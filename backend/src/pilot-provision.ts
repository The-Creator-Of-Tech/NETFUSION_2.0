/** Explicit operator-requested idempotent provision of a dedicated pilot workspace. */
import prisma from './lib/prisma';
import { randomBytes } from 'crypto';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
async function provision() {
  const owner=process.env.NETFUSION_OWNER_ID || '';
  const project=process.env.NETFUSION_PROJECT_ID || '';
  if (!uuid.test(owner) || !uuid.test(project)) throw new Error('Configure valid owner and project UUIDs.');
  await prisma.$transaction(async tx=>{
    const foreignUsers=await tx.user.count({where:{id:{not:owner}}});
    const foreignProjects=await tx.project.count({where:{id:{not:project}}});
    if(foreignUsers || foreignProjects) throw new Error('Use a clean dedicated backend database; multiple owners/projects not supported.');
    await tx.user.upsert({where:{id:owner},update:{},create:{
      id:owner,email:`owner-${owner}@netfusion.invalid`,username:`pilot-${owner}`,
      displayName:'Configured pilot owner',passwordHash:'disabled-external-auth-'+randomBytes(32).toString('hex'),status:'INACTIVE'
    }});
    const existing=await tx.project.findUnique({where:{id:project}});
    if(existing && existing.ownerId!==owner) throw new Error('Existing project owner mismatch.');
    await tx.project.upsert({where:{id:project},update:{},create:{
      id:project,ownerId:owner,name:'Authorized local pilot',status:'ACTIVE'
    }});
  });
  console.log('Dedicated pilot workspace provisioned.');
}
provision().catch(()=>{console.error('Pilot provisioning failed; check database and required IDs.');process.exitCode=1;}).finally(()=>prisma.$disconnect());
