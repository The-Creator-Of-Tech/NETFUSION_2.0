import { auth } from "@/lib/auth";
import { authorizeAgent, scopedFetch, GatewayError, gatewayFailure } from "@/lib/agent-gateway";
import { evidenceReport, parseComparison, parseDispositions, validEvidenceID } from "@/lib/evidence-workbench";

export async function GET(req:Request,{params}:{params:Promise<{id:string,comparisonId:string}>}){
 try{
  const session=await auth();
  if(!session?.user?.id)throw new GatewayError(401,"Unauthorized");
  const {id,comparisonId}=await params;
  if(!validEvidenceID(comparisonId))throw new GatewayError(400,"Invalid comparison ID");
  const scope=await authorizeAgent(id,session.user.id,"GET");
  const base=`/evidence/compare/${comparisonId}`;
  const signal=AbortSignal.any([req.signal,AbortSignal.timeout(15000)]);
  const [response,reviews]=await Promise.all([scopedFetch(base,scope,{signal}),scopedFetch(base+"/dispositions",scope,{signal})]);
  if(!response.ok)throw new GatewayError(response.status,"Evidence comparison unavailable");
  if(!reviews.ok)throw new GatewayError(reviews.status,"Recorded dispositions unavailable; report not generated");
  const comparison=parseComparison(await response.json());
  if(comparison.comparison_id!==comparisonId)throw new GatewayError(502,"Collector returned a mismatched comparison");
  const dispositions=parseDispositions(await reviews.json(),comparison);
  const report=evidenceReport(comparison,dispositions,id,new Date().toISOString());
  return new Response(report,{headers:{"Content-Type":"text/markdown; charset=utf-8","Content-Disposition":`attachment; filename="netfusion-evidence-${comparisonId}.md"`,"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
 }catch(err){return gatewayFailure(err);}
}
