import {beforeEach,describe,expect,it,vi} from "vitest";
import {NextRequest} from "next/server";
import {applyReadiness,emptyHealth} from "@/lib/readiness";
import {parseComparison,parseDispositions,evidenceReport} from "@/lib/evidence-workbench";

const mock=vi.hoisted(()=>({auth:vi.fn(),guardProject:vi.fn(),projectRole:vi.fn(),queryRaw:vi.fn(),scopedFetch:vi.fn(),authorizeAgent:vi.fn(),transaction:vi.fn(),redirect:vi.fn()}));
vi.mock("@/lib/auth",()=>({auth:mock.auth}));
vi.mock("@/lib/project-access",()=>({guardProject:mock.guardProject,projectRole:mock.projectRole,canAccessProject:()=>true}));
vi.mock("@/lib/prisma",()=>({prisma:{$queryRaw:mock.queryRaw,$transaction:mock.transaction}}));
vi.mock("next/navigation",()=>({redirect:mock.redirect}));
vi.mock("@/lib/agent-gateway",async(importOriginal)=>({...await importOriginal<typeof import("@/lib/agent-gateway")>(),scopedFetch:mock.scopedFetch,authorizeAgent:mock.authorizeAgent}));
import {GET as health} from "@/app/api/health/route";
import {GET as legacyCve} from "@/app/api/projects/[id]/knowledge/cve/route";
import {GET as legacyMitre} from "@/app/api/projects/[id]/knowledge/mitre/[techniqueId]/route";
import {GET as gateway} from "@/app/api/projects/[id]/agent/[...path]/route";
import {GET as legacyStats} from "@/app/api/projects/[id]/workflow/statistics/route";
import {POST as legacyAutomation} from "@/app/api/projects/[id]/workflow/automations/route";
import {POST as legacyPlaybook} from "@/app/api/projects/[id]/workflow/playbooks/[playbookId]/execute/route";
import {PUT as legacyCapture} from "@/app/api/projects/[id]/capture-session/route";
import {PUT as notePut} from "@/app/api/projects/[id]/notes/route";
import {requireProjectPage} from "@/lib/project-page-access";
import {GatewayError} from "@/lib/agent-gateway";

const params={params:Promise.resolve({id:"pilot"})};const request=new NextRequest("http://localhost/api/projects/pilot");
const hash="b".repeat(64),signature="a".repeat(64),integrity={scheme:"HMAC-SHA256-v1",signature};
const artifact={sha256:hash,packet_count:13,filename:"test.pcap",coverage:{},time_range_ns:{earliest:"1766664000000000000",latest:"1766664000080000000"},interfaces:[{section:0,interface:0}]};
const comparison={comparison_id:"fixture",created_at:"2026-12-25T00:00:00Z",engine_version:"netfusion-offline-evidence-v2",created_by:"owner",integrity,source:"offline-pcap",baseline:artifact,current:artifact,compromised:"unknown",limitations:[],
 findings:[{id:"f1",kind:"new_service",title:"Observed synthetic endpoint",severity:"info",status:"observed",explanation:"Observed only",evidence:[{artifact_sha256:hash,source:"current",frame_numbers:[1]}],details:{capture_scope:{section:0,interface:0,vlan_ids:[]}}}],
 observations:{baseline:{services:[],dns:[],pending_syn:[]},current:{services:[],dns:[],pending_syn:[]}}};

describe("production honesty and access boundaries",()=>{
 beforeEach(()=>{vi.resetAllMocks();vi.stubEnv("NETFUSION_PROJECT_ID","pilot");mock.auth.mockResolvedValue({user:{id:"owner"}});mock.guardProject.mockResolvedValue(true);mock.projectRole.mockResolvedValue("OWNER");mock.queryRaw.mockResolvedValue([{ok:1}]);mock.authorizeAgent.mockResolvedValue({userId:"owner",projectId:"pilot",role:"OWNER"});mock.redirect.mockImplementation((path:string)=>{throw new Error(path);});});
 it("derives repository readiness from actual collector persistence only",async()=>{
   mock.scopedFetch.mockResolvedValue(Response.json({status:"ready",checks:{persistence:true}}));
   const r=await health();expect(await r.json()).toMatchObject({database:"healthy",backend:"healthy",repositoryServer:"healthy",captureAgent:"unknown",aiProviders:"unknown"});
   expect(mock.scopedFetch.mock.calls[0][0]).toBe("/health/readiness");
 });
 it("does not conflate local DB with unavailable repository",async()=>{
   mock.scopedFetch.mockRejectedValue(new Error("offline"));
   expect(await (await health()).json()).toMatchObject({database:"healthy",backend:"unhealthy",repositoryServer:"unknown"});
 });
 it("distinguishes degraded readiness from healthy and unknown",()=>{
   expect(applyReadiness(emptyHealth(),false,{status:"degraded",checks:{persistence:false}})).toMatchObject({backend:"unhealthy",repositoryServer:"unhealthy"});
   expect(applyReadiness(emptyHealth(),true,{}).backend).toBe("unknown");
 });
 it("does not expose collector status to a nonmember",async()=>{
   mock.authorizeAgent.mockRejectedValue(new GatewayError(403,"denied"));
   expect(await (await health()).json()).toMatchObject({backend:"unknown",repositoryServer:"unknown"});
 });
 it("retires CVE/MITRE attribution rather than producing false records",async()=>{
   expect((await legacyCve(request,params)).status).toBe(410);
   expect((await legacyMitre(request,{params:Promise.resolve({id:"pilot",techniqueId:"T9999"})})).status).toBe(410);
   expect(mock.scopedFetch).not.toHaveBeenCalled();
 });
 it("retired endpoint still denies nonmember",async()=>{mock.guardProject.mockResolvedValue(false);expect((await legacyCve(request,params)).status).toBe(403);});
 it("legacy agent operation returns 410 without forwarding",async()=>{
  expect((await gateway(request,{params:Promise.resolve({id:"pilot",path:["pcap","packet-details"]})})).status).toBe(410);expect(mock.scopedFetch).not.toHaveBeenCalled();
 });
 it("legacy automation, execution and capture mutations fail closed before collector calls",async()=>{
  const route=(path:string,method:string)=>new NextRequest(`http://localhost/api/projects/pilot/${path}`,{method});
  expect((await legacyStats(route("workflow/statistics","GET"),params)).status).toBe(410);
  expect((await legacyAutomation(route("workflow/automations","POST"),params)).status).toBe(410);
  expect((await legacyPlaybook(route("workflow/playbooks/a/execute","POST"),{params:Promise.resolve({id:"pilot",playbookId:"a"})})).status).toBe(410);
  expect((await legacyCapture(route("capture-session","PUT"),params)).status).toBe(410);
  expect(mock.scopedFetch).not.toHaveBeenCalled();
 });
 it("unavailable collector evidence request preserves actual 503",async()=>{
  mock.scopedFetch.mockResolvedValue(Response.json({error:"offline"},{status:503}));
  expect((await gateway(request,{params:Promise.resolve({id:"pilot",path:["evidence","comparisons"]})})).status).toBe(503);
 });
 it("server page guard rejects nonmember before scoped data read",async()=>{
  mock.projectRole.mockResolvedValue(null);await expect(requireProjectPage("pilot")).rejects.toThrow("/dashboard?error=access_denied");
 });
 it("notebook requires explicit expected revision",async()=>{
  const req=new NextRequest("http://localhost/api/projects/pilot/notes",{method:"PUT",body:JSON.stringify({content:"draft"})});
  expect((await notePut(req,params)).status).toBe(428);expect(mock.transaction).not.toHaveBeenCalled();
 });
 it("stale revision is rejected without write",async()=>{
  const updateMany=vi.fn();mock.transaction.mockImplementation(async fn=>fn({note:{findFirst:async()=>({id:"note",updatedAt:new Date("2026-12-25T00:00:00Z")}),updateMany}}));
  const req=new NextRequest("http://localhost/api/projects/pilot/notes",{method:"PUT",body:JSON.stringify({content:"draft",expectedUpdatedAt:"2026-12-24T00:00:00Z"})});
  expect((await notePut(req,params)).status).toBe(409);expect(updateMany).not.toHaveBeenCalled();
 });
 it("viewer notebook write rejected",async()=>{
  mock.guardProject.mockResolvedValue(false);const res=await notePut(new NextRequest("http://localhost/api/projects/pilot/notes",{method:"PUT",body:"{}"}),params);
  expect(res.status).toBe(403);expect(mock.transaction).not.toHaveBeenCalled();
 });
 it("v2 evidence requires collector signature and timestamp metadata",()=>{
  expect(parseComparison(comparison).integrity?.signature).toBe(signature);
  expect(()=>parseComparison({...comparison,integrity:undefined})).toThrow("provenance");
  expect(()=>parseComparison({...comparison,current:{...artifact,time_range_ns:undefined}})).toThrow("provenance");
 });
 it("v3 Npcap evidence retains mandatory signed comparison and review provenance",()=>{
  const loopback={...artifact,interfaces:[{section:0,interface:0,link_type:0}]};
  const v3={...comparison,engine_version:"netfusion-offline-evidence-v3",baseline:loopback,current:loopback};
  const parsed=parseComparison(v3);
  expect(parsed.current.interfaces?.[0].link_type).toBe(0);
  expect(()=>parseComparison({...v3,integrity:undefined})).toThrow("provenance");
  expect(()=>parseComparison({...v3,current:{...loopback,time_range_ns:undefined}})).toThrow("provenance");
  expect(()=>parseComparison({...v3,current:{...loopback,interfaces:[{section:0,interface:0,link_type:99}]}})).toThrow();
  const review={finding_id:"f1",status:"benign",note:"Reviewed synthetic capture",updated_at:"2026-12-25T00:00:01Z",actor:"analyst",integrity,previous_signature:""};
  expect(()=>parseDispositions({dispositions:[{...review,integrity:undefined}]},parsed)).toThrow("provenance");
  expect(parseDispositions({dispositions:[review]},parsed)).toHaveLength(1);
 });
 it("v4 strict decoder retains mandatory signed provenance without rejecting historical v2/v3",()=>{
  const v4={...comparison,engine_version:"netfusion-offline-evidence-v4"};
  expect(parseComparison(v4).engine_version).toBe("netfusion-offline-evidence-v4");
  expect(()=>parseComparison({...v4,integrity:undefined})).toThrow("provenance");
  expect(parseComparison(comparison).engine_version).toBe("netfusion-offline-evidence-v2");
  expect(parseComparison({...comparison,engine_version:"netfusion-offline-evidence-v3"}).engine_version).toBe("netfusion-offline-evidence-v3");
 });
 it("v2 export includes collector provenance, timestamps and reviewer signature, not independent claim",()=>{
  const parsed=parseComparison(comparison),review={finding_id:"f1",status:"benign",note:"Reviewed",updated_at:"2026-12-25T00:00:01Z",actor:"analyst",integrity,previous_signature:""};
  expect(()=>parseDispositions({dispositions:[{...review,integrity:undefined}]},parsed)).toThrow("provenance");
  const report=evidenceReport(parsed,parseDispositions({dispositions:[review]},parsed),"pilot","2026-12-25T00:00:02Z");
  expect(report).toContain("Collector-supplied; not independently verified");expect(report).toContain("1766664000000000000");expect(report).toContain("Collector review signature");expect(report).toContain("Compromise status: Unknown");
 });
});
