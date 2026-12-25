import { describe, it, expect, vi, beforeEach } from "vitest";
import { parseComparison, parseDispositions, parseSummaries, filterQueue, evidenceReport, evidenceError } from "@/lib/evidence-workbench";
const baseline="0".repeat(64), current="a".repeat(64), created="2026-12-25T00:00:00Z";
const fixture=()=>({
 comparison_id:"compare-test",created_at:created,source:"offline-pcap",compromised:"unknown",
 baseline:{filename:"baseline.pcap",sha256:baseline,packet_count:5,coverage:{mode:"offline"}},
 current:{filename:"current.pcap",sha256:current,packet_count:13,coverage:{mode:"offline"}},
 findings:[
 {id:"service",kind:"new_service",title:"New observed TCP handshake to 10.10.0.20:8443",severity:"review",status:"observed",explanation:"Completed handshake observed.",details:{dst_port:8443},evidence:[{source:"current",artifact_sha256:current,frame_numbers:[6,7,8]}]},
 {id:"attempt",kind:"unanswered_syn",title:"Unanswered SYN to 10.10.0.20:9443",severity:"review",status:"observed",explanation:"Attempt only; no observed response.",details:{dst_port:9443},evidence:[{source:"current",artifact_sha256:current,frame_numbers:[11]}]}
 ],observations:{baseline:{services:[],dns:[],pending_syn:[]},current:{services:[{dst_port:8443}],dns:[],pending_syn:[{dst_port:9443}]}},limitations:["Offline observations only."]});
describe("evidence workbench contract",()=>{
 it("preserves complete handshake and unanswered SYN distinctions",()=>{const c=parseComparison(fixture());expect(c.findings[0].kind).toBe("new_service");expect(c.findings[1].kind).toBe("unanswered_syn");expect(c.compromised).toBe("unknown");});
 it("rejects missing record data, never invents a comparison",()=>{expect(()=>parseComparison(null)).toThrow("Invalid");});
 it("rejects ungrounded frame reference",()=>{const f=fixture();f.findings[0].evidence[0].frame_numbers=[14];expect(()=>parseComparison(f)).toThrow("Evidence reference");});
 it("rejects evidence tied to wrong artifact",()=>{const f=fixture();f.findings[0].evidence[0].artifact_sha256=baseline;expect(()=>parseComparison(f)).toThrow("Evidence reference");});
 it("rejects duplicate finding identifiers",()=>{const f=fixture();f.findings[1].id="service";expect(()=>parseComparison(f)).toThrow("provenance");});
 it("rejects unknown compromise verdict",()=>{const f=fixture();f.compromised="clean";expect(()=>parseComparison(f)).toThrow("Invalid");});
 it("supports an empty real history, not a fake historical record",()=>{expect(parseSummaries({comparisons:[]})).toEqual([]);expect(()=>parseSummaries(null)).toThrow();});
 it("filters observations by evidence text and review state",()=>{const c=parseComparison(fixture());const reviews=parseDispositions({dispositions:[{finding_id:"service",status:"benign",note:"Known service",updated_at:created,actor:"analyst"}]},c);expect(filterQueue(c,reviews,"unreviewed","").map(f=>f.id)).toEqual(["attempt"]);expect(filterQueue(c,reviews,"all","8443").map(f=>f.id)).toEqual(["service"]);});
 it("rejects out-of-scope analyst review",()=>{const c=parseComparison(fixture());expect(()=>parseDispositions({dispositions:[{finding_id:"other",status:"benign",note:"",updated_at:created,actor:"analyst"}]},c)).toThrow("out-of-scope");});
 it("generates evidence report with immutable source links, hashes, frame indexes and actual review",()=>{const c=parseComparison(fixture());const reviews=parseDispositions({dispositions:[{finding_id:"attempt",status:"needs_investigation",note:"<script>untrusted</script>",updated_at:created,actor:"analyst"}]},c);const report=evidenceReport(c,reviews,"pilot",created);expect(report).toContain("/api/projects/pilot/agent/evidence/compare/compare-test");expect(report).toContain(current);expect(report).toContain("frame(s) 6, 7, 8");expect(report).toContain("frame(s) 11");expect(report).toContain("Needs investigation");expect(report).toContain("Compromise status: Unknown");expect(report).not.toContain("<script>");});
 it("never marks empty evidence safe",()=>{const f=fixture();f.findings=[];expect(evidenceReport(parseComparison(f),[],"pilot",created)).toContain("not evidence of safety");});
 it("shows denied, unavailable, and upload size errors distinctly",()=>{expect(evidenceError(403)).toContain("Access denied");expect(evidenceError(503)).toContain("No results have been inferred");expect(evidenceError(413)).toContain("upload size");});
});

const {auth,authorizeAgent,scopedFetch}=vi.hoisted(()=>({auth:vi.fn(),authorizeAgent:vi.fn(),scopedFetch:vi.fn()}));
vi.mock("@/lib/auth",()=>({auth}));
vi.mock("@/lib/agent-gateway",()=>({
 authorizeAgent,scopedFetch,GatewayError:class extends Error{constructor(public status:number,message:string){super(message)}},
 gatewayFailure:(err:any)=>Response.json({error:err.message},{status:err.status??502})
}));
import { GET } from "@/app/api/projects/[id]/evidence-report/[comparisonId]/route";
describe("authorized report route",()=>{
 const request=new Request("http://localhost/report");
 const params=Promise.resolve({id:"pilot",comparisonId:"compare-test"});
 beforeEach(()=>{auth.mockReset();authorizeAgent.mockReset();scopedFetch.mockReset();});
 it("refuses unauthenticated exports before collector access",async()=>{auth.mockResolvedValue(null);const r=await GET(request,{params});expect(r.status).toBe(401);expect(scopedFetch).not.toHaveBeenCalled();});
 it("generates an attachment from collector-sourced comparison and reviews",async()=>{auth.mockResolvedValue({user:{id:"viewer"}});authorizeAgent.mockResolvedValue({projectId:"pilot",userId:"viewer",role:"VIEWER"});scopedFetch.mockImplementation((path:string)=>Promise.resolve(Response.json(path.endsWith("dispositions")?{dispositions:[]}:fixture())));const r=await GET(request,{params});expect(r.status).toBe(200);expect(r.headers.get("content-disposition")).toContain("attachment");expect(await r.text()).toContain("frame(s) 6, 7, 8");expect(scopedFetch.mock.calls.length).toBe(2);});
 it("refuses report if current persisted dispositions unavailable",async()=>{auth.mockResolvedValue({user:{id:"viewer"}});authorizeAgent.mockResolvedValue({role:"VIEWER"});scopedFetch.mockImplementation((path:string)=>Promise.resolve(path.endsWith("dispositions")?new Response("",{status:503}):Response.json(fixture())));const r=await GET(request,{params});expect(r.status).toBe(503);expect(r.headers.get("content-disposition")).toBeNull();});
});
