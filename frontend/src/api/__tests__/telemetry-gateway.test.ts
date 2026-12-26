import {beforeEach,describe,expect,it,vi} from "vitest";
const mock=vi.hoisted(()=>({auth:vi.fn(),authorize:vi.fn(),read:vi.fn(),forward:vi.fn()}));
vi.mock("@/lib/auth",()=>({auth:mock.auth}));
vi.mock("@/lib/agent-gateway",async(importOriginal)=>({...await importOriginal<typeof import("@/lib/agent-gateway")>(),authorizeAgent:mock.authorize,boundedBody:mock.read,scopedFetch:mock.forward}));
import {POST,GET,PUT} from "@/app/api/projects/[id]/telemetry/[...path]/route";
import {GatewayError} from "@/lib/agent-gateway";
const params=(path:string[])=>({params:Promise.resolve({id:"pilot",path})});
const upload=()=>new Request("http://localhost/api/projects/pilot/telemetry/import",{method:"POST",headers:{"Content-Type":"multipart/form-data; boundary=fixture"},body:"fixture"});
describe("telemetry intake admission and scope",()=>{
 beforeEach(()=>{vi.resetAllMocks();mock.auth.mockResolvedValue({user:{id:"owner"}});mock.authorize.mockResolvedValue({userId:"owner",projectId:"pilot",role:"OWNER"});mock.forward.mockImplementation(async()=>Response.json({ok:true}));mock.read.mockResolvedValue(new Uint8Array([1]));});
 it("rejects anonymous, unauthorized, unsupported and cross-origin before buffering",async()=>{
  mock.auth.mockResolvedValueOnce(null);expect((await POST(upload(),params(["import"]))).status).toBe(401);
  mock.authorize.mockRejectedValueOnce(new GatewayError(403,"denied"));expect((await POST(upload(),params(["import"]))).status).toBe(403);
  expect((await POST(upload(),params(["unsupported"]))).status).toBe(404);
  expect((await POST(new Request("http://localhost/api/projects/pilot/telemetry/import",{method:"POST",headers:{"Origin":"https://example.invalid","Content-Type":"multipart/form-data; boundary=fixture"},body:"fixture"}),params(["import"]))).status).toBe(403);
  expect(mock.read).not.toHaveBeenCalled();expect(mock.forward).not.toHaveBeenCalled();
 });
 it("rejects a third concurrent upload before buffering and releases slots",async()=>{
  const resolve:Array<(value:Uint8Array)=>void>=[];
  mock.read.mockImplementation(()=>new Promise<Uint8Array>(done=>resolve.push(done)));
  const a=POST(upload(),params(["import"]));const b=POST(upload(),params(["import"]));
  await vi.waitFor(()=>expect(resolve).toHaveLength(2));
  const busy=await POST(upload(),params(["import"]));expect(busy.status).toBe(429);expect(mock.read).toHaveBeenCalledTimes(2);
  resolve.forEach(done=>done(new Uint8Array([1])));expect((await a).status).toBe(200);expect((await b).status).toBe(200);
  mock.read.mockResolvedValue(new Uint8Array([2]));expect((await POST(upload(),params(["import"]))).status).toBe(200);
 });
 it("allows exact read-only pivot through the authorized project boundary",async()=>{
  const scope={userId:"owner",projectId:"pilot",role:"VIEWER"};
  mock.authorize.mockResolvedValue(scope);
  const qs="?site_id=lab-a&kind=ip&value=2001%3Adb8%3A%3A1&start=2026-01-01T00%3A00%3A00Z&end=2026-01-01T01%3A00%3A00Z&offset=0&limit=50";
  const url="http://localhost/api/projects/pilot/telemetry/pivot"+qs;
  mock.auth.mockResolvedValueOnce(null);
  expect((await GET(new Request(url),params(["pivot"]))).status).toBe(401);
  mock.authorize.mockRejectedValueOnce(new GatewayError(403,"denied"));
  expect((await GET(new Request(url),params(["pivot"]))).status).toBe(403);
  expect((await POST(new Request(url,{method:"POST"}),params(["pivot"]))).status).toBe(404);
  expect((await PUT(new Request(url,{method:"PUT"}),params(["pivot"]))).status).toBe(404);
  expect(mock.forward).not.toHaveBeenCalled();
  expect((await GET(new Request(url),params(["pivot"]))).status).toBe(200);
  expect(mock.authorize).toHaveBeenLastCalledWith("pilot","owner","GET");
  expect(mock.forward).toHaveBeenCalledWith("/telemetry/pivot"+qs,scope,expect.objectContaining({method:"GET",body:undefined}));
  expect(mock.read).not.toHaveBeenCalled();
 });
 it("rejects path traversal and unknown endpoints",async()=>{
  const req=new Request("http://localhost/api/projects/pilot/telemetry/imports");
  expect((await GET(req,params(["imports","..","foo"]))).status).toBe(404);
  expect(mock.forward).not.toHaveBeenCalled();
 });
});
