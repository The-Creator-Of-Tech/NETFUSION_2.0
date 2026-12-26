import {beforeEach,describe,expect,it,vi} from "vitest";
const mock=vi.hoisted(()=>({auth:vi.fn(),authorize:vi.fn(),read:vi.fn(),forward:vi.fn()}));
vi.mock("@/lib/auth",()=>({auth:mock.auth}));
vi.mock("@/lib/agent-gateway",async(original)=>({...await original<typeof import("@/lib/agent-gateway")>(),authorizeAgent:mock.authorize,boundedBody:mock.read,scopedFetch:mock.forward}));
import {GET,POST} from "@/app/api/projects/[id]/captures/[...path]/route";
import {GatewayError} from "@/lib/agent-gateway";
const sha="a".repeat(64),sid="b".repeat(32);
const params=(...path:string[])=>({params:Promise.resolve({id:"pilot",path})});
const url=(path:string)=>"http://localhost/api/projects/pilot/captures/"+path;
const upload=()=>new Request(url("import"),{method:"POST",headers:{"Content-Type":"multipart/form-data; boundary=fixture"},body:"fixture"});
const start=()=>new Request(url("live/start"),{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
describe("immutable capture workbench gateway",()=>{
 const scope={userId:"owner",projectId:"pilot",role:"OWNER"};
 beforeEach(()=>{vi.resetAllMocks();mock.auth.mockResolvedValue({user:{id:"owner"}});mock.authorize.mockResolvedValue(scope);mock.read.mockResolvedValue(new Uint8Array([123,125]));mock.forward.mockImplementation(async()=>Response.json({ok:true}));});
 it("rejects unauthenticated, unauthorized, cross-origin and mutable legacy operations before buffering",async()=>{
  mock.auth.mockResolvedValueOnce(null);expect((await POST(upload(),params("import"))).status).toBe(401);
  mock.authorize.mockRejectedValueOnce(new GatewayError(403,"denied"));expect((await POST(start(),params("live","start"))).status).toBe(403);
  expect((await POST(new Request(url("import"),{method:"POST",headers:{Origin:"https://invalid.example","Content-Type":"multipart/form-data; boundary=x"},body:"x"}),params("import"))).status).toBe(403);
  expect((await GET(new Request(url("pcap/packets")),params("pcap","packets"))).status).toBe(404);
  expect((await POST(start(),params("live","start","../bad"))).status).toBe(404);
  expect(mock.read).not.toHaveBeenCalled();expect(mock.forward).not.toHaveBeenCalled();
 });
 it("forwards exact verified read paths only, rejects query or segment injection",async()=>{
  const viewer={...scope,role:"VIEWER"};mock.authorize.mockResolvedValue(viewer);
  expect((await GET(new Request(url("captures/"+sha+"/frames?offset=5&limit=10")),params("captures",sha,"frames"))).status).toBe(200);
  expect(mock.forward).toHaveBeenLastCalledWith("/capture-workbench/captures/"+sha+"/frames?offset=5&limit=10",viewer,expect.objectContaining({method:"GET",body:undefined}));
  expect((await GET(new Request(url("captures/"+sha+"/traffic")),params("captures",sha,"traffic"))).status).toBe(200);
  expect((await GET(new Request(url("captures/"+sha+"/download")),params("captures",sha,"download"))).status).toBe(200);
  expect((await GET(new Request(url("captures/"+sha+"/history")),params("captures",sha,"history"))).status).toBe(200);
  expect((await GET(new Request(url("captures/"+sha+"/frames?limit=50&limit=100")),params("captures",sha,"frames"))).status).toBe(400);
  expect((await GET(new Request(url("captures/"+sha+"/traffic?projectId=other")),params("captures",sha,"traffic"))).status).toBe(400);
  expect((await GET(new Request(url("captures/"+sha+"/traffic")),params("captures",sha+"/traffic"))).status).toBe(404);
  expect(mock.read).not.toHaveBeenCalled();
 });
 it("forwards bounded typed start and body-free cancel; denies unsupported writes",async()=>{
  expect((await POST(start(),params("live","start"))).status).toBe(200);
  expect(mock.read).toHaveBeenCalledWith(expect.any(Request),4096);
  expect(mock.forward).toHaveBeenLastCalledWith("/capture-workbench/live/start",scope,expect.objectContaining({method:"POST",body:"{}"}));
  expect((await POST(new Request(url("live/"+sid+"/cancel"),{method:"POST"}),params("live",sid,"cancel"))).status).toBe(200);
  expect((await POST(start(),params("captures",sha,"traffic"))).status).toBe(404);
  expect((await POST(new Request(url("live/start"),{method:"POST",body:"bad"}),params("live","start"))).status).toBe(415);
  expect((await POST(new Request(url("live/start?filter=raw"),{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"}),params("live","start"))).status).toBe(400);
 });
 it("limits simultaneous multipart intake before upload buffering",async()=>{
  const resolve:Array<(bytes:Uint8Array)=>void>=[];
  mock.read.mockImplementation(()=>new Promise<Uint8Array>(done=>resolve.push(done)));
  const one=POST(upload(),params("import")),two=POST(upload(),params("import"));
  await vi.waitFor(()=>expect(resolve).toHaveLength(2));
  expect((await POST(upload(),params("import"))).status).toBe(429);
  resolve.forEach(done=>done(new Uint8Array([1])));
  expect((await one).status).toBe(200);expect((await two).status).toBe(200);
  mock.read.mockResolvedValue(new Uint8Array([1]));
  expect((await POST(upload(),params("import"))).status).toBe(200);
 });
});
