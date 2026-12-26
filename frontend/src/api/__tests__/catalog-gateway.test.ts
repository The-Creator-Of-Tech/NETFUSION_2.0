import {describe,it,expect,vi,beforeEach} from "vitest";
import {NextRequest} from "next/server";
const mock=vi.hoisted(()=>({auth:vi.fn(),projectRole:vi.fn(),scopedFetch:vi.fn()}));
vi.mock("@/lib/auth",()=>({auth:mock.auth}));
vi.mock("@/lib/project-access",()=>({projectRole:mock.projectRole,canAccessProject:(role:string|null,op:string)=>!!role&&(op==="read"||role!=="VIEWER")}));
vi.mock("@/lib/agent-gateway",async original=>({...await original<typeof import("@/lib/agent-gateway")>(),scopedFetch:mock.scopedFetch}));
import {GET,POST} from "@/app/api/projects/[id]/catalog/[...path]/route";
const params=(path:string[],id="pilot")=>({params:Promise.resolve({id,path})});
const url="http://localhost/api/projects/pilot/catalog/";
const req=(path:string,query="")=>new NextRequest(url+path+query);
const metadata="?sha256="+"a".repeat(64)+"&acquired_at=2025-12-01T00%3A00%3A00Z&reviewed=yes";
const upload=(query=metadata,origin="http://localhost",type="application/octet-stream")=>new NextRequest(url+"import/nvd-cve"+query,{method:"POST",headers:{"Content-Type":type,Origin:origin},body:"{}"});
describe("reviewed catalog gateway",()=>{
 beforeEach(()=>{vi.resetAllMocks();vi.stubEnv("AUTH_URL","http://localhost");vi.stubEnv("NETFUSION_PROJECT_ID","pilot");mock.auth.mockResolvedValue({user:{id:"owner"}});mock.projectRole.mockResolvedValue("OWNER");mock.scopedFetch.mockImplementation(async()=>Response.json({total:0}));});
 it("requires authenticated project membership, and blocks other configured projects",async()=>{
  mock.auth.mockResolvedValue(null);expect((await GET(req("cve"),params(["cve"]))).status).toBe(401);
  mock.auth.mockResolvedValue({user:{id:"owner"}});mock.projectRole.mockResolvedValue(null);expect((await GET(req("cve"),params(["cve"]))).status).toBe(403);
  mock.projectRole.mockResolvedValue("OWNER");expect((await GET(req("cve"),params(["cve"],"other"))).status).toBe(409);expect(mock.scopedFetch).not.toHaveBeenCalled();
 });
 it("viewer may read but not import; cross-origin writes denied",async()=>{
  mock.projectRole.mockResolvedValue("VIEWER");expect((await GET(req("actors"),params(["actors"]))).status).toBe(200);
  mock.scopedFetch.mockClear();expect((await POST(upload(),params(["import","nvd-cve"]))).status).toBe(403);
  mock.projectRole.mockResolvedValue("OWNER");expect((await POST(upload(metadata,"https://elsewhere.test"),params(["import","nvd-cve"]))).status).toBe(403);
  expect(mock.scopedFetch).not.toHaveBeenCalled();
 });
 it("only exact route segments and approved query parameter names forwarded",async()=>{
  for(const path of [["legacy"],["cve",".."],["../cve"],["datasets","unknown","source"],["https://other.test"]])
   expect((await GET(req(path.join("/")),params(path))).status).toBe(404);
  expect((await GET(req("search","?kind=unknown"),params(["search"]))).status).toBe(400);
  expect((await GET(req("search","?q=foo&q=bar"),params(["search"]))).status).toBe(400);
  expect((await GET(req("search","?url=https://elsewhere.test"),params(["search"]))).status).toBe(400);
  expect((await GET(req("graph","?limit=31"),params(["graph"]))).status).toBe(400);
  expect(mock.scopedFetch).not.toHaveBeenCalled();
  expect((await GET(req("search","?q=a%20b&kind=actor"),params(["search"]))).status).toBe(200);
  expect(mock.scopedFetch.mock.calls[0][0]).toBe("/catalog/search?q=a+b&kind=actor");
 });
 it("bounds bytes, only accepted profile with reviewed metadata forwarded",async()=>{
  expect((await POST(upload(metadata+"&url=https://elsewhere.test"),params(["import","nvd-cve"]))).status).toBe(400);
  expect((await POST(upload("?sha256="+"a".repeat(64)),params(["import","nvd-cve"]))).status).toBe(422);
  expect((await POST(upload(metadata,"http://localhost","application/json"),params(["import","nvd-cve"]))).status).toBe(415);
  expect((await POST(upload(),params(["import","different"]))).status).toBe(404);
  const oversized=new NextRequest(url+"import/nvd-cve"+metadata,{method:"POST",headers:{"Content-Type":"application/octet-stream","Content-Length":String(64*1024*1024+1)},body:"{}"});
  expect((await POST(oversized,params(["import","nvd-cve"]))).status).toBe(413);
  expect(mock.scopedFetch).not.toHaveBeenCalled();
  expect((await POST(upload(),params(["import","nvd-cve"]))).status).toBe(200);
  const [path,scope,init]=mock.scopedFetch.mock.calls[0];
  expect(path).toMatch(/^\/catalog\/import\/nvd-cve\?/);expect(scope).toEqual({projectId:"pilot",userId:"owner",role:"OWNER"});
  expect(new TextDecoder().decode(init.body)).toBe("{}");
 });
 it("forwards verification refusal and checked source downloads without inventing success",async()=>{
  mock.scopedFetch.mockResolvedValue(Response.json({detail:"mismatch"},{status:409}));
  expect((await GET(req("cve"),params(["cve"]))).status).toBe(409);
  mock.scopedFetch.mockResolvedValue(new Response("{}",{headers:{"content-type":"application/octet-stream","content-disposition":"attachment; filename=verified.json"}}));
  const id="b".repeat(64),r=await GET(req("datasets/"+id+"/source"),params(["datasets",id,"source"]));
  expect(r.headers.get("content-disposition")).toContain("attachment");expect(await r.text()).toBe("{}");
 });
});

it("supports typed aggregate pagination up to the combined source caps",async()=>{
 vi.resetAllMocks();vi.stubEnv("AUTH_URL","http://localhost");vi.stubEnv("NETFUSION_PROJECT_ID","pilot");
 mock.auth.mockResolvedValue({user:{id:"owner"}});mock.projectRole.mockResolvedValue("OWNER");
 mock.scopedFetch.mockImplementation(async()=>Response.json({total:0}));
 expect((await GET(req("search","?offset=350000"),params(["search"]))).status).toBe(200);
 expect((await GET(req("graph","?offset=350000"),params(["graph"]))).status).toBe(200);
 expect((await GET(req("cve","?offset=150001"),params(["cve"]))).status).toBe(400);
 expect((await GET(req("search","?offset=450001"),params(["search"]))).status).toBe(400);
 expect((await GET(req("graph","?offset=400001"),params(["graph"]))).status).toBe(400);
});
