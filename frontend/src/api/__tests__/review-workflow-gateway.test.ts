import { beforeEach, describe, expect, it, vi } from "vitest";
const mock=vi.hoisted(()=>({auth:vi.fn(),authorize:vi.fn(),forward:vi.fn()}));
vi.mock("@/lib/auth",()=>({auth:mock.auth}));
vi.mock("@/lib/agent-gateway",async(importOriginal)=>({...await importOriginal<typeof import("@/lib/agent-gateway")>(),authorizeAgent:mock.authorize,scopedFetch:mock.forward}));
import {GatewayError} from "@/lib/agent-gateway";
import {GET,POST,PUT} from "@/app/api/projects/[id]/review-workflow/[...path]/route";
const ID="abcdef0123456789abcdef0123456789";
const context=(path:string[])=>({params:Promise.resolve({id:"project",path})});
const req=(path:string[],method="GET",value?:unknown,headers:Record<string,string>={})=>new Request("http://localhost/api/projects/project/review-workflow/"+path.join("/"),{method,headers:{"Content-Type":"application/json",...headers},...(value===undefined?{}:{body:JSON.stringify(value)})});
describe("strict human review workflow gateway",()=>{
  beforeEach(()=>{vi.resetAllMocks();mock.auth.mockResolvedValue({user:{id:"actor"}});mock.authorize.mockResolvedValue({userId:"actor",projectId:"project",role:"OWNER"});mock.forward.mockImplementation(async()=>Response.json({ok:true}));});
  it("authenticates and checks project write permission before proxying",async()=>{
    mock.auth.mockResolvedValueOnce(null);
    expect((await GET(req(["dashboard"]),context(["dashboard"]))).status).toBe(401);
    mock.authorize.mockRejectedValueOnce(new GatewayError(403,"denied"));
    expect((await POST(req(["playbooks"],"POST",{title:"draft",steps:["review"]}),context(["playbooks"]))).status).toBe(403);
    expect((await POST(req(["automations",ID,"run"],"POST",{comparison_id:"x"},{Origin:"https://example.invalid"}),context(["automations",ID,"run"]))).status).toBe(403);
    expect(mock.forward).not.toHaveBeenCalled();
  });
  it("rejects unlisted paths, traversal, legacy action names, unsupported methods and extra query parameters",async()=>{
    for(const path of [["executions",".."],["automations",ID,"execute"],["playbooks",ID,"shell"],["executions",ID,"tasks","13"]]){
      expect((await POST(req(path,"POST",{}),context(path))).status).toBe(404);
    }
    expect((await GET(req(["rules","evaluate"]),context(["rules","evaluate"]))).status).toBe(404);
    expect((await PUT(req(["rules",ID],"PUT",{}),context(["rules",ID]))).status).toBe(404);
    expect((await GET(new Request("http://localhost/api/projects/project/review-workflow/dashboard?projectId=other"),context(["dashboard"]))).status).toBe(404);
    expect(mock.forward).not.toHaveBeenCalled();
  });
  it("forwards only authorized exact routes, correct method and bounded JSON objects",async()=>{
    const scope={userId:"actor",projectId:"project",role:"OWNER"};
    mock.authorize.mockResolvedValueOnce(scope);
    expect((await GET(req(["executions",ID]),context(["executions",ID]))).status).toBe(200);
    expect(mock.forward).toHaveBeenLastCalledWith("/review-workflow/executions/"+ID,scope,{method:"GET"});
    const path=["playbooks",ID,"approve"],value={revision:1,digest:"a".repeat(64)};
    expect((await POST(req(path,"POST",value),context(path))).status).toBe(200);
    expect(mock.forward).toHaveBeenLastCalledWith("/review-workflow/"+path.join("/"),scope,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(value)});
    expect((await POST(req(["playbooks"],"POST",["bad"]),context(["playbooks"]))).status).toBe(400);
    expect((await POST(req(["playbooks"],"POST",{title:"x".repeat(17000)}),context(["playbooks"]))).status).toBe(413);
    expect((await POST(req(["playbooks"],"POST",{},{"Content-Type":"text/plain"}),context(["playbooks"]))).status).toBe(415);
  });
});
