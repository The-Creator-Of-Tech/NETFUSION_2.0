import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
const findUnique=vi.hoisted(()=>vi.fn());
vi.mock("@/lib/prisma",()=>({prisma:{project:{findUnique}}}));
import { projectRole, guardProject, canAccessProject } from "@/lib/project-access";
import { authorizeAgent, agentURL, boundedBody, readBoundedJson, gatewayFailure, scopedFetch, serviceHeaders, validatePayloadScope, rejectCrossOrigin } from "@/lib/agent-gateway";
import { allowLoginAttempt, recordSuccessfulLogin } from "@/lib/login-limit";
describe("project isolation, service handoff and safe defaults",()=>{
 beforeEach(()=>{findUnique.mockReset();vi.stubEnv("NETFUSION_PROJECT_ID","pilot");vi.stubEnv("NETFUSION_BACKEND_URL","http://agent:8000");vi.stubEnv("NETFUSION_SERVICE_TOKEN","a".repeat(32));});
 afterEach(()=>{vi.unstubAllEnvs();vi.unstubAllGlobals();});
 it("rejects nonmember even when project exists",async()=>{
   findUnique.mockResolvedValue({ownerId:"other",members:[]});
   expect(await guardProject("pilot","stranger")).toBe(false);
   await expect(authorizeAgent("pilot","stranger")).rejects.toMatchObject({status:403});
 });
 it("permits viewer read but not write",async()=>{
   findUnique.mockResolvedValue({ownerId:"other",members:[{role:"VIEWER"}]});
   expect(await guardProject("pilot","viewer","read")).toBe(true);
   expect(await guardProject("pilot","viewer","write")).toBe(false);
   await expect(authorizeAgent("pilot","viewer","POST")).rejects.toMatchObject({status:403});
 });
 it("checks true owner and blocks other pilot project",async()=>{
   findUnique.mockResolvedValue({ownerId:"owner",members:[]});
   expect(await projectRole("pilot","owner")).toBe("OWNER");
   expect(await authorizeAgent("pilot","owner","POST")).toEqual({projectId:"pilot",userId:"owner",role:"OWNER"});
   await expect(authorizeAgent("another","owner")).rejects.toMatchObject({status:409});
 });
 it("rejects query/body scope mismatch and external redirects",()=>{
  expect(()=>agentURL("/scan?project_id=other","pilot")).toThrow("Project mismatch");
  expect(()=>agentURL("//evil.example","pilot")).toThrow("Invalid collector path");
  expect(()=>validatePayloadScope({projectId:"other"},"pilot")).toThrow("Project mismatch");
 });
 it("uses only server-supplied token and identity",async()=>{
  const scope={projectId:"pilot",userId:"owner",role:"OWNER" as const};
  const fetcher=vi.fn().mockResolvedValue(new Response("{}"));vi.stubGlobal("fetch",fetcher);
  await scopedFetch("/capture/analyze",scope,{headers:{"Authorization":"evil","X-NetFusion-Project":"evil"}});
  const headers=fetcher.mock.calls[0][1].headers as Headers;
  expect(headers.get("Authorization")).toBe("Bearer "+"a".repeat(32));
  expect(headers.get("X-NetFusion-Project")).toBe("pilot");expect(headers.get("X-NetFusion-User")).toBe("owner");
  vi.stubEnv("NETFUSION_SERVICE_TOKEN","");
  expect(()=>serviceHeaders(scope)).toThrow("not configured");
 });
 it("bounds request before collector call",async()=>{
  const request=new Request("http://localhost",{method:"POST",body:"abcdef"});
  await expect(boundedBody(request,5)).rejects.toMatchObject({status:413});
 });
 it("rejects invalid or oversized JSON before database work",async()=>{
  const post=(body:string,headers:Record<string,string>={"Content-Type":"application/json"})=>new Request("http://localhost/api/projects",{method:"POST",headers,body});
  await expect(readBoundedJson(post('{"name":"ok"}'))).resolves.toEqual({name:"ok"});
  for(const body of ["not JSON","null","[]","123"])await expect(readBoundedJson(post(body))).rejects.toMatchObject({status:400});
  await expect(readBoundedJson(post('{}',{"Content-Type":"text/plain"}))).rejects.toMatchObject({status:415});
  await expect(readBoundedJson(post('{"name":"too big"}'),8)).rejects.toMatchObject({status:413});
  await expect(boundedBody(post('{}',{"Content-Length":"invalid"}),128)).rejects.toMatchObject({status:400});
 });
 it("rejects cross-origin writes",()=>{
  vi.stubEnv("AUTH_URL","http://localhost");
  expect(()=>rejectCrossOrigin(new Request("http://localhost",{method:"POST",headers:{Origin:"https://evil.example"}}))).toThrow("Cross-origin");
 });
 it("allows repeated verified logins without weakening the failed-attempt cap",()=>{
  const owner="verified@example.com", other="other@example.com";
  // More than ten successful logins in one window must remain possible.
  for(let i=0;i<20;i++){
   expect(allowLoginAttempt(owner,1_000)).toBe(true);
   recordSuccessfulLogin(" VERIFIED@example.com ");
  }
  // A successful login for another identity cannot clear the failed budget.
  for(let i=0;i<10;i++)expect(allowLoginAttempt(other,1_000)).toBe(true);
  recordSuccessfulLogin(owner);
  expect(allowLoginAttempt(other,1_000)).toBe(false);
 });
 it("does not permit unlimited login attempts",()=>{
  for(let i=0;i<10;i++)expect(allowLoginAttempt("audit@example.com",1000)).toBe(true);
  expect(allowLoginAttempt("audit@example.com",1000)).toBe(false);
  expect(allowLoginAttempt("audit@example.com",601001)).toBe(true);
 });
});
