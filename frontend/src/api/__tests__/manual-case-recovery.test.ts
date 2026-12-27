import {beforeEach,describe,expect,it,vi} from "vitest";
const m=vi.hoisted(()=>({auth:vi.fn(),guard:vi.fn(),tx:vi.fn(),create:vi.fn(),find:vi.fn(),update:vi.fn(),get:vi.fn(),timeline:vi.fn(),list:vi.fn()}));
vi.mock("@/lib/auth",()=>({auth:m.auth}));
vi.mock("@/lib/project-access",()=>({guardProject:m.guard}));
vi.mock("@/lib/prisma",()=>({prisma:{manualCase:{findMany:m.list,findFirst:m.find},$transaction:m.tx}}));
import {manualCaseRoute,rejectCaseDeletion} from "@/lib/manual-cases";
const p={id:"pilot",caseId:"case-1"},date=new Date("2026-12-27T00:00:00Z");
let rows:any[];
const req=(method:string,body?:unknown)=>new Request("http://localhost/api/projects/pilot/workflow/cases",{method,...(body===undefined?{}:{body:JSON.stringify(body)})});
describe("manual case persistence contract",()=>{
 beforeEach(()=>{vi.resetAllMocks();rows=[];m.auth.mockResolvedValue({user:{id:"analyst"}});m.guard.mockResolvedValue(true);
 m.create.mockImplementation(async({data})=>{const r={...data,id:"case-1",status:"open",closedAt:null,createdAt:date,updatedAt:date};rows.push(r);return r;});
 m.find.mockImplementation(async({where})=>rows.find(r=>r.id===where.id&&r.projectId===where.projectId)??null);
 m.list.mockImplementation(async({where})=>rows.filter(r=>r.projectId===where.projectId));
 m.update.mockImplementation(async({where,data})=>{const r=rows.find(r=>r.id===where.id&&r.projectId===where.projectId&&r.updatedAt===where.updatedAt);if(!r)return {count:0};Object.assign(r,data);return {count:1};});
 m.get.mockImplementation(async({where})=>rows.find(r=>r.id===where.id));
 m.tx.mockImplementation(async fn=>fn({user:{findUnique:async()=>({name:"QA Analyst"})},manualCase:{create:m.create,findFirst:m.find,updateMany:m.update,findUniqueOrThrow:m.get},timelineEntry:{create:m.timeline}}));
 });
 it("persist create task, note and close/reopen with actor timeline",async()=>{
  expect((await manualCaseRoute(req("POST",{title:"QA",priority:"high"}),p,"create")).status).toBe(201);
  const task=await(await manualCaseRoute(req("POST",{title:"Review capture"}),p,"addTask")).json();
  const updated=await(await manualCaseRoute(req("PATCH",{status:"done"}),{...p,taskId:task.tasks[0].id},"updateTask")).json();expect(updated.tasks[0].status).toBe("done");
  const note=await(await manualCaseRoute(req("POST",{content:"QA note"}),p,"addNote")).json();expect(note.notes[0].authorId).toBe("analyst");
  expect(await(await manualCaseRoute(req("POST",{}),p,"close")).json()).toMatchObject({status:"closed",closedAt:expect.any(String)});
  expect(await(await manualCaseRoute(req("POST",{}),p,"reopen")).json()).toMatchObject({status:"reopened"});
  expect(await(await manualCaseRoute(req("GET"),p,"list")).json()).toMatchObject({total:1,cases:[{id:"case-1",tasks:[{status:"done"}]}]});expect(m.timeline).toHaveBeenCalledTimes(6);
 });
 it("denies anonymous and nonmember deletion before retention response",async()=>{
  m.auth.mockResolvedValueOnce(null);expect((await rejectCaseDeletion(req("DELETE"),"pilot")).status).toBe(401);
  m.guard.mockResolvedValueOnce(false);expect((await rejectCaseDeletion(req("DELETE"),"pilot")).status).toBe(403);
  expect((await rejectCaseDeletion(req("DELETE"),"pilot")).status).toBe(405);
  expect(m.tx).not.toHaveBeenCalled();
 });
 it("rejects viewer writes, cross project ID, spoofed actor and conflict",async()=>{
  m.guard.mockResolvedValueOnce(false);expect((await manualCaseRoute(req("POST",{title:"QA",priority:"low"}),p,"create")).status).toBe(403);
  await manualCaseRoute(req("POST",{title:"QA",priority:"low"}),p,"create");
  expect((await manualCaseRoute(req("PATCH",{status:"closed"}),{...p,id:"other"},"update")).status).toBe(404);
  expect((await manualCaseRoute(req("POST",{title:"QA",priority:"low",ownerId:"spoof"}),p,"create")).status).toBe(400);
  m.update.mockResolvedValueOnce({count:0});expect((await manualCaseRoute(req("PATCH",{status:"closed"}),p,"update")).status).toBe(409);
 });
});
