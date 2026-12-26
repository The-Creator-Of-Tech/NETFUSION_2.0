import {describe,expect,it} from "vitest";
import {checkPivotResult,pivotFromAlert,pivotUrl,validatePivotForm,PIVOT_PAGE,PIVOT_MAX_OFFSET} from "@/lib/telemetry-pivot";
import type {PivotForm} from "@/lib/telemetry-pivot";
const form:PivotForm={site_id:"site-1",kind:"ip",value:"2001:db8::1",start:"2026-01-01T00:00",end:"2026-01-01T01:00"};
const query=validatePivotForm(form);
const id="a".repeat(64);
function sample(){
 return {query:{...query,start:"2026-01-01T00:00:00.000000Z",end:"2026-01-01T01:00:00.000000Z"},hits:[{import_id:id,event:{id,kind:"connection",event_time:"2026-01-01T00:15:00.123456Z",site_id:"site-1",sensor_id:"sensor-1",src_ip:"2001:db8::1",dst_ip:"2001:db8::2",src_port:123,dst_port:443,transport:"tcp",attributes:{},source_refs:[{artifact_sha256:id,line_number:1,line_sha256:id,source:"zeek_conn"}]},matched_fields:["src_ip"]}],total:1,offset:0,limit:PIVOT_PAGE,searched_imports:2,coverage:{overall_complete:false,site_imports:2,matching_imports:1,matched_import_ids:[id],max_offset:PIVOT_MAX_OFFSET,events_in_window:3,malformed_records:1,unsupported_records:1,blank_records:0,duplicate_records:0,accepted_records:3,first_seen:"2026-01-01T00:00:00Z",last_seen:"2026-01-01T00:59:00Z"},limitations:["Imported coverage only"]};
}
describe("retrospective evidence pivot input and response guards",()=>{
 it("treats explicit field times as UTC and creates an exact ±15 minute alert window",()=>{
  expect(query.start).toBe("2026-01-01T00:00:00.000Z");
  expect(query.end).toBe("2026-01-01T01:00:00.000Z");
  expect(validatePivotForm(pivotFromAlert("site-1","192.0.2.10","2026-01-01T00:00:00.321Z"))).toMatchObject({start:"2025-12-31T23:45:00.321Z",end:"2026-01-01T00:15:00.321Z"});
 });
 it("rejects absent scope, invalid dates, nonpositive and oversized windows",()=>{
  for(const f of [{...form,site_id:""},{...form,start:"2026-02-31T00:00"},{...form,end:form.start},{...form,end:"2026-01-09T00:00"},{...form,value:" "},{...form,start:"2026-01-01T00:00+05:30"}])expect(()=>validatePivotForm(f)).toThrow();
 });
 it("encodes exact values without extra query params and rejects unsupported pagination",()=>{
  const url=new URL(pivotUrl("http://localhost/api/pilot",query,PIVOT_MAX_OFFSET));
  expect(url.pathname).toBe("/api/pilot/pivot");
  expect(url.searchParams.get("value")).toBe("2001:db8::1");
  expect(url.searchParams.get("limit")).toBe(String(PIVOT_PAGE));
  expect(()=>pivotUrl("/api",query,PIVOT_MAX_OFFSET+PIVOT_PAGE)).toThrow("Refine");
  expect(new URL(pivotUrl("http://localhost/api",query,0,1)).searchParams.get("limit")).toBe("1");
  expect(()=>pivotUrl("/api",query,0,20)).toThrow("page size");
 });
 it("accepts signed-reference-shaped matching results and real empty results while requiring explicit incomplete coverage",()=>{
  expect(checkPivotResult(sample(),query,0).total).toBe(1);
  expect(checkPivotResult({...sample(),limit:1},query,0,1).total).toBe(1);
  const empty=sample();expect(checkPivotResult({...empty,total:0,hits:[],coverage:{...empty.coverage,matching_imports:0,matched_import_ids:[]}},query,0).hits).toEqual([]);
  expect(()=>checkPivotResult({...sample(),coverage:{...sample().coverage,overall_complete:true}},query,0)).toThrow("Invalid or inconsistent");
  expect(()=>checkPivotResult({...sample(),hits:[]},query,0)).toThrow("Invalid or inconsistent");
 });
 it("rejects out-of-scope, out-of-window, broken refs and unknown match fields",()=>{
  for(const mutate of [(s:ReturnType<typeof sample>)=>{s.hits[0].event.site_id="site-2";},(s:ReturnType<typeof sample>)=>{s.hits[0].event.event_time="2027-01-01T00:00:00Z";},(s:ReturnType<typeof sample>)=>{s.hits[0].event.source_refs[0].line_sha256="bad";},(s:ReturnType<typeof sample>)=>{s.hits[0].matched_fields=["invented"];}]){
   const s=sample();mutate(s);expect(()=>checkPivotResult(s,query,0)).toThrow("Invalid or inconsistent");
  }
 });
});
