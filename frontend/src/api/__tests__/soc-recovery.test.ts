import {describe,it,expect} from "vitest";
import {endpointDraftQuery,makeEndpointCaseDraft} from "@/lib/endpoint-case-draft";
const archive="a".repeat(64),lead="b".repeat(64),artifact="c".repeat(64),line="d".repeat(64),event="e".repeat(64);
const fixture={archive_id:archive,mode:"offline_detection_preview",artifact_sha256:artifact,observations:[{id:lead,name:"Windows audit log cleared",rule_id:"NF-WIN-002",rule_version:2,computer:"qa",first_time:"2026-12-27T00:00:00Z",last_time:"2026-12-27T00:00:00Z",event_count:1,status:"review_required",evidence:[{event_id:event,source_ref:{artifact_sha256:artifact,line_number:1,line_sha256:line}}]}]};
describe("Exact endpoint evidence",()=>{
 it("returns the verified original source and not a threat verdict",()=>{const draft=makeEndpointCaseDraft(fixture,endpointDraftQuery(archive,lead),"qa");expect(draft.description).toContain(line);expect(draft.description).toContain("Not a confirmed incident");expect(draft.source).toContain(lead);});
 it("rejects forged or missing evidence",()=>{expect(()=>endpointDraftQuery([archive],lead)).toThrow();expect(()=>makeEndpointCaseDraft({...fixture,archive_id:event},endpointDraftQuery(archive,lead),"qa")).toThrow();const changed=structuredClone(fixture);changed.observations[0].evidence[0].source_ref.artifact_sha256=line;expect(()=>makeEndpointCaseDraft(changed,endpointDraftQuery(archive,lead),"qa")).toThrow();});
});

import {deliveryStatus} from "@/lib/source-freshness";
describe("Archive delivery is not heartbeat",()=>{
 it("evaluates receipt independent of event time and rejects unproven timestamps",()=>{
  const now=Date.parse("2026-12-27T12:00:00Z"),start="2026-12-27T11:00:00Z";
  expect(deliveryStatus(true,start,null,15,now)).toBe("late_first_delivery");
  expect(deliveryStatus(true,start,"2026-12-27T11:55:00Z",15,now)).toBe("archive_received");
  expect(deliveryStatus(true,start,"2027-01-01T00:00:00Z",15,now)).toBe("unknown");
 });
});
