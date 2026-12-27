import {describe,expect,it} from "vitest";
import {createHash} from "node:crypto";
import {buildCaseHandoffSelection,caseEvidencePath,caseEvidenceSourceHref,endpointCaseEvidence,readCaseEvidenceList,readCaseHandoffEnvelope,singleArchiveCaseEvidence} from "@/lib/case-handoff-ui";
const a="a".repeat(64),b="b".repeat(64),c="c".repeat(64),d="d".repeat(64);
const first="11111111-1111-4111-8111-111111111111",second="22222222-2222-4222-8222-222222222222";
const fixture={id:first,sourceType:"sensor_alert",archiveId:a,observationId:b,offset:50,createdAt:"2026-12-27T00:00:00Z",observationLabel:"Fixture observation",sourceRefs:[{artifactSha256:c,lineNumber:1,lineSha256:d}],sourceFormat:"suricata_eve",sourceScope:{siteId:"test",sensorId:"sensor-a"},observedTime:"2026-12-27T00:00:00Z",sourceSchema:"retained-v1",ruleVersion:null,verification:"source_reverified"};
describe("verified case attachment UI contract",()=>{
 it("only derives a descriptor from an already validated single-archive selection",()=>{
  expect(singleArchiveCaseEvidence({ids:[a],alert:b,offset:50})).toEqual({sourceType:"sensor_alert",archiveId:a,observationId:b,offset:50});
  expect(singleArchiveCaseEvidence({ids:[a,c],alert:b,offset:50})).toBeUndefined();
  expect(singleArchiveCaseEvidence({ids:[a],alert:b,offset:-1})).toBeUndefined();
  expect(singleArchiveCaseEvidence({ids:[a],alert:b,offset:1})).toBeUndefined();
  expect(singleArchiveCaseEvidence({ids:[a],alert:b,offset:25050})).toBeUndefined();
  expect(endpointCaseEvidence({archive:a,lead:b})).toEqual({sourceType:"windows_rule",archiveId:a,observationId:b,offset:0});
  expect(()=>endpointCaseEvidence({archive:"forged",lead:b})).toThrow();
 });
 it("rejects unavailable, duplicate and unverified attachments; keeps metadata only",()=>{
  expect(readCaseEvidenceList({attachments:[]})).toEqual([]);
  expect(()=>readCaseEvidenceList({})).toThrow();
  expect(()=>readCaseEvidenceList({attachments:[{...fixture,verification:"unknown"}]})).toThrow();
  expect(()=>readCaseEvidenceList({attachments:[fixture,fixture]})).toThrow();
  expect(()=>readCaseEvidenceList({attachments:[{...fixture,sourceRefs:[{artifactSha256:c,lineNumber:0,lineSha256:d}]}]})).toThrow();
  const rows=readCaseEvidenceList({attachments:[{...fixture,raw:"secret body",serviceToken:"never include"}]});
  expect(rows).toEqual([fixture]);
  expect(caseEvidenceSourceHref("project",rows[0])).toBe(`/dashboard/projects/project/telemetry?ids=${a}&alert=${b}&offset=50`);
  expect(caseEvidencePath("project/id","case/id","handoff")).toBe("/api/projects/project%2Fid/workflow/cases/case%2Fid/handoff");
 });
 it("exports only deliberate current selections; narrative is off by default",()=>{
  const rows=readCaseEvidenceList({attachments:[fixture,{...fixture,id:second}]});
  expect(buildCaseHandoffSelection(rows,new Set([second]))).toEqual({attachmentIds:[second],includeNarrative:false});
  expect(buildCaseHandoffSelection(rows,new Set([first]),true)).toEqual({attachmentIds:[first],includeNarrative:true});
  expect(()=>buildCaseHandoffSelection(rows,new Set())).toThrow();
  expect(()=>buildCaseHandoffSelection(rows,new Set([first,"unknown"]))).toThrow();
 });
 it("preserves exact manifest bytes; refuses a tampered digest and strips envelope extras",async()=>{
  const manifestJson='{"title":"fixture café", "attachments": []}\n';
  const manifestSha256=createHash("sha256").update(manifestJson).digest("hex");
  const envelope={format:"netfusion-case-handoff-v1",manifestJson,manifestSha256};
  expect(await readCaseHandoffEnvelope({...envelope,raw:"not allowed"})).toEqual(envelope);
  await expect(readCaseHandoffEnvelope({...envelope,manifestJson:manifestJson.trim()})).rejects.toThrow("integrity mismatch");
  await expect(readCaseHandoffEnvelope({...envelope,format:"other"})).rejects.toThrow("Invalid");
 });
 it("rejects extra data or unsought selection despite a valid checksum",async()=>{
  const manifest={schemaVersion:1,caseId:"case-1",generatedAt:"2026-12-27T00:00:00Z",originAuthenticity:"unknown",rawIncluded:false,verificationScope:"hash consistency against separately supplied original artifacts; no source authentication",narrative:null,attachments:[fixture]};
  const envelope=(v:unknown)=>{const manifestJson=JSON.stringify(v);return {format:"netfusion-case-handoff-v1",manifestJson,manifestSha256:createHash("sha256").update(manifestJson).digest("hex")};};
  const expected={caseId:"case-1",attachmentIds:[first],includeNarrative:false,preview:readCaseEvidenceList({attachments:[fixture]})};
  await expect(readCaseHandoffEnvelope(envelope(manifest),expected)).resolves.toMatchObject({format:"netfusion-case-handoff-v1"});
  await expect(readCaseHandoffEnvelope(envelope({...manifest,attachments:[{...fixture,raw:"private"}]}),expected)).rejects.toThrow("Unexpected handoff selection");
  await expect(readCaseHandoffEnvelope(envelope({...manifest,attachments:[{...fixture,observationLabel:"changed"}]}),expected)).rejects.toThrow("Evidence preview changed");
  await expect(readCaseHandoffEnvelope(envelope({...manifest,narrative:{title:"private",description:"private",label:"analyst judgment; not verified truth"}}),expected)).rejects.toThrow("Narrative inclusion not selected");
  await expect(readCaseHandoffEnvelope(envelope(manifest),{...expected,attachmentIds:[second]})).rejects.toThrow("Unexpected handoff selection");
 });

});
