import {describe,it,expect} from "vitest";
import {collectPacketIdentity} from "@/lib/packet-identity";
import {alertDraftQuery,makeAlertCaseDraft} from "@/lib/alert-case-draft";
import {applyReadiness,emptyHealth} from "@/lib/readiness";
describe("evidence-grounded recovery",()=>{
 it("only associates paired same-scope name and exact host snapshot",()=>{
   const ip="192.0.2.1",scope={section:0,interface:0,vlan_ids:[]},dns=[{name:"verified.example.test",status:"resolved",answers:[ip],frame_numbers:[1,2],capture_scope:scope},{name:"different scope",status:"resolved",answers:[ip],frame_numbers:[3,4],capture_scope:{...scope,interface:1}}];
   const r=collectPacketIdentity(ip,"02:00:00:00:00:01",scope,dns,{mode:"host",host_name:"qa-host",scope:[ip+"/32"]});
   expect(r.hostName).toBe("qa-host");expect(r.dnsNames).toHaveLength(1);expect(collectPacketIdentity(ip,null,scope,dns,{mode:"sensor",host_name:"unknown",scope:[ip+"/32"]}).hostName).toBeNull();
 });
 it("validates exact alert artifact and line reference",()=>{
   const id="a".repeat(64),alert="b".repeat(64),sha="c".repeat(64),line="d".repeat(64),refs=alertDraftQuery(id,alert,"0");
   const fixture={case_id:"e".repeat(64),imports:[{id,artifact:{sha256:sha,source:"suricata_eve"}}],alerts:[{id:alert,kind:"alert",attributes:{signature:"QA alert"},source_refs:[{source:"suricata_eve",artifact_sha256:sha,line_sha256:line,line_number:1}]}]};
   const draft=makeAlertCaseDraft(fixture,refs,"project");expect(draft.description).toContain(line);expect(draft.description).toContain("Not a confirmed incident");
   expect(()=>makeAlertCaseDraft({...fixture,alerts:[]},refs,"project")).toThrow();expect(()=>alertDraftQuery([id,id],alert,"0")).toThrow();
 });
 it("reports missing optional scanner without false backend failure",()=>{
   expect(applyReadiness(emptyHealth(),false,{status:"degraded",checks:{persistence:true,writable_evidence:true,tshark:true,nmap:false},scan_scope_configured:false})).toMatchObject({backend:"degraded",repositoryServer:"healthy",nmap:"unhealthy",scanScope:"unhealthy"});
 });
});
