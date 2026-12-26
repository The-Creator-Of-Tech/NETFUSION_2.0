export type CollectorIntegrity={scheme:"HMAC-SHA256-v1";signature:string};
export type ReviewStatus = "unreviewed" | "benign" | "needs_investigation";
export type EvidenceRef = { artifact_sha256: string; frame_numbers: number[]; source: "baseline" | "current" };
export type Artifact = { sha256: string; packet_count: number; filename: string; coverage: Record<string, unknown>;time_range_ns?:{earliest:string|null;latest:string|null};interfaces?:{section:number;interface:number;link_type?:0|1}[] };
export type ObservationKind = "new_service" | "new_dns_resolution" | "dns_failure" | "unanswered_syn";
export type Observation = { id: string; kind: ObservationKind; title: string; severity: "info" | "review"; status: "observed"; explanation: string; evidence: EvidenceRef[]; details: Record<string, unknown> };
export type ObservationSet = { services: Record<string, unknown>[]; dns: Record<string, unknown>[]; pending_syn: Record<string, unknown>[]; flows?: Record<string, unknown>[] };
export type Comparison = { comparison_id: string; created_at: string; engine_version?: string; source: "offline-pcap"; baseline: Artifact; current: Artifact; findings: Observation[]; observations: { baseline: ObservationSet; current: ObservationSet }; limitations: string[]; compromised: "unknown";created_by?:string;integrity?:CollectorIntegrity };
export type Disposition = { finding_id: string; status: ReviewStatus; note: string; updated_at: string; actor: string;integrity?:CollectorIntegrity;previous_signature?:string };
export type ComparisonSummary = { comparison_id: string; created_at: string; baseline?: Artifact; current?: Artifact; findings_count?: number };
const KINDS = new Set<ObservationKind>(["new_service","new_dns_resolution","dns_failure","unanswered_syn"]);
const STATES = new Set<ReviewStatus>(["unreviewed","benign","needs_investigation"]);
export const labels: Record<ObservationKind,string> = {new_service:"New observed service",new_dns_resolution:"New DNS resolution",dns_failure:"Unresolved DNS request",unanswered_syn:"Unanswered SYN"};
export const reviewLabels: Record<ReviewStatus,string>={unreviewed:"Unreviewed",benign:"Benign (analyst)",needs_investigation:"Needs investigation"};
export const validEvidenceID=(value:unknown):value is string=>typeof value==="string" && /^[a-zA-Z0-9_-]{1,128}$/.test(value);
const record=(x:unknown): x is Record<string,unknown>=>!!x && typeof x==="object"&&!Array.isArray(x);
const sha=(x:unknown):x is string=>typeof x==="string"&&/^[a-f0-9]{64}$/i.test(x);
const date=(x:unknown):x is string=>typeof x==="string"&&Number.isFinite(Date.parse(x));
const integer=(x:unknown):x is number=>typeof x==="number"&&Number.isSafeInteger(x)&&x>=0;
const string=(x:unknown):x is string=>typeof x==="string";
const signedEngine=(x:unknown)=>x==="netfusion-offline-evidence-v2"||x==="netfusion-offline-evidence-v3"||x==="netfusion-offline-evidence-v4";
function integrity(x:unknown):x is CollectorIntegrity{return record(x)&&x.scheme==="HMAC-SHA256-v1"&&sha(x.signature);}
function timestamp(x:unknown){return x===null||typeof x==="string"&&/^-?\d{1,24}$/.test(x);}
function artifact(x:unknown):x is Artifact{return record(x)&&sha(x.sha256)&&integer(x.packet_count)&&string(x.filename)&&record(x.coverage)&&(x.time_range_ns===undefined||record(x.time_range_ns)&&timestamp(x.time_range_ns.earliest)&&timestamp(x.time_range_ns.latest))&&(x.interfaces===undefined||Array.isArray(x.interfaces)&&x.interfaces.every(i=>record(i)&&integer(i.section)&&integer(i.interface)&&(i.link_type===undefined||i.link_type===0||i.link_type===1)));}
/** Exact nanoseconds remain in the evidence source. This presents a UTC timestamp at millisecond precision plus raw epoch ns. */
export function timestampLabel(value:string|null|undefined):string{
 if(value===null||value===undefined)return "Not recorded";
 try{const ns=BigInt(value),ms=ns/BigInt(1000000);const d=new Date(Number(ms));return Number.isFinite(d.getTime())?`${d.toISOString()} (epoch ns ${value})`:`Epoch ns ${value}`;}catch{return "Not recorded";}
}
function observationSet(x:unknown):x is ObservationSet{return record(x)&&["services","dns","pending_syn"].every(k=>Array.isArray(x[k])&&(x[k] as unknown[]).every(record))&&(x.flows===undefined||Array.isArray(x.flows)&&x.flows.every(record));}
export function parseComparison(value:unknown):Comparison {
 if(!record(value)||!validEvidenceID(value.comparison_id)||!date(value.created_at)||value.source!=="offline-pcap"||!artifact(value.baseline)||!artifact(value.current)||value.compromised!=="unknown"||!Array.isArray(value.findings)||!Array.isArray(value.limitations)||!value.limitations.every(string)||!record(value.observations)||!observationSet(value.observations.baseline)||!observationSet(value.observations.current)) throw new Error("Invalid or unsupported evidence response. Nothing was inferred.");
 if(value.integrity!==undefined&&!integrity(value.integrity))throw new Error("Invalid collector integrity metadata.");
 if(signedEngine(value.engine_version)&&(!integrity(value.integrity)||!string(value.created_by)||!value.baseline.time_range_ns||!value.current.time_range_ns))throw new Error("Signed collector provenance is missing from this comparison.");
 const baseline=value.baseline,current=value.current;
 const seen=new Set<string>();
 for(const finding of value.findings){
  if(!record(finding)||!validEvidenceID(finding.id)||seen.has(finding.id)||!KINDS.has(finding.kind as ObservationKind)||!string(finding.title)||!string(finding.explanation)||!record(finding.details)||!["info","review"].includes(String(finding.severity))||finding.status!=="observed"||!Array.isArray(finding.evidence)||!finding.evidence.length)throw new Error("Finding lacks valid observation provenance.");
  seen.add(finding.id);
  for(const ref of finding.evidence){
   if(!record(ref)||!["baseline","current"].includes(String(ref.source))||!sha(ref.artifact_sha256)||!Array.isArray(ref.frame_numbers)||!ref.frame_numbers.length)throw new Error("Finding lacks valid frame references.");
   const source=ref.source==="baseline"?baseline:current;
   if(ref.artifact_sha256!==source.sha256||!ref.frame_numbers.every(n=>integer(n)&&n>=1&&n<=source.packet_count))throw new Error("Evidence reference does not match the recorded capture.");
  }
 }
 return value as unknown as Comparison;
}
export function parseSummaries(value:unknown):ComparisonSummary[] {
 const list=Array.isArray(value)?value:record(value)?value.comparisons:undefined;
 if(!Array.isArray(list))throw new Error("Invalid comparison history response.");
 if(!list.every(x=>record(x)&&validEvidenceID(x.comparison_id)&&date(x.created_at)))throw new Error("Invalid comparison history entry.");
 return list.map(x=>({comparison_id:x.comparison_id,created_at:x.created_at,...(artifact(x.baseline)?{baseline:x.baseline}:{}),...(artifact(x.current)?{current:x.current}:{}),...(integer(x.findings_count)?{findings_count:x.findings_count}:{})})).sort((a,b)=>Date.parse(b.created_at)-Date.parse(a.created_at));
}
export function parseDispositions(value:unknown,comparison:Comparison):Disposition[] {
 const list=Array.isArray(value)?value:record(value)?value.dispositions:undefined;
 if(!Array.isArray(list))throw new Error("Invalid analyst review response.");
 const ids=new Set(comparison.findings.map(x=>x.id));
 if(!list.every(x=>record(x)&&validEvidenceID(x.finding_id)&&ids.has(x.finding_id)&&STATES.has(x.status as ReviewStatus)&&string(x.note)&&date(x.updated_at)&&string(x.actor)&&(x.integrity===undefined||integrity(x.integrity))&&(x.previous_signature===undefined||x.previous_signature===""||sha(x.previous_signature))))throw new Error("Invalid or out-of-scope analyst review.");
 if(signedEngine(comparison.engine_version)&&list.some(x=>!integrity(x.integrity)||x.previous_signature===undefined))throw new Error("Signed collector review provenance is missing.");
 const latest=new Map<string,Disposition>();
 for(const x of list as Disposition[])if(!latest.has(x.finding_id)||Date.parse(x.updated_at)>=Date.parse(latest.get(x.finding_id)!.updated_at))latest.set(x.finding_id,x);
 return [...latest.values()];
}
export function filterQueue(comp:Comparison,dispositions:Disposition[],filter:"all"|"review"|"unreviewed",query:string){
 const reviews=new Map(dispositions.map(x=>[x.finding_id,x]));
 const term=query.trim().toLowerCase();
 return comp.findings.filter(f=>(filter!=="review"||f.severity==="review")&&(filter!=="unreviewed"||!reviews.has(f.id)||reviews.get(f.id)?.status==="unreviewed")&&(!term||[f.title,f.explanation,labels[f.kind],JSON.stringify(f.details)].join(" ").toLowerCase().includes(term)));
}
export function textValue(value:unknown):string{
 if(value===null||value===undefined)return "Unknown";
 if(typeof value==="string")return value || "Not recorded";
 if(typeof value==="boolean")return value?"Yes":"No";
 if(typeof value==="number")return String(value);
 return JSON.stringify(value);
}
const plain=(x:unknown)=>textValue(x).replace(/[\r\n]+/g," ").replace(/[\u0000-\u001f\u007f]/g,"").replace(/</g,"&lt;").replace(/>/g,"&gt;");
const md=(x:unknown)=>plain(x).replace(/[\\`*_\[\]{}|#]/g,"\\$&");
export function evidenceReport(comparison:Comparison,reviews:Disposition[],projectId:string,generatedAt:string):string{
 const reviewMap=new Map(reviews.map(x=>[x.finding_id,x]));
 const path=`/dashboard/projects/${encodeURIComponent(projectId)}/evidence?comparison=${encodeURIComponent(comparison.comparison_id)}`;
 const lines=["# NetFusion evidence comparison report","","**Evidence scope:** two offline packet captures only. No continuous network coverage, confirmed vulnerabilities, or compromise verdict.","",`- Comparison ID: ${md(comparison.comparison_id)}`,`- Recorded at: ${md(comparison.created_at)}`,`- Analysis engine: ${md(comparison.engine_version??"Not supplied")}`,`- Exported at: ${md(generatedAt)}`,`- Workbench: [Open immutable comparison](${path})`,`- Source record: [Read comparison JSON](/api/projects/${encodeURIComponent(projectId)}/agent/evidence/compare/${encodeURIComponent(comparison.comparison_id)})`,"- Compromise status: Unknown",`- Collector-record integrity: ${comparison.integrity?`${comparison.integrity.scheme}, signature ${comparison.integrity.signature}. Collector-supplied; not independently verified by this console.`:"Not supplied; no independent integrity claim."}`,`- Recorded by: ${md(comparison.created_by??"Not supplied")}`,"","## Artifacts"];
 if(comparison.engine_version!=="netfusion-offline-evidence-v4")lines.push("","**Historical decoder:** Earlier versions accepted some inconsistent packet lengths. Re-import original captures before relying on observations.");
 for(const [label,a] of [["Baseline",comparison.baseline],["Current",comparison.current]] as const){lines.push("",`### ${label}`,`- File: ${md(a.filename)}`,`- SHA-256: ${a.sha256}`,`- Parsed packets: ${a.packet_count}`,`- Earliest observed capture timestamp: ${md(timestampLabel(a.time_range_ns?.earliest))}`,`- Latest observed capture timestamp: ${md(timestampLabel(a.time_range_ns?.latest))}`,`- Capture interfaces: ${md(a.interfaces??"Not supplied")}`);for(const [key,value] of Object.entries(a.coverage))lines.push(`- ${md(key.replace(/_/g," "))}: ${md(value)}`);}
 lines.push("","## Deterministic observations","");
 if(!comparison.findings.length)lines.push("No supported comparison observations were recorded. Absence of observations is not evidence of safety.");
 for(const finding of comparison.findings){
  const disposition=reviewMap.get(finding.id);
  lines.push(`### ${md(finding.title)}`,`- Finding ID: ${md(finding.id)}`,`- Observation: ${labels[finding.kind]}`,`- Priority: ${finding.severity==="review"?"Review":"Information"}`,`- Interpretation: ${md(finding.explanation)}`);
  for(const ref of finding.evidence) lines.push(`- Evidence: ${ref.source} artifact ${ref.artifact_sha256}, frame(s) ${ref.frame_numbers.join(", ")}`);
  for(const [key,value] of Object.entries(finding.details))lines.push(`- ${md(key.replace(/_/g," "))}: ${md(value)}`);
  lines.push(`- Analyst disposition: ${disposition?reviewLabels[disposition.status]:"Unreviewed"}`);
  if(disposition)lines.push(`- Analyst: ${md(disposition.actor)}; reviewed ${md(disposition.updated_at)}`,`- Analyst note: ${md(disposition.note)}`,`- Collector review signature: ${md(disposition.integrity?.signature??"Not supplied")}`);
  lines.push("");
 }
 lines.push("## Limitations",...comparison.limitations.map(l=>`- ${md(l)}`),"","This report records observations and human decisions; it does not independently establish malicious behavior.");
 return lines.join("\n")+"\n";
}
export function evidenceError(status:number,message?:unknown):string{
 if(status===401)return "Session expired. Sign in again.";
 if(status===403)return "Access denied. Your project role does not permit this action.";
 if(status===404)return "Evidence comparison was not found.";
 if(status===409)return "Collector is unavailable for this project or the requested evidence is not available.";
 if(status===413)return "Capture files exceed the allowed upload size.";
 if(status>=500)return "Collector unavailable or analysis failed. No results have been inferred.";
 return typeof message==="string"&&message.length<240?message:"The evidence operation was rejected.";
}
