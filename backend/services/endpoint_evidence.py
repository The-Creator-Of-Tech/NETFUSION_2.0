"""Authorized offline Windows XML JSONL evidence, with exact line provenance."""
import hashlib,ipaddress,json,re,xml.etree.ElementTree as ET
from datetime import datetime,timezone
from collections import defaultdict,deque
SCHEMA="netfusion-windows-evt-v1"; MAX_BYTES=8*1024*1024; MAX_LINES=25000; MAX_LINE=65536
NS="{http://schemas.microsoft.com/win/2004/08/events/event}"
SECURITY="Microsoft-Windows-Security-Auditing"; SYSMON="Microsoft-Windows-Sysmon"; EVENTLOG="Microsoft-Windows-Eventlog"
EVENTLOG_NS="{http://manifests.microsoft.com/win/2004/08/windows/eventlog}"
EVENTS={(SECURITY,4624):"logon_success",(SECURITY,4625):"logon_failure",(SECURITY,4688):"process_create",(EVENTLOG,1102):"audit_log_cleared",(SECURITY,4720):"account_created",(SECURITY,4740):"account_locked",(SYSMON,1):"process_create",(SYSMON,3):"network_connection",(SYSMON,11):"file_create"}
FIELDS={"TargetUserName":"user_name","TargetDomainName":"user_domain","TargetUserSid":"user_sid","SubjectUserName":"subject_name","SubjectDomainName":"subject_domain","LogonType":"logon_type","TargetLogonId":"logon_id","Status":"status_code","SubStatus":"substatus_code","NewProcessName":"image","ParentProcessName":"parent_image","NewProcessId":"process_id","Image":"image","ParentImage":"parent_image","ProcessGuid":"process_guid","ParentProcessGuid":"parent_process_guid","ProcessId":"process_id","User":"user_name","TargetFilename":"file_path","Hashes":"reported_hashes","Protocol":"protocol","DestinationPort":"destination_port","SourcePort":"source_port","SourceIp":"source_ip","DestinationIp":"destination_ip","IpAddress":"source_ip"}
def digest(raw):return hashlib.sha256(raw).hexdigest()
def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def unique_pairs(items):
 result={}
 for k,v in items:
  if k in result:raise ValueError("duplicate JSON key")
  result[k]=v
 return result
def safe_text(v,n=512):
 if not isinstance(v,str) or not v.strip() or len(v)>n or any(ord(c)<32 for c in v):raise ValueError("invalid field")
 return v
def event_value(raw):
 v=json.loads(raw.decode("utf-8"),object_pairs_hook=unique_pairs)
 if not isinstance(v,dict) or set(v)!={"event_xml"} or not isinstance(v["event_xml"],str):raise ValueError("expected event_xml envelope")
 xml=v["event_xml"]
 if len(xml.encode())>MAX_LINE or re.search(r"<!\s*(?:DOCTYPE|ENTITY)",xml,re.I):raise ValueError("unsafe XML")
 try:root=ET.fromstring(xml)
 except ET.ParseError as e:raise ValueError("invalid XML") from e
 if root.tag!=NS+"Event" or len(list(root.iter()))>256:raise ValueError("invalid event")
 system=root.find(NS+"System")
 if system is None:raise ValueError("missing System")
 p=system.find(NS+"Provider");t=system.find(NS+"TimeCreated")
 if p is None or t is None:raise ValueError("missing provider/time")
 provider=safe_text(p.attrib.get("Name"),128);channel=safe_text(system.findtext(NS+"Channel"),128);computer=safe_text(system.findtext(NS+"Computer"),253)
 eid=int(system.findtext(NS+"EventID") or "");rid=int(system.findtext(NS+"EventRecordID") or "")
 if not 0<eid<=65535 or not 0<rid<2**64:raise ValueError("invalid record")
 dt=datetime.fromisoformat(safe_text(t.attrib.get("SystemTime"),50).replace("Z","+00:00"))
 if dt.tzinfo is None:raise ValueError("timezone absent")
 stamp=dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00","Z")
 kind=EVENTS.get((provider,eid))
 if kind is None:return None
 if (provider in {SECURITY,EVENTLOG} and channel!="Security") or (provider==SYSMON and channel!="Microsoft-Windows-Sysmon/Operational"):raise ValueError("provider channel mismatch")
 vals={};seen=set();body=root.find(NS+"EventData")
 if body is not None:
  for d in body.findall(NS+"Data"):
   name=d.attrib.get("Name");field=FIELDS.get(name)
   if field is None:continue
   if name in seen:raise ValueError("duplicate named field")
   seen.add(name)
   if not d.text or d.text in {"-","N/A"}:continue
   value=safe_text(d.text)
   if field.endswith("_ip"):
    try:value=str(ipaddress.ip_address(value))
    except ValueError:continue
   if field.endswith("_port"):
    try:value=int(value)
    except ValueError:continue
    if not 0<=value<=65535:continue
   if field in vals and vals[field]!=value:raise ValueError("ambiguous field")
   vals[field]=value
 if provider==EVENTLOG and eid==1102:
  # Microsoft documents Security/1102 under Eventlog, with UserData
  # LogFileCleared in a different XML namespace (not Security-Auditing).
  user_data=root.findall(NS+"UserData")
  if len(user_data)>1:raise ValueError("duplicate userdata")
  if user_data:
   cleared=user_data[0].findall(EVENTLOG_NS+"LogFileCleared")
   if len(cleared)>1:raise ValueError("duplicate audit-clear payload")
   if cleared:
    for tag,field in (("SubjectUserSid","subject_sid"),("SubjectUserName","subject_name"),("SubjectDomainName","subject_domain"),("SubjectLogonId","subject_logon_id")):
     nodes=cleared[0].findall(EVENTLOG_NS+tag)
     if len(nodes)>1:raise ValueError("duplicate audit-clear field")
     if nodes and nodes[0].text and nodes[0].text not in {"-","N/A"}:
      val=safe_text(nodes[0].text)
      if field in vals and vals[field]!=val:raise ValueError("ambiguous audit-clear field")
      vals[field]=val
 return {"kind":kind,"event_time":stamp,"computer":computer,"provider":provider,"channel":channel,"event_id":eid,"record_id":str(rid),"attributes":vals}
def normalize_windows(data):
 if not data or len(data)>MAX_BYTES:raise ValueError("empty or oversized input")
 rows=data.splitlines(keepends=True)
 if len(rows)>MAX_LINES:raise ValueError("too many events")
 out={};malformed=unsupported=blank=accepted=0;sha=digest(data)
 for idx,line in enumerate(rows,1):
  if not line.strip():blank+=1;continue
  if len(line)>MAX_LINE:malformed+=1;continue
  try:e=event_value(line)
  except (UnicodeError,ValueError,TypeError,OverflowError,RecursionError):malformed+=1;continue
  if e is None:unsupported+=1;continue
  key=digest(canonical(e));accepted+=1;ref={"artifact_sha256":sha,"line_number":idx,"line_sha256":digest(line)}
  if key in out:out[key]["source_refs"].append(ref)
  else:out[key]={**e,"id":key,"source_refs":[ref]}
 events=sorted(out.values(),key=lambda e:(e["event_time"],e["id"]),reverse=True)
 return {"schema":SCHEMA,"artifact_sha256":sha,"events":events,"coverage":{"lines":len(rows),"accepted":accepted,"unique_events":len(events),"duplicates":accepted-len(events),"malformed":malformed,"unsupported":unsupported,"blank":blank,"complete":False}}
RULES={"NF-WIN-001":"Repeated Windows logon failures","NF-WIN-002":"Windows audit log cleared"}
def detection_preview(events):
 results=[];groups=defaultdict(deque);seen=defaultdict(set);unattributed=0
 def lead(rule,rows):
  version=2 if rule=="NF-WIN-002" else 1
  identity=digest(canonical({"rule":rule,"version":version,"events":[e["id"] for e in rows]}))
  return {"id":identity,"rule_id":rule,"rule_version":version,"name":RULES[rule],"computer":rows[0]["computer"],"first_time":rows[0]["event_time"],"last_time":rows[-1]["event_time"],"event_count":len(rows),"status":"review_required","evidence":[{"event_id":e["id"],"record_id":e["record_id"],"source_ref":e["source_refs"][0]} for e in rows]}
 for e in sorted(events,key=lambda e:(e["event_time"],e["id"])):
  if e["provider"]==EVENTLOG and e["channel"]=="Security" and e["event_id"]==1102 and e["kind"]=="audit_log_cleared":
   results.append(lead("NF-WIN-002",[e]));continue
  if e["provider"]!=SECURITY:continue
  if e["event_id"]!=4625 or e["kind"]!="logon_failure":continue
  a=e["attributes"];account=a.get("user_name")
  if not isinstance(account,str) or not account.strip():unattributed+=1;continue
  key=(e["computer"].casefold(),str(a.get("user_domain","")).casefold(),account.casefold())
  t=datetime.fromisoformat(e["event_time"].replace("Z","+00:00")).timestamp();q=groups[key]
  while q and t-q[0][0]>300:q.popleft()
  if e["record_id"] in seen[key]:continue
  seen[key].add(e["record_id"]);q.append((t,e))
  if len(q)==5:results.append(lead("NF-WIN-001",[row for _,row in q]));q.clear()
 return {"mode":"offline_detection_preview","total":len(results),"unattributed_failures":unattributed,"observations":sorted(results,key=lambda e:(e["last_time"],e["id"]),reverse=True),"limitations":["Offline retained archives only; matching rules require analyst review and do not prove compromise.","Overlapping archives may repeat leads. No automatic response."]}
