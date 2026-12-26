"use client";
import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import Link from "next/link";
import type { ProjectRole } from "@/lib/project-access";

const MAX_UPLOAD = 24 * 1024 * 1024;
const PAGE = 25;
const FRAME_PAGE = 50;
const ACTIVE = new Set(["starting", "running", "cancelling"]);
const HASH = /^[a-f0-9]{64}$/;
const CURRENT_ENGINE = "netfusion-offline-evidence-v4";
const RECEIVED_ENGINES = new Set([CURRENT_ENGINE,"netfusion-offline-evidence-v2","netfusion-offline-evidence-v3"]);
const panel = "nf-panel p-5";
const muted = "text-xs text-muted";
type Mode = "pcap" | "traffic" | "live";
type Scope = { section: number; interface: number; link_type?: number; vlan_ids?: number[] };
type Observed = {
  source_ip?: string; destination_ip?: string; client_ip?: string; client_port?: number;
  server_ip?: string; server_port?: number; protocol?: string; packets?: number;
  name?: string; status?: string; answers?: string[]; rcode?: number; frame_numbers: number[];
  capture_scope?: Scope;
};
type Observations = { services: Observed[]; dns: Observed[]; pending_syn: Observed[]; flows: Observed[] };
type Artifact = {
  sha256: string; filename: string; packet_count: number; byte_size: number; format: string;
  coverage: Record<string, number>; interfaces: Scope[];
  time_range_ns: {earliest: string | null; latest: string | null};
};
type Summary = { capture_id: string; artifact: Artifact; source: string; created_at: string; engine_version: string };
type Detail = Summary & { observations: Observations; limitations: string[]; compromised: string; previous_analysis?: {engine_version:string;signature:string} };
type Traffic = { capture_id: string; artifact: Artifact; observations: Observations; flow_packets_shown: number; engine_version: string; historical: boolean; limitations: string[]; compromised: string };
type Frame = {
  frame_number: number; captured_bytes: number; original_bytes: number; timestamp_ns: string | null;
  section: number; interface: number; link_type: number; status: string;
  source_ip: string | null; destination_ip: string | null; protocol: string | null;
  source_port: number | null; destination_port: number | null;
};
type FrameSet = { capture_id: string; total: number; offset: number; limit: number; frames: Frame[]; frame_decoder_version:string; stored_engine_version:string };
type Interface = { id: string; name: string; scope: string[]; loopback: boolean };
type Interfaces = { enabled: boolean; interfaces: Interface[]; reason: string | null };
type LiveSession = {
  session_id: string; interface: Interface; duration_seconds: number; port: number; status: string;
  capture_id: string | null; packet_count: number | null; reason: string | null; created_at: string;
};

function object(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
function artifact(value: unknown): value is Artifact {
  return object(value) && typeof value.sha256 === "string" && HASH.test(value.sha256) &&
    typeof value.filename === "string" && typeof value.packet_count === "number" &&
    typeof value.byte_size === "number" && typeof value.format === "string" && object(value.coverage) &&
    object(value.time_range_ns) && Array.isArray(value.interfaces);
}
function summary(value: unknown): value is Summary {
  return object(value) && typeof value.capture_id === "string" && HASH.test(value.capture_id) &&
    artifact(value.artifact) && value.capture_id === value.artifact.sha256 &&
    typeof value.source === "string" && typeof value.created_at === "string" &&
    typeof value.engine_version === "string" && RECEIVED_ENGINES.has(value.engine_version);
}
function observations(value: unknown): value is Observations {
  return object(value) && ["services", "dns", "pending_syn", "flows"].every(key =>
    Array.isArray(value[key]) && value[key].every((row: unknown) => object(row) &&
      Array.isArray(row.frame_numbers) && row.frame_numbers.every(n => Number.isInteger(n))));
}
function detail(value: unknown): value is Detail {
  if (!summary(value)) return false;
  const row = value as Summary & Record<string, unknown>;
  return observations(row.observations) && Array.isArray(row.limitations) &&
    row.limitations.every(line => typeof line === "string") && row.compromised === "unknown" &&
    (row.previous_analysis === undefined || (object(row.previous_analysis) &&
      typeof row.previous_analysis.engine_version === "string" && RECEIVED_ENGINES.has(row.previous_analysis.engine_version) &&
      typeof row.previous_analysis.signature === "string" && HASH.test(row.previous_analysis.signature)));
}
function traffic(value: unknown): value is Traffic {
  return object(value) && typeof value.capture_id === "string" && HASH.test(value.capture_id) &&
    artifact(value.artifact) && value.capture_id === value.artifact.sha256 &&
    observations(value.observations) && typeof value.flow_packets_shown === "number" &&
    typeof value.engine_version === "string" && RECEIVED_ENGINES.has(value.engine_version) &&
    value.historical === (value.engine_version !== CURRENT_ENGINE) &&
    Array.isArray(value.limitations) && value.limitations.every(line => typeof line === "string") && value.compromised === "unknown";
}
function session(value: unknown): value is LiveSession {
  return object(value) && typeof value.session_id === "string" && /^[a-f0-9]{32}$/.test(value.session_id) &&
    typeof value.status === "string" && object(value.interface) && typeof value.interface.name === "string" &&
    Array.isArray(value.interface.scope) && typeof value.created_at === "string" &&
    (value.capture_id === null || (typeof value.capture_id === "string" && HASH.test(value.capture_id)));
}
async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {cache: "no-store", ...init});
  const body: unknown = await res.json().catch(() => null);
  if (!res.ok) {
    const message = object(body) && (typeof body.detail === "string" ? body.detail : typeof body.error === "string" ? body.error : "");
    throw new Error(message || (res.status === 403 ? "Capture operation not authorized" :
      res.status === 409 ? "Stored capture could not be verified" : "Capture request unavailable"));
  }
  if (!object(body)) throw new Error("Invalid collector response");
  return body as T;
}
const display = (value: string | number | null | undefined) => value === null || value === undefined ? "—" : String(value);
const ns = (value: string | null) => {
  if (!value || !/^-?\d+$/.test(value)) return "Not recorded";
  const milliseconds = Number(BigInt(value) / BigInt(1000000));
  const date = new Date(milliseconds);
  return Number.isFinite(date.valueOf()) ? date.toISOString() : value + " ns";
};
const human = (key: string) => key.replaceAll("_", " ");
function PacketRows({ rows }: {rows: Observed[]}) {
  if (!rows.length) return <p className={muted}>No matching observations recorded.</p>;
  return <div className="space-y-2">{rows.map((r, i) => <div key={i} className="border border-border rounded-lg p-3 text-xs">
    <div className="font-semibold break-all">
      {r.server_ip ? `${r.client_ip}:${r.client_port} → ${r.server_ip}:${r.server_port}` :
       r.name ? `${r.name} · ${r.status}` : `${r.source_ip} → ${r.destination_ip} · ${r.protocol}`}
    </div>
    {r.answers && <div>Answers: {r.answers.join(", ") || "None"}</div>}
    {r.rcode !== undefined && <div>DNS response code: {r.rcode}</div>}
    {r.packets !== undefined && <div>Recorded packets: {r.packets}</div>}
    <div className="text-muted">Frame reference{r.frame_numbers.length === 1 ? "" : "s"}: {r.frame_numbers.join(", ")}</div>
    {r.capture_scope && <div className="text-muted">Section {r.capture_scope.section}, interface {r.capture_scope.interface}{r.capture_scope.vlan_ids?.length ? ` · VLAN ${r.capture_scope.vlan_ids.join(",")}` : ""}</div>}
  </div>)}</div>;
}
function ObservedTraffic({data}: {data: Traffic}) {
  return <div className="space-y-4">
    <p className={muted}>Analysis engine: {data.engine_version}</p>
    {data.historical && <div role="status" className="nf-inline-strip">Historical signed analysis. Earlier decoder versions accepted some inconsistent packet lengths. Re-import the original capture before relying on these observations.</div>}
    <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
      {[
        ["Recorded frames", data.artifact.packet_count],
        ["Observed responders", data.observations.services.length],
        ["DNS observations", data.observations.dns.length],
        ["Unanswered SYN observations", data.observations.pending_syn.length],
      ].map(([label, value]) => <section className={panel} key={label}><p className="nf-eyebrow">{label}</p><strong className="text-2xl">{value}</strong></section>)}
    </div>
    <section className={panel}>
      <h2 className="nf-heading">Directional TCP/UDP flow aggregates</h2>
      <p className={muted + " mb-3"}>Up to 100 recorded flow pairs ({data.flow_packets_shown} frames represented). Flow references identify first/last observed frames, not every packet. No risk score or inferred attack.</p>
      <PacketRows rows={data.observations.flows}/>
    </section>
    <div className="grid lg:grid-cols-3 gap-3">
      <section className={panel}><h2 className="nf-heading mb-3">Observed TCP responders</h2><PacketRows rows={data.observations.services}/></section>
      <section className={panel}><h2 className="nf-heading mb-3">Paired UDP DNS</h2><PacketRows rows={data.observations.dns}/></section>
      <section className={panel}><h2 className="nf-heading mb-3">Unanswered SYN observations</h2><PacketRows rows={data.observations.pending_syn}/></section>
    </div>
    <section className={panel}><h2 className="nf-heading">Observation limits</h2><ul className="list-disc ml-4 space-y-1 text-sm text-muted">{data.limitations.map((line, i) => <li key={i}>{line}</li>)}</ul></section>
  </div>;
}
function Frames({data, onPage}: {data: FrameSet; onPage: (offset: number) => void}) {
  return <section className={panel}>
    <div className="flex flex-wrap items-center justify-between mb-3"><h2 className="nf-heading">Packet frame metadata</h2>
      <span className={muted}>{data.total ? data.offset + 1 : 0}–{data.offset + data.frames.length} of {data.total}</span></div>
    {data.frame_decoder_version !== data.stored_engine_version && <p role="status" className={muted}>Frame table uses current decoder {data.frame_decoder_version}; stored historical observations remain under {data.stored_engine_version}.</p>}
    <p className={muted + " mb-3"}>Only observed headers are displayed. Original packet bytes can be downloaded under the authorized project.</p>
    <div className="overflow-x-auto"><table className="min-w-full text-xs"><thead><tr className="text-left border-b border-border">
      {["Frame", "Recorded time", "Source", "Destination", "Protocol", "Captured/original bytes", "Coverage"].map(h => <th key={h} className="p-2">{h}</th>)}
    </tr></thead><tbody>{data.frames.map(frame => <tr className="border-b border-border" key={frame.frame_number}>
      <td className="p-2 font-mono">{frame.frame_number}</td><td className="p-2 whitespace-nowrap">{ns(frame.timestamp_ns)}</td>
      <td className="p-2 font-mono">{display(frame.source_ip)}{frame.source_port !== null ? ":" + frame.source_port : ""}</td>
      <td className="p-2 font-mono">{display(frame.destination_ip)}{frame.destination_port !== null ? ":" + frame.destination_port : ""}</td>
      <td className="p-2">{display(frame.protocol)}</td><td className="p-2">{frame.captured_bytes}/{frame.original_bytes}</td>
      <td className="p-2">{human(frame.status)} · {frame.section}/{frame.interface}</td>
    </tr>)}</tbody></table></div>
    <div className="flex gap-2 mt-3"><button className="nf-button" disabled={data.offset === 0} onClick={() => onPage(Math.max(0, data.offset - FRAME_PAGE))}>Previous</button><button className="nf-button" disabled={data.offset + data.frames.length >= data.total} onClick={() => onPage(data.offset + FRAME_PAGE)}>Next</button></div>
  </section>;
}

export default function CaptureWorkbenchClient({projectId, role, configured, mode, initialCapture}: {
  projectId: string; role: ProjectRole; configured: boolean; mode: Mode; initialCapture?: string;
}) {
  const base = `/api/projects/${encodeURIComponent(projectId)}/captures`;
  const dashboard = `/dashboard/projects/${encodeURIComponent(projectId)}`;
  const writable = role !== "VIEWER";
  const [history, setHistory] = useState<Summary[] | null>(null), [total, setTotal] = useState(0), [page, setPage] = useState(0);
  const [selected, setSelected] = useState<string | null>(initialCapture && HASH.test(initialCapture) ? initialCapture : null);
  const [record, setRecord] = useState<Detail | null>(null), [trafficData, setTrafficData] = useState<Traffic | null>(null);
  const [detailRefresh, setDetailRefresh] = useState(0);
  const [frames, setFrames] = useState<FrameSet | null>(null), [offset, setOffset] = useState(0);
  const [file, setFile] = useState<File | null>(null), [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState(""), [busy, setBusy] = useState(false);
  const [interfaces, setInterfaces] = useState<Interfaces | null>(null);
  const [device, setDevice] = useState(""), [duration, setDuration] = useState(10), [port, setPort] = useState("");
  const [sessions, setSessions] = useState<LiveSession[] | null>(null);
  const [liveAuthorized, setLiveAuthorized] = useState(false);
  const refreshHistory = useCallback(async () => {
    const data = await request<{captures: unknown[]; total: number}>(base + "/captures?offset=" + page + "&limit=" + PAGE);
    if (!Array.isArray(data.captures) || !data.captures.every(summary) || typeof data.total !== "number") throw new Error("Invalid capture history");
    setHistory(data.captures); setTotal(data.total);
  }, [base, page]);
  const refreshLive = useCallback(async () => {
    const data = await request<{sessions: unknown[]}>(base + "/live");
    if (!Array.isArray(data.sessions) || !data.sessions.every(session)) throw new Error("Invalid live session history");
    setSessions(data.sessions);
  }, [base]);
  const refreshInterfaces = useCallback(async () => {
    const data = await request<Interfaces>(base + "/interfaces");
    if (typeof data.enabled !== "boolean" || !Array.isArray(data.interfaces) ||
        !data.interfaces.every(d => /^[a-f0-9]{24}$/.test(d.id) && Array.isArray(d.scope) && typeof d.name === "string"))
      throw new Error("Invalid capture interface response");
    setInterfaces(data); setDevice(current => data.interfaces.some(d => d.id === current) ? current : data.interfaces[0]?.id || "");
  }, [base]);
  function fail(e: unknown) { setError(e instanceof Error ? e.message : "Capture operation unavailable"); }
  useEffect(() => {
    if (!configured) return;
    setError("");
    if (mode === "live") {
      void refreshInterfaces().catch(fail); void refreshLive().catch(fail);
    } else {
      void refreshHistory().catch(fail);
    }
  }, [configured, mode, refreshHistory, refreshInterfaces, refreshLive]);
  useEffect(() => {
    if (!configured || !selected || mode === "live") return;
    const controller = new AbortController();
    setRecord(null); setTrafficData(null); setFrames(null);
    async function load() {
      if (mode === "traffic") {
        const value = await request<unknown>(base + "/captures/" + selected + "/traffic", {signal: controller.signal});
        if (!traffic(value) || value.capture_id !== selected) throw new Error("Invalid traffic provenance");
        if (!controller.signal.aborted) setTrafficData(value);
      } else {
        const value = await request<unknown>(base + "/captures/" + selected, {signal: controller.signal});
        if (!detail(value) || value.capture_id !== selected) throw new Error("Invalid capture provenance");
        if (!controller.signal.aborted) setRecord(value);
      }
    }
    void load().catch(e => {if (!controller.signal.aborted) fail(e);});
    return () => controller.abort();
  }, [configured, selected, mode, base, detailRefresh]);
  useEffect(() => {
    if (!configured || !selected || mode !== "pcap" || !record) return;
    const controller = new AbortController();
    setFrames(null);
    void request<FrameSet>(base + "/captures/" + selected + "/frames?offset=" + offset + "&limit=" + FRAME_PAGE,
      {signal: controller.signal}).then(value => {
      if (value.capture_id !== selected || !Array.isArray(value.frames) || typeof value.total !== "number" ||
          typeof value.offset !== "number" || value.total !== record.artifact.packet_count ||
          value.frame_decoder_version !== CURRENT_ENGINE || value.stored_engine_version !== record.engine_version ||
          value.frames.some(f => !Number.isInteger(f.frame_number))) throw new Error("Invalid frame provenance");
      if (!controller.signal.aborted) setFrames(value);
    }).catch(e => {if (!controller.signal.aborted) fail(e);});
    return () => controller.abort();
  }, [configured, selected, record, mode, base, offset]);
  const active = sessions?.some(s => ACTIVE.has(s.status)) || false;
  useEffect(() => {
    if (!configured || mode !== "live" || !active) return;
    const timer = window.setInterval(() => {void refreshLive().catch(fail);}, 1000);
    return () => window.clearInterval(timer);
  }, [configured, mode, active, refreshLive]);

  async function intake(event: FormEvent) {
    event.preventDefault();
    if (!file || !authorized || !writable || busy) return;
    if (!file.size || file.size > MAX_UPLOAD) { setError("Select a capture no larger than 24 MiB"); return; }
    setBusy(true); setError("");
    try {
      const form = new FormData(); form.set("file", file); form.set("authorized", "true");
      const result = await request<unknown>(base + "/import", {method: "POST", body: form});
      if (!detail(result)) throw new Error("Invalid imported capture provenance");
      setSelected(result.capture_id); setOffset(0); setFile(null); setAuthorized(false); setPage(0);
      await refreshHistory();
    } catch (e) { fail(e); }
    finally { setBusy(false); }
  }
  async function start(event: FormEvent) {
    event.preventDefault();
    if (!interfaces?.enabled || !device || !liveAuthorized || !writable || busy || active) return;
    const portNumber = Number(port);
    if (!Number.isInteger(portNumber) || portNumber < 1 || portNumber > 65535 || !Number.isInteger(duration) || duration < 1 || duration > 30) {
      setError("Specify a port from 1–65535 and duration from 1–30 seconds."); return;
    }
    setBusy(true); setError("");
    try {
      const result = await request<unknown>(base + "/live/start", {method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({interface_id: device, duration_seconds: duration, port: portNumber, authorization_confirmed: true})});
      if (!session(result)) throw new Error("Invalid capture session response");
      setSessions(previous => [result, ...(previous || []).filter(row => row.session_id !== result.session_id)]);
      setLiveAuthorized(false); await refreshLive();
    } catch (e) { fail(e); }
    finally { setBusy(false); }
  }
  async function cancel(id: string) {
    setBusy(true); setError("");
    try { await request(base + "/live/" + id + "/cancel", {method: "POST"}); await refreshLive(); }
    catch (e) { fail(e); }
    finally { setBusy(false); }
  }
  function choose(id: string) { setError(""); setRecord(null); setTrafficData(null); setFrames(null); setOffset(0); setSelected(id); setDetailRefresh(n => n + 1); }
  const title = mode === "pcap" ? "Single PCAP Analysis" : mode === "traffic" ? "Traffic Intelligence" : "Live Capture";
  if (!configured) return <div className="nf-page"><div className={panel}><h1 className="nf-title">{title}</h1><p>This collector is not configured for this project. No capture data was accessed.</p></div></div>;
  return <div className="nf-page space-y-4 text-foreground">
    <header><p className="nf-eyebrow">Evidence / {mode === "live" ? "Authorized local collection" : "Immutable captures"}</p><h1 className="nf-title">{title}</h1>
      <p className="text-muted mt-2">{mode === "live" ? "Collect bounded packets on an explicitly authorized local interface. Capture is never automatic." : "Inspect verified packet evidence and observed network activity, not inferred compromise."}</p>
      <div className="flex flex-wrap gap-2 mt-3"><span className="nf-status">{writable ? "Analyst access" : "Read-only access"}</span><Link className="nf-button" href={dashboard + "/pcap"}>Single capture</Link><Link className="nf-button" href={dashboard + "/capture"}>Live capture</Link><Link className="nf-button" href={dashboard + "/traffic"}>Traffic intelligence</Link><Link className="nf-button" href={dashboard + "/evidence"}>Compare captures</Link></div>
    </header>
    <div className="nf-inline-strip">Only use authorized evidence. A packet capture alone cannot establish whether a system is vulnerable, malicious, or compromised.</div>
    {error && <div role="alert" className={panel + " text-danger"}>{error}</div>}
    {mode === "live" ? <>
      <section className={panel}><div className="flex justify-between items-center gap-3"><h2 className="nf-heading">Capture scope and prerequisites</h2><button className="nf-button" disabled={busy} onClick={() => {setError(""); void refreshInterfaces().catch(fail);}}>Refresh interfaces</button></div>
        {interfaces === null ? <p role="status" className={muted}>Checking local capture availability…</p> : !interfaces.enabled ? <p className="text-muted">{interfaces.reason || "Live capture unavailable. No packets are being collected."}</p> : <>
          <p className={muted + " mt-2"}>Only locally allowlisted interfaces and address ranges are available. Capture is non-promiscuous, limited to 30 seconds, 1,000 frames and the selected TCP/UDP port; no custom filters or probes.</p>
          {writable ? <form className="mt-4 space-y-3" onSubmit={start}>
            <label className="block text-sm">Authorized interface <select className="nf-input block mt-1" value={device} disabled={active || busy} onChange={e => {setDevice(e.target.value);setLiveAuthorized(false);}}>{interfaces.interfaces.map(item => <option key={item.id} value={item.id}>{item.name} ({item.scope.join(", ")})</option>)}</select></label>
            <div className="grid sm:grid-cols-2 gap-3"><label className="text-sm">TCP/UDP port <input className="nf-input block mt-1" type="number" min="1" max="65535" required value={port} disabled={active || busy} onChange={e => {setPort(e.target.value);setLiveAuthorized(false);}}/></label>
              <label className="text-sm">Duration (seconds) <input className="nf-input block mt-1" type="number" min="1" max="30" required value={duration} disabled={active || busy} onChange={e => {setDuration(Number(e.target.value));setLiveAuthorized(false);}}/></label></div>
            <label className="block text-sm"><input type="checkbox" className="mr-2" required checked={liveAuthorized} disabled={active || busy} onChange={e => setLiveAuthorized(e.target.checked)}/>I am authorized to record the shown interface, endpoint scope and selected port for this capture.</label>
            <button className="nf-primary" disabled={!liveAuthorized || !device || !port || active || busy}>{active ? "A live session is active" : busy ? "Starting…" : "Start bounded capture"}</button>
          </form> : <p className="text-muted">Read-only viewers cannot start or cancel capture sessions.</p>}
        </>}
      </section>
      <section className={panel}><div className="flex justify-between gap-3"><h2 className="nf-heading">Recorded live sessions</h2><button className="nf-button" onClick={() => {setError(""); void refreshLive().catch(fail);}}>Refresh</button></div>
        {sessions === null ? <p role="status" className={muted}>Loading verified live sessions…</p> : !sessions.length ? <p className="text-muted mt-2">No live capture sessions recorded.</p> : <div className="space-y-2 mt-3">{sessions.map(s => <article className="border border-border rounded-lg p-3" key={s.session_id}>
          <div className="flex flex-wrap justify-between gap-2"><strong>{human(s.status)}</strong><span className={muted}>{new Date(s.created_at).toLocaleString()}</span></div>
          <p className="text-sm break-all">{s.interface.name} · {s.interface.scope.join(", ")} · port {s.port} · {s.duration_seconds}s max</p>
          {s.reason && <p className={muted}>{s.reason}</p>}{s.status === "running" && <p className={muted}>Local collection process launched; packet result is not yet verified.</p>}
          {s.capture_id && s.status === "completed" && <div className="flex gap-2 mt-2"><Link className="nf-button" href={dashboard + "/pcap?capture=" + s.capture_id}>Inspect {s.packet_count} recorded frames</Link><Link className="nf-button" href={dashboard + "/traffic?capture=" + s.capture_id}>Observed traffic</Link></div>}
          {writable && ACTIVE.has(s.status) && <button className="nf-button mt-2" disabled={busy || s.status === "cancelling"} onClick={() => {void cancel(s.session_id);}}>Cancel and discard partial capture</button>}
        </article>)}</div>}
      </section>
    </> : <>
      {mode === "pcap" && <section className={panel}><h2 className="nf-heading">Import one authorized capture</h2>
        {writable ? <form className="mt-3 space-y-3" onSubmit={intake}>
          <label className="block text-sm">PCAP/PCAPNG file (24 MiB maximum)<input className="block mt-2 w-full text-xs" type="file" accept=".pcap,.pcapng" required disabled={busy} onChange={e => {setFile(e.target.files?.[0] || null);setAuthorized(false);}}/></label>
          <label className="block text-sm"><input type="checkbox" required className="mr-2" checked={authorized} disabled={busy} onChange={e => setAuthorized(e.target.checked)}/>I am authorized to analyze and retain this capture within this project.</label>
          <button className="nf-primary" disabled={!authorized || !file || busy}>{busy ? "Validating and archiving…" : "Import capture"}</button>
        </form> : <p className="text-muted">Read-only: select an existing capture below.</p>}
      </section>}
      <section className={panel}><div className="flex justify-between gap-2"><h2 className="nf-heading">Verified recorded captures</h2><button className="nf-button" onClick={() => {setError("");void refreshHistory().catch(fail);}}>Refresh</button></div>
        {history === null ? <p role="status" className={muted}>Loading capture history…</p> : !history.length ? <p className="text-muted mt-2">No verified captures on this page. Import an authorized PCAP first.</p> :
          <div className="divide-y divide-border mt-3">{history.map(row => <button key={row.capture_id} className={"w-full text-left p-3 rounded-md " + (selected === row.capture_id ? "bg-surface-2 border border-accent" : "hover:bg-surface-hover")} aria-pressed={selected === row.capture_id} onClick={() => choose(row.capture_id)}>
            <strong className="block text-sm break-all">{row.artifact.filename}</strong><span className={muted}>{row.artifact.packet_count} frames · {row.source} · {new Date(row.created_at).toLocaleString()}</span></button>)}</div>}
        <div className="flex gap-2 mt-3"><button className="nf-button" disabled={page === 0} onClick={() => setPage(Math.max(0, page - PAGE))}>Previous</button><button className="nf-button" disabled={page + PAGE >= total} onClick={() => setPage(page + PAGE)}>Next</button></div>
      </section>
      {mode === "pcap" && record && <><section className={panel}>
        <h2 className="nf-heading break-all">{record.artifact.filename}</h2><p className="text-sm mt-1">{record.artifact.packet_count} recorded frames · {record.artifact.byte_size} bytes · {record.artifact.format} · {record.source}</p>
        <div className="mt-2 break-all font-mono text-xs">SHA-256: {record.capture_id}</div><p className={muted}>{record.engine_version} · {ns(record.artifact.time_range_ns.earliest)} to {ns(record.artifact.time_range_ns.latest)}</p>
        {record.engine_version !== CURRENT_ENGINE && <div role="status" className="nf-inline-strip mt-2">Historical signed analysis; earlier decoder accepted some inconsistent packet lengths. Download and re-import the original bytes to derive current observations without changing this record.</div>}
        {record.previous_analysis && <p className={muted}>Prior signed {record.previous_analysis.engine_version} analysis preserved. <a className="text-accent underline" target="_blank" rel="noreferrer" href={base + "/captures/" + record.capture_id + "/history"}>Open immutable analysis history</a>.</p>}
        <div className="flex flex-wrap gap-2 mt-3"><a className="nf-button" href={base + "/captures/" + record.capture_id + "/download"}>Download original verified bytes</a><Link className="nf-primary" href={dashboard + "/traffic?capture=" + record.capture_id}>Inspect observed traffic</Link></div>
        <details className="mt-3"><summary className="cursor-pointer">Capture coverage and limitations</summary><dl className="text-xs mt-3">{Object.entries(record.artifact.coverage).map(([key,value]) => <div className="flex justify-between gap-3" key={key}><dt>{human(key)}</dt><dd>{value}</dd></div>)}</dl><ul className="list-disc ml-4 text-sm text-muted">{record.limitations.map((line,i) => <li key={i}>{line}</li>)}</ul></details>
      </section>{frames ? <Frames data={frames} onPage={setOffset}/> : !error && <p role="status" className={muted}>Verifying frame metadata…</p>}</>}
      {mode === "traffic" && trafficData && <ObservedTraffic data={trafficData}/>}
    </>}
  </div>;
}
