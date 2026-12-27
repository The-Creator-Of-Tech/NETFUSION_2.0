/** Runtime-page contract plus deterministic client mount-effect checks.
 * Fetch and React hooks are mocked; this is not real browser/network acceptance.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ReactElement, ReactNode } from "react";

const mocks = vi.hoisted(()=>({
  effects: [] as Array<() => unknown>,
  fetch: vi.fn(),
  requirePage: vi.fn(),
  findScans: vi.fn(),
  navigate: vi.fn(),
}));
vi.mock("react",async original=>({
  ...await original<typeof import("react")>(),
  useState: (initial:unknown)=>[typeof initial==="function"?initial():initial,vi.fn()],
  useEffect: (effect:()=>unknown)=>{mocks.effects.push(effect);},
  useRef: (value:unknown)=>({current:value}),
  useCallback: (callback:unknown)=>callback,
}));
vi.mock("next/navigation",()=>({useRouter:()=>({push:mocks.navigate}),useSearchParams:()=>new URLSearchParams()}));
vi.mock("@/lib/project-page-access",()=>({requireProjectPage:mocks.requirePage}));
vi.mock("@/lib/prisma",()=>({prisma:{scan:{findMany:mocks.findScans}}}));

import CapturePage from "@/app/dashboard/projects/[id]/capture/page";
import PcapPage from "@/app/dashboard/projects/[id]/pcap/page";
import TrafficPage from "@/app/dashboard/projects/[id]/traffic/page";
import ScansPage from "@/app/dashboard/projects/[id]/scans/page";
import CaptureWorkbench from "@/components/capture/CaptureWorkbenchClient";
import ScansPageClient from "@/components/ScansPageClient";
import ScanPanel from "@/components/ScanPanel";
import ScanHistory from "@/components/ScanHistory";

const sha="a".repeat(64);
const fixture={
  capture_id:sha,artifact:{sha256:sha,filename:"saved-fixture.pcap",packet_count:1,byte_size:80,
    format:"pcap",coverage:{complete:1},interfaces:[],time_range_ns:{earliest:null,latest:null}},
  source:"offline-pcap",created_at:"2026-12-27T00:00:00Z",engine_version:"netfusion-offline-evidence-v4",
  observations:{services:[],dns:[],pending_syn:[],flows:[]},limitations:[],compromised:"unknown",
};
const recordedScan={id:"saved-scan",target:"192.0.2.15",results:{target:"192.0.2.15",profile:"quick",ports:[]},
  createdAt:"2026-12-27T00:00:00.000Z"};

function elements(value:ReactNode):ReactElement[]{
  if(Array.isArray(value))return value.flatMap(elements);
  if(value && typeof value==="object" && "props" in value){
    const e=value as ReactElement;return [e,...elements(e.props.children)];
  }
  return [];
}
function visibleText(value:ReactNode):string{
  if(Array.isArray(value))return value.map(visibleText).join(" ");
  if(typeof value==="string"||typeof value==="number")return String(value);
  if(value && typeof value==="object" && "props" in value)return visibleText((value as ReactElement).props.children);
  return "";
}
function runMountEffects(){
  const effects=mocks.effects.splice(0);
  effects.forEach(run=>run());
}

describe("server launch profile is runtime-only and preserves configured project access",()=>{
  beforeEach(()=>{
    mocks.requirePage.mockResolvedValue({role:"OWNER",session:{}});
    mocks.findScans.mockResolvedValue([{...recordedScan,createdAt:new Date(recordedScan.createdAt)}]);
    vi.stubEnv("NETFUSION_PROJECT_ID","pilot");
  });
  afterEach(()=>vi.unstubAllEnvs());

  it("selects offline behavior from runtime environment after server page modules loaded",async()=>{
    const args={params:Promise.resolve({id:"pilot"}),searchParams:Promise.resolve({capture:sha})};
    vi.stubEnv("NETFUSION_LAUNCH_PROFILE","offline");
    for(const page of [CapturePage,PcapPage,TrafficPage]){
      const view=await page(args);
      expect(view.props).toMatchObject({offline:true,configured:true,initialCapture:sha,role:"OWNER"});
    }
    expect((await ScansPage(args)).props).toMatchObject({offline:true,editable:true,initialScans:[recordedScan]});
    vi.stubEnv("NETFUSION_LAUNCH_PROFILE","live");
    for(const page of [CapturePage,PcapPage,TrafficPage])expect((await page(args)).props.offline).toBe(false);
    expect((await ScansPage(args)).props.offline).toBe(false);
    vi.stubEnv("NETFUSION_LAUNCH_PROFILE",undefined);
    expect((await CapturePage(args)).props.offline).toBe(false);
  });
});

describe("offline launch client behavior: no active capture or scan request",()=>{
  beforeEach(()=>{
    mocks.effects.length=0;
    mocks.fetch.mockReset().mockImplementation(async (url:string)=>
      Response.json(url.endsWith(sha)?fixture:{captures:[fixture],total:1}));
    mocks.navigate.mockReset();
    vi.stubGlobal("fetch",mocks.fetch);
  });
  afterEach(()=>{mocks.effects.length=0;vi.unstubAllGlobals();});

  it("offline Live Capture mounts only retained history/detail GETs; no active controls or polling",async()=>{
    const view=CaptureWorkbench({projectId:"pilot",role:"OWNER",configured:true,mode:"live",
      initialCapture:sha,offline:true});
    runMountEffects();
    await vi.waitFor(()=>expect(mocks.fetch).toHaveBeenCalledTimes(2));
    expect(mocks.fetch.mock.calls.map(([url])=>url)).toEqual([
      "/api/projects/pilot/captures/captures?offset=0&limit=25",
      "/api/projects/pilot/captures/captures/"+sha,
    ]);
    expect(mocks.fetch.mock.calls.every(([,init])=>!(init as RequestInit)?.method)).toBe(true);
    expect(visibleText(view)).toContain("Offline investigation mode");
    expect(visibleText(view)).toContain("Verified recorded captures");
    expect(visibleText(view)).not.toContain("Start capture");
    expect(visibleText(view)).not.toContain("Refresh interfaces");
    expect(visibleText(view)).not.toContain("Stop and save capture");
    const refresh=elements(view).find(e=>e.type==="button"&&visibleText(e)==="Refresh");
    expect(refresh).toBeDefined();
    refresh!.props.onClick();
    await vi.waitFor(()=>expect(mocks.fetch).toHaveBeenCalledTimes(3));
    expect(mocks.fetch.mock.calls[2][0]).toContain("/captures/captures?");
    expect(mocks.fetch.mock.calls.some(([url])=>/\/interfaces|\/live(?:\/|$)/.test(url))).toBe(false);
  });

  it("offline mode does not access unconfigured collector data",()=>{
    const view=CaptureWorkbench({projectId:"other",configured:false,role:"VIEWER",mode:"live",offline:true});
    runMountEffects();
    expect(mocks.fetch).not.toHaveBeenCalled();
    expect(visibleText(view)).toContain("not configured for this project");
  });

  it("offline scan page never mounts scan panel; historical results have View but no Reopen action",()=>{
    const view=ScansPageClient({projectId:"pilot",editable:true,offline:true,initialScans:[recordedScan]});
    runMountEffects();
    expect(elements(view).some(e=>e.type===ScanPanel)).toBe(false);
    const history=elements(view).find(e=>e.type===ScanHistory);
    expect(history?.props).toMatchObject({initialScans:[recordedScan],offline:true});
    expect(visibleText(view)).toContain("Offline investigation mode");
    const historyView=ScanHistory(history!.props);
    runMountEffects();
    expect(visibleText(historyView)).toContain("192.0.2.15");
    expect(visibleText(historyView)).not.toContain("Reopen");
    const review=elements(historyView).find(e=>e.type==="button"&&visibleText(e).includes("View"));
    expect(review).toBeDefined();
    review!.props.onClick();
    expect(mocks.fetch).not.toHaveBeenCalled();
    expect(mocks.navigate).not.toHaveBeenCalled();
    // Existing live profile still includes the existing panel; no request is
    // executed here because we inspect only the page's element tree.
    const liveView=ScansPageClient({projectId:"pilot",editable:true,offline:false,initialScans:[recordedScan]});
    expect(elements(liveView).some(e=>e.type===ScanPanel)).toBe(true);
  });
});
