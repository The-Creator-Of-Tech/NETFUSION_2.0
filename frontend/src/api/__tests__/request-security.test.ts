import { describe, it, expect } from "vitest";
import { crossOriginWrite } from "@/lib/request-security";
import nextConfig from "../../../next.config.mjs";
const base="http://localhost:3000";
const req=(method:string,headers:Record<string,string>={})=>new Request(base+"/api/projects",{method,headers});
describe("browser security boundary",()=>{
 it("allows same origin write and authenticated nonbrowser transport",()=>{
  expect(crossOriginWrite(req("POST",{origin:base,"sec-fetch-site":"same-origin"}),base)).toBe(false);
  expect(crossOriginWrite(req("PATCH"),base)).toBe(false);
 });
 it("rejects foreign, opaque and same-site different origin writes",()=>{
  for(const method of ["POST","PUT","PATCH","DELETE"]){
   expect(crossOriginWrite(req(method,{origin:"https://example.invalid"}),base)).toBe(true);
   expect(crossOriginWrite(req(method,{origin:"null"}),base)).toBe(true);
   expect(crossOriginWrite(req(method,{"sec-fetch-site":"cross-site"}),base)).toBe(true);
   expect(crossOriginWrite(req(method,{"sec-fetch-site":"same-site"}),base)).toBe(true);
  }
 });
 it("allows non-mutating reads, fails closed with invalid configured origin",()=>{
  expect(crossOriginWrite(req("GET",{origin:"https://example.invalid"}),base)).toBe(false);
  expect(crossOriginWrite(req("POST",{origin:base}),"bad config")).toBe(true);
 });
 it("emits anti-framing, anti-sniffing, referrer and private-cache headers",async()=>{
  const entries=await nextConfig.headers!();
  const global=entries.find(e=>e.source==="/:path*");
  expect(global?.headers).toEqual(expect.arrayContaining([
   {key:"X-Frame-Options",value:"DENY"},{key:"X-Content-Type-Options",value:"nosniff"},{key:"Referrer-Policy",value:"no-referrer"},
   {key:"Content-Security-Policy",value:expect.stringContaining("frame-ancestors 'none'")},
  ]));
  for(const path of ["/api/:path*","/dashboard/:path*","/invite/:path*"]){
   expect(entries.find(e=>e.source===path)?.headers).toContainEqual({key:"Cache-Control",value:"private, no-store"});
  }
  expect(nextConfig.poweredByHeader).toBe(false);
 });
});
