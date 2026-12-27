import { afterEach, describe, expect, it, vi } from "vitest";
import { socJson } from "@/lib/soc-json";

const busy = (detail = "Telemetry analysis workers busy") =>
  new Response(JSON.stringify({ detail }), { status: 429 });
const ok = () => new Response(JSON.stringify({ total: 1 }), { status: 200 });

afterEach(() => { vi.unstubAllGlobals(); vi.useRealTimers(); });

describe("SOC bounded read retry", () => {
  it("recovers a busy worker without losing the selected read query", async () => {
    vi.useFakeTimers();
    const fetch = vi.fn().mockResolvedValueOnce(busy()).mockResolvedValueOnce(busy()).mockResolvedValueOnce(ok());
    vi.stubGlobal("fetch", fetch);
    const url = "/api/projects/qa/telemetry/inbox?site_id=lab";
    const result = socJson<{total:number}>(url);
    await vi.runAllTimersAsync();
    expect(await result).toEqual({total:1});
    expect(fetch).toHaveBeenCalledTimes(3);
    expect(fetch.mock.calls.every(([path]) => path === url)).toBe(true);
  });
  it("does not replay a mutation", async () => {
    const fetch = vi.fn().mockResolvedValue(busy());
    vi.stubGlobal("fetch", fetch);
    await expect(socJson("/api/projects/qa/soc/triage", {method:"PATCH"})).rejects.toThrow("workers busy");
    expect(fetch).toHaveBeenCalledTimes(1);
  });
  it("does not retry authorization or unrelated rate limits", async () => {
    const fetch = vi.fn().mockResolvedValueOnce(new Response('{"error":"Project permission denied"}',{status:403})).mockResolvedValueOnce(busy("Rate limit exceeded"));
    vi.stubGlobal("fetch", fetch);
    await expect(socJson("/read")).rejects.toThrow("Project permission denied");
    await expect(socJson("/read")).rejects.toThrow("Rate limit exceeded");
    expect(fetch).toHaveBeenCalledTimes(2);
  });
  it("caps repeated saturation and surfaces the original error", async () => {
    vi.useFakeTimers();
    const fetch = vi.fn().mockImplementation(async () => busy());
    vi.stubGlobal("fetch", fetch);
    const assertion = expect(socJson("/read")).rejects.toThrow("workers busy");
    await vi.runAllTimersAsync();
    await assertion;
    expect(fetch).toHaveBeenCalledTimes(6);
  });
  it("cancels retries when a user changes source filters or leaves the page", async () => {
    vi.useFakeTimers();
    const fetch = vi.fn().mockResolvedValue(busy("Endpoint workers busy"));
    vi.stubGlobal("fetch", fetch);
    const c = new AbortController();
    const assertion = expect(socJson("/read",{signal:c.signal})).rejects.toMatchObject({name:"AbortError"});
    await vi.advanceTimersByTimeAsync(1);
    c.abort();
    await vi.runAllTimersAsync();
    await assertion;
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});
