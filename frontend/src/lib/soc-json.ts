// Preserve backend admission limits: retry only transient worker saturation on
// read-only SOC requests, never replay an analyst write or upload.
const workerBusy = new Set(["Telemetry analysis workers busy", "Endpoint workers busy"]);
const retryDelays = [250, 500, 1000, 2000, 4000];

function waitForCapacity(ms: number, signal?: AbortSignal | null): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(signal.reason); return; }
    const abort = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
      reject(signal?.reason);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", abort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", abort, { once: true });
  });
}

export async function socJson<T>(url: string, init?: RequestInit): Promise<T> {
  const method = (init?.method ?? "GET").toUpperCase();
  for (let attempt = 0; ; attempt++) {
    init?.signal?.throwIfAborted();
    const response = await fetch(url, { cache: "no-store", ...init });
    const body = await response.json();
    if (response.ok) return body as T;
    const message = body?.error ?? body?.detail ?? "Request unavailable";
    if (method !== "GET" || response.status !== 429 ||
        !workerBusy.has(message) || attempt >= retryDelays.length)
      throw Error(message);
    await waitForCapacity(retryDelays[attempt], init?.signal);
  }
}
