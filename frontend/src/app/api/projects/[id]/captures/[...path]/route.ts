import { auth } from "@/lib/auth";
import { authorizeAgent, boundedBody, forwardedResponse, gatewayFailure, GatewayError, rejectCrossOrigin, scopedFetch } from "@/lib/agent-gateway";

const hash = "[0-9a-f]{64}";
const session = "[0-9a-f]{32}";
let uploads = 0;

async function proxy(req: Request, { params }: {params: Promise<{id: string; path: string[]}>}) {
  let reserved = false;
  try {
    const { id, path } = await params;
    const caller = await auth();
    if (!caller?.user?.id) throw new GatewayError(401, "Unauthorized");
    rejectCrossOrigin(req);
    const scope = await authorizeAgent(id, caller.user.id, req.method);
    if (!path.every(part => /^[a-z0-9_-]+$/.test(part))) throw new GatewayError(404, "Capture operation unavailable");
    const route = path.join("/");
    const read = req.method === "GET" && (
      ["captures", "interfaces", "live"].includes(route) ||
      new RegExp("^captures/" + hash + "(?:/(?:frames|traffic|download|history))?$").test(route) ||
      new RegExp("^captures/" + hash + "/identity/[1-9][0-9]{0,5}/(?:source|destination)$").test(route) ||
      new RegExp("^live/" + session + "(?:/frames)?$").test(route)
    );
    const upload = req.method === "POST" && route === "import";
    const start = req.method === "POST" && route === "live/start";
    const stopOrCancel = req.method === "POST" && new RegExp("^live/" + session + "/(?:cancel|stop)$").test(route);
    if (!read && !upload && !start && !stopOrCancel) throw new GatewayError(404, "Capture operation unavailable");

    const url = new URL(req.url);
    // Pagination only. Scope, filters, interface identifiers and all mutation
    // data come through the explicit typed endpoints, not arbitrary URL fields.
    for (const key of url.searchParams.keys()) {
      if (!["offset", "limit"].includes(key) || !read || url.searchParams.getAll(key).length !== 1) {
        throw new GatewayError(400, "Unsupported capture query");
      }
    }
    const ct = req.headers.get("content-type") || "";
    let body: BodyInit | undefined;
    if (upload) {
      if (!ct.toLowerCase().startsWith("multipart/form-data;")) throw new GatewayError(415, "Select a capture file");
      if (uploads >= 2) throw new GatewayError(429, "Capture intake busy; retry shortly");
      uploads++; reserved = true;
      const bytes = await boundedBody(req, 24 * 1024 * 1024 + 65536);
      if (!bytes?.length) throw new GatewayError(422, "Select a capture file");
      body = bytes.buffer as ArrayBuffer;
    } else if (start) {
      if (ct.split(";")[0].trim().toLowerCase() !== "application/json") throw new GatewayError(415, "Capture request requires JSON");
      const bytes = await boundedBody(req, 4096);
      try {
        body = new TextDecoder("utf-8", {fatal: true}).decode(bytes);
        const value = JSON.parse(body);
        if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Expected object");
      } catch {
        throw new GatewayError(400, "Invalid capture request");
      }
    } else if (stopOrCancel && req.body) {
      const bytes = await boundedBody(req, 32);
      if (bytes?.length) throw new GatewayError(400, "Stop or cancel request must not contain data");
    }
    const upstream = await scopedFetch("/capture-workbench/" + route + url.search, scope, {
      method: req.method,
      headers: (upload || start) && ct ? {"Content-Type": ct} : undefined,
      body,
      signal: AbortSignal.any([req.signal, AbortSignal.timeout(90_000)]),
    });
    return forwardedResponse(upstream);
  } catch (error) {
    return gatewayFailure(error);
  } finally {
    if (reserved) uploads--;
  }
}

export const GET = proxy;
export const POST = proxy;
