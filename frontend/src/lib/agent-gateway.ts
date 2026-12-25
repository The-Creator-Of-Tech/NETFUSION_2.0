import { crossOriginWrite } from "./request-security";
import { projectRole, canAccessProject } from "./project-access";
import type { ProjectRole } from "./project-access";

export class GatewayError extends Error { constructor(public status: number, message: string) { super(message); } }
export type AgentScope = { userId: string; projectId: string; role: ProjectRole };

export async function authorizeAgent(projectId: string, userId: string, method = "GET"): Promise<AgentScope> {
  const role = await projectRole(projectId, userId);
  if (!role || !canAccessProject(role, ["GET","HEAD"].includes(method) ? "read" : "write"))
    throw new GatewayError(403, "Project permission denied");
  if (!process.env.NETFUSION_PROJECT_ID || projectId !== process.env.NETFUSION_PROJECT_ID)
    throw new GatewayError(409, "Collector is configured for one pilot project only");
  return { projectId, userId, role };
}
export function serviceHeaders(scope: AgentScope, contentType?: string | null): Headers {
  const token = process.env.NETFUSION_SERVICE_TOKEN;
  if (!token || token.length < 32) throw new GatewayError(503, "Collector service credentials not configured");
  const headers = new Headers({
    Authorization: `Bearer ${token}`,
    "X-NetFusion-Project": scope.projectId,
    "X-NetFusion-User": scope.userId,
    "X-NetFusion-Actor": scope.userId,
    "X-NetFusion-Role": scope.role,
  });
  if (contentType) headers.set("Content-Type", contentType);
  return headers;
}
export function agentURL(path: string, projectId: string) {
  const base = process.env.NETFUSION_BACKEND_URL;
  if (!base) throw new GatewayError(503, "Collector endpoint not configured");
  if (!path.startsWith("/") || path.startsWith("//") || path.includes("\\")) throw new GatewayError(400, "Invalid collector path");
  const root = new URL(base);
  if (!["http:", "https:"].includes(root.protocol) || root.username || root.password) throw new GatewayError(503, "Collector endpoint invalid");
  const url = new URL(path, root);
  if (url.origin !== root.origin) throw new GatewayError(400, "Invalid collector endpoint");
  for (const key of ["project_id", "projectId"]) {
    const supplied = url.searchParams.getAll(key);
    if (supplied.some(value => value !== projectId)) throw new GatewayError(400, "Project mismatch");
  }
  return url;
}
export function validatePayloadScope(value: unknown, projectId: string) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return;
  const obj = value as Record<string, unknown>;
  for (const key of ["project_id", "projectId"]) if (obj[key] !== undefined && obj[key] !== projectId)
    throw new GatewayError(400, "Project mismatch");
}
export function rejectCrossOrigin(req: Request) {
  if (crossOriginWrite(req, process.env.AUTH_URL || process.env.NEXTAUTH_URL))
    throw new GatewayError(403, "Cross-origin request denied");
}
export async function boundedBody(req: Request, maxBytes: number) {
  const lengthHeader = req.headers.get("content-length");
  if (lengthHeader !== null && !/^\d+$/.test(lengthHeader)) throw new GatewayError(400,"Invalid Content-Length");
  const advertised = Number(lengthHeader || 0);
  if (advertised > maxBytes) throw new GatewayError(413, "Request too large");
  if (!req.body) return undefined;
  const reader = req.body.getReader(); const chunks: Uint8Array[] = []; let size = 0;
  try {
    while (true) { const {done,value} = await reader.read(); if(done)break;
      size += value.byteLength; if(size>maxBytes){await reader.cancel();throw new GatewayError(413,"Request too large");}
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const bytes = new Uint8Array(size); let offset=0;
  for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.byteLength;}
  return bytes;
}
/** Strict bounded JSON parsing before direct database or rendering work. */
export async function readBoundedJson(req: Request, maxBytes = 2 * 1024 * 1024) {
  if (req.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== "application/json")
    throw new GatewayError(415,"JSON content type required");
  const bytes = await boundedBody(req,maxBytes);
  try {
    const parsed: unknown = JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Object required");
    return parsed as Record<string, any>;
  } catch { throw new GatewayError(400,"Invalid JSON object"); }
}
export async function scopedFetch(path: string, scope: AgentScope, init: RequestInit = {}) {
  const url = agentURL(path, scope.projectId);
  const headers = serviceHeaders(scope, new Headers(init.headers).get("content-type"));
  if (typeof init.body === "string" && headers.get("content-type")?.includes("application/json")) {
    try { validatePayloadScope(JSON.parse(init.body), scope.projectId); }
    catch (err) { if(err instanceof GatewayError) throw err; throw new GatewayError(400,"Invalid JSON"); }
  }
  return fetch(url, { ...init, headers, cache:"no-store", redirect:"error", signal:init.signal ?? AbortSignal.timeout(120_000) });
}
export function forwardedResponse(upstream: Response) {
  const headers = new Headers({"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"});
  // Fetch may decompress response; never forward raw Content-Length.
  for(const name of ["content-type","content-disposition","retry-after"]) {
    const v=upstream.headers.get(name); if(v)headers.set(name,v);
  }
  // Do not permit agent HTML/JS to execute under the console's origin.
  const contentType=headers.get("content-type") || "";
  if (/text\/html|javascript|image\/svg/i.test(contentType)) headers.set("Content-Disposition","attachment");
  return new Response(upstream.body,{status:upstream.status,headers});
}
export function gatewayFailure(err: unknown) {
  const status=err instanceof GatewayError ? err.status : 502;
  const message=err instanceof GatewayError ? err.message : "Collector unavailable";
  return Response.json({error:message},{status});
}
