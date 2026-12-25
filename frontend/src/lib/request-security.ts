/** Browser-origin boundary shared by the API middleware and protected proxies.
 * Same-origin browser writes are allowed; explicit foreign/opaque origins denied.
 * Non-browser clients without Fetch Metadata/Origin still need normal authentication.
 */
export function crossOriginWrite(req: Pick<Request, "method" | "headers" | "url">, configuredOrigin?: string): boolean {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method.toUpperCase())) return false;
  const origin = req.headers.get("origin");
  const site = req.headers.get("sec-fetch-site");
  if (site === "cross-site" || site === "same-site") return true;
  if (origin === null) return false;
  try { return origin !== new URL(configuredOrigin || req.url).origin; }
  catch { return true; }
}
