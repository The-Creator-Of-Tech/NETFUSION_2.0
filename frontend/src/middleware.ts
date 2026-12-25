import { NextRequest, NextResponse } from "next/server";
import { getToken } from "next-auth/jwt";
import { crossOriginWrite } from "@/lib/request-security";

export async function middleware(req: NextRequest) {
  const { nextUrl } = req;
  // Apply to every API route, including direct database CRUD, not just collector proxies.
  // Auth.js additionally enforces its own CSRF token.
  if (nextUrl.pathname.startsWith("/api/")) {
    if (crossOriginWrite(req, process.env.AUTH_URL || process.env.NEXTAUTH_URL)) {
      return NextResponse.json({ error: "Cross-origin request denied" }, { status: 403, headers: { "Cache-Control": "no-store" } });
    }
    return NextResponse.next(); // Route-specific authentication and authorization remain mandatory.
  }

  const token = await getToken({
    req,
    secret: process.env.AUTH_SECRET || process.env.NEXTAUTH_SECRET,
    secureCookie: (process.env.AUTH_URL || process.env.NEXTAUTH_URL || req.nextUrl.origin).startsWith("https://"),
  });

  const isLoggedIn = !!token;
  const isDashboard = nextUrl.pathname.startsWith("/dashboard");
  const isAuthPage =
    nextUrl.pathname === "/login" || nextUrl.pathname === "/register";

  if (isDashboard && !isLoggedIn) {
    const loginUrl = new URL("/login", nextUrl.origin);
    loginUrl.searchParams.set("callbackUrl", nextUrl.pathname);
    return NextResponse.redirect(loginUrl);
  }

  if (isLoggedIn && isAuthPage) {
    return NextResponse.redirect(new URL("/dashboard", nextUrl.origin));
  }

  return NextResponse.next();
}

export const config = {
  matcher: ["/api/:path*", "/dashboard/:path*", "/login", "/register"],
};
