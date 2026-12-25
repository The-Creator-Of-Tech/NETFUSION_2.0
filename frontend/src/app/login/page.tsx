"use client";

import { useState } from "react";
import { signIn } from "next-auth/react";
import { useRouter, useSearchParams } from "next/navigation";
import Link from "next/link";
import { Suspense } from "react";
import Brand from "@/components/Brand";

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const registered = searchParams.get("registered");
  const invited    = searchParams.get("invited");
  const requested = searchParams.get("callbackUrl") || searchParams.get("next");
  const next = requested?.startsWith("/dashboard") && !requested.startsWith("//") ? requested : "/dashboard";

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setLoading(true);

    const result = await signIn("credentials", {
      email,
      password,
      redirect: false,
    });

    setLoading(false);

    if (result?.error) {
      setError("Invalid email or password");
    } else {
      router.push(next ?? "/dashboard");
      router.refresh();
    }
  }

  return (
    <div className="min-h-screen bg-background flex flex-col">
      <header className="h-16 border-b border-border px-6 flex items-center"><Brand subtitle/></header>
      <main className="flex-1 grid lg:grid-cols-[1fr_440px] gap-12 items-center max-w-6xl w-full mx-auto px-5 sm:px-10 py-10">
        <section className="hidden lg:block max-w-md">
          <p className="nf-eyebrow mb-4">Authorized network investigations</p>
          <h2 className="text-4xl font-semibold tracking-tight leading-tight">Evidence first.<br/>Decisions documented.</h2>
          <p className="mt-5 text-muted leading-relaxed">A focused workspace for packet capture comparison, network observations and human review.</p>
          <ul className="mt-8 border-t border-border divide-y divide-border text-sm text-muted">
            <li className="py-4"><strong className="text-foreground font-medium">01</strong> &nbsp; Compare baseline and current captures</li>
            <li className="py-4"><strong className="text-foreground font-medium">02</strong> &nbsp; Inspect frame references and coverage</li>
            <li className="py-4"><strong className="text-foreground font-medium">03</strong> &nbsp; Record disposition and export evidence</li>
          </ul>
        </section>
        <section className="nf-panel p-6 sm:p-8 w-full max-w-md mx-auto">
          <p className="nf-eyebrow mb-2">Account access</p>
          <h1 className="nf-title">Sign in</h1>
          <p className="text-sm text-muted mt-1 mb-6">Enter your workspace credentials.</p>
          {registered && (
            <div className="mb-4 text-sm text-success bg-success/10 border border-success/20 rounded-lg px-4 py-3">
              Account created — you can sign in now.
            </div>
          )}
          {invited && (
            <div className="mb-4 text-sm text-accent bg-accent/10 border border-accent/20 rounded-lg px-4 py-3">
              Invitation accepted — sign in to access the project.
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-sm font-medium text-foreground mb-1.5" htmlFor="email">
                Email
              </label>
              <input
                id="email" autoComplete="email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="nf-input"
                placeholder="you@example.com"
              />
            </div>

            <div>
              <label className="block text-sm font-medium text-foreground mb-1.5" htmlFor="password">
                Password
              </label>
              <input
                id="password" autoComplete="current-password"
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="nf-input"
                placeholder="••••••••"
              />
            </div>

            {error && (
              <div role="alert" className="text-danger text-sm bg-danger-dim border border-danger/20 rounded-lg px-4 py-3">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="nf-primary w-full mt-2"
            >
              {loading ? "Signing in..." : "Sign In"}
            </button>
          </form>
        <p className="mt-6 text-sm text-muted border-t border-border pt-4">
          Need access? Contact the workspace owner. If public registration is enabled,{" "}
          <Link href="/register" className="text-accent hover:underline font-medium">
            register here
          </Link>
        </p>
        </section>
      </main>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense>
      <LoginForm />
    </Suspense>
  );
}
