import Link from "next/link";
import Brand from "@/components/Brand";
export default function Home() {
  return <div className="min-h-screen bg-background flex flex-col">
    <header className="h-16 border-b border-border px-6 flex items-center"><Brand subtitle/></header>
    <main className="nf-page flex-1 flex items-center justify-center py-20">
      <section className="max-w-xl w-full">
        <p className="nf-eyebrow mb-4">Network investigation workspace</p>
        <h1 className="text-4xl sm:text-5xl font-semibold leading-tight tracking-tight">From packet evidence<br/>to analyst decisions.</h1>
        <p className="text-muted text-base mt-5 leading-relaxed">Compare authorized network captures, examine the frames behind observations, and record a review with an exportable evidence report.</p>
        <div className="flex flex-wrap gap-3 mt-8"><Link href="/login" className="nf-primary px-6">Sign In</Link><Link href="/register" className="nf-button px-6">Registration status</Link></div>
        <p className="nf-muted border-t border-border mt-10 pt-4">Offline evidence is not full network coverage. Use only data and systems you are authorized to investigate.</p>
      </section>
    </main>
  </div>;
}
