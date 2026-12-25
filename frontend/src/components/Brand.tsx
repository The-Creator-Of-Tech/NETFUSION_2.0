export default function Brand({ subtitle = false }: { subtitle?: boolean }) {
  return <span className="inline-flex items-center gap-2.5 shrink-0">
    <span className="w-8 h-8 rounded-md bg-[#1b3555] border border-[#34557a] flex items-center justify-center" aria-hidden="true">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#9acaff" strokeWidth="1.5">
        <path d="M5 17V7l7 4 7-4v10l-7-4-7 4Z"/><circle cx="5" cy="7" r="2" fill="#1b3555"/><circle cx="19" cy="7" r="2" fill="#1b3555"/><circle cx="5" cy="17" r="2" fill="#1b3555"/><circle cx="19" cy="17" r="2" fill="#1b3555"/><circle cx="12" cy="12" r="2" fill="#1b3555"/>
      </svg>
    </span>
    <span className="flex flex-col leading-tight"><span className="font-semibold tracking-tight text-[16px] text-foreground">NetFusion</span>{subtitle&&<span className="text-[10px] text-muted">Network investigation</span>}</span>
  </span>;
}
