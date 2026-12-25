export default function Brand({ subtitle = false, inverse=false }: { subtitle?: boolean;inverse?:boolean }) {
 return <span className="inline-flex items-center gap-3 shrink-0">
   <span className={`w-9 h-9 rounded-[10px] flex items-center justify-center ${inverse?"bg-white text-[#443bb4]":"bg-[#443bb4] text-white"}`} aria-hidden="true">
     <svg width="23" height="23" viewBox="0 0 24 24" fill="none"><path d="M5 19V5l14 14V5" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round"/><path d="M5 12h14" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" opacity=".65"/></svg>
   </span>
   <span className="flex flex-col leading-tight"><span className={`font-extrabold tracking-[-.035em] text-[19px] ${inverse?"text-white":"text-foreground"}`}>NetFusion</span>{subtitle&&<span className={`text-[11px] font-semibold ${inverse?"text-[#d6d3ff]":"text-muted"}`}>Network investigation</span>}</span>
 </span>;
}
