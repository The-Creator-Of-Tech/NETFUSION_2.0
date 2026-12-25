/** Decorative workflow illustration. Not live telemetry or a network graph. */
export default function EvidenceIllustration({className=""}:{className?:string}) {
 return <svg aria-hidden="true" viewBox="0 0 320 215" fill="none" className={className} xmlns="http://www.w3.org/2000/svg">
   <defs><pattern id="paper-dots" x="0" y="0" width="18" height="18" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1" fill="#AFA8FF" opacity=".23"/></pattern></defs>
   <rect width="320" height="215" fill="url(#paper-dots)"/>
   <rect x="20" y="22" width="112" height="80" rx="11" fill="#4e47a2" stroke="#8278d4"/><rect x="35" y="37" width="20" height="20" rx="5" fill="#7569d4"/><path d="M40 46h10m-10 4h6" stroke="#fff" strokeWidth="1.5" strokeLinecap="round"/>
   <path d="M65 41h50m-50 10h33M36 70h80M36 81h56" stroke="#C8C3FF" strokeWidth="3" strokeLinecap="round" opacity=".8"/>
   <rect x="20" y="118" width="112" height="80" rx="11" fill="#4e47a2" stroke="#8278d4"/><rect x="35" y="133" width="20" height="20" rx="5" fill="#7569d4"/><path d="M40 142h10m-10 4h6" stroke="#fff" strokeWidth="1.5" strokeLinecap="round"/>
   <path d="M65 137h50m-50 10h33M36 166h80M36 177h56" stroke="#C8C3FF" strokeWidth="3" strokeLinecap="round" opacity=".8"/>
   <path d="M132 62h19a10 10 0 0 1 10 10v28m-29 58h19a10 10 0 0 0 10-10v-28m0-10h20" stroke="#bab3ff" strokeWidth="1.7" strokeDasharray="3 4" strokeLinecap="round"/>
   <rect x="181" y="50" width="118" height="120" rx="13" fill="#fff" stroke="#DCD9F3" strokeWidth="2"/><rect x="194" y="63" width="35" height="8" rx="4" fill="#5B50C6"/>
   <path d="M194 88h88M194 100h72M194 112h88" stroke="#C3C2DA" strokeWidth="4" strokeLinecap="round"/>
   <rect x="194" y="132" width="89" height="25" rx="8" fill="#efedff"/><path d="m207 144 4 4 8-8" stroke="#453BB4" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/><path d="M229 144h43" stroke="#7D74C8" strokeWidth="3" strokeLinecap="round"/>
 </svg>;
}
