const attempts=new Map<string,{start:number,n:number}>();
export function allowLoginAttempt(email:string, now=Date.now()) {
 const key=email.trim().toLowerCase();
 for(const [k,v] of attempts) if(now-v.start>10*60_000) attempts.delete(k);
 if(!attempts.has(key) && attempts.size>=10_000)return false;
 const previous=attempts.get(key);
 const current=previous ?? {start:now,n:0};
 current.n++;attempts.set(key,current);
 return current.n<=10;
}
