import { retiredCapability } from "@/lib/retired-capability";
export async function GET(_request:Request,{params}:{params:Promise<{id:string}>}){return retiredCapability((await params).id,"Legacy intelligence search is unavailable; use project search for recorded assets, findings and notes.");}
