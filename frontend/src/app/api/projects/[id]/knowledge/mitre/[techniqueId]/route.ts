import { retiredCapability } from "@/lib/retired-capability";
export async function GET(_request:Request,{params}:{params:Promise<{id:string;techniqueId:string}>}){return retiredCapability((await params).id,"Legacy intelligence details are unavailable; no findings were inferred.");}
