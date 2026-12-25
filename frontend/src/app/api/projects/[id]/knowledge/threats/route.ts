import { retiredCapability } from "@/lib/retired-capability";
export async function GET(_request:Request,{params}:{params:Promise<{id:string}>}){return retiredCapability((await params).id,"Threat actor attribution is unavailable until supported by verified intelligence and analyst review.");}
