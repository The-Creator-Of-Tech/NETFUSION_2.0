import { retiredCapability } from "@/lib/retired-capability";
export async function GET(_request:Request,{params}:{params:Promise<{id:string}>}){return retiredCapability((await params).id,"IOC enrichment is unavailable until supported by verified, source-linked indicators.");}
