import { retiredCapability } from "@/lib/retired-capability";
export async function GET(_request:Request,{params}:{params:Promise<{id:string}>}){return retiredCapability((await params).id,"CVE matching is unavailable until verified service and version evidence is linked to an authoritative advisory. A packet capture alone does not establish a vulnerability.");}
