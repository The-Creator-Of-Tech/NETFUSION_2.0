import { retiredCapability } from "@/lib/retired-capability";
export async function GET(_request:Request,{params}:{params:Promise<{id:string}>}){return retiredCapability((await params).id,"The legacy correlation graph is unavailable until relationships are supported by immutable evidence.");}
