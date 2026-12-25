import { retiredCapability } from "@/lib/retired-capability";
export async function POST(_req:Request,{params}:{params:Promise<{id:string}>}){return retiredCapability((await params).id,"Copilot is paused until a configured, reviewed evidence-grounded provider is available.");}
