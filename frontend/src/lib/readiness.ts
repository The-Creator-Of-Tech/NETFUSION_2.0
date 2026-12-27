export type HealthStatus="healthy"|"unhealthy"|"unknown"|"degraded";
export type ConsoleHealth={database:HealthStatus;backend:HealthStatus;captureAgent:HealthStatus;aiProviders:HealthStatus;repositoryServer:HealthStatus;nmap:HealthStatus;tshark:HealthStatus;scanScope:HealthStatus};
export function emptyHealth():ConsoleHealth{return {database:"unknown",backend:"unknown",captureAgent:"unknown",aiProviders:"unknown",repositoryServer:"unknown",nmap:"unknown",tshark:"unknown",scanScope:"unknown"};}
const check=(v:unknown):HealthStatus=>typeof v==="boolean"?v?"healthy":"unhealthy":"unknown";
export function applyReadiness(health:ConsoleHealth,ok:boolean,payload:unknown):ConsoleHealth{
 const v=payload&&typeof payload==="object"?payload as Record<string,unknown>:{};
 const c=v.checks&&typeof v.checks==="object"?v.checks as Record<string,unknown>:{};
 const limited=v.status==="degraded"&&c.persistence===true&&c.writable_evidence===true;
 return {...health,backend:ok&&v.status==="ready"?"healthy":limited?"degraded":ok?"unknown":"unhealthy",repositoryServer:check(c.persistence),nmap:check(c.nmap),tshark:check(c.tshark),scanScope:check(v.scan_scope_configured)};
}
