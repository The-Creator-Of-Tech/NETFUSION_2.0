export type HealthStatus="healthy"|"unhealthy"|"unknown";
export type ConsoleHealth={database:HealthStatus;backend:HealthStatus;captureAgent:HealthStatus;aiProviders:HealthStatus;repositoryServer:HealthStatus};
export function emptyHealth():ConsoleHealth{return {database:"unknown",backend:"unknown",captureAgent:"unknown",aiProviders:"unknown",repositoryServer:"unknown"};}
export function applyReadiness(health:ConsoleHealth,ok:boolean,payload:unknown):ConsoleHealth{
 const value=payload&&typeof payload==="object"?payload as Record<string,unknown>:{};
 const checks=value.checks&&typeof value.checks==="object"?value.checks as Record<string,unknown>:{};
 return {...health,backend:ok&&value.status==="ready"?"healthy":ok?"unknown":"unhealthy",repositoryServer:typeof checks.persistence==="boolean"?checks.persistence?"healthy":"unhealthy":"unknown"};
}
