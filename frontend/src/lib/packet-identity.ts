export type Scope={section:number;interface:number;vlan_ids?:number[]};
export type HostIdentity={mode?:string;host_name?:string|null;scope:string[]};
type Dns={name?:string;status?:string;answers?:string[];capture_scope?:Scope;frame_numbers:number[]};
export function collectPacketIdentity(ip:string,mac:unknown,frame:Scope,dns:Dns[],host?:HostIdentity){
 const hostName=host?.mode==="host"&&host.scope.some(n=>n===ip+(ip.includes(":")?"/128":"/32"))&&typeof host.host_name==="string"&&host.host_name.length<=253?host.host_name:null;
 const dnsNames=dns.filter(d=>d.status==="resolved"&&typeof d.name==="string"&&d.name.length<=253&&d.capture_scope?.section===frame.section&&d.capture_scope.interface===frame.interface&&(d.capture_scope.vlan_ids??[]).join(",")===(frame.vlan_ids??[]).join(",")&&d.answers?.includes(ip)).map(d=>({name:d.name!,frames:d.frame_numbers}));
 return {ip,linkMac:typeof mac==="string"&&/^([a-f0-9]{2}:){5}[a-f0-9]{2}$/i.test(mac)?mac:null,hostName,dnsNames};
}
