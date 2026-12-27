export type DeliveryStatus="disabled"|"unknown"|"awaiting_first_delivery"|"late_first_delivery"|"archive_received"|"archive_late";
export function deliveryStatus(enabled:boolean,createdAt:string,receivedAt:string|null,cadenceMinutes:number,nowMs:number):DeliveryStatus{
 if(!enabled)return "disabled";
 if(!Number.isSafeInteger(cadenceMinutes)||cadenceMinutes<1||cadenceMinutes>10080||!Number.isFinite(nowMs))return "unknown";
 const created=Date.parse(createdAt);if(!Number.isFinite(created)||created>nowMs)return "unknown";
 const deadline=cadenceMinutes*60000;
 if(receivedAt===null)return nowMs-created>deadline?"late_first_delivery":"awaiting_first_delivery";
 const receipt=Date.parse(receivedAt);if(!Number.isFinite(receipt)||receipt>nowMs)return "unknown";
 if(receipt<created)return nowMs-created>deadline?"late_first_delivery":"awaiting_first_delivery";
 return nowMs-receipt>deadline?"archive_late":"archive_received";
}
