import {bloodNumber,jsonStructure,WAKE_LEASE_MS} from "@aimp-relay/protocol";
import type {HostWakeLease} from "./host-wake.ts";
import {digest,wakeReservations} from "./reply-store.ts";

type Row={state:string;at:number;event?:string;message?:string;revision?:string;expires?:number;
  issued?:number;queued?:number};
export type NoticePair={pin:string;events:[string,string]};
function reject():never{throw Error("host_notice_proof_unavailable");}

// A pin selects one exact pair, never a rolling "last two messages" rule.
// Only the read-only setup command may propose the newest pair for approval.
export function noticePair(audit:string,db:string,lease:HostWakeLease,host:string,pin?:string):NoticePair{
  const now=Date.now();
  if(lease.expires<=now || !audit.endsWith("\n") || pin!==undefined && !/^[a-f0-9]{64}$/.test(pin))reject();
  // Check the original fields, including escaped duplicate keys, before
  // JSON.parse would discard evidence. Large histories are validated in
  // batches within the same Wasm bounds as signed request documents.
  const lines=audit.trimEnd().split("\n");
  for(let start=0,end=0;start<lines.length;start=end){
    let units=0;
    do { units+=lines[end++]!.length+1; }
    while(end<lines.length && units+lines[end]!.length<256*1024);
    if(jsonStructure("["+lines.slice(start,end).join(",")+"]"))reject();
  }
  const rows:Row[]=lines.map(line=>JSON.parse(line));
  const seen:Row[]=[];
  const history=new Map<string,{session:Row;entries:Row[]}>();
  let session:Row|undefined;
  for(const row of rows){
    if(!Number.isSafeInteger(row?.at) || typeof row.state!=="string")reject();
    if(row.state==="listening"){session=row;continue;}
    if(!row.event){session=undefined;continue;}
    if(!session)reject();
    const item=history.get(row.event)??{session,entries:[]};
    if(item.session!==session)reject();
    item.entries.push(row);
    history.set(row.event,item);
    if(row.state==="visible" && session.revision===lease.revision && session.expires===lease.expires)seen.push(row);
  }
  let selected:NoticePair|undefined;
  for(let i=seen.length-1;i>0;i--){
    const pair=[seen[i-1]!,seen[i]!] as const;
    const stamp=digest(["aimp.host.notice-pair.v1",host,lease,pair]);
    if(pin===undefined || stamp===pin){
      selected={pin:stamp,events:[pair[0].event!,pair[1].event!]};break;
    }
  }
  if(!selected)reject();
  const reservations=wakeReservations(db,selected.events);
  const [a,b]=selected.events.map((id,i)=>({id,...history.get(id),reserved:reservations[i]}));
  const input=JSON.stringify({now,expires:lease.expires,revision:lease.revision,a,b});
  if(bloodNumber("notice_pair",input,BigInt(WAKE_LEASE_MS))!==1)reject();
  return selected;
}
