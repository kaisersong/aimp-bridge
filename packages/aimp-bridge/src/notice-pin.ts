import {validHostEvent,WAKE_LEASE_MS} from "@aimp-relay/protocol";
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
  const rows:Row[]=audit.trimEnd().split("\n").map(line=>JSON.parse(line));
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
  if(!selected || selected.events[0]===selected.events[1])reject();
  const reservations=wakeReservations(db,selected.events);
  let previous=lease.expires-WAKE_LEASE_MS;
  for(const [i,id] of selected.events.entries()){
    const {session,entries}=history.get(id)!;
    const first=entries[0]!,last=entries.at(-1)!;
    const {queued,issued,expires,message}=first;
    const reserved=reservations[i];
    const {sender,recipient}=lease;
    const e={type:"host.wake",sender,recipient,event:id,message,queued,issued,expires};
    if(!reserved || typeof reserved.at!=="number" || reserved.message!==message ||
       !validHostEvent(e,recipient,sender,reserved.at) || e.queued<previous || e.expires>lease.expires ||
       reserved.at<session.at || reserved.at>first.at || last.at>now || last.at>=e.expires ||
       !/^issued,offline,(?:locating_main,main_verified,)?committing,visible$/.test(entries.map(r=>r.state).join(",")) ||
       entries.some((r,j)=>r.message!==message || j>0 && r.at<entries[j-1]!.at))reject();
    previous=last.at;
  }
  return selected;
}
