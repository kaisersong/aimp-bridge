import {readFileSync} from "node:fs";
import {join} from "node:path";
import {setTimeout as sleep} from "node:timers/promises";
import WebSocket from "ws";
import {computeKeyFingerprint, ed25519SignB64, hostChallenge, normalizeFederatedAddress,
  validHostEvent, WAKE_LEASE_MS, WAKE_COOLDOWN_MS, type HostWakeEvent} from "@aimp-relay/protocol";
import type {AimpBridgeClient} from "./client.ts";
import {confirmLocal, type Confirm} from "./confirm-local.ts";
import {trackingScope, access} from "./reply-access.ts";
import {digest, locked} from "./reply-store.ts";
import {RuleBook} from "./rules.ts";
import type {ServicePolicy} from "./service.ts";

type Options={sender:string;recipient:string;relay:string;privateKeyPkcs8B64:string};
type Ready={revision:string;expires:number};
export type HostNotification=HostWakeEvent;
export type HostWakeLease=Ready&{state:"authorized";sender:string;recipient:string;not_before?:number};

// A resident process must not silently adopt a later authorization for the same pair.
export function checkedWakeLease(value:unknown,route:Pick<Options,"sender"|"recipient">):HostWakeLease{
  const data=value as HostWakeLease;
  if(!data || data.state!=="authorized" || data.sender!==route.sender || data.recipient!==route.recipient ||
     typeof data.revision!=="string" || !/^[a-f0-9]{32}$/.test(data.revision) ||
     !Number.isSafeInteger(data.expires) || data.expires<=0 ||
     (data.not_before!==undefined && (!Number.isSafeInteger(data.not_before) ||
       data.not_before<0 || data.not_before>=data.expires)))throw Error("invalid_host_lease");
  return {...data};
}
export type HostWatch={
  signal:AbortSignal;
  ready?:(s:Ready)=>void;
  disconnected?:()=>void;
  lease?:HostWakeLease;
  event:(e:HostNotification,live:AbortSignal)=>Promise<void>;
};

function permit(client:AimpBridgeClient,sender:string) {
  const cfg=client.store.requireConfig(),dir=client.store.dataDir;
  const policy:ServicePolicy=JSON.parse(readFileSync(join(dir,"service.json"),"utf8"));
  if (policy.address!==cfg.address || policy.disabled || !policy.revision ||
      !(Date.parse(policy.since)<=Date.now() && Date.parse(policy.until)>Date.now())) throw Error("host_service_inactive");
  const rule=new RuleBook(dir,policy,cfg).read().find(r=>r.from===sender);
  if (!rule?.enabled || !rule.ownerLink || rule.target!=="hook" || rule.keyword || rule.since>Date.now())
    throw Error("host_hook_required");
  return {link:rule.ownerLink,until:Date.parse(policy.until),stamp:digest([policy.revision,rule])};
}

// Run on the enrolled receiver. No receiver private key leaves this process.
export async function changeHostWake(client:AimpBridgeClient,action:"authorize"|"revoke",
  flags:Record<string,string>,confirm:Confirm=confirmLocal(flags)){
  const ctx=trackingScope(client);
  const sender=normalizeFederatedAddress(flags.from??"");
  if (sender===ctx.self) throw Error("invalid_wake_pair");
  const body:Record<string,unknown>={action,sender};
  if(action==="authorize"){
    const key=flags["host-key"]??"";
    const fp=await computeKeyFingerprint(key);
    if (Buffer.from(key,"base64").toString("base64")!==key ||
        fp===client.store.requireKeyPair().keyFingerprint) throw Error("invalid_host_key");
    const policy=permit(client,sender);
    const first=await access(ctx,sender,true);
    if(first.grant!==(policy.link==="same-account"?"self":"link:"+policy.link) || fp===first.pin)
      throw Error("host_pair_required");
    const expires=Math.min(Date.now()+WAKE_LEASE_MS,policy.until);
    await confirm("AUTHORIZE",`仅允许 ${sender} → ${ctx.self} 的新文本提案触发外部唤醒，至 ${new Date(expires).toISOString()}。外部主机 ${fp} 只能接收事件，不能读取正文或确认投递。`);
    await access(ctx,sender,true,first);
    if(permit(client,sender).stamp!==policy.stamp) throw Error("host_hook_changed");
    Object.assign(body,{host_key:key,owner_link:policy.link,sender_key:first.pin,expires});
  } else {
    await confirm("REVOKE",`关闭 ${sender} → ${ctx.self} 的外部主机唤醒。`);
  }
  ctx.current();
  const res=await client.signedFetch("POST","/aimp/v1/host-wakes",body,ctx.relay,ctx.check,AbortSignal.timeout(12000));
  if (!res.ok) throw Error("host_wake_change_failed HTTP "+res.status);
  const value=await res.json() as Partial<Ready>&{state?:string;sender?:string;recipient?:string};
  if (action==="revoke" && value.state==="revoked")return {state:value.state,sender,recipient:ctx.self};
  if (action!=="authorize" || value.state!=="authorized" || value.sender!==sender || value.recipient!==ctx.self ||
      value.expires!==body.expires || !value.revision || !/^[a-f0-9]{32}$/.test(value.revision))throw Error("invalid_host_wake_result");
  return {state:value.state,sender,recipient:ctx.self,revision:value.revision,expires:value.expires};
}

export function hostEndpoint(opt:Pick<Options,"sender"|"recipient"|"relay">){
  const url=new URL(opt.relay);
  if ((url.protocol!=="https:" && !(url.protocol==="http:" && url.hostname==="127.0.0.1")) ||
      url.origin!==opt.relay || opt.sender===opt.recipient || normalizeFederatedAddress(opt.sender)!==opt.sender ||
      normalizeFederatedAddress(opt.recipient)!==opt.recipient) throw Error("invalid_host_wake_endpoint");
  return url.origin.replace(/^http/,"ws")+"/aimp/v1/host-wakes/"+encodeURIComponent(opt.recipient);
}

// Host-only challenge/response. Ordinary inbox WS and all commands, including
// ACK, are deliberately absent. Reconnect the stream, never replay a side effect.
export async function watchHostEvents(opt:Options,watch:HostWatch) {
  const url=hostEndpoint(opt);
  if(watch.lease===undefined)return watchStream(url,opt,watch);
  const lease=checkedWakeLease(watch.lease,opt);
  const deadline=new AbortController();
  const signal=AbortSignal.any([watch.signal,deadline.signal]);
  let timer:ReturnType<typeof setTimeout>|undefined;
  // A 30-day lease exceeds the single-timer limit in Node. Also stop while
  // disconnected, when no host.ready frame is available to check expiry.
  function schedule(){
    const left=lease.expires-Date.now();
    if(left<=0){deadline.abort();return;}
    timer=setTimeout(schedule,Math.min(left,86400000));
  }
  schedule();
  try {await watchStream(url,opt,{...watch,signal,lease});}
  finally {clearTimeout(timer);}
}

async function watchStream(url:string,opt:Options,watch:HostWatch){
  let pause=1000,work=Promise.resolve();
  const {signal}=watch;
  while(!signal.aborted){
    const stop=await new Promise<boolean>(resolve=>{
      const ws=new WebSocket(url,{handshakeTimeout:10000,followRedirects:false,maxPayload:2048,perMessageDeflate:false});
      let state:"init"|"signing"|"proved"|"ready"="init",last=Date.now(),fatal=false,expires=0;
      const connection=new AbortController();
      const live=AbortSignal.any([connection.signal,signal]);
      const close=()=>{connection.abort();ws.terminate();};
      signal.addEventListener("abort",close,{once:true});
      const timer=setInterval(()=>{
        if (state==="ready" && Date.now()>=expires){fatal=true;return close();}
        if (Date.now()-last>(state==="ready"?65000:15000))return close();
        if (ws.readyState===WebSocket.OPEN)ws.ping();
      },10000);
      ws.on("pong",()=>{if(state==="ready")last=Date.now();});
      ws.on("error",()=>{});
      ws.once("close",code=>{
        connection.abort();clearInterval(timer);signal.removeEventListener("abort",close);
        resolve(fatal||code===4003);
      });
      ws.on("message",async (data,binary)=>{
        try{
          if(binary || live.aborted || fatal)throw Error();
          const o=JSON.parse(data.toString());
          if(state==="init" && o.type==="host.challenge" && typeof o.challenge==="string"){
            state="signing";
            const sig=await ed25519SignB64(opt.privateKeyPkcs8B64,hostChallenge(opt.recipient,opt.sender,o.challenge));
            if (ws.readyState!==WebSocket.OPEN) return;
            state="proved";
            ws.send(JSON.stringify({type:"host.proof",sender:opt.sender,sig}));return;
          }
          if(state==="proved" && o.type==="host.ready" && typeof o.revision==="string" &&
             /^[a-f0-9]{32}$/.test(o.revision) && Number.isSafeInteger(o.expires) && o.expires>Date.now()){
            if(watch.lease && (o.revision!==watch.lease.revision || o.expires!==watch.lease.expires))throw Error();
            expires=o.expires;state="ready";pause=1000;last=Date.now();
            watch.ready?.({revision:o.revision,expires});return;
          }
          if(state!=="ready" || !validHostEvent(o,opt.recipient,opt.sender) || o.expires>expires) throw Error();
          if(watch.lease?.not_before!==undefined && o.queued<watch.lease.not_before)return;
          work=work.then(async()=>{
            if (!live.aborted && Date.now()<o.expires)await watch.event(o,live);
          }).catch(()=>{fatal=true;close();});
        }catch{fatal=true;close();}
      });
    });
    await work;
    if (signal.aborted)break;
    if (stop)throw Error("host_wake_unauthorized_or_invalid");
    watch.disconnected?.();
    await sleep(pause,undefined,{signal}).catch(()=>{});
    pause=Math.min(pause*2,60000);
  }
}

export function reserveNotification(dir:string,e:HostNotification){
  return locked(dir,db=>{
    const now=Date.now();
    db.exec(`CREATE TABLE IF NOT EXISTS wake_log(event TEXT PRIMARY KEY,message TEXT UNIQUE,at INTEGER NOT NULL)`);
    db.prepare("DELETE FROM wake_log WHERE at<?").run(now-7*86400000);
    if(!validHostEvent(e,e.recipient,e.sender,now) ||
       db.prepare("SELECT 1 FROM wake_log WHERE at>? LIMIT 1").get(now-WAKE_COOLDOWN_MS))return false;
    return db.prepare("INSERT OR IGNORE INTO wake_log VALUES (?,?,?)").run(e.event,e.message,now).changes===1;
  });
}
