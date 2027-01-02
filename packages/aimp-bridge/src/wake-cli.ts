import {join,isAbsolute} from "node:path";
import {appendFileSync,lstatSync,readFileSync,writeFileSync} from "node:fs";
import {computeKeyFingerprint, generateEd25519KeyPair, normalizeFederatedAddress, type SerializedKeyPair} from "@aimp-relay/protocol";
import {type AimpBridgeClient, DEFAULT_RELAY_URL} from "./client.ts";
import {confirmLocal} from "./confirm-local.ts";
import {changeHostWake,checkedWakeLease,hostEndpoint,reserveNotification,watchHostEvents} from "./host-wake.ts";
import {bindMuse,notifyMuse,probeMuse,type MuseBinding} from "./muse-host.ts";
import {digest,trackingAvailable} from "./reply-store.ts";
import {noticePair} from "./notice-pin.ts";

type Registration={provider:"muse-mac";relay:string;binding:MuseBinding;keys:SerializedKeyPair};
const usage="wake init|check|notice-pin|listen|authorize|revoke --data-dir DIR";
const known:Record<string,string[]>={
  init:["from","to","relay","provider","vm","companion","confirm-stdin"],
  check:["locate-main","notice-pin","lease-file"],"notice-pin":["lease-file"],
  listen:["once","lease-file","locate-main","notice-pin","find-pinned-history"],authorize:["from","host-key","confirm-stdin"],revoke:["from","confirm-stdin"],
};
function privatePath(path:string,dir=false){
  const stat=lstatSync(path);
  if ((stat.mode&0o077)!==0 || stat.uid!==process.getuid?.() || (dir?!stat.isDirectory():!stat.isFile()||stat.nlink!==1))
    throw Error("host_private_directory_required");
}

export async function wakeCli(client:AimpBridgeClient,args:string[],flags:Record<string,string>){
  const action=args[0]??"",dir=client.store.dataDir;
  if(args.length!==1 || !Object.hasOwn(known,action) || !isAbsolute(flags["data-dir"]??"") ||
    Object.keys(flags).some(k=>k!=="data-dir"&&!known[action]!.includes(k)) ||
    ["once","confirm-stdin","locate-main","find-pinned-history"].some(k=>flags[k]!==undefined && flags[k]!=="true"))throw Error(usage);
  const findPinnedHistory=flags["find-pinned-history"]==="true";
  if(findPinnedHistory && (flags["locate-main"]!=="true" || !flags["notice-pin"] || !flags["lease-file"]))
    throw Error("host_history_requires_pinned_navigation");
  if(!trackingAvailable)throw Error("host_sqlite_required");
  if(action==="authorize"||action==="revoke"){
    console.log(JSON.stringify(await changeHostWake(client,action,flags)));return;
  }
  privatePath(dir,true);
  const path=join(dir,"host-wake.json");
  if(action==="init"){
    if(flags.provider!=="muse-mac" || !flags.vm || !flags.companion || process.platform!=="darwin") throw Error(usage);
    const sender=normalizeFederatedAddress(flags.from??""),recipient=normalizeFederatedAddress(flags.to??"");
    const relay=flags.relay??DEFAULT_RELAY_URL;
    hostEndpoint({sender,recipient,relay});
    if(!relay.startsWith("https://"))throw Error("host_https_required");
    const binding=await bindMuse(sender,recipient,[flags.vm,flags.companion]);
    const keys=await generateEd25519KeyPair();
    await confirmLocal(flags)("BIND",`绑定已打开的 Muse 主聊天，${sender} → ${recipient}，${relay}。两节点离线时，每个有效任务最多发一次固定通知，仅含随机编号和启动核对要求。不会打开设置或读取任务。`);
    const record:Registration={provider:"muse-mac",binding,keys,relay};
    writeFileSync(path,JSON.stringify(record),{mode:0o600,flag:"wx"});
    console.log(JSON.stringify({state:"bound",sender,recipient,host_key:keys.publicKeyB64,fingerprint:keys.keyFingerprint}));
    return;
  }
  privatePath(path);
  const data=JSON.parse(readFileSync(path,"utf8")) as Registration;
  const {keys,binding,relay}=data;
  if(data.provider!=="muse-mac" || !relay.startsWith("https://") ||
    keys.keyFingerprint!==await computeKeyFingerprint(keys.publicKeyB64))throw Error("invalid_wake_config");
  const {sender,recipient}=binding;
  hostEndpoint({sender,recipient,relay});
  const leasePath=flags["lease-file"];
  const lease=leasePath===undefined?undefined:(()=>{
    if(!isAbsolute(leasePath))throw Error("invalid_host_lease");
    privatePath(leasePath);
    return checkedWakeLease(JSON.parse(readFileSync(leasePath,"utf8")),{sender,recipient});
  })();
  const pin=flags["notice-pin"];
  const locate=flags["locate-main"]==="true";
  // Creating a pin still requires the owner to open the main chat.
  // Only check/listen accept navigation with a previously approved pin.
  if((action==="notice-pin" || pin!==undefined) && !lease ||
     pin!==undefined && !/^[0-9a-f]{64}$/.test(pin) ||
     action==="check" && lease && pin===undefined)throw Error(usage);
  const proof=()=>{
    if(!leasePath || !lease)throw Error("invalid_host_lease");
    try{
      const db=join(dir,"reply-index.sqlite"),audit=join(dir,"host-audit.jsonl");
      privatePath(dir,true);
      for(const file of [path,leasePath,db,audit])privatePath(file);
      if(lstatSync(audit).size>8*1024*1024 || digest(JSON.parse(readFileSync(path,"utf8")))!==digest(data) ||
         digest(JSON.parse(readFileSync(leasePath,"utf8")))!==digest(lease))throw Error();
      return noticePair(readFileSync(audit,"utf8"),db,lease,digest([keys.keyFingerprint,binding,relay]),pin);
    }catch{throw Error("host_notice_proof_unavailable");}
  };
  if(action==="check" || action==="notice-pin"){
    const pair=action==="notice-pin" || pin!==undefined?proof():undefined;
    const {presence,needsMain}=await probeMuse(binding,undefined,locate,pair);
    console.log(JSON.stringify({state:needsMain?"needs_main":"ready",sender,recipient,relay,offline:presence.offline,
      host_key:keys.publicKeyB64,fingerprint:keys.keyFingerprint,...(pair?{notice_pin:pair.pin}:{})}));return;
  }
  if(pin!==undefined)proof();
  const stop=new AbortController();
  const cancel=()=>stop.abort();
  const log=(state:string,meta:object={})=>{
    const line=JSON.stringify({at:Date.now(),state,...meta});
    const audit=join(dir,"host-audit.jsonl");
    try { privatePath(audit); }
    catch (e) {
      if((e as NodeJS.ErrnoException).code!=="ENOENT")throw e;
      writeFileSync(audit,"",{flag:"wx",mode:0o600});
    }
    appendFileSync(audit,line+"\n",{mode:0o600});
    console.log(line);
  };
  process.once("SIGINT",cancel);process.once("SIGTERM",cancel);
  try {
    await watchHostEvents({sender,recipient,relay,privateKeyPkcs8B64:keys.privateKeyPkcs8B64},{
      ...(lease?{lease}:{}),signal:stop.signal,ready:info=>log("listening",info),disconnected:()=>log("disconnected"),
      event:async (e,live)=>{
        if(!reserveNotification(dir,e))return;
        const record=(state:string,extra?:object)=>log(state,{event:e.event,message:e.message,...extra});
        record("issued",{queued:e.queued,issued:e.issued,expires:e.expires});
        try{ await notifyMuse(binding,e,record,undefined,live,locate,pin!==undefined?proof:undefined,{findPinnedHistory}); }
        catch(err){
          const code=err instanceof Error && /^host_[a-z_]+$/.test(err.message)?err.message:"host_provider_failed";
          record("stopped",{code});
        } finally {
          if(flags.once)cancel();
        }
      },
    });
    if(lease && Date.now()>=lease.expires)log("lease_expired");
  }catch(err){
    // A pinned launch service must not restart into a replacement lease.
    if(!lease || !(err instanceof Error) || err.message!=="host_wake_unauthorized_or_invalid")throw err;
    log("lease_rejected");
  }finally{
    process.off("SIGINT",cancel);process.off("SIGTERM",cancel);
  }
}
