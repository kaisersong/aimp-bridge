import {bloodNumber,bloodReal} from "@aimp-relay/protocol";
import {existsSync,mkdirSync,readdirSync,unlinkSync,writeFileSync} from "node:fs";
import {join} from "node:path";
import type {AimpBridgeClient} from "./client.ts";
import {attachmentMembers,readCollabPolicy} from "./collab-policy.ts";
import {confirmLocal} from "./confirm-local.ts";
import {selfIdentity} from "./file-identity.ts";
import * as transport from "./file-transfer.ts";
import {check,digest,hex32,routes,slots,type Grid,type Route,type Slot,type Turn} from "./attachments/contract.ts";
import {Exchange,boundPeer,invitation,readView,type Host} from "./attachments/session.ts";
import {load,random,save,type WireEnvelope} from "./attachments/wire.ts";
import type { Engine } from "./attachments/runtime.ts";

type Rule={id:string;group:string;coordinator:string;peer:string;since:number;until:number;routes:Route[]};
const root=(client:AimpBridgeClient)=>join(client.store.dataDir,"attachment-inbox");
const file=(client:AimpBridgeClient)=>join(root(client),"authorization.json");
const jobs=(client:AimpBridgeClient)=>join(root(client),"jobs");
const usage="attachments enable --coordinator ADDRESS --peer ADDRESS [--routes lan,tailscale,r2] | disable | status [--id JOB]";
const equal=(a:unknown,b:unknown)=>digest(a)===digest(b);
const policies=(list:Route[])=>bloodNumber("exchange_routes",JSON.stringify({routes:list}))===1;
function active(client:AimpBridgeClient){
  try{
    const f=file(client);
    if(!existsSync(f))return;
    const r=load<Rule>(f),g=readCollabPolicy(client,r.coordinator,r.peer);
    if(g){
      const {id,keyword,coordinator,peer,since,until}=g;
      const frame=JSON.stringify({rule:r,policy:{id,keyword,coordinator,peer,since,until}});
      if(bloodNumber("exchange_rule",frame,bloodReal(Date.now()))===1)return r;
    }
  }catch{/* A damaged rule must never enable processing. */}
}
export async function attachmentCommand(client:AimpBridgeClient,args:string[],flags:Record<string,string>,confirm=confirmLocal(flags)){
  const [action="status"]=args;
  const opts=["data-dir","confirm-stdin",...(action==="enable"?["coordinator","peer","routes"]:action==="status"?["id"]:[])];
  if(args.length>1||!["status","enable","disable"].includes(action)||Object.keys(flags).some(k=>!opts.includes(k)))throw Error(usage);
  const path=file(client),before=existsSync(path)?load<Rule>(path):null;
  if(action==="status"){
    const r=active(client);
    const enabled=!!r&&(await attachmentMembers(client,r.coordinator,r.peer))?.policy.id===r.group;
    const status=flags.id?[readView(jobs(client),flags.id)]:existsSync(jobs(client))?
      readdirSync(jobs(client)).filter(hex32).map(id=>readView(jobs(client),id)).sort((a,b)=>b.created-a.created).slice(0,10):[];
    console.log(JSON.stringify({state:enabled?"active":before?"stale":"disabled",routes:r?.routes,jobs:status}));return;
  }
  mkdirSync(root(client),{recursive:true,mode:0o700});
  let next:Rule|undefined;
  if(action==="enable"){
    const {coordinator,peer}=flags,list=flags.routes===undefined?[...routes]:flags.routes.split(",") as Route[];
    if(!coordinator||!peer||!policies(list))throw Error(usage);
    const first=await attachmentMembers(client,coordinator,peer);
    if(!first)throw Error("需已确认本人三方组、双向 L3、有效设备和自动处理规则");
    await confirm("enable","仅允许下列三方自动生成和交换图表，或接收发起人的 TXT、Markdown、JSON、CSV、PNG 并分析（每种限一份），每份至多 1 MiB。允许收件、解密、向已配置的无工具模型提交材料摘要并向组内发送分析。新任务最长 45 分钟，仅在允许范围内自动选路，替换旧附件授权。\n"+
      JSON.stringify({self:selfIdentity(client.store).address,coordinator,peer,routes:list,until:new Date(first.policy.until).toISOString()}));
    const current=await attachmentMembers(client,coordinator,peer);
    if(current?.policy.id!==first.policy.id)throw Error("授权已变化");
    next={id:random(),group:first.policy.id,coordinator,peer,since:Date.now(),until:first.policy.until,routes:list};
  }else await confirm("disable","关闭自动附件处理并停止后续任务，不改变已有文字规则和权限。");
  const lock=path+".lock";
  writeFileSync(lock,"",{flag:"wx",mode:0o600});
  try{
    if(!equal(before,existsSync(path)?load(path):null))throw Error("授权已变化");
    if(next)save(path,next);else if(before)unlinkSync(path);
  }finally{unlinkSync(lock)}
  console.log(JSON.stringify({state:next?"active":"disabled",routes:next?.routes}));
}
export class AttachmentInbox{
  private current?:Exchange;
  private work?:Promise<void>;
  private stopped=false;
  private previous="";
  private invalid=0;
  constructor(private client:AimpBridgeClient,private enabled:()=>boolean,private turn:Turn){}
  private host(rule:Rule):Host{
    const client=this.client;
    const live=(g:Grid,me:Slot,key:string)=>{
      const current=active(client);
      return !this.stopped&&this.enabled()&&!!current&&key===digest(current)&&key===digest(rule)&&
        boundPeer(g,me,selfIdentity(client.store),rule.coordinator,rule.peer,rule.since,rule.routes,rule.until);
    };
    return {root:jobs(client),permitted:rule.routes,engine:transport as unknown as Engine,store:client.store,live,
      authorize:async(g,me,k)=>{
        if(!live(g,me,k))return false;
        const current=await attachmentMembers(client,rule.coordinator,rule.peer);
        if(!current||current.policy.id!==rule.group)return false;
        return slots.filter(t=>t!==me).every(slot=>{
          const p=g.peers[slot],dev=current.devices.get(p.address);
          return dev&&dev.device_id===p.deviceId&&dev.public_key_b64===p.publicKeyB64;
        });
      },
      turn:this.turn,
      inbox:()=>client.store.loadInbox().map(row=>row.outer),
      post:async(peer,body,threadId,identity,until,checkEnrollment)=>{
        check(checkEnrollment(),"authorization_changed");
        const sent=await client.sendMessage(peer.address,body,{act:"deliver",threadId,
          retryIdentity:identity,idempotencyKey:"attach_"+identity.nonce,
          expiresAt:new Date(until).toISOString(),checkEnrollment});
        check(["waiting","delivered"].includes(sent.status),"submission_failed");
        return sent.id;
      },
      changed:()=>{
        const snap=this.current?.snapshot();
        if(!snap)return;
        const step=[snap.id,snap.phase,snap.rows.length,snap.analyses.length].join("/");
        if(step===this.previous)return;
        this.previous=step;
        console.log(JSON.stringify({at:new Date().toISOString(),event:"attachment",job:snap.id,phase:snap.phase,
          files:snap.rows.length,analyses:snap.analyses.length,reason:snap.error}));
      }};
  }
  private async resume(){
    const r=active(this.client);
    if(!r||!this.enabled()||this.stopped){this.current?.close();this.current=undefined;return}
    const host=this.host(r);
    if(!this.current){
      const root=host.root;
      const ids=existsSync(root)?readdirSync(root).filter(hex32):[];
      const next=Exchange.next(host,ids);
      this.current=next.current;
      if(next.invalid&&next.invalid!==this.invalid){
        console.log(JSON.stringify({at:new Date().toISOString(),event:"attachment_journal_invalid",count:next.invalid}));
      }
      this.invalid=next.invalid;
      if(!this.current){
        const envelopes=host.inbox().filter(e=>e.from===r.coordinator&&e.payload?.thread_id?.endsWith("_open")&&
          e.payload.thread_id.startsWith("attach_")&&Date.parse(e.expires_at)>Date.now());
        for(const env of envelopes){
          let parsed:ReturnType<typeof invitation>;
          try{parsed=invitation(env as WireEnvelope,selfIdentity(this.client.store),r.coordinator,r.peer,r.since,r.routes,r.until)}
          catch{continue}
          const {g,me,invite}=parsed;
          if(existsSync(join(root,g.id)))continue;
          if(!await host.authorize(g,me,digest(r)))continue;
          this.current=Exchange.create(host,g,me,digest(r),{invite});break;
        }
      }
    }
    if(!this.current)return;
    await this.current.advance();
    if(this.current?.finished){this.current.close();this.current=undefined}
  }
  tick(){
    if(this.stopped)return;
    this.work??=this.resume().catch(()=>{
      console.log(JSON.stringify({at:new Date().toISOString(),event:"attachment_check_failed"}));
    }).finally(()=>{this.work=undefined});
  }
  close(){this.stopped=true;this.current?.close()}
}
