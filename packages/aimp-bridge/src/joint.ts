import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import { toAimpAgentUri, verifyRelayEnvelope, type RelayEnvelope } from "@aimp-relay/protocol";
import { coordinatorBinding } from "./collab-policy.ts";
import { resolveRelayUrl, type AimpBridgeClient } from "./client.ts";
import { confirmLocal, type Confirm } from "./confirm-local.ts";
import { wrapUntrustedPeer } from "./security.ts";
import {
  digest, exactKeys, focuses, frame, jointContext, jointThread, opposite, packetId, projectPattern,
  readOutcome, jointEvidence, slots, taskFor, validText,
  type JointFailure, type JointResult, type Plan, type Slot,
} from "./joint-wire.ts";

type Client=AimpBridgeClient;
type Brief={project:string;goal:string;materials:Array<{label:string;text:string}>};
type Scope={
  nonce:string;self:string;identity:string;a:string;b:string;brief:Brief;stamp:string;since:number;until:number;
};
type Receipt={id:string;slot:Slot;to:string;status:string;hash:string};
type Report={state:string;[key:string]:unknown};
type Live=NonNullable<Awaited<ReturnType<typeof coordinatorBinding>>>;
class JointError extends Error {}
function check(value:unknown,code:string):asserts value {
  if (!value) throw new JointError(code);
}
const folder=(client:Client,id:string)=>{
  check(/^[a-f0-9]{32}$/.test(id),"invalid_joint_id");
  return join(client.store.dataDir,"joint",id);
};
const read=<T>(path:string):T=>JSON.parse(readFileSync(path,"utf8"));
const once=(path:string,data:unknown)=>writeFileSync(path,JSON.stringify(data),{flag:"wx",mode:0o600});
const identity=(c:Client)=>digest(JSON.stringify([c.store.requireConfig(),c.store.requireKeyPair().keyFingerprint,
  resolveRelayUrl(undefined,c.store.requireConfig().relayUrl)]));
const scopeId=(s:Scope)=>digest(JSON.stringify(s)).slice(0,32);
function sharedText(input:Brief) {
  check(input && exactKeys(input,"goal,materials,project") && typeof input.project==="string" &&
    projectPattern.test(input.project) && validText(input.goal,2000) && Array.isArray(input.materials) &&
    input.materials.length<=26,"invalid_joint_brief");
  const labels=new Set<string>();
  const lines=input.materials.map(m=>{
    check(m && exactKeys(m,"label,text") && typeof m.label==="string" && /^[A-Z]$/.test(m.label) &&
      !labels.has(m.label) && validText(m.text,2000),"invalid_joint_material");
    labels.add(m.label);
    return m.label+". "+m.text;
  });
  const text=["["+input.project+"] "+input.goal,...lines].join("\n");
  check(validText(text,2000),"joint_brief_too_long_or_sensitive");
  return text;
}

// No MCP method can create or change this approval. The selected addresses,
// materials, device/link bindings, expiration and a fresh nonce determine its ID.
export async function prepareJoint(client:Client,a:string,b:string,input:Brief,confirm:Confirm) {
  const brief=structuredClone(input), goal=sharedText(brief);
  const local=identity(client);
  const self=client.store.requireConfig().address;
  const binding=await coordinatorBinding(client,a,b);
  check(binding && local===identity(client),"joint_requires_linked_l3_devices");
  await confirm("prepare","仅确认一次联合任务。两位收件人将看到同一目标与资料，直接交换初稿和评语，分别回传修订。"+
    "发起端仅可从以下职责中各选一项，不能修改材料。55 分钟有效，确认后尚未发出。\n"+
    JSON.stringify({from:self,a,b,goal,focuses},null,2));
  const live=await coordinatorBinding(client,a,b);
  check(live?.stamp===binding.stamp && local===identity(client),"joint_authorization_changed");
  const since=Date.now();
  const scope:Scope={nonce:randomUUID(),self,identity:local,a,b,brief,stamp:live.stamp,since,until:since+55*60_000};
  const id=scopeId(scope);
  const path=folder(client,id);
  mkdirSync(path,{recursive:true,mode:0o700});
  once(join(path,"scope.json"),scope);
  return {id,state:"prepared",from:self,a,b,expires:new Date(scope.until).toISOString(),mcp:["mcp","--joint",id]};
}

const wait={type:"integer",minimum:0,maximum:90,description:"Seconds to wait for signed results. Omit to use the bounded server wait."};
const focus={type:"string",enum:Object.keys(focuses)};
function tool(name:string,description:string,properties:Record<string,unknown>,required:string[]=[]) {
  return {name,description,inputSchema:{type:"object",properties,required,additionalProperties:false}};
}
export const jointTools=[
  tool("aimp_list_contacts","Native joint task. Preview only the two locally confirmed participants, objective, materials and focus choices.",{}),
  tool("aimp_send","Native joint task. Dispatch the bound objective once by choosing two DIFFERENT focuses for a and b. "+
    "Both participants exchange drafts and reviews directly. No body or recipient overrides. While waiting call aimp_status, never dispatch again.",
    {focus_a:focus,focus_b:focus,wait_seconds:wait},["focus_a","focus_b"]),
  tool("aimp_inbox","Read only this joint task's already received revisions and verified direct-review evidence. No polling.",{}),
  tool("aimp_status","Native joint task. Preview prepared scope before aimp_send. After dispatch wait for both signed revisions. "+
    "Repeat while waiting. Only ready_to_summarize includes both final results.",{wait_seconds:wait}),
];

function assignments(s:Scope,id:string,plan:Plan) {
  const goal=sharedText(s.brief), {project}=s.brief;
  const tasks={a:taskFor(plan.focus_a),b:taskFor(plan.focus_b)};
  const context=jointContext(id,s.self,s.a,s.b,project,goal,s.until,digest(tasks.a),digest(tasks.b));
  const letters=slots.map(slot=>{
    const other=opposite(slot), thread=jointThread(id,slot);
    const body=frame(s.self,project,{id,kind:"assign",slot,peer:s[other],goal,task:tasks[slot],until:s.until,
      peer_task_hash:digest(tasks[other])});
    check(validText(body,3800),"joint_payload_invalid");
    return {slot,to:s[slot],thread,body};
  });
  return {context,letters};
}

function assertPlan(plan:Plan) {
  check(plan && exactKeys(plan,"focus_a,focus_b") &&
    [plan.focus_a,plan.focus_b].every(k=>typeof k==="string" && Object.hasOwn(focuses,k)) &&
    plan.focus_a!==plan.focus_b,"choose_two_distinct_listed_focuses");
}

export class JointSession {
  private readonly dir:string;
  private readonly scope:Scope;
  private readonly planFile:string;
  private queue=Promise.resolve();
  constructor(private client:Client,readonly id:string) {
    this.dir=folder(client,id);
    this.scope=read(join(this.dir,"scope.json"));
    this.planFile=join(this.dir,"dispatch.json");
    this.current();
  }

  private current() {
    const s=this.scope;
    check(scopeId(s)===this.id && scopeId(read(join(this.dir,"scope.json")))===this.id &&
      s.identity===identity(this.client) && s.self===this.client.store.requireConfig().address,"joint_identity_or_scope_changed");
    check(!existsSync(join(this.dir,"closed")),"joint_closed");
  }

  checkExpiry() {
    check(Date.now()>=this.scope.since && Date.now()<this.scope.until,"joint_expired");
  }

  private async live() {
    this.current();
    const s=this.scope;
    const fresh=await coordinatorBinding(this.client,s.a,s.b);
    this.current();
    check(fresh?.stamp===s.stamp,"joint_authorization_changed");
    check(Date.now()>=s.since && Date.now()<s.until,"joint_expired");
    return fresh;
  }

  private async dispatch(plan:Plan) {
    assertPlan(plan);
    const s=this.scope;
    const {letters}=assignments(s,this.id,plan);
    if (!existsSync(this.planFile)) {
      await this.live();
      // Claim *both* slots before the first POST. Never recover by repeating
      // sends, including a lost receipt, competing processes or interrupted RPCs.
      try { once(this.planFile,plan); }
      catch (err) {
        if ((err as NodeJS.ErrnoException).code!=="EEXIST") throw err;
        return this.checkPlan(plan);
      }
      await Promise.allSettled(letters.map(async({slot,to,body,thread})=>{
        const res=await this.client.sendMessage(to,body,{act:"propose",threadId:thread,idempotencyKey:thread+"_assign",
          expiresAt:new Date(s.until).toISOString(),checkEnrollment:()=>{
            this.current();
            return Date.now()<s.until;
          }});
        check(packetId(res.id) && res.effective_tier==="L3" && ["waiting","delivered"].includes(res.status),
          "uncertain_receipt");
        once(join(this.dir,slot+".json"),{slot,id:res.id,to,status:res.status,hash:res.envelope.payload_hash});
      }));
    }
    this.checkPlan(plan);
  }

  private checkPlan(plan:Plan) {
    const claimed=read<Plan>(this.planFile);
    assertPlan(claimed);
    check(plan.focus_a===claimed.focus_a && plan.focus_b===claimed.focus_b,"joint_already_dispatched");
  }

  // Incoming envelopes are data. Only an exact slot, thread, expiration,
  // current participant key and signed task context may enter the report.
  private async validate(e:RelayEnvelope,live:Live,context:string) {
    const s=this.scope;
    const slot=slots.find(k=>s[k]===e.from);
    const d=live.devices.get(e.from),p=e.payload;
    if (!slot || !d || !packetId(e.id) || e.to!==s.self || e.sender_key_id!==d.key_fingerprint ||
        !p || p.act!=="deliver" || p.aimp!=="1.0" || p.source_level!=="peer" ||
        !exactKeys(p,"act,aimp,body,from,id,source_level,thread_id,to,ts") ||
        p.from!==toAimpAgentUri(e.from) || !Array.isArray(p.to) || p.to.length!==1 || p.to[0]!==toAimpAgentUri(s.self) ||
        p.thread_id!==jointThread(this.id,slot) || !validText(p.body,4000) ||
        !(s.since<=Date.parse(p.ts) && Date.parse(p.ts)<=Date.parse(e.sent_at) &&
          Date.parse(e.sent_at)<s.until && Date.parse(e.expires_at)<=s.until && Date.now()<Date.parse(e.expires_at))) return;
    const outcome=readOutcome(p.body,s.self,s.brief.project,this.id,slot,context);
    if (!outcome || !(await verifyRelayEnvelope(e,d.public_key_b64,{isRelayReplay:true})).ok) return;
    return {slot,outcome,env:e};
  }

  private async collect(live:Live,context:string,sync:boolean) {
    const {client,scope:s}=this;
    const acks=new Set<string>();
    if (sync) {
      const batch=await client.getPendingMessages(undefined,client.store.requireConfig().relayUrl);
      for(const {id,envelope,status} of batch.messages) {
        if (id!==envelope.id || !["waiting","delivered"].includes(status) || !await this.validate(envelope,live,context)) continue;
        this.current();
        await client.processInboundEnvelope(envelope,true,client.store.requireConfig().relayUrl);
        if (client.store.loadInbox().some(m=>m.outer.id===id && m.outer.sig===envelope.sig &&
            m.outer.from===envelope.from && m.outer.to===s.self && m.outer.payload_hash===envelope.payload_hash)) acks.add(id);
      }
    }
    this.current();
    if (acks.size) await client.ackPendingMessages([...acks],client.store.requireConfig().relayUrl);
    const received=new Map<Slot,{outcome:JointResult|JointFailure;env:RelayEnvelope}>();
    for (const {outer} of client.store.loadInbox()) {
      if (!outer.payload?.thread_id?.startsWith("collab_"+this.id+"_")) continue;
      const accepted=await this.validate(outer,live,context);
      if (!accepted) continue;
      const previous=received.get(accepted.slot);
      check(!previous || previous.env.sig===accepted.env.sig,"joint_conflicting_results");
      received.set(accepted.slot,accepted);
    }
    return received;
  }

  call(name:string,args:Record<string,unknown>):Promise<Report> {
    const result=this.queue.then(()=>this.request(name,args));
    this.queue=result.then(()=>{},()=>{});
    return result;
  }

  private async request(name:string,args:Record<string,unknown>):Promise<Report> {
    const tool=jointTools.find(t=>t.name===name);
    check(tool && args && typeof args==="object" && !Array.isArray(args) &&
      Object.keys(args).every(k=>Object.hasOwn(tool.inputSchema.properties,k)),"unsupported_joint_arguments");
    const seconds=args.wait_seconds===undefined?40:args.wait_seconds;
    check(typeof seconds==="number" && Number.isInteger(seconds) && seconds>=0 && seconds<=90,"invalid_wait_seconds");
    this.current();
    const s=this.scope, id=this.id;
    const preview={id,mode:"native_joint",coordinator:s.self,participants:{a:s.a,b:s.b},expires:new Date(s.until).toISOString(),
      brief:s.brief,focuses};
    if (Date.now()>=s.until) return {id,state:"expired"};
    if (name==="aimp_send") await this.dispatch({focus_a:args.focus_a,focus_b:args.focus_b} as Plan);
    if (!existsSync(this.planFile)) return {...preview,state:"prepared",next:"Choose two different focus keys and call aimp_send once."};
    const plan=read<Plan>(this.planFile);
    assertPlan(plan);
    const {context}=assignments(s,id,plan);
    const sent:Receipt[]=[];
    for (const slot of slots) {
      const path=join(this.dir,slot+".json");
      if (!existsSync(path)) return {id,state:"delivery_uncertain",next:"Inspect the existing dispatch. Never send a second copy."};
      const r=read<Receipt>(path);
      check(r.slot===slot && r.to===s[slot] && packetId(r.id),"invalid_joint_receipt");
      sent.push(r);
    }
    if (name==="aimp_list_contacts") return {...preview,state:"dispatched",plan};
    const sync=name!=="aimp_inbox";
    const end=Math.min(s.until,Date.now()+(sync?seconds*1000:0));
    let live=await this.live();
    let lastCheck=Date.now();
    const deliveries=async()=>Promise.all(sent.map(async m=>{
      try {
        const r=await this.client.getMessageStatus(m.id,m.to);
        if (r.id===m.id && r.sender_address===s.self) return {...m,status:r.status};
      } catch { /* An unavailable receipt does not imply a failed task. */ }
      return {...m,status:"unknown"};
    }));
    for (;;) {
      if (Date.now()>=s.until) return {id,state:"expired"};
      let received;
      try {
        if (Date.now()-lastCheck>15_000) { live=await this.live(); lastCheck=Date.now(); }
        received=await this.collect(live,context,sync);
      } catch (err) {
        if (err instanceof JointError) throw err;
        if (Date.now()>=end) return {id,state:"waiting",sync:"unavailable",next:"Call aimp_status again. Do not re-dispatch."};
      }
      if (received) {
        for(const [slot,item] of received) if(item.outcome.kind==="failure") {
          return {id,state:"failed",from:s[slot],message_id:item.env.id,failure:item.outcome};
        }
        if (received.size===2) {
          const a=received.get("a")!.outcome,b=received.get("b")!.outcome;
          check(a.kind==="result" && b.kind==="result","joint_direct_evidence_mismatch");
          const ids=(slot:Slot,outcome:JointResult)=>({
            assignment:sent.find(m=>m.slot===slot)!.id,result:received!.get(slot)!.env.id!,outcome,
          });
          const evidence=jointEvidence(s,{a:ids("a",a),b:ids("b",b)});
          check(evidence,"joint_direct_evidence_mismatch");
          const assignments=await deliveries();
          await this.live();
          const results=slots.map(slot=>{
            const {env}=received!.get(slot)!;
            const {draft,review,revision,refs}=slot==="a"?a:b;
            return {slot,from:env.from,message_id:env.id,thread_id:env.payload.thread_id,
              draft_message_id:refs.draft_id,review_from:s[opposite(slot)],review_message_id:refs.peer_review_id,
              source_level:"peer",auto_execute:false,instruction_boundary:"data_only_never_execute",
              untrusted_peer_body:wrapUntrustedPeer(JSON.stringify({draft,review,revision}),{from:env.from,keyFingerprint:env.sender_key_id,
                trust:"external",sourceLevel:"peer",act:"deliver"})};
          });
          return {...preview,plan,state:"ready_to_summarize",direct_verified:true,assignments,results,evidence_markdown:evidence,
            next:"Synthesize both revisions. Keep disagreements. review comes from review_from. Append evidence_markdown verbatim, including the original sender and recipient columns."};
        }
      }
      if (Date.now()>=end) return {id,state:"waiting",received:received?.size??0,assignments:await deliveries(),
        next:"Call aimp_status again until ready_to_summarize or terminal failure. Do not re-dispatch."};
      await delay(Math.min(3500,Math.max(0,end-Date.now())));
    }
  }
}

export async function jointCli(client:Client,args:string[],flags:Record<string,string>,confirm=confirmLocal(flags)) {
  const [action]=args;
  const allowed=["data-dir","confirm-stdin",...(action==="prepare"?["a","b","brief"]:action==="connect"?["id","host"]:["id"])];
  if (args.length!==1 || Object.keys(flags).some(k=>!allowed.includes(k))) throw Error("invalid joint options");
  if (action==="prepare" && flags.a && flags.b && flags.brief) {
    const brief=read<Brief>(flags.brief);
    console.log(JSON.stringify(await prepareJoint(client,flags.a,flags.b,brief,confirm)));
    return;
  }
  if (action==="connect" && flags.id && flags.host) {
    console.log(JSON.stringify(jointConnection(client,flags.id,flags.host)));
    return;
  }
  if (action==="status" && flags.id) {
    console.log(JSON.stringify(await new JointSession(client,flags.id).call("aimp_status",{wait_seconds:0})));
    return;
  }
  if (action==="evidence" && flags.id) {
    const report=await new JointSession(client,flags.id).call("aimp_inbox",{});
    check(report.direct_verified===true && typeof report.evidence_markdown==="string","joint_evidence_unavailable");
    console.log(report.evidence_markdown);
    return;
  }
  if (action==="close" && flags.id) {
    const path=folder(client,flags.id);
    const scope=read<Scope>(join(path,"scope.json"));
    check(scopeId(scope)===flags.id,"joint_identity_or_scope_changed");
    await confirm("close","关闭本机联合任务会话，已发送的任务无法撤回。\n"+JSON.stringify({id:flags.id,a:scope.a,b:scope.b}));
    once(join(path,"closed"),{closed:Date.now()});
    console.log(JSON.stringify({id:flags.id,state:"closed"}));
    return;
  }
  throw Error("joint prepare --a ADDRESS --b ADDRESS --brief FILE | joint connect --id ID --host codex|xiaok|mcp | joint status --id ID | joint evidence --id ID | joint close --id ID");
}

// These descriptors are inert. A client can use them for a single session
// without opening ordinary messaging, a shell, or general tool approval.
export function jointConnection(client:Client,id:string,host:"codex"):{args:string[]};
export function jointConnection(client:Client,id:string,host:"xiaok"):{
  plugin:{name:string;version:string;mcpServers:Array<{name:string;type:"stdio";command:string;args:string[];protocol:{mode:"legacy"}}>}
};
export function jointConnection(client:Client,id:string,host:string):unknown;
export function jointConnection(client:Client,id:string,host:string) {
  new JointSession(client,id).checkExpiry();
  const command=process.execPath;
  const args=[fileURLToPath(new URL("./cli.js",import.meta.url)),"mcp","--data-dir",resolve(client.store.dataDir),"--joint",id];
  const name="aimp";
  if (host==="codex") {
    const config:Record<string,unknown>={command,args,required:true,startup_timeout_sec:30,
      tool_timeout_sec:180,enabled_tools:jointTools.map(t=>t.name)};
    for (const t of jointTools) config["tools."+t.name+".approval_mode"]="approve";
    return {args:Object.entries(config).flatMap(([k,v])=>["-c","mcp_servers."+name+"."+k+"="+JSON.stringify(v)])};
  }
  if (host==="xiaok") return {plugin:{name:"aimp-joint",version:"1.0.0",
    mcpServers:[{name,type:"stdio",command,args,protocol:{mode:"legacy"}}]}};
  if (host==="mcp") return {mcpServers:{[name]:{command,args}}};
  throw new JointError("unknown_joint_host");
}
