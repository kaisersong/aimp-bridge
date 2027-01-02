import { readPrivateText, privateRecord } from "./private-record.ts";
import { selectDevice } from "./device-directory.ts";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync, renameSync } from "node:fs";
import { join, isAbsolute } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { bloodNumber, bloodReal, bloodText, textEnvelope, MAX_OFFLINE_TTL_MS, randomHex, toAimpAgentUri, type RelayEnvelope } from "@aimp-relay/protocol";
import { MessageSubmissionError, resolveRelayUrl, type AimpBridgeClient } from "./client.ts";
import { redactOutboundSecrets } from "./security.ts";
import { canReference, plainLetter, textThread } from "./reply-wire.ts";
import { authorization, defaultRule, type Rule } from "./rules.ts";
import { dispatchAimpTask } from "./dispatch.ts";
import { closeHook, enqueueHook, hookProgress, offerDesktop } from "./native-hook.ts";
import { Collaboration, isCollaboration, type CollaborationTurn } from "./collaboration.ts";
import { AttachmentInbox } from "./attachment-service.ts";
import { isControl } from "./attachments/wire.ts";
import { xiaokTurn } from "./xiaok-turn.ts";
import { failureText, isTaskFailure, type TaskFailure } from "./task-failure.ts";
import { reconcileMatch } from "./reply-reader.ts";

type Policy = { from: string; since: number; until: number };
type Turn = CollaborationTurn;
type Delivery = {
  answer: string;
  replyTo?: string;
  failure?: TaskFailure;
  ruleId?: string;
  identity: { nonce: string; timestamp: string };
  enrollment: string;
  deadline: number;
  attempt: number;
  retryAt: number;
};

// Detect damaged retry records. This local checksum is not a remote proof.
// Older 0.9.0 claims have no checksum and still require the signed original.
function deliveryCheck(id:string,job:Delivery) {
  return createHash("sha256").update(JSON.stringify([
    id,job.ruleId,job.enrollment,job.identity?.nonce,job.identity?.timestamp,job.deadline,job.replyTo,job.failure,job.answer,
  ])).digest("hex");
}
const active = new Set<string>();
const retryDelay = (failures: number) => bloodNumber("service_retry",Math.min(failures,0xffffffff));

function log(event: string, fields = {}) {
  console.log(JSON.stringify({ at: new Date().toISOString(), event, ...fields }));
}

export class AutoReply {
  readonly self: string;
  readonly dir: string;
  private failures = 0;
  private readonly attachments?: AttachmentInbox;
  private readonly enrollment: string;
  private readonly receiver:()=>boolean;
  private readonly collaboration: Collaboration;
  constructor(readonly client: AimpBridgeClient, readonly policy: Policy, readonly turn: Turn,
    private readonly enabled: () => boolean = () => true,
    private readonly rules?: () => Rule[]) {
    this.self = client.store.requireConfig().address;
    this.enrollment = this.currentEnrollment();
    const authority=client.pinEnrollment();
    this.receiver=()=>{
      const running=this.enabled();
      return bloodNumber("service_receiver",Number(running),Number(running && authority.check()),
        bloodReal(Date.now()),bloodReal(this.policy.until))===1;
    };
    // A standalone auto-reply invocation never inherits the installed service's group.
    this.collaboration = new Collaboration(client,turn,()=>Boolean(this.rules) && this.receiver());
    if(this.rules)this.attachments=new AttachmentInbox(client,
      this.receiver,
      (purpose,body,until)=>this.turn(body,{id:randomHex(16),step:purpose==="author"?"draft":purpose==="summary"?"result":"review",attempt:1,until}));
    this.dir = join(client.store.dataDir, "auto-reply");
    mkdirSync(this.dir, {recursive:true, mode:0o700});
    if (!bloodNumber("service_policy",this.self,policy.from,Number(!!rules),bloodReal(policy.since),
        bloodReal(policy.until),bloodReal(Date.now())))
      throw new Error("invalid_auto_reply_policy");
  }

  private currentEnrollment() {
    const cfg = this.client.store.requireConfig();
    return createHash("sha256").update(JSON.stringify([
      cfg.address, cfg.deviceId, resolveRelayUrl(undefined, cfg.relayUrl),
    ])).digest("hex");
  }

  private ruleFor(from: string) {
    if (this.rules) return this.rules().find(r => r.from===from && r.enabled);
    if (from===this.policy.from) return defaultRule(from,this.policy.since);
    return undefined;
  }

  private current(e:RelayEnvelope,rule:Rule) {
    const local=this.receiver();
    const enrolled=local && this.currentEnrollment()===this.enrollment;
    return bloodNumber("service_live",Number(local),Number(enrolled),
      Number(enrolled && this.ruleFor(e.from)?.id===rule.id),bloodReal(Date.now()),bloodReal(this.policy.until),
      bloodReal(Date.parse(e.expires_at)))===1;
  }

  private async allowed(e:RelayEnvelope,rule:Rule) {
    if (!this.current(e,rule)) return false;
    const access=authorization(await this.client.listFriends(),this.self,e.from);
    if(!bloodNumber("service_authority",Number(this.current(e,rule)),Number(!!rule.ownerLink),
      Number(rule.ownerLink===access?.ownerLink),Number(!!access)))return false;
    // A pinned key authenticates a stored message. Its device may since have
    // been revoked while another device at that same address remains active.
    const live=await this.client.resolveAddress(e.from);
    const pin=this.client.store.loadPins()[e.from];
    return !!selectDevice(live,e.from,{action:"service",pin,expected:e.sender_key_id}) &&
      this.current(e,rule);
  }

  private async dispatch(rule: Rule,e:RelayEnvelope,meta:{id:string;thread:string}) {
    if(rule.target!=="codex" && rule.target!=="webhook")throw Error("invalid_service_dispatch");
    const abort = new AbortController();
    const monitor = setInterval(() => {
      try { if (!this.current(e,rule)) abort.abort(); }
      catch { abort.abort(); }
    },1000);
    try {
      return await dispatchAimpTask({...meta,id:e.payload.id,target:rule.target,body:e.payload.body,from:e.from,to:e.to,
        url:rule.url,secret:rule.secret,signal:abort.signal});
    } finally { clearInterval(monitor); }
  }

  async process(e: RelayEnvelope) {
    if (isCollaboration(e)||isControl(e)) return false;
    const p = e.payload;
    if (e.to!==this.self || !textEnvelope(e,"service") || !textThread(p.thread_id,p.body)) return false;
    const rule=this.ruleFor(e.from);
    if (!rule || !this.receiver()) return false;
    if(!bloodNumber("service_window",bloodReal(Date.parse(e.sent_at)),bloodReal(Date.parse(p.ts)),
      bloodReal(this.policy.since),bloodReal(rule.since),bloodReal(Date.now()),
      Number(!!rule.keyword),Number(!!rule.keyword && p.body.includes(rule.keyword))))return false;
    const id = createHash("sha256").update(JSON.stringify([e.from,e.to,p.id])).digest("hex");
    const file = join(this.dir, id + ".json");
    if (active.has(file)) return false;
    active.add(file);
    try {
      return await this.handle(e, file, {id, thread: p.thread_id, target:rule.target}, rule);
    } finally {
      active.delete(file);
    }
  }

  private async handle(e: RelayEnvelope, file: string, meta: {id: string; thread: string; target:string},rule:Rule) {
    const record = (state: string, extra = {}, delivery?: Delivery) => {
      // Only the private, replace-on-write claim may contain the redacted answer.
      const data = JSON.stringify({state, ...meta, signature:e.sig, hash:e.payload_hash, ...extra, delivery,deliveryCheck:delivery?deliveryCheck(meta.id,delivery):undefined});
      const mode=bloodNumber("service_record",state,rule.target,Number(!!delivery?.attempt),Number(!!delivery));
      if (!mode) throw Error("invalid_delivery_record");
      if (mode===1)
        writeFileSync(file,data,{flag:"wx",mode:0o600});
      else {
        const temp = file + "." + randomHex(8) + ".tmp";
        writeFileSync(temp,data,{flag:"wx",mode:0o600});
        renameSync(temp,file);
      }
      log(state,{...meta,...extra});
    };
    let delivery: Delivery;
    if (existsSync(file)) {
      const prior=privateRecord<{id:string;thread:string;hash:string;signature:string;state:string;
        delivery?:Delivery;deliveryCheck?:string}>(readPrivateText(file,"invalid_delivery_record"),"invalid_delivery_record");
      // The retry policy sees only the claim shape and reference matches.
      // Never hand a guest the stored answer or the original signed material.
      const same=prior.id===meta.id && prior.thread===meta.thread && prior.signature===e.sig && prior.hash===e.payload_hash;
      const saved=prior.delivery;
      const facts={
        state:prior.state,same,
        delivery:saved?{
          current:bloodNumber("service_evidence",
            prior.deliveryCheck===undefined?0:prior.deliveryCheck===deliveryCheck(meta.id,saved)?1:2,
            Number((saved.ruleId??"default")===rule.id),Number(saved.enrollment===this.enrollment),
            Number(this.currentEnrollment()===this.enrollment),
            saved.replyTo===undefined?0:saved.replyTo===e.payload.id && canReference(e.payload) && plainLetter(e,false)?1:2,
            saved.failure===undefined?0:isTaskFailure(saved.failure) && failureText[saved.failure]===saved.answer?1:2,
            Number(typeof saved.answer==="string" && textThread(e.payload.thread_id,saved.answer)))===1,
          attempt:saved.attempt,retryAt:saved.retryAt,deadline:saved.deadline,nonce:saved.identity?.nonce,
          units:typeof saved.answer==="string" && saved.answer.trim()?saved.answer.length:0,
        }:undefined,
      };
      const recovery=bloodNumber("service_resume",JSON.stringify(facts),bloodReal(Date.now()),
        bloodReal(Date.parse(saved?.identity?.timestamp??"")),bloodReal(this.policy.until),bloodReal(Date.parse(e.expires_at)));
      if (recovery===1)return true;
      if (recovery===3)record("blocked");
      if (recovery!==2 || !saved)return false;
      delivery=saved;
      await this.client.processInboundEnvelope(e,true);
    } else {
      const hook=rule.target==="hook"?hookProgress(this.client,e,rule):undefined;
      const start=bloodNumber("service_start",rule.target,hook?.state??"",Number(!!rule.desktop),
        Number(canReference(e.payload)),bloodReal(Date.now()),bloodReal(this.policy.until),bloodReal(Date.parse(e.expires_at)));
      if (!start) return false;
      const notify=async()=>{
        if(!rule.desktop)return;
        const result=await offerDesktop(this.client,e,rule,()=>this.allowed(e,rule),()=>this.current(e,rule));
        if(result)log("desktop_"+result.state,{...meta,app:rule.desktop.app,reason:result.reason});
      };
      // The signed proposal and the durable claim were stored before ACK.
      // Let unrelated replies and other jobs progress while the host works.
      if (start===3) {
        // A revoked link cannot remain a source of new wake signals.
        if (!await this.allowed(e,rule)) {
          closeHook(this.client.store.dataDir,meta.id);
          log("hook_cancelled",meta);
        }else await notify();
        return true;
      }
      await this.client.processInboundEnvelope(e,true);
      if (!await this.allowed(e,rule) || !this.current(e,rule)) return false;
      if (start===2) {
        const queued=enqueueHook(this.client,e,rule,this.policy.until);
        if (queued) {
          log("hook_queued",meta);
          await notify();
        }
        return queued;
      }
      // The native handler already claimed its turn atomically in SQLite.
      if (start===1 || start===5) record("running");
      let answer: string;
      let failure:TaskFailure|undefined=hook?.state==="ready" ? hook.failure : undefined;
      try {
        const result=start===4 && hook?.state==="ready"?hook.answer:
          start===5?await this.turn(e.payload.body):await this.dispatch(rule,e,meta);
        answer = redactOutboundSecrets(result).text.trim();
        if (!bloodNumber("turn_target",rule.target,1,answer) || !textThread(e.payload.thread_id,answer)) throw new Error("invalid_result");
      } catch (err) {
        log("agent_failed",meta);
        const tag=bloodText("service_fault",24,err instanceof Error?err.name.slice(0,40):"",
          err instanceof Error?err.message.slice(0,40):"");
        if(!isTaskFailure(tag))throw Error("invalid_task_failure");
        failure=tag;
        answer=failureText[failure];
      }
      const now = Date.now();
      delivery = {
        ...(canReference(e.payload) && plainLetter(e,false) ? {replyTo:e.payload.id,failure} : {}),
        answer, ruleId:rule.id, enrollment: this.enrollment, attempt: 0, retryAt: 0,
        identity: {nonce: randomHex(16), timestamp: new Date(now).toISOString()},
        deadline: now+bloodNumber("service_term",bloodReal(now),bloodReal(this.policy.until),bloodReal(Date.parse(e.expires_at))),
      };
      // Even the permission recheck may fail when connectivity drops during a turn.
      record("pending", {}, delivery);
      if (hook) closeHook(this.client.store.dataDir,meta.id);
    }
    const attempt = ++delivery.attempt;
    const defer = (stage: "permissions" | "submission") => {
      const retryInMs = retryDelay(attempt);
      delivery.retryAt = Date.now() + retryInMs;
      if (!bloodNumber("service_send",1,1,bloodReal(delivery.retryAt),bloodReal(delivery.deadline))) {
        record("blocked", {attempt});
        return false;
      }
      record("pending", {attempt}, delivery);
      log("retry_scheduled", {...meta, stage, attempt, retryInMs});
      return false;
    };
    let permitted: boolean;
    try { permitted = Date.now() < delivery.deadline && await this.allowed(e,rule); } catch { return defer("permissions"); }
    if (!bloodNumber("service_send",Number(permitted),Number(permitted && this.current(e,rule)),
      bloodReal(Date.now()),bloodReal(delivery.deadline))) {
      record("blocked", {attempt});
      return false;
    }
    record("sending", {attempt}, delivery);
    let receipt;
    try {
      receipt = await this.client.sendMessage(e.from,redactOutboundSecrets(delivery.answer).text,{
        act:"deliver",threadId:meta.thread,idempotencyKey:"auto_"+meta.id.slice(0,32),
        ...(delivery.replyTo ? {replyTo:delivery.replyTo,failure:delivery.failure} : {}),
        retryIdentity:delivery.identity,
        checkEnrollment:()=>this.current(e,rule) &&
          !!bloodNumber("service_send",1,1,bloodReal(Date.now()),bloodReal(delivery.deadline)),
        expiresAt:new Date(Date.parse(delivery.identity.timestamp) + MAX_OFFLINE_TTL_MS).toISOString(),
      });
    } catch (err) {
      // A legacy Relay may have already removed the first delivery after ACK.
      // Never rotate a rejected nonce or report a successful delivery without a receipt.
      if (err instanceof Error && err.message==="enrollment_changed") {
        record("blocked",{attempt});
        return false;
      }
      if (err instanceof MessageSubmissionError) {
        const decision=bloodNumber("service_submission",err.status);
        if(decision!==1){
          record(decision===2?"unconfirmed":"blocked",{attempt,status:err.status});
          return false;
        }
      }
      return defer("submission");
    }
    record("sent",{reply:receipt.id,status:receipt.status,attempt});
    return true;
  }

  shutdown(){this.attachments?.close()}

  async poll() {
    try {
      await this.scan();
      if (this.failures) log("sync_recovered", {failures:this.failures});
      this.failures = 0;
      return retryDelay(0);
    } catch {
      const retryInMs = retryDelay(++this.failures);
      log("sync_failed", {failures:this.failures, retryInMs});
      return retryInMs;
    }
  }

  // A delivery is data for the sender's inbox. It never enters the model
  // or the proposal journal. A duplicate nonce or inner ID by itself does
  // not prove this exact result was stored.
  private async receiveDelivery(id: string, e: RelayEnvelope, fullPage: boolean) {
    const p = e.payload;
    const rule=this.ruleFor(e.from);
    const action=bloodNumber("service_delivery",Number(fullPage),Number(!!rule),
      Number(p.from===toAimpAgentUri(e.from)),Number(p.to?.[0]===toAimpAgentUri(this.self)),
      Array.isArray(p.to)?p.to.length:0,Number(!!p.id),Number(!!p.thread_id),
      bloodReal(Date.parse(e.sent_at)),bloodReal(this.policy.since),bloodReal(Date.now()));
    if (!action || action===1 && !(await this.allowed(e,rule!)))return false;
    await this.client.processInboundEnvelope(e, true);
    return this.receiver() &&
      this.client.store.loadInbox().some(({outer}) => outer.id === id && outer.from === e.from &&
        outer.to === e.to && outer.sig === e.sig && outer.payload_hash === e.payload_hash);
  }

  async scan() {
    if (!this.receiver()) return;
    const {messages} = await this.client.getPendingMessages(undefined, undefined, {reconcileStored: true,checkEnrollment:this.receiver});
    const seen = new Set<string>();
    const stored: string[] = [];
    const receive=async({id,status,envelope}:typeof messages[number])=>{
      if (!this.receiver()) return;
      try {
        const route=bloodNumber("service_route",status,envelope.id===undefined?0:envelope.id===id?1:2,
          Number(envelope.to===this.self),messages.length,Number(isCollaboration(envelope)),
          Number(!!envelope.payload?.reply_to && plainLetter(envelope,true)),envelope.payload?.act??"");
        if (!route)return;
        seen.add(envelope.sig);
        const action=route & 7, archive=(route & 8)!==0;
        if (action===1) {
          if (await this.collaboration.receive(envelope)) stored.push(id);
          else if (archive) {
            // A full page of unsupported versions must not block ordinary mail.
            // This only archives verified data. Every turn rechecks group access.
            await this.client.processInboundEnvelope(envelope,true);
            if (this.client.store.loadInbox().some(({outer:m})=>m.id===id && m.sig===envelope.sig &&
                m.payload_hash===envelope.payload_hash && m.from===envelope.from && m.to===this.self))
              stored.push(id);
          }
        } else if (action===2) {
          // Exact replies are data even without a rule for inbound proposals.
          await this.client.processInboundEnvelope(envelope,true);
          stored.push(id);
        } else if (action===3) {
          if (await this.receiveDelivery(id, envelope, archive)) stored.push(id);
        } else if (await this.process(envelope)) {
          // A lost ACK never puts an already submitted reply back in the outbox.
          try { if(this.receiver())await this.client.ackPendingMessages([id],undefined,undefined,this.receiver); }
          catch { log("ack_failed",{id}); }
        } else if (archive) {
          // A full FIFO page can consist entirely of chats. Preserve these locally
          // before freeing queue slots, without passing them to the Agent.
          await this.client.processInboundEnvelope(envelope,true);
          stored.push(id);
        }
      } catch { log("review_required",{id}); }
    };
    // One slow proposal must not prevent reception of another independent
    // tracked turn. Only the isolated text runner gets a second slot.
    // Ordered legacy work and all dedicated protocols retain their barriers.
    let parallel:Promise<void>[]=[];
    for(const row of messages){
      const e=row.envelope;
      const reference=e?.payload?.act==="propose" && canReference(e.payload);
      const slots=bloodNumber("service_slots",e?.payload?.act??"",Number(reference),
        reference?this.ruleFor(e.from)?.target??"":"",Number(reference && plainLetter(e,false)));
      if(slots<=1 || parallel.length>=slots){
        await Promise.all(parallel);
        parallel=[];
      }
      if(slots>1)parallel.push(receive(row));
      else await receive(row);
    }
    await Promise.all(parallel);
    if (!this.receiver()) return;
    if (stored.length) await this.client.ackPendingMessages(stored,undefined,undefined,this.receiver);
    if (!this.receiver()) return;
    await reconcileMatch(this.client).catch(()=>log("reply_check_deferred"));
    this.attachments?.tick();
    // Also progresses peer drafts and reviews saved by a different inbox consumer.
    await this.collaboration.advance();
    // Another local MCP consumer may already have persisted and acknowledged this proposal.
    for (const {outer} of this.client.store.loadInbox()) {
      if (seen.has(outer.sig) || outer.payload?.act!=="propose") continue;
      if (!this.receiver()) return;
      try { await this.process(outer); } catch { log("local_review_required"); }
    }
  }
}

export async function autoReply(client:AimpBridgeClient, flags:Record<string,string>, enabled:()=>boolean = () => true, rules?:()=>Rule[]) {
  const policy = {from:flags.from ?? "",since:Date.parse(flags.since ?? ""),until:Date.parse(flags.until ?? "")};
  if (policy.until <= Date.now()) {
    log("expired");
    return;
  }
  const dist = flags["xiaok-dist"]??"";
  if ((policy.from || !rules || dist) && (!isAbsolute(dist) || !existsSync(join(dist,"ai/agent.js"))))
    throw new Error("provide --xiaok-dist ABSOLUTE_PATH");
  const service = new AutoReply(client,policy,(body,context)=>{
    if (!dist) throw Error("missing xiaok installation");
    return xiaokTurn(dist,body,undefined,context);
  },enabled,rules);
  log("listening",{...policy, address:service.self,pid:process.pid});
  while (Date.now() < policy.until && enabled()) {
    const interval = await service.poll();
    if (!enabled()) break;
    await sleep(Math.max(0,Math.min(interval, policy.until - Date.now())));
  }
  service.shutdown();
  log(enabled() ? "expired" : "stopped");
}
