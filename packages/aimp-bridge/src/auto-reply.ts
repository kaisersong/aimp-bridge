import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync, renameSync } from "node:fs";
import { join, isAbsolute } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { MAX_OFFLINE_TTL_MS, normalizeFederatedAddress, randomHex, toAimpAgentUri, type RelayEnvelope } from "@aimp-relay/protocol";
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
import { failureText, type TaskFailure } from "./task-failure.ts";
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

const textKeys = ["act","aimp","body","from","id","source_level","thread_id","to","ts"].join(",");
const active = new Set<string>();
const pollMs = 10_000;
const retryDelay = (failures: number) => Math.min(60_000, pollMs * 2 ** (failures - 1));

function log(event: string, fields = {}) {
  console.log(JSON.stringify({ at: new Date().toISOString(), event, ...fields }));
}

export class AutoReply {
  readonly self: string;
  readonly dir: string;
  private failures = 0;
  private readonly attachments?: AttachmentInbox;
  private readonly enrollment: string;
  private readonly collaboration: Collaboration;
  constructor(readonly client: AimpBridgeClient, readonly policy: Policy, readonly turn: Turn,
    private readonly enabled: () => boolean = () => true,
    private readonly rules?: () => Rule[]) {
    this.self = client.store.requireConfig().address;
    this.enrollment = this.currentEnrollment();
    // A standalone auto-reply invocation never inherits the installed service's group.
    this.collaboration = new Collaboration(client,turn,()=>Boolean(this.rules) && this.enabled() &&
      this.currentEnrollment()===this.enrollment && Date.now()<this.policy.until);
    if(this.rules)this.attachments=new AttachmentInbox(client,
      ()=>this.enabled()&&this.currentEnrollment()===this.enrollment&&Date.now()<this.policy.until,
      (purpose,body,until)=>this.turn(body,{id:randomHex(16),step:purpose==="author"?"draft":purpose==="summary"?"result":"review",attempt:1,until}));
    this.dir = join(client.store.dataDir, "auto-reply");
    mkdirSync(this.dir, {recursive:true, mode:0o700});
    const rulesOnly = !policy.from && !!rules;
    if ((!rulesOnly && normalizeFederatedAddress(policy.from) !== policy.from) || policy.from === this.self ||
        !(Number.isFinite(policy.since) && policy.since <= Date.now() && policy.until > Date.now() && Number.isFinite(policy.until)))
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
    return this.enabled() && this.currentEnrollment()===this.enrollment &&
      this.ruleFor(e.from)?.id===rule.id &&
      Date.now()<Math.min(this.policy.until, Date.parse(e.expires_at));
  }

  private async allowed(e:RelayEnvelope,rule:Rule) {
    if (!this.current(e,rule)) return false;
    const access=authorization(await this.client.listFriends(),this.self,e.from);
    if(!access || (rule.ownerLink && rule.ownerLink!==access.ownerLink) || !this.current(e,rule))return false;
    // A pinned key authenticates a stored message. Its device may since have
    // been revoked while another device at that same address remains active.
    const live=await this.client.resolveAddress(e.from);
    const pin=this.client.store.loadPins()[e.from];
    return live.address===e.from && !!pin && pin.keyFingerprint===e.sender_key_id &&
      live.devices.some(d=>d.key_fingerprint===e.sender_key_id && d.public_key_b64===pin.publicKeyB64) &&
      this.current(e,rule);
  }

  private async dispatch(rule: Rule,e:RelayEnvelope,meta:{id:string;thread:string}) {
    if (rule.target==="hook") throw Error("hook_requires_inbox");
    if (rule.target==="xiaok") return this.turn(e.payload.body);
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
    if (e.to !== this.self || p?.act !== "propose" || p.aimp!=="1.0" || p.source_level!=="peer" ||
        Object.keys(p).sort().join(",")!==textKeys || typeof p.ts!=="string" ||
        p.from !== toAimpAgentUri(e.from) || !Array.isArray(p.to) || p.to.length !== 1 ||
        p.to[0] !== toAimpAgentUri(this.self) || typeof p.body !== "string" ||
        !p.body.trim() || p.body.length > 4000 || typeof p.thread_id !== "string" || !textThread(p.thread_id,p.body) ||
        !/^[a-zA-Z0-9_-]{1,128}$/.test(p.thread_id) || typeof p.id !== "string" || !p.id || p.id.length>128) return false;
    const rule=this.ruleFor(e.from);
    if (!rule || (rule.keyword && !p.body.includes(rule.keyword))) return false;
    const since=Math.max(this.policy.since,rule.since);
    if (![e.sent_at,p.ts].every(stamp=>Date.parse(stamp)>=since && Date.parse(stamp)<=Date.now())) return false;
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
      const data = JSON.stringify({state, ...meta, signature:e.sig, hash:e.payload_hash, ...extra, delivery});
      if (state === "running" || (state==="pending" && rule.target==="hook" && delivery?.attempt===0))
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
      const prior = JSON.parse(readFileSync(file,"utf8"));
      if (prior.id !== meta.id || prior.thread !== meta.thread || prior.signature !== e.sig ||
          prior.hash !== e.payload_hash) return false;
      if (prior.state === "sent") return true;
      // A running turn, or an old sending record with no stable retry identity,
      // is never restarted. Require the original signed proposal even for recovery.
      if (!["pending","sending"].includes(prior.state) || !prior.delivery) return false;
      delivery = prior.delivery;
      const started = Date.parse(delivery.identity?.timestamp);
      if ((delivery.ruleId??"default")!==rule.id || delivery.enrollment !== this.enrollment || this.currentEnrollment() !== this.enrollment ||
          !/^[a-f0-9]{32}$/.test(delivery.identity?.nonce) || !Number.isFinite(started) ||
          !Number.isSafeInteger(delivery.attempt) || delivery.attempt < 0 || !Number.isFinite(delivery.retryAt) ||
          typeof delivery.answer !== "string" || !delivery.answer.trim() || delivery.answer.length > 4000 ||
          !(Date.now() < Math.min(delivery.deadline, started + MAX_OFFLINE_TTL_MS, this.policy.until, Date.parse(e.expires_at)))) {
        record("blocked");
        return false;
      }
      if (Date.now() < delivery.retryAt) return false;
      await this.client.processInboundEnvelope(e,true);
    } else {
      if (Date.now() >= Math.min(this.policy.until, Date.parse(e.expires_at))) return false;
      if(rule.desktop && !canReference(e.payload))return false;
      const hook=rule.target==="hook"?hookProgress(this.client,e,rule):undefined;
      if (hook?.state==="blocked") return false;
      const notify=async()=>{
        if(!rule.desktop)return;
        const result=await offerDesktop(this.client,e,rule,()=>this.allowed(e,rule),()=>this.current(e,rule));
        if(result)log("desktop_"+result.state,{...meta,app:rule.desktop.app,reason:result.reason});
      };
      // The signed proposal and the durable claim were stored before ACK.
      // Let unrelated replies and other jobs progress while the host works.
      if (hook?.state==="waiting") {
        // A revoked link cannot remain a source of new wake signals.
        if (!await this.allowed(e,rule)) {
          closeHook(this.client.store.dataDir,meta.id);
          log("hook_cancelled",meta);
        }else await notify();
        return true;
      }
      await this.client.processInboundEnvelope(e,true);
      if (!await this.allowed(e,rule) || !this.current(e,rule)) return false;
      if (hook?.state==="new") {
        const queued=enqueueHook(this.client,e,rule,this.policy.until);
        if (queued) {
          log("hook_queued",meta);
          await notify();
        }
        return queued;
      }
      // The native handler already claimed its turn atomically in SQLite.
      if (!hook) record("running");
      let answer: string;
      let failure:TaskFailure|undefined=hook?.state==="ready" ? hook.failure : undefined;
      try {
        const result=hook?.state==="ready"?hook.answer:await this.dispatch(rule,e,meta);
        answer = redactOutboundSecrets(result).text.trim();
        if (!answer || answer.length > 4000 || !textThread(e.payload.thread_id,answer)) throw new Error("invalid_result");
      } catch (err) {
        log("agent_failed",meta);
        failure=err instanceof Error && err.message==="invalid_result" ? "invalid_result" :
          err instanceof Error && (err.name==="TimeoutError" || err.message==="timeout") ? "timeout" : "unavailable";
        answer=failureText[failure];
      }
      const now = Date.now();
      delivery = {
        ...(canReference(e.payload) && plainLetter(e,false) ? {replyTo:e.payload.id,failure} : {}),
        answer, ruleId:rule.id, enrollment: this.enrollment, attempt: 0, retryAt: 0,
        identity: {nonce: randomHex(16), timestamp: new Date(now).toISOString()},
        deadline: Math.min(this.policy.until, Date.parse(e.expires_at), now + MAX_OFFLINE_TTL_MS),
      };
      // Even the permission recheck may fail when connectivity drops during a turn.
      record("pending", {}, delivery);
      if (hook) closeHook(this.client.store.dataDir,meta.id);
    }
    const attempt = ++delivery.attempt;
    const defer = (stage: "permissions" | "submission") => {
      const retryInMs = retryDelay(attempt);
      delivery.retryAt = Date.now() + retryInMs;
      if (delivery.retryAt >= delivery.deadline) {
        record("blocked", {attempt});
        return false;
      }
      record("pending", {attempt}, delivery);
      log("retry_scheduled", {...meta, stage, attempt, retryInMs});
      return false;
    };
    let permitted: boolean;
    try { permitted = Date.now() < delivery.deadline && await this.allowed(e,rule); } catch { return defer("permissions"); }
    if (!permitted || !this.current(e,rule) || Date.now() >= delivery.deadline) {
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
        expiresAt:new Date(Date.parse(delivery.identity.timestamp) + MAX_OFFLINE_TTL_MS).toISOString(),
      });
    } catch (err) {
      // A legacy Relay may have already removed the first delivery after ACK.
      // Never rotate a rejected nonce or report a successful delivery without a receipt.
      if (err instanceof MessageSubmissionError && err.status >= 400 && err.status < 500 &&
          ![408,425,429].includes(err.status)) {
        record(err.status === 409 ? "unconfirmed" : "blocked", {attempt, status:err.status});
        return false;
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
      return pollMs;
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
    if (e.id !== id || e.to !== this.self) return false;
    // Preserve the existing full-page archival fallback for any verified mail.
    const rule=this.ruleFor(e.from);
    if (!fullPage && (!rule ||
        !(Date.parse(e.sent_at) >= this.policy.since && Date.parse(e.sent_at) <= Date.now()) ||
        p.from !== toAimpAgentUri(e.from) || !Array.isArray(p.to) ||
        p.to.length !== 1 || p.to[0] !== toAimpAgentUri(this.self) ||
        !p.id || !p.thread_id || !await this.allowed(e,rule))) return false;
    await this.client.processInboundEnvelope(e, true);
    return this.enabled() && this.currentEnrollment() === this.enrollment &&
      this.client.store.loadInbox().some(({outer}) => outer.id === id && outer.from === e.from &&
        outer.to === e.to && outer.sig === e.sig && outer.payload_hash === e.payload_hash);
  }

  async scan() {
    if (!this.enabled()) return;
    const {messages} = await this.client.getPendingMessages(undefined, undefined, {reconcileStored: true});
    const seen = new Set<string>();
    const stored: string[] = [];
    const receive=async({id,status,envelope}:typeof messages[number])=>{
      if (!this.enabled()) return;
      if (status !== "waiting" && status !== "delivered") return;
      seen.add(envelope.sig);
      try {
        if (isCollaboration(envelope)) {
          if (envelope.id===id && await this.collaboration.receive(envelope)) stored.push(id);
          else if (messages.length>=100 && envelope.id===id && envelope.to===this.self) {
            // A full page of unsupported versions must not block ordinary mail.
            // This only archives verified data. Every turn rechecks group access.
            await this.client.processInboundEnvelope(envelope,true);
            if (this.client.store.loadInbox().some(({outer:m})=>m.id===id && m.sig===envelope.sig &&
                m.payload_hash===envelope.payload_hash && m.from===envelope.from && m.to===this.self))
              stored.push(id);
          }
        } else if (envelope.payload?.reply_to && plainLetter(envelope,true) &&
                   ["deliver","chat","inform"].includes(envelope.payload.act)) {
          // Exact replies are data even without a rule for inbound proposals.
          if (envelope.id === id && envelope.to === this.self) {
            await this.client.processInboundEnvelope(envelope,true);
            stored.push(id);
          }
        } else if (envelope.payload?.act === "deliver") {
          if (await this.receiveDelivery(id, envelope, messages.length >= 100)) stored.push(id);
        } else if (await this.process(envelope)) {
          // A lost ACK never puts an already submitted reply back in the outbox.
          try { await this.client.ackPendingMessages([id]); }
          catch { log("ack_failed",{id}); }
        } else if (messages.length >= 100 && envelope.to === this.self) {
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
      const concurrent=e?.payload?.act==="propose" && canReference(e.payload) &&
        this.ruleFor(e.from)?.target==="xiaok" && plainLetter(e,false);
      if(!concurrent || parallel.length>=2){
        await Promise.all(parallel);
        parallel=[];
      }
      if(concurrent)parallel.push(receive(row));
      else await receive(row);
    }
    await Promise.all(parallel);
    if (stored.length) await this.client.ackPendingMessages(stored);
    if (this.enabled()) await reconcileMatch(this.client).catch(()=>log("reply_check_deferred"));
    this.attachments?.tick();
    // Also progresses peer drafts and reviews saved by a different inbox consumer.
    await this.collaboration.advance();
    // Another local MCP consumer may already have persisted and acknowledged this proposal.
    for (const {outer} of this.client.store.loadInbox()) {
      if (seen.has(outer.sig) || outer.payload?.act!=="propose") continue;
      if (!this.enabled()) return;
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
