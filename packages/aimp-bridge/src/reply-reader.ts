import { existsSync,readFileSync,watchFile,unwatchFile } from "node:fs";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { bloodReceipt, bloodTask, downgradeInboundMessage, isSameOwner, verifyRelayEnvelope,
  type RelayEnvelope, type DeliveryStatus, type DowngradedInboundMessage } from "@aimp-relay/protocol";
import type { AimpBridgeClient } from "./client.ts";
import { formatInboxEntry } from "./inbox-format.ts";
import { access, checkWait, NoAccess, trackingScope, type Scope } from "./reply-access.ts";
import type { WaitRecord } from "./reply-store.ts";
import type { DatabaseSync } from "node:sqlite";
import { plainLetter, responseAct } from "./reply-wire.ts";
import { readFailure } from "./task-failure.ts";

export type WaitOptions = {
  timeoutMs?: number; signal?: AbortSignal; relayUrl?: string;
  connected?: boolean; initial?: boolean;
};
type Outcome = "not_waited" | "timeout" | "cancelled" | "stopped" | "matched";

function matches(e: RelayEnvelope, r: WaitRecord) {
  return e.from === r.peer && e.to === r.self && e.sender_key_id === r.pin &&
    e.payload.reply_to === r.request && e.payload.thread_id === r.thread &&
    responseAct(r.act,e.payload.act) && plainLetter(e,true) &&
    Date.parse(e.sent_at) >= r.created - 60_000 &&
    Date.parse(e.sent_at) < r.expires && !!e.id;
}

// The inbox writer still holds the device lock. A crash can leave an earlier
// original on disk without its pointer, so always select in persisted order.
// The reader re-verifies the selected envelope and current access before use.
export function rememberReply(client: AimpBridgeClient, e: RelayEnvelope, relay: string | undefined,
  db: DatabaseSync, inbox: readonly DowngradedInboundMessage[]) {
  if (!e.payload.reply_to || !plainLetter(e, true)) return;
  const ctx = trackingScope(client, relay);
  ctx.db.rememberFirst(db, e.payload.reply_to, r => {
    if (!matches(e, r)) return;
    const first = inbox.find(item => matches(item.outer, r))?.outer;
    if (first) return {sig: first.sig, hash: first.payload_hash, envelope: first.id!};
  });
}

function view(r: WaitRecord, outcome: Outcome, reply?: ReturnType<typeof formatInboxEntry>, issue?: string) {
  const task = bloodTask(Number(r.act==="propose"), Number(r.state==="replied"),
    Number(!!reply), Number(!!reply?.failure_code));
  return {
    id:r.id ?? null, status:r.delivery ?? r.status ?? null, to:r.peer, act:r.act,
    inner_id:r.request, thread_id:r.thread, reply_to:null, wait_id:r.wait,
    submission:r.submission, delivery_status:r.delivery ?? null, observed_at:r.observed ?? null,
    reply_state:r.state, wait_outcome:outcome, resent:false,
    ...(reply && task !== 0 ?
      (task === 2 ? {task_state:"failed" as const,failure_code:reply.failure_code} :
        {task_state:"completed" as const}) : {}),
    ...(r.reason || issue ? {reason:r.reason ?? issue} : {}), ...(reply ? {reply} : {}),
  };
}

async function resolveMatch(ctx: Scope, r: WaitRecord, signal: AbortSignal) {
  const inbox = ctx.client.store.loadInbox();
  const item = inbox.find(({outer:e}) => matches(e,r) && (!r.match ||
    (e.id===r.match.envelope && e.sig===r.match.sig && e.payload_hash===r.match.hash)));
  if (!item) {
    if (r.match) throw Error("reply_record_missing");
    return;
  }
  const e = item.outer;
  const pin = ctx.client.store.loadPins()[r.peer];
  if (!pin || pin.keyFingerprint !== r.pin) throw new NoAccess("reply_key_changed");
  // Rebuild the display copy from signed data. Do not trust cached body or trust labels.
  const received = Date.parse(item.receivedAt);
  if (!Number.isFinite(received) || received < r.created || received > r.expires ||
    !(await verifyRelayEnvelope(e,pin.publicKeyB64,{isRelayReplay:true,nowMs:received})).ok)
    throw Error("reply_record_invalid");
  if (r.state === "pending") {
    await access(ctx,r.peer,r.act==="propose",r,signal);
    signal.throwIfAborted();
    ctx.current();
    const updated = ctx.db.read(r.wait, active => {
      if (active.state !== "pending" || (active.match && active.match.sig !== e.sig)) return;
      active.match = {sig:e.sig,hash:e.payload_hash,envelope:e.id!};
      active.state = "replied";
      active.failure = readFailure(e.payload.id,e.payload.body);
    });
    if (updated.state !== "replied" || updated.match?.sig !== e.sig) return;
    r = updated;
  }
  ctx.current();
  const verified = downgradeInboundMessage(e,{
    recipientAddress:r.self,signatureVerified:true,keyPinned:true,
    isFriend:!isSameOwner(r.self,r.peer),receivedAt:item.receivedAt,
  });
  return formatInboxEntry(verified);
}

// One foreground catch-up per device, irrespective of the number of waiters. Only
// referenced replies are claimed. Proposals, file notifications and controls stay put.
const pulls = new Map<string, Promise<void>>();
async function catchUp(ctx: Scope,signal:AbortSignal) {
  const existing = pulls.get(ctx.scope);
  if (existing) return existing;
  const work = (async()=>{
    const {messages} = await ctx.client.getPendingMessages(undefined,ctx.relay,{signal,checkEnrollment:ctx.check});
    const ids:string[]=[];
    for (const {id,status,envelope:e} of messages) {
      if (e.id !== id || e.to !== ctx.self || !["waiting","delivered"].includes(status) ||
          !e.payload?.reply_to || !plainLetter(e,true)) continue;
      const r=ctx.db.byRequest(e.payload.reply_to);
      if (!r || !matches(e,r)) continue;
      signal.throwIfAborted();
      ctx.current();
      await ctx.client.processInboundEnvelope(e,true,ctx.relay);
      ids.push(id);
    }
    ctx.current();
    if (ids.length) await ctx.client.ackPendingMessages(ids,ctx.relay,signal,ctx.check);
  })().finally(()=>pulls.delete(ctx.scope));
  pulls.set(ctx.scope,work);
  return work;
}

const receiptStates = ["waiting","delivered","expired","held_for_review"];
export function deliveryStatus(status: string): status is DeliveryStatus {
  return receiptStates.includes(status);
}

async function receipt(ctx: Scope, r: WaitRecord, signal:AbortSignal) {
  if (!r.id || r.delivery === "delivered" || r.delivery === "expired") return r.delivery;
  const receipt = await ctx.client.getMessageStatus(r.id,r.peer,ctx.relay,signal,ctx.check);
  if (receipt.id !== r.id || receipt.sender_address !== r.self ||
      ("recipient" in receipt && receipt.recipient!==r.peer) || !deliveryStatus(receipt.status))
    throw Error("receipt_mismatch");
  ctx.current();
  return ctx.db.read(r.wait, active => {
    const transition = bloodReceipt(receiptStates.indexOf(active.delivery ?? "") + 1,
      receiptStates.indexOf(receipt.status) + 1, Number(active.state === "pending"), Number(!!active.match));
    if (transition === 0) return;
    active.observed=Date.now();
    active.delivery=receipt.status;
    if(transition === 2){active.state="closed";active.reason="expired";}
  }).delivery;
}

// The receiver can send a signed answer before its ACK reaches the Relay.
// Only a waiting receipt after a match warrants retries. A reply timeout
// still needs one fresh observation, since the peer may have ACKed silently.
async function finalReceipt(ctx:Scope,id:string,outcome:"matched"|"stopped",cancel?:AbortSignal) {
  let row=ctx.db.read(id);
  if(!row.id || row.delivery==="delivered" || row.delivery==="expired")return;
  const matched=outcome==="matched";
  if(!matched && row.state!=="pending" && !(row.state==="closed" && row.reason==="expired"))return;
  // A silent ACK needs the same network allowance as a matched response.
  // One bounded GET on timeout, never another POST or another inbox scan.
  const limit=AbortSignal.timeout(2500);
  const signal=cancel?AbortSignal.any([cancel,limit]):limit;
  try {
    signal.throwIfAborted();
    let status=await receipt(ctx,row,signal);
    if(!matched)return;
    for(const pause of [200,500,1000]){
      if(status!=="waiting")return;
      await delay(pause,undefined,{signal});
      ctx.current();
      row=ctx.db.read(id);
      if(row.delivery!=="waiting")return;
      status=await receipt(ctx,row,signal);
    }
    if(status==="waiting")return "receipt_pending";
  }catch{
    // Never manufacture delivery from a reply or lose the verified result
    // when a receipt is unavailable. A later observation may reconcile it.
    const delivery=ctx.db.read(id).delivery;
    if(delivery!=="delivered" && delivery!=="expired")return "receipt_unavailable";
  }
}

function hasService(ctx:Scope){
  try {
    const policy=JSON.parse(readFileSync(join(ctx.db.dir,"service.json"),"utf8"));
    return !policy.disabled && policy.address===ctx.self && Date.parse(policy.until)>Date.now();
  } catch { return false; }
}

// Subscribe before the first read. The same watch is shared by fs.watchFile for a
// path. Periodic reconciliation covers missed notifications and pre-index crashes.
function observe(path:string,signal:AbortSignal,enabled:boolean){
  let dirty=false,wake:(()=>void)|undefined;
  const changed=()=>{dirty=true;wake?.();};
  if(enabled) watchFile(path,{persistent:false,interval:250},changed);
  signal.addEventListener("abort",changed,{once:true});
  return {
    next(ms:number){
      if(dirty||signal.aborted){dirty=false;return;}
      return new Promise<void>(resolve=>{
        const timer=setTimeout(()=>wake?.(),ms);
        wake=()=>{clearTimeout(timer);dirty=false;wake=undefined;resolve();};
      });
    },
    close(){
      signal.removeEventListener("abort",changed);
      if(enabled)unwatchFile(path,changed);
      wake?.();
    }
  };
}

// Process one already-indexed reply per poll. Never fetch or acknowledge
// messages on behalf of another receiver or retry a submission here.
export async function reconcileMatch(client:AimpBridgeClient) {
  if (!existsSync(join(client.store.dataDir,"reply-index.sqlite"))) return;
  const id=trackingScope(client).db.dueMatch();
  if (id) return readReply(client,id,{connected:true});
}

export async function readReply(client: AimpBridgeClient, id: string, opts: WaitOptions = {}) {
  checkWait(id);
  const timeout=opts.timeoutMs ?? 0;
  if (!Number.isSafeInteger(timeout) || timeout<0 || timeout>600_000) throw Error("invalid_wait_timeout");
  const ctx=trackingScope(client,opts.relayUrl);
  const limit=new AbortController();
  // Even a one-shot reconciliation should not hang on an offline directory.
  const timer=setTimeout(()=>limit.abort(),timeout || 5000);
  const signal=opts.signal?AbortSignal.any([opts.signal,limit.signal]):limit.signal;
  const changes=observe(join(ctx.db.dir,"reply-index.sqlite"),signal,timeout>0);
  const activeReceiver=opts.connected||hasService(ctx);
  let issue:string|undefined,pullAt=0,first=true,nextScan=0;
  const finishWait=async(outcome: "stopped" | "timeout" | "not_waited" = timeout ? "timeout" : "not_waited")=>{
    if(outcome!=="not_waited" && !opts.signal?.aborted){
      const problem=await finalReceipt(ctx,id,"stopped",opts.signal);
      ctx.current();
      if(!issue || issue==="receipt_unavailable")issue=problem;
    }
    return view(ctx.db.read(id),opts.signal?.aborted?"cancelled":outcome,
      undefined,issue??(outcome==="not_waited"?"reconciliation_pending":undefined));
  };
  try {
    for (;;) {
      ctx.current();
      let r=ctx.db.read(id);
      if(signal.aborted)return finishWait();
      // Local expiry closes the reply window, not the sender's receipt.
      if(r.state==="closed" && r.reason==="expired")return finishWait("stopped");
      if(r.state==="closed" || r.state==="blocked")return view(r,"stopped");
      if(first&&!opts.initial&&!r.match&&r.delivery!=="delivered"){
        await receipt(ctx,r,signal).catch(()=>{issue="receipt_unavailable";});
        if(signal.aborted)return finishWait();
        r=ctx.db.read(id);
        if(r.state==="closed"||r.state==="blocked")return view(r,"stopped");
      }
      if(r.match||Date.now()>=nextScan){
        nextScan=Date.now()+4000;
        try{
          const answer=await resolveMatch(ctx,r,signal);
          if(opts.signal?.aborted || (!answer && signal.aborted))return finishWait();
          if(answer){
            // A crash between inbox fsync and index commit left an unacknowledged
            // copy. Reconcile the verified original, never issue an ACK by ID alone.
            if(!activeReceiver&&!r.match){
              try{await catchUp(ctx,signal);}catch{/* The next receiver scan can repair the ACK. */}
            }
            const problem=await finalReceipt(ctx,id,"matched",opts.signal);
            ctx.current();
            if(opts.signal?.aborted)return finishWait();
            return view(ctx.db.read(id),"matched",answer,problem);
          }
          if(first&&!opts.initial&&r.state==="pending")await access(ctx,r.peer,r.act==="propose",r,signal);
        }catch(e){
          if(signal.aborted)return finishWait();
          if(e instanceof NoAccess){
            const blocked=ctx.db.read(id,row=>{
              if(row.state==="pending"){row.state="blocked";row.reason=e.message;}
            });
            return view(blocked,"stopped",undefined,e.message);
          }
          if(e instanceof Error&&e.message.startsWith("reply_record_"))throw e;
          issue="reply_verification_pending";
        }
      }
      if(!activeReceiver&&(!opts.initial||timeout)&&!r.match&&Date.now()>=pullAt){
        pullAt=Date.now()+4000;
        try{
          await catchUp(ctx,signal);
          if(issue==="receiver_unavailable")issue=undefined;
        }catch{
          // The caller reaching the end of its wait does not diagnose a failed receiver.
          if(!signal.aborted)issue="receiver_unavailable";
        }
        if(signal.aborted)return finishWait();
        if(ctx.db.read(id).match){first=false;continue;}
      }
      if(!timeout)return view(ctx.db.read(id),"not_waited",undefined,issue);
      first=false;
      await changes.next(2000);
    }
  } finally {
    clearTimeout(timer);
    changes.close();
  }
}
