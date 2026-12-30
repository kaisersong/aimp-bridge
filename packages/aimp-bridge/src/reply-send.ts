import { MAX_OFFLINE_TTL_MS, normalizeFederatedAddress, randomHex } from "@aimp-relay/protocol";
import { MessageSubmissionError, type AimpBridgeClient } from "./client.ts";
import { access, checkedParent, checkWait, trackingScope } from "./reply-access.ts";
import { deliveryStatus, readReply, type WaitOptions } from "./reply-reader.ts";
import { reservedForDesktop } from "./native-hook.ts";
import { digest, type WaitRecord } from "./reply-store.ts";
import { requestId, safeId, textThread } from "./reply-wire.ts";
import { redactOutboundSecrets } from "./security.ts";

export function waitMillis(value: unknown, max: number, fallback: number) {
  if (value === undefined) return fallback * 1000;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > max)
    throw Error("invalid_wait_timeout");
  return value * 1000;
}

export type SendInput = {
  to:string; body:string; act:string; thread_id?:unknown; reply_to?:unknown; wait_id?:unknown;
  wait_for_reply?:unknown; wait_timeout_sec?:unknown;
};

export async function submitText(client:AimpBridgeClient, input:SendInput,
  options:Omit<WaitOptions,"timeoutMs"|"initial"> & {cli?:boolean;
    assistant?:{grant:string;scope:string;current:()=>boolean;automatic:boolean}}={}) {
  const {act,thread_id:thread,reply_to:ref,wait_id:wait}=input;
  options.signal?.throwIfAborted();
  if (typeof input.body !== "string" || typeof input.to !== "string" || !input.body.trim() || input.body.length>4000 ||
      (thread!==undefined && !safeId(thread)) || !textThread(thread ?? "default",input.body) ||
      (input.wait_for_reply!==undefined && typeof input.wait_for_reply!=="boolean") ||
      (!input.wait_for_reply && input.wait_timeout_sec!==undefined))
    throw Error("invalid_reply_parameters");
  const peer=normalizeFederatedAddress(input.to);
  const ctx=trackingScope(client,options.relayUrl);
  const redacted=redactOutboundSecrets(input.body);
  const body=redacted.text;
  const info={redacted_count:redacted.redactedCount,redacted_secrets:redacted.findings};
  if (ref!==undefined) {
    if (wait!==undefined || input.wait_for_reply!==undefined || !safeId(ref) ||
        !["chat","inform","deliver"].includes(act)) throw Error("invalid_reply_parameters");
    if (!requestId.test(ref)) throw Error("reply_unsupported");
    const threadId=await checkedParent(ctx,peer,ref,thread,act);
    if(reservedForDesktop(client,peer,ref))throw Error("use_desktop_task_id");
    options.signal?.throwIfAborted();
    const receipt=await client.sendMessage(peer,body,{
      threadId,act:act as "chat"|"inform"|"deliver",replyTo:ref,relayUrlOverride:ctx.relay,checkEnrollment:ctx.check,
    });
    return {id:receipt.id, status:receipt.status, to:peer, act, effective_tier:receipt.effective_tier,
      inner_id:receipt.envelope.payload.id, thread_id:threadId, reply_to:ref, ...info};
  }
  checkWait(wait);
  if (act!=="chat" && act!=="inform" && act!=="propose") throw Error("invalid_reply_parameters");
  const ms=input.wait_for_reply ? waitMillis(input.wait_timeout_sec,options.cli?600:25,options.cli?30:10) : 0;
  if (input.wait_for_reply && !ms) throw Error("invalid_wait_timeout");
  const hash=digest([peer,act,thread??null,body]);
  const existing=ctx.db.find(wait);
  if (existing && existing.input!==hash) throw Error("wait_conflict");
  const assistant=options.assistant;
  if (assistant && existing && existing.grant!==assistant.grant) throw Error("reply_access_changed");
  if (!existing) {
    const {pin,grant}=await access(ctx,peer,act==="propose",undefined,options.signal);
    options.signal?.throwIfAborted();
    ctx.current();
    if (assistant && (grant!==assistant.grant || !assistant.current())) throw Error("reply_access_changed");
    const created=Date.now();
    const record: WaitRecord={
      scope:ctx.scope,self:ctx.self,peer,pin,grant,created,expires:created+MAX_OFFLINE_TTL_MS,
      wait,input:hash,act,thread:thread??"thr_"+randomHex(16),request:"evt_r1_"+randomHex(16),
      state:"pending",submission:"submitting",pid:process.pid,
      ...(assistant?.automatic ? {desktopScope:assistant.scope} : {}),
    };
    const claim=ctx.db.claim(record);
    if (typeof claim==="string") {
      const prior=await readReply(client,claim,{...options,timeoutMs:ms,initial:false});
      return {...prior,...info,reused:true};
    }
    if (claim) {
      try {
        const receipt=await client.sendMessage(peer,body,{
          act,threadId:record.thread,trackedId:record.request,expiresAt:new Date(record.expires).toISOString(),
          checkEnrollment:(cfg,key)=>ctx.check(cfg,key) && (!assistant || assistant.current()),relayUrlOverride:ctx.relay,
        });
        const status=receipt.status;
        if (!safeId(receipt.id) || !deliveryStatus(status)) throw Error("invalid_receipt");
        ctx.db.read(wait,r=>{
          r.submission="accepted";
          r.id=receipt.id;
          r.status=status;
          r.delivery=status;
          r.observed=Date.now();
        });
      } catch (e) {
        const rejected=e instanceof MessageSubmissionError && [400,401,403,404,410,413,422].includes(e.status);
        ctx.db.read(wait,r=>{
          r.submission=rejected?"rejected":"uncertain";
          if (rejected) { r.state="closed"; r.reason="message_rejected"; }
        });
      }
    }
  }
  const result=await readReply(client,wait,{...options,timeoutMs:ms,initial:!existing});
  return {...result,...info};
}
