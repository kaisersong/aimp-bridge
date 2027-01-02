import { documentSnapshot, bloodNumber, bloodReal, MAX_OFFLINE_TTL_MS, normalizeFederatedAddress, randomHex } from "@aimp-relay/protocol";
import { MessageSubmissionError, type AimpBridgeClient } from "./client.ts";
import { access, checkedParent, trackingScope } from "./reply-access.ts";
import { deliveryStatus, readReply, type WaitOptions } from "./reply-reader.ts";
import { reservedForDesktop } from "./native-hook.ts";
import { digest, type WaitRecord } from "./reply-store.ts";
import { type QuestionAct, safeId, textThread, waitId } from "./reply-wire.ts";
import { redactOutboundSecrets } from "./security.ts";

export function waitMillis(value: unknown, mode:"status"|"cli-status"|"send"|"cli-send"|"desktop") {
  const kind = ["status","cli-status","send","cli-send","desktop"].indexOf(mode);
  const word = bloodNumber("wait_time",kind,Number(value!==undefined),
    bloodReal(typeof value==="number"?value:NaN));
  if (!word) throw Error("invalid_wait_timeout");
  return word-1;
}

export type SendInput = {
  to:string; body:string; act:string; thread_id?:unknown; reply_to?:unknown; wait_id?:unknown;
  wait_for_reply?:unknown; wait_timeout_sec?:unknown;
};

export async function submitText(client:AimpBridgeClient, input:SendInput,
  options:Omit<WaitOptions,"timeoutMs"|"initial"> & {cli?:boolean;
    assistant?:{grant:string;scope:string;current:()=>boolean;automatic:boolean}}={}) {
  try{input=documentSnapshot(input);}catch{throw Error("invalid_reply_parameters");}
  if(!input)throw Error("invalid_reply_parameters");
  const {thread_id:thread,reply_to:ref,wait_id:wait}=input;
  options.signal?.throwIfAborted();
  if((thread!==undefined && typeof thread!=="string") || (ref!==undefined && typeof ref!=="string"))
    throw Error("invalid_reply_parameters");
  const text=typeof input.body==="string"?input.body:"";
  if(bloodNumber("reply_fields",Number(typeof input.to==="string"),text.length,
      Number(!!text.trim()),Number(textThread(thread??"default",text)),
      Number(input.wait_for_reply===undefined || typeof input.wait_for_reply==="boolean"),
      Number(ref===undefined || safeId(ref)))!==1)throw Error("invalid_reply_parameters");
  const peer=normalizeFederatedAddress(input.to);
  const ctx=trackingScope(client,options.relayUrl);
  const redacted=redactOutboundSecrets(input.body);
  const body=redacted.text;
  const info={redacted_count:redacted.redactedCount,redacted_secrets:redacted.findings};
  const decision=bloodNumber("reply_plan",typeof input.act==="string"?input.act.slice(0,64):"",
    ref??"",Number(ref!==undefined),wait===undefined?0:waitId.test(wait)?1:2,
    input.wait_for_reply===undefined?0:input.wait_for_reply?2:1,Number(input.wait_timeout_sec!==undefined));
  if (!decision) throw Error("invalid_reply_parameters");
  if (decision===3) throw Error("reply_unsupported");
  if (decision===4) throw Error("invalid_wait_id");
  if (decision===1 && ref!==undefined) {
    const act=input.act;
    const {threadId,checkPeer}=await checkedParent(ctx,peer,ref,thread,act,options.signal);
    if(reservedForDesktop(client,peer,ref))throw Error("use_desktop_task_id");
    options.signal?.throwIfAborted();
    const receipt=await client.sendMessage(peer,body,{
      threadId,act:act as "chat"|"inform"|"deliver",replyTo:ref,relayUrlOverride:ctx.relay,
      checkEnrollment:(cfg,key)=>checkPeer(cfg,key,!reservedForDesktop(client,peer,ref)),
    });
    return {id:receipt.id, status:receipt.status, to:peer, act, effective_tier:receipt.effective_tier,
      inner_id:receipt.envelope.payload.id, thread_id:threadId, reply_to:ref, ...info};
  }
  if (decision!==2 || typeof wait!=="string") throw Error("invalid_reply_parameters");
  const act=input.act as QuestionAct;
  const mode = options.cli ? "cli-send" : options.assistant ? "desktop" : "send";
  const ms = input.wait_for_reply ? waitMillis(input.wait_timeout_sec,mode) : 0;
  const hash=digest([peer,act,thread??null,body]);
  const existing=ctx.db.find(wait);
  const assistant=options.assistant;
  const action=bloodNumber("wait_start",Number(!!existing),Number(existing?.input===hash),Number(!!assistant),
    Number(!existing || existing.grant===assistant?.grant),Number(!assistant || assistant.current()));
  if(action===3)throw Error("wait_conflict");
  if(action===4)throw Error("reply_access_changed");
  if(action===2){
    const {pin,grant,checkPeer}=await access(ctx,peer,act==="propose",undefined,options.signal);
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
      const read=ctx.db.watch(wait,record);
      let seen:{id:string;status:NonNullable<WaitRecord["delivery"]>}|undefined;
      let refusal=0;
      try {
        const receipt=await client.sendMessage(peer,body,{
          act,threadId:record.thread,trackedId:record.request,expiresAt:new Date(record.expires).toISOString(),
          checkEnrollment:(cfg,key)=>checkPeer(cfg,key,!assistant || assistant.current()),relayUrlOverride:ctx.relay,
        });
        if (safeId(receipt.id) && deliveryStatus(receipt.status))seen={id:receipt.id,status:receipt.status};
      } catch (e) {
        refusal=bloodNumber("wait_rejected",e instanceof MessageSubmissionError?e.status:0);
      }
      read(r=>{
        const effect=bloodNumber("wait_submit",Number(!!seen),refusal,Number(!!r.match),r.state);
        if(effect===1 && seen){
          r.submission="accepted";
          r.id=seen.id;
          r.status=seen.status;
          r.delivery=seen.status;
          r.observed=Date.now();
        }else if(effect===2){
          r.submission="rejected";r.state="closed";r.reason="message_rejected";
        }else r.submission="uncertain";
      });
    }
  }
  ctx.current();
  const result=await readReply(client,wait,{...options,timeoutMs:ms,initial:!existing});
  return {...result,...info};
}
