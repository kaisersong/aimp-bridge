import {readFileSync} from "node:fs";
import type {DatabaseSync} from "node:sqlite";
import {join} from "node:path";
import {verifyRelayEnvelope, type RelayEnvelope} from "@aimp-relay/protocol";
import type {AimpBridgeClient} from "./client.ts";
import type {BridgeConfig} from "./store.ts";
import {digest, locked} from "./reply-store.ts";
import {access, trackingScope} from "./reply-access.ts";
import {plainLetter, textThread} from "./reply-wire.ts";
import {redactOutboundSecrets} from "./security.ts";
import {RuleBook, type Rule} from "./rules.ts";
import type {ServicePolicy} from "./service.ts";

// A local host can detect events without reading a message or opening a network
// connection. The worker keeps the actual signed text in the enrolled inbox.
const kind = "aimp-hook-v1";
const taskId=(e:RelayEnvelope)=>digest([e.from,e.to,e.payload.id]);
const stamp=(e:RelayEnvelope)=>digest([e.id,e.sig,e.sender_key_id,e.payload_hash]);
function binding(cfg:BridgeConfig,rule:Rule) {
  if (!rule.enabled || rule.target!=="hook" || !rule.ownerLink) throw Error("hook_not_authorized");
  return digest([kind,cfg.address,cfg.deviceId,cfg.relayUrl,rule.from,rule.id,rule.ownerLink,rule.since]);
}

type Row={id:string; scope:string; proof:string; state:"queued"|"taken"|"answered"|"closed";
  deadline:number; answer:string|null};
function journal<T>(dir:string,work:(db:DatabaseSync)=>T) {
  return locked(dir,db=>{
    db.exec(`CREATE TABLE IF NOT EXISTS hook_events(
      id TEXT PRIMARY KEY,scope TEXT NOT NULL,proof TEXT NOT NULL,state TEXT NOT NULL,
      queued INTEGER NOT NULL,deadline INTEGER NOT NULL,taken INTEGER,answered INTEGER,answer TEXT);
      CREATE INDEX IF NOT EXISTS hook_by_scope ON hook_events(scope,state,queued);`);
    return work(db);
  });
}

function find(dir:string,id:string) {
  return journal<Row|undefined>(dir,db=>db.prepare("SELECT * FROM hook_events WHERE id=?").get(id) as Row|undefined);
}

// This check is local. Network rechecks happen before the initial enqueue,
// the single claim, the answer, and every actual delivery attempt.
export function hookProgress(client:AimpBridgeClient,e:RelayEnvelope,rule:Rule) {
  const row=find(client.store.dataDir,taskId(e));
  if (!row) return {state:"new"} as const;
  if (row.scope!==binding(client.store.requireConfig(),rule) || row.proof!==stamp(e) || row.state==="closed")
    return {state:"blocked"} as const;
  if (row.state==="answered" && row.answer) return {state:"ready",answer:row.answer} as const;
  if (Date.now()>=row.deadline)
    return {state:"ready",answer:"接收端未在时限内完成本次文本任务，请核对接收端的处理记录。"} as const;
  return {state:"waiting"} as const;
}

export function enqueueHook(client:AimpBridgeClient,e:RelayEnvelope,rule:Rule,until:number) {
  const scope=binding(client.store.requireConfig(),rule);
  const now=Date.now(),deadline=Math.min(now+30*60_000,Date.parse(e.expires_at),until);
  if (!(deadline>now) || !plainLetter(e,false) || e.payload.act!=="propose" || rule.from!==e.from) return false;
  return journal(client.store.dataDir,db=>db.prepare(`INSERT OR IGNORE INTO hook_events
    (id,scope,proof,state,queued,deadline) VALUES (?,?,?,'queued',?,?)`)
    .run(taskId(e),scope,stamp(e),now,deadline).changes===1);
}

export function closeHook(dir:string,id:string) {
  journal(dir,db=>db.prepare("UPDATE hook_events SET state='closed',answer=NULL WHERE id=?").run(id));
}

function live(client:AimpBridgeClient,from:string) {
  const cfg=client.store.requireConfig(), dir=client.store.dataDir;
  const policy:ServicePolicy=JSON.parse(readFileSync(join(dir,"service.json"),"utf8"));
  if (policy.address!==cfg.address || policy.disabled || !policy.revision || !(Date.parse(policy.until)>Date.now()))
    throw Error("hook_not_authorized");
  const rule=new RuleBook(dir,policy,cfg).read().find(r=>r.from===from);
  if (!rule) throw Error("hook_not_authorized");
  return {scope:binding(cfg,rule),rule};
}

async function input() {
  let result="";
  process.stdin.setEncoding("utf8");
  for await (const chunk of process.stdin) {
    result+=chunk;
    if (result.length>4096) throw Error("invalid_hook_answer");
  }
  return result;
}

// The hook has no send command, destination parameter for the result, shared
// secret or arbitrary executable. A completion only fills one pre-bound claim.
export async function nativeHook(client:AimpBridgeClient,args:string[],flags:Record<string,string>,read=input) {
  const [action,id]=args;
  const from=flags.from, dir=client.store.dataDir;
  if (!from || !action || !["pending","take","answer"].includes(action) ||
      args.length!==(action==="pending"?1:2) || Object.keys(flags).some(k=>k!=="data-dir"&&k!=="from"))
    throw Error("hook pending | take ID | answer ID --from ADDRESS [--data-dir DIR]");
  const {scope,rule}=live(client,from);
  if (action==="pending") {
    const ids=journal(dir,db=>db.prepare(`SELECT id FROM hook_events WHERE scope=? AND state='queued'
      AND deadline>? ORDER BY queued,id LIMIT 25`).all(scope,Date.now()).map(row=>row.id));
    return {ids};
  }
  if (!id || !/^[a-f0-9]{64}$/.test(id)) throw Error("invalid_hook_id");
  const row=find(dir,id);
  const expected=action==="take"?"queued":"taken";
  if (!row || row.scope!==scope || row.state!==expected || row.deadline<=Date.now()) throw Error("hook_unavailable");
  const self=client.store.requireConfig().address;
  const matches=client.store.loadInbox().filter(({outer:e})=>e.from===from && e.to===self &&
    taskId(e)===id && stamp(e)===row.proof);
  const e=matches[0]?.outer;
  if (matches.length!==1 || !e || e.payload.act!=="propose" || !plainLetter(e,false) ||
      !(Date.parse(e.expires_at)>Date.now()) || Date.parse(e.sent_at)<rule.since) throw Error("hook_inbox_changed");
  const answer=action==="answer"?redactOutboundSecrets((await read()).trim()).text.trim():null;
  if (answer!==null && (!answer || answer.length>4000 || !textThread(e.payload.thread_id,answer)))
    throw Error("invalid_hook_answer");
  const ctx=trackingScope(client);
  const grant=rule.ownerLink==="same-account"?"self":"link:"+rule.ownerLink;
  const {publicKey}=await access(ctx,from,true,{grant,pin:e.sender_key_id},AbortSignal.timeout(20_000));
  if (!(await verifyRelayEnvelope(e,publicKey,{isRelayReplay:true})).ok) throw Error("hook_inbox_changed");
  ctx.current();
  const changed=journal(dir,db=>{
    if (live(client,from).scope!==scope) throw Error("hook_not_authorized");
    const at=Date.now();
    return db.prepare(`UPDATE hook_events SET state=?,answer=?,taken=COALESCE(taken,?),answered=?
      WHERE id=? AND scope=? AND proof=? AND state=? AND deadline>?`)
      .run(answer===null?"taken":"answered",answer,at,answer===null?null:at,id,scope,row.proof,expected,at).changes;
  });
  if (changed!==1) throw Error("hook_unavailable");
  if (answer!==null) return {id,state:"accepted_for_delivery"};
  return {id,state:"taken",from,thread:e.payload.thread_id,deadline:row.deadline,untrusted_text:e.payload.body};
}
