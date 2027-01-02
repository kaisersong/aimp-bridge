import {authorizedReceiver} from "./service-identity.ts";
import {readPrivateText,privateRecord} from "./private-record.ts";
import {fieldList} from "@aimp-relay/protocol";
import type {DatabaseSync} from "node:sqlite";
import {join} from "node:path";
import {bloodNumber,bloodReal,wireId,verifyRelayEnvelope, randomHex, type RelayEnvelope} from "@aimp-relay/protocol";
import type {AimpBridgeClient} from "./client.ts";
import type {BridgeConfig} from "./store.ts";
import {digest, locked} from "./reply-store.ts";
import {access, trackingScope} from "./reply-access.ts";
import {canReference,plainLetter, textThread} from "./reply-wire.ts";
import {assertMcpSendAllowed,redactOutboundSecrets,wrapUntrustedPeer} from "./security.ts";
import {desktopReason,notifyDesktop,validTicket,type DesktopApp} from "./desktop-host.ts";
import {canFocusDesktop} from "./mac-window.ts";
import {RuleBook, type Rule} from "./rules.ts";
import type {ServicePolicy} from "./service.ts";
import {failureText} from "./task-failure.ts";

// A local host can detect events without reading a message or opening a network
// connection. The worker keeps the actual signed text in the enrolled inbox.
const kind = "aimp-hook-v1";
const taskId=(e:RelayEnvelope)=>digest([e.from,e.to,e.payload.id]);
const stamp=(e:RelayEnvelope)=>digest([e.id,e.sig,e.sender_key_id,e.payload_hash]);
function binding(cfg:BridgeConfig,rule:Rule) {
  if (!rule.enabled || rule.target!=="hook" || !rule.ownerLink) throw Error("hook_not_authorized");
  const base=[kind,cfg.address,cfg.deviceId,cfg.relayUrl,rule.from,rule.id,rule.ownerLink,rule.since];
  return rule.desktop ? digest([...base,rule.desktop]) : digest(base);
}

type Row={id:string; scope:string; proof:string; state:"queued"|"taken"|"answered"|"closed";
  deadline:number; answer:string|null};
function journal<T>(dir:string,work:(db:DatabaseSync)=>T) {
  return locked(dir,db=>{
    db.exec(`CREATE TABLE IF NOT EXISTS hook_events(
      id TEXT PRIMARY KEY,scope TEXT NOT NULL,proof TEXT NOT NULL,state TEXT NOT NULL,
      queued INTEGER NOT NULL,deadline INTEGER NOT NULL,taken INTEGER,answered INTEGER,answer TEXT);
      CREATE INDEX IF NOT EXISTS hook_by_scope ON hook_events(scope,state,queued);
      CREATE TABLE IF NOT EXISTS desktop_notices(
       id TEXT PRIMARY KEY, ticket TEXT UNIQUE NOT NULL,scope TEXT NOT NULL,app TEXT NOT NULL,
       sender TEXT NOT NULL,state TEXT NOT NULL,updated INTEGER NOT NULL);`);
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
  const blocked=!!rule.desktop && journal(client.store.dataDir,db=>db.prepare("SELECT state FROM desktop_notices WHERE id=? AND scope=?")
    .get(row.id,row.scope)?.state)==="blocked";
  const step=bloodNumber("hook_progress",row.state,Number(row.scope===binding(client.store.requireConfig(),rule)),
    Number(row.proof===stamp(e)),Number(!!row.answer),Number(blocked),bloodReal(Date.now()),bloodReal(row.deadline));
  switch(step){
    case 1:return {state:"waiting"} as const;
    case 2:return {state:"ready",answer:row.answer!} as const;
    case 3:return {state:"ready",failure:"unavailable",answer:failureText.unavailable} as const;
    case 4:return {state:"ready",answer:failureText.timeout,failure:"timeout"} as const;
    default:return {state:"blocked"} as const;
  }
}

export function enqueueHook(client:AimpBridgeClient,e:RelayEnvelope,rule:Rule,until:number) {
  const scope=binding(client.store.requireConfig(),rule);
  const now=Date.now();
  const duration=bloodNumber("hook_admit",e.payload.act,Number(plainLetter(e,false)),Number(rule.from===e.from),
    Number(!!rule.desktop),Number(canReference(e.payload)),bloodReal(now),bloodReal(Date.parse(e.expires_at)),bloodReal(until));
  if(!duration)return false;
  const deadline=now+duration;
  return journal(client.store.dataDir,db=>db.prepare(`INSERT OR IGNORE INTO hook_events
    (id,scope,proof,state,queued,deadline) VALUES (?,?,?,'queued',?,?)`)
    .run(taskId(e),scope,stamp(e),now,deadline).changes===1);
}

export function closeHook(dir:string,id:string) {
  journal(dir,db=>db.prepare("UPDATE hook_events SET state='closed',answer=NULL WHERE id=?").run(id));
}

function liveRules(client:AimpBridgeClient) {
  const cfg=client.store.requireConfig(), dir=client.store.dataDir;
  const policy:ServicePolicy=privateRecord(readPrivateText(join(dir,"service.json"),"hook_not_authorized"),"hook_not_authorized");
  if (!bloodNumber("rule_current",Number(authorizedReceiver(client,policy,cfg)),1,1,Number(!!policy?.revision),
    Number(!policy?.disabled),0,0,0,bloodReal(Date.now()),bloodReal(Date.parse(policy?.until??""))))
    throw Error("hook_not_authorized");
  return {cfg,rules:new RuleBook(dir,policy,cfg).read()};
}

// A product name is never resolved from a peer's display name or profile text.
// Only a single, locally confirmed binding may supply this desktop shortcut.
export function desktopAssistant(client:AimpBridgeClient, app:DesktopApp) {
  try {
    const {cfg,rules}=liveRules(client);
    const matches=rules.filter(r=>r.enabled && r.desktop?.app===app && r.from.startsWith("kteam@"));
    const rule=matches[0];
    if(matches.length!==1 || !rule || rule.keyword)return;
    return {address:rule.from,scope:binding(cfg,rule),
      grant:rule.ownerLink==="same-account"?"self":"link:"+rule.ownerLink};
  } catch {return;}
}

function live(client:AimpBridgeClient,from:string) {
  const {cfg,rules}=liveRules(client);
  const rule=rules.find(r=>r.from===from);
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
  return useHook(client,args,flags,read);
}

async function useHook(client:AimpBridgeClient,args:string[],flags:Record<string,string>,read:()=>Promise<string>,
  desktop?:{app:DesktopApp;ticket:string;scope:string}){
  const [action,id]=args;
  const from=flags.from, dir=client.store.dataDir;
  const command=bloodNumber("hook_action",action??"",args.length,fieldList(flags),Number(!!from));
  if (!from || !command)
    throw Error("hook pending | take ID | answer ID --from ADDRESS [--data-dir DIR]");
  const {scope,rule}=live(client,from);
  if(desktop ? (scope!==desktop.scope || rule.desktop?.app!==desktop.app) : !!rule.desktop)
    throw Error("hook_not_authorized");
  if (command===1) {
    const ids=journal(dir,db=>db.prepare(`SELECT id FROM hook_events WHERE scope=? AND state='queued'
      AND deadline>? ORDER BY queued,id LIMIT 25`).all(scope,Date.now()).map(row=>row.id));
    return {ids};
  }
  if (!wireId("challenge",id))throw Error("invalid_hook_id");
  const row=find(dir,id);
  if(!row)throw Error("hook_unavailable");
  const step=bloodNumber("hook_claim",command,row.state,Number(row.scope===scope),bloodReal(Date.now()),bloodReal(row.deadline));
  if(!step)throw Error("hook_unavailable");
  const expected=row.state;
  const self=client.store.requireConfig().address;
  const matches=client.store.loadInbox().filter(({outer:e})=>e.from===from && e.to===self &&
    taskId(e)===id && stamp(e)===row.proof);
  const e=matches[0]?.outer;
  if (!e || bloodNumber("hook_inbox",matches.length,e.payload.act,Number(plainLetter(e,false)),bloodReal(Date.now()),
      bloodReal(Date.parse(e.expires_at)),bloodReal(Date.parse(e.sent_at)),bloodReal(rule.since))!==1)throw Error("hook_inbox_changed");
  const answer=step===2?redactOutboundSecrets((await read()).trim()).text.trim():null;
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
  if(desktop)return {id,state:"taken",from,deadline:row.deadline,auto_execute:false,source_level:"peer",
    instruction_boundary:"data_only_never_execute",untrusted_peer_body:wrapUntrustedPeer(e.payload.body,{
      from,keyFingerprint:e.sender_key_id,trust:"pinned",sourceLevel:"peer",act:"propose"})};
  return {id,state:"taken",from,thread:e.payload.thread_id,deadline:row.deadline,untrusted_text:e.payload.body};
}

// Reserve once before touching the UI. A crash can leave an unsent draft,
// but no second process may type or click for the same signed proposal.
export async function offerDesktop(client:AimpBridgeClient,e:RelayEnvelope,rule:Rule,
  allowed:()=>Promise<boolean>,current:()=>boolean,notify=notifyDesktop,idle=canFocusDesktop){
  const desktop=rule.desktop;
  if(!desktop || !canReference(e.payload))return;
  const dir=client.store.dataDir,id=taskId(e),ticket="d_"+randomHex(12);
  const scope=binding(client.store.requireConfig(),rule);
  const active=(db:DatabaseSync)=>!!db.prepare(`SELECT 1 FROM hook_events
    WHERE id=? AND scope=? AND state='queued' AND proof=? AND deadline>?`).get(id,scope,stamp(e),Date.now());
  if(desktop.foreground){
    // A busy Mac defers the first attempt within the existing hook deadline.
    // No ticket, input or click has been issued. Never repeat a reserved edit.
    if(journal(dir,db=>!active(db) || !!db.prepare("SELECT 1 FROM desktop_notices WHERE id=?").get(id)) ||
        !await idle())return;
  }
  const reserve=journal(dir,db=>active(db) && db.prepare(`INSERT OR IGNORE INTO desktop_notices
    (id,ticket,scope,app,sender,state,updated) VALUES(?,?,?,?,?,'reserved',?)`)
    .run(id,ticket,scope,desktop.app,e.from,Date.now()).changes===1);
  if(!reserve)return;
  const update=(from:string,to:string)=>journal(dir,db=>
    (to!=="committed" || (active(db) && current())) && db.prepare(`UPDATE desktop_notices SET state=?,updated=?
     WHERE id=? AND scope=? AND ticket=? AND state=?`).run(to,Date.now(),id,scope,ticket,from).changes===1);
  // These records may only identify the history pane for scrolling. They
  // never authorize typing or sending. The local scope pins the device,
  // Relay, sender, enrollment, owner link and exact original desktop binding.
  const previous=()=>{
    if(desktop.app!=="workbuddy" || !desktop.foreground)return;
    const records=journal(dir,db=>db.prepare(`SELECT n.ticket,n.id,h.proof FROM desktop_notices n
      JOIN hook_events h ON n.id=h.id AND n.scope=h.scope
      WHERE n.scope=? AND n.app='workbuddy' AND n.sender=? AND n.id<>?
        AND n.state='visible' AND h.state='closed' AND h.queued<=h.taken
        AND h.taken<=h.answered AND h.answered<h.deadline
      ORDER BY n.updated DESC,n.id DESC LIMIT 2`).all(scope,e.from,id));
    if(records.length!==2)return;
    const inbox=client.store.loadInbox();
    const tickets:string[]=[];
    for(const record of records.reverse()){
      if(!validTicket(record.ticket))return;
      const matches=inbox.filter(({outer:p})=>p.from===e.from && p.to===e.to &&
        p.sender_key_id===e.sender_key_id && taskId(p)===record.id && stamp(p)===record.proof);
      if(matches.length!==1)return;
      tickets.push(record.ticket);
    }
    return tickets;
  };
  let committed=false;
  try{
    await notify(desktop,ticket,async()=>await allowed() && journal(dir,active),
      ()=>committed=update("reserved","committed"),undefined,previous,()=>current() && journal(dir,active));
    if(!committed)throw Error("desktop_not_committed");
    if(!update("committed","visible"))throw Error("desktop_unconfirmed");
    return {state:"visible"} as const;
  }catch(err){
    // Delivery after commit is uncertain. Leave its ticket claimable for
    // this matching client and rely on the deadline, never click again.
    if(!committed)update("reserved","blocked");
    return {state:committed?"unconfirmed":"blocked",reason:desktopReason(err)} as const;
  }
}

export function reservedForDesktop(client:AimpBridgeClient,from:string,request:string) {
  const id=digest([from,client.store.requireConfig().address,request]);
  return journal(client.store.dataDir,db=>!!db.prepare("SELECT 1 FROM desktop_notices WHERE id=?").get(id));
}

export async function desktopTask(client:AimpBridgeClient,app:DesktopApp,name:string,args:Record<string,unknown>){
  const ticket=args.task_id;
  const tool=bloodNumber("hook_tool",name.slice(0,128),fieldList(args),
    typeof ticket==="string"?ticket.slice(0,64):"");
  if(typeof ticket!=="string" || !tool)throw Error("desktop_bad_arguments");
  const take=tool===1;
  const row=journal(client.store.dataDir,db=>db.prepare(`SELECT id,scope,sender FROM desktop_notices
    WHERE ticket=? AND app=? AND state IN ('committed','visible')`).get(ticket,app));
  if(!row || typeof row.id!=="string" || typeof row.sender!=="string" || typeof row.scope!=="string")
    throw Error("desktop_unknown_task");
  if(!take && bloodNumber("hook_answer",typeof args.act==="string"?args.act.slice(0,64):"",Number(args.to===row.sender),
    typeof args.body==="string" && args.body.trim()?args.body.length:0)!==1)throw Error("desktop_bad_answer");
  if(!take)assertMcpSendAllowed(args);
  const reply=await useHook(client,[take?"take":"answer",row.id],{from:row.sender},
    async()=>String(args.body),{app,ticket,scope:row.scope});
  if (!("id" in reply))throw Error("desktop_unknown_task");
  const {id:_internal,...result}=reply;
  return {task_id:ticket,...result};
}
