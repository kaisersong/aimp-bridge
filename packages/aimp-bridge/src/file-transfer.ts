import {readPrivate,readBounded} from "./file-input.ts";
import { createHash, createPrivateKey, randomBytes, X509Certificate } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { isIP } from "node:net";
import { networkInterfaces } from "node:os";
import { fieldList, fileProfile, bloodNumber, bloodText, bloodReal, wireId, canonicalize, hasDuplicateJsonKeys } from "@aimp-relay/protocol";
import type { BridgeStore } from "./store.ts";
import { fileScope, authorizeFile, type FilePeer, signFile, verifyFile, selfIdentity } from "./file-identity.ts";
import { directRequest, listenDirect, type DirectTarget } from "./file-direct.ts";
import { publishStored } from "./attachments/publication.js";
import { listenAttachment } from "./attachments/receiver.ts";
import { selectEndpoint, listenAddresses } from "./file-network.ts";
import { routeMask, routeIndex, plan, type Policy, type Route } from "./file-route.ts";
import { type CloudConfig, cloudCheck, cloudGrant, cloudPut, cloudGet, grantGet, grantPut, validateUploadLease, delegatedReceipt } from "./file-cloud.ts";
import { openOffer, sealOffer, encryptObject, decryptObject } from "./file-seal.ts";
import { findFileNotice, notifyFile } from "./file-notice.ts";

const limit = fileProfile.file;
const ttl = fileProfile.lifetime;
const sha = (bytes: Buffer | string) => createHash("sha256").update(bytes).digest("hex");
const hex = (len: number) => randomBytes(len).toString("hex");
const hash = (value: unknown) => sha(canonicalize(value));
const config = (ok: unknown) => { if (!ok) throw Error("unconfigured"); };
function check(ok: unknown): asserts ok { if (!ok) throw Error("integrity_failed"); }
function fresh(time: number) {
  if(bloodNumber("offer_window",bloodReal(time),bloodReal(Date.now()),0)!==1)throw Error("expired");
}
function validateId(id: string) { check(wireId("nonce",id)); }
function json(text: string) {
  check(Buffer.byteLength(text) <= fileProfile.record && !hasDuplicateJsonKeys(text));
  return JSON.parse(text);
}
function read(path: string) { return json(readPrivate(path,fileProfile.record,"integrity_failed")); }
function write(path: string, value: unknown) {
  const tmp = path + "." + hex(8);
  writeFileSync(tmp, JSON.stringify(value), { mode: 0o600, flag: "wx" });
  renameSync(tmp, path);
}
function mime(name: string) { return bloodText("file_media",32,name); }
type Signed<T> = { value: T; signature: string };
async function signed<T>(store: BridgeStore, value: T): Promise<Signed<T>> {
  return { value, signature: await signFile(store, value) };
}
async function validate<T>(peer: FilePeer, record: Signed<T>) {
  check(record);
  const snapshot=structuredClone(record);
  check(await verifyFile(peer,snapshot.value,snapshot.signature) && hash(snapshot)===hash(record));
  return snapshot.value;
}
type Card = {
  type: "aimp-file-card/1"; receiver: FilePeer; sender: FilePeer; expires: number;
  policy: Policy; cert: string; port: number; lan: string[]; tailscale: string[];
};
export type FileCard = Signed<Card>;
type Intent = {
  type: "aimp-file/1"; id: string; card: string; route: Route; version: 1;
  sha256: string; name: string; size: number; media: string; expires: number;
};
type Receipt = Signed<{type: "stored"; id: string; digest: string; saved: number}>;
type Journal = {
  card: FileCard; intent: Intent; phase: "pending" | "stored" | "received";
  receiptKey?: string; objectKey?: string; receipt?: Receipt; messageId?: string;
};
export type FileContext = { store: BridgeStore; dir: string; policy: Policy; cloud?: CloudConfig;
  /** Only available to the local attachment service, never CLI/MCP arguments. */
  lease?: import("./attachments/contract.ts").Lease;
  only?: "lan"|"tailscale"|"r2";
  active?: () => boolean;
  accept?: (intent:Intent,action?:"probe"|"status"|"put")=>boolean;
};

// A transfer may cross several independent awaits. Keep an immutable
// fingerprint of its authority, callbacks, destination and original inputs.
function bindFileOperation(ctx:FileContext,initial:unknown,readInputs:()=>unknown) {
  const {store,active,accept}=ctx;
  const session=fileScope(store);
  const options=()=>hash([ctx.dir,ctx.policy,ctx.only??null,ctx.lease??null,ctx.cloud??null]);
  const scope=options(),inputs=hash(initial);
  return (expires=Number.MAX_SAFE_INTEGER)=>{
    const live=!active||active();
    const state=bloodNumber("file_binding",Number(store===ctx.store && fileScope(store)===session),
      Number(hash(readInputs())===inputs),Number(scope===options() && ctx.active===active && ctx.accept===accept),
      Number(live),bloodReal(expires),bloodReal(Date.now()));
    if(state!==1)throw Error(["","","identity_mismatch","integrity_failed","denied","expired"][state]||"denied");
  };
}

// Do not overwrite a different transfer or a newer verified receipt after
// asynchronous storage. An identical completed update needs no second write.
function saveJournal(path:string,record:Journal,prior?:string){
  const next=hash(record);
  const current=existsSync(path)?hash(read(path)):undefined;
  const plan=bloodNumber("file_revision",Number(!!current),Number(!!prior),
    Number(prior===current),Number(next===current));
  check(plan);
  if(plan===1)write(path,record);
  return next;
}

function journalPlan(record:Journal,id:string) {
  const {intent:i,card}=record;
  const object=(key:unknown)=>key===undefined?0:typeof key==="string" && /^[0-9a-f]{64}$/.test(key)?1:2;
  const notice=record.messageId===undefined?0:typeof record.messageId==="string" &&
    record.messageId.length<=128 && bloodNumber("mail_id",record.messageId)===1?1:2;
  check(i.id===id && Number.isSafeInteger(card.value.expires) && card.value.expires>0 && typeof i.route==="string" &&
    bloodNumber("file_intent",JSON.stringify(i),i.route,hash(card),BigInt(card.value.expires))===1);
  const plan=bloodNumber("file_journal",routeIndex(i.route),typeof record.phase==="string"?record.phase:"",
    Object.keys(record).length,object(record.objectKey),object(record.receiptKey),notice,Number(!!record.receipt));
  check(plan);
  return plan;
}

export function readFileCard(path: string): FileCard { return json(readPrivate(path)); }
export async function createFileCard(store: BridgeStore, sender: FilePeer, cert: string, port: number, policy: Policy, only?: "lan"|"tailscale"|"r2") {
  config(sender && fieldList(sender) === "address,deviceId,publicKeyB64" &&
    [sender.address, sender.deviceId, sender.publicKeyB64].every(v => typeof v === "string" && v.length <= 320));
  const mask = routeMask(policy,policy,only);
  config(mask<16 && (only===undefined || mask!==0));
  const session=fileScope(store);
  const peer=structuredClone(sender);
  const {lan,tailscale} = mask & 6 ? await listenAddresses(mask) : {lan:[],tailscale:[]};
  check(hash(peer)===hash(sender));
  if(session!==fileScope(store))throw Error("identity_mismatch");
  const card: Card = {
    type: "aimp-file-card/1", receiver: selfIdentity(store), sender:peer, cert, port, policy,
    expires: Math.min(Date.now() + fileProfile.cardLifetime, Date.parse(new X509Certificate(cert).validTo)),
    lan: mask & 2 ? lan : [],
    tailscale: mask & 4 ? tailscale : [],
  };
  const record = await signed(store, card);
  await validateCard(store, record, "receiver");
  return record;
}

export async function validateCard(store: BridgeStore, card: FileCard, role: "sender"|"receiver") {
  const c = await validate(card.value.receiver, card);
  fresh(c.expires);
  const cert = new X509Certificate(c.cert);
  const addresses = [c.lan,c.tailscale].every(ips => Array.isArray(ips) && ips.length <= 16 &&
    ips.every(ip => typeof ip === "string" && isIP(ip)));
  const pem = /^-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----\s*$/.test(c.cert) &&
    c.cert.match(/-----BEGIN/g)?.length === 1;
  config(typeof c.type==="string" && typeof c.policy==="string" && Number.isSafeInteger(c.port) &&
    c.port>=0 && c.port<=0xffffffff && bloodNumber("file_card",c.type,c.policy,c.port,Number(addresses),Number(pem),
      Number(cert.publicKey.asymmetricKeyType==="rsa"),cert.publicKey.asymmetricKeyDetails?.modulusLength ?? 0,
      bloodReal(Date.parse(cert.validFrom)),bloodReal(Date.parse(cert.validTo)),
      bloodReal(Date.now()),bloodReal(c.expires)) === 1);
  if (hash(c[role]) !== hash(selfIdentity(store))) throw Error("identity_mismatch");
  return c;
}
async function recheck(ctx: FileContext, card: FileCard, role: "sender"|"receiver", route: Route) {
  if (ctx.active && !ctx.active()) throw Error("denied");
  const c = await validateCard(ctx.store, card, role);
  const mask=routeMask(ctx.policy,c.policy,ctx.only,route);
  if(!mask || mask>15)throw Error("denied");
  const peer = role === "sender" ? c.receiver : c.sender;
  const code = await authorizeFile(ctx.store, peer, AbortSignal.timeout(fileProfile.probe.auth));
  if (code !== "allowed") throw Error(code);
  if (ctx.active && !ctx.active()) throw Error("denied");
  check(hash(c[role]) === hash(selfIdentity(ctx.store)));
}
function verifyIntent(i: Intent, card: FileCard, route: Route) {
  validateId(i.id);
  fresh(i.expires);
  check(bloodNumber("file_intent",JSON.stringify(i),route,hash(card),BigInt(card.value.expires)) === 1);
}
async function verifyReceipt(card: FileCard, i: Intent, receipt: Receipt) {
  const r = await validate(card.value.receiver, receipt);
  check(bloodNumber("file_receipt",JSON.stringify(r),i.id,hash(i),BigInt(i.expires)) === 1);
  return receipt;
}

function receivedDir(ctx: FileContext, i: Intent) {
  validateId(i.id);
  return join(ctx.dir, "received", i.id);
}
async function existing(ctx: FileContext, card: FileCard, i: Intent) {
  const dir = receivedDir(ctx, i);
  if (!existsSync(join(dir,"receipt.json"))) return;
  const receipt = await verifyReceipt(card, i, read(join(dir, "receipt.json")));
  const content = join(dir, "content"), stat = lstatSync(content);
  check(stat.isFile() && stat.size === i.size && hash(read(join(dir,"file.json"))) === hash(i) &&
    sha(readBounded(content,i.size,"integrity_failed")) === i.sha256);
  return receipt;
}

function activeReceiver(ctx:FileContext, card:FileCard, i:Intent) {
  fresh(i.expires);
  if (ctx.active && !ctx.active()) throw Error("denied");
  if(ctx.accept && !ctx.accept(i,"status"))throw Error("denied");
  if (hash(selfIdentity(ctx.store)) !== hash(card.value.receiver)) throw Error("identity_mismatch");
}

async function save(ctx: FileContext, card: FileCard, i: Intent, bytes: Buffer) {
  check(bytes.length === i.size && sha(bytes) === i.sha256);
  const old = await existing(ctx, card, i);
  if (old) return old;
  activeReceiver(ctx,card,i);
  const receipt = await signed(ctx.store, {type: "stored" as const, id:i.id, digest:hash(i), saved:Date.now()});
  await verifyReceipt(card,i,receipt);
  const won = publishStored(join(ctx.dir,"received"),i.id,bytes,i,receipt,()=>activeReceiver(ctx,card,i));
  if(won)return receipt;
  const first = await existing(ctx,card,i);
  check(first);
  return first;
}

type Direct = Exclude<Route,"r2">;
export async function serveFiles(ctx: FileContext, card: FileCard, key: string, only?: Direct) {
  const c = await validateCard(ctx.store,card,"receiver");
  config(new X509Certificate(c.cert).checkPrivateKey(createPrivateKey(key)));
  const mask=routeMask(ctx.policy,c.policy,ctx.only,only);
  if (!mask || mask>15)throw Error("denied");
  if (ctx.accept) {
    check(ctx.active && only && only!=="local" && ctx.only===only && c.policy===ctx.policy);
    return listenAttachment({
      dir:ctx.dir, active:ctx.active, accept:ctx.accept,
      authorize:()=>recheck(ctx,card,"receiver",only),
      sign:value=>signFile(ctx.store,value),
    },card as import("./attachments/contract.ts").Card,key,only);
  }
  const current = mask & 6 ? await listenAddresses(mask) : {lan:[],tailscale:[]};
  const servers = [];
  try {
    for (const route of ["local","lan","tailscale"] as const) {
      if (!(mask & (1<<routeIndex(route)))) continue;
      const hosts = route === "local" ? ["127.0.0.1"] : current[route].filter(ip => c[route].includes(ip));
      for (const host of hosts) {
        servers.push(await listenDirect({
          cert:c.cert, key, port:c.port, host,
          async handle(action, header, bytes, remote) {
            const request = json(header);
            const {intent, purpose} = await validate<{intent:Intent;purpose:string}>(c.sender, request);
            check(action === purpose);
            verifyIntent(intent, card, route);
            if (route === "local") check(remote === "127.0.0.1");
            else {
              const source = await selectEndpoint(route,remote,AbortSignal.timeout(fileProfile.select));
              if (source.code !== "ready" || source.localAddress !== host) throw Error("denied");
            }
            await recheck(ctx,card,"receiver",route);
            if (action === "probe") {
              return JSON.stringify(await signed(ctx.store,{type:"ready",digest:hash(intent)}));
            }
            const receipt = action === "put" ? await save(ctx,card,intent,bytes) : await existing(ctx,card,intent);
            return JSON.stringify(receipt ?? await signed(ctx.store,{type:"pending",digest:hash(intent)}));
          },
        }));
      }
    }
    if (!servers.length) throw Error("unavailable");
    return servers;
  } catch (error) {
    for (const server of servers) server.close();
    throw error;
  }
}

async function endpoint(c: Card, route: Direct, ip: string, signal: AbortSignal) {
  const fingerprint = new X509Certificate(c.cert).fingerprint256;
  const common = {port:c.port, fingerprint};
  if (route === "local") {
    // Reject a different host before probing the same port on our own Bridge.
    // Matching addresses are only a hint. The TLS pin and signed probe still apply.
    const advertised = [...c.lan,...c.tailscale];
    if (advertised.length && !Object.values(networkInterfaces()).some(rows =>
      rows?.some(row => advertised.includes(row.address)))) throw Error("not_local");
    return {target:{...common,host:"127.0.0.1",localAddress:"127.0.0.1"}, path:undefined};
  }
  check(c[route].includes(ip));
  const source = await selectEndpoint(route,ip,signal);
  if (source.code !== "ready") throw Error(source.code);
  return {target:{...common,host:source.host,localAddress:source.localAddress},path:source.path};
}

// Share one route budget among the signed addresses. Only read-only requests
// may try another address. A PUT always uses the exact peer that answered.
async function inspectDirect(ctx: FileContext, c: Card, route: Direct, action: "probe"|"status",
  intent: Intent, signal: AbortSignal, budget: number) {
  const ips = route === "local" ? ["127.0.0.1"] : [...new Set(c[route])];
  const deadline = performance.now() + budget;
  let reason = route === "lan" ? "lan_not_found" : "peer_not_found";
  for (const [index,ip] of ips.entries()) {
    const remaining = deadline - performance.now();
    if (remaining <= 0 || signal.aborted) throw Error("timeout");
    const slice = AbortSignal.any([signal, AbortSignal.timeout(Math.ceil(remaining / (ips.length-index)))]);
    try {
      const {target,path} = await endpoint(c,route,ip,slice);
      const record = await direct(ctx,target,action,intent,slice);
      return {target,ip,path,record};
    } catch (error) {
      reason = code(error);
      if (!bloodNumber("file_alternate",reason,action)) throw error;
    }
  }
  throw Error(reason);
}
function outPath(ctx:FileContext,id:string) {
  validateId(id);
  return join(ctx.dir,"outgoing",id+".json");
}
async function direct(ctx:FileContext,target:DirectTarget,action:"probe"|"put"|"status",intent:Intent,signal:AbortSignal,bytes=Buffer.alloc(0) as Buffer,beforeWrite?:()=>void) {
  const meta = await signed(ctx.store,{purpose:action,intent});
  const gate=()=>{
    fresh(intent.expires);
    if(ctx.active && !ctx.active())throw Error("denied");
    beforeWrite?.();
  };
  gate();
  return json(await directRequest(target,action,JSON.stringify(meta),bytes,signal,gate));
}
function code(error: unknown) {
  return error instanceof Error && /^[a-z_]{1,40}$/.test(error.message) ? error.message : "unknown";
}

type Offer = { intent: Intent; get: string; put: string; contentKey: string };
const timeout = () => AbortSignal.timeout(fileProfile.request);
const failure = (e:unknown) => bloodText("file_failure",160,code(e));
export function readPayload(path: string) {
  const bytes=readBounded(path,limit);
  config(bytes.length>0);
  return {name: basename(path), bytes, sha256: sha(bytes)};
}

export async function validateRecipients(store: BridgeStore, cards: FileCard[]) {
  config(cards.length && cards.length <= 32);
  const recipients = new Set<string>();
  for (const card of cards) {
    const c = await validateCard(store,card,"sender");
    config(!recipients.has(c.receiver.address));
    recipients.add(c.receiver.address);
  }
}

// A local MCP ticket binds the very buffer used below. Persist its generated IDs
// before the first probe so a lost stdio reply can never trigger a second send.
export async function sendFiles(ctx: FileContext, cards: FileCard[], path: string, dryRun = false,
  ticket?: { sha256: string; claim?: (ids: string[]) => Promise<void> }) {
  const {name, bytes, sha256} = readPayload(path);
  if (ticket && ticket.sha256 !== sha256) throw Error("file_changed");
  const mode=bloodNumber("file_batch",cards.length,ctx.policy,routeIndex(ctx.only),Number(!!ctx.lease),Number(!!ctx.cloud));
  config(mode);
  if(mode===2)validateUploadLease(ctx.lease!);
  const frozen=structuredClone(cards);
  const ids=frozen.map(()=>hex(16));
  const guard=bindFileOperation(ctx,[frozen,ids],()=>[cards,ids]);
  await validateRecipients(ctx.store, frozen);
  guard();
  if (!dryRun) await ticket?.claim?.(ids);
  guard();
  const claimed=ids.slice();
  const results = [];
  let shared: { objectKey:string; key:Buffer; upload:Promise<void> } | undefined;
  try {
    for (const [index,card] of frozen.entries()) {
      const c = card.value;
      const id = claimed[index]!;
      const expires = Math.min(Date.now() + ttl, c.expires);
      const common = { type:"aimp-file/1" as const, id, version:1 as const, card:hash(card), sha256, size:bytes.length,
        name, media:mime(name), expires };
      const candidates = new Map<Route,{target:DirectTarget;ip:string}>();
      const budgets = fileProfile.probe;
      const decision = await plan({
        rules:[ctx.policy,c.policy],only:ctx.only,
        budgets,
        authorize: async (_route,signal) => {
          try { guard(expires) } catch(e){return code(e)}
          return authorizeFile(ctx.store,c.receiver,signal);
        },
        probe: async (route,signal) => {
          try { guard(expires) } catch(e){return {code:code(e)}}
          if (route === "r2" && ctx.lease) return {code:"ready"};
          if (route === "r2") return ctx.cloud ? cloudCheck(ctx.cloud,signal) : {code:"unconfigured"};
          const intent = { ...common, route };
          try {
            verifyIntent(intent,card,route);
            const {target,ip,path,record} = await inspectDirect(ctx,c,route,"probe",intent,signal,budgets[route]);
            const answer = await validate<{type:string;digest:string}>(c.receiver,record);
            check(answer.type === "ready" && answer.digest === hash(intent));
            candidates.set(route,{target,ip});
            return {code:"ready",path};
          } catch (error) {
            const reason = code(error);
            return {code:route === "local" && reason === "refused" ? "not_local" : reason};
          }
        },
      });
      const summary = { to:c.receiver.address, id, sha256, bytes:bytes.length, ...decision };
      const route = decision.route;
      if (!route || dryRun) {
        results.push({...summary,message:decision.message+"本次未发送文件。"});
        continue;
      }
      const intent = {...common,route};
      const record:Journal = {intent,card,phase:"pending"};
      const file = outPath(ctx,id);
      let revision:string|undefined;
      const persist=()=>{
        guard(expires);
        revision=saveJournal(file,record,revision);
      };
      let dispatched = false;
      const complete=(error="")=>{
        const result=JSON.parse(bloodText("file_result",512,routeIndex(route),record.phase,Number(dispatched),
          Number(!!record.messageId),Number(!!record.receipt),error)) as {
            status:"waiting"|"received"|"pending"|"blocked";reason?:string;message:string};
        const prefix=error?decision.message:decision.message.replace(/计划(改用|使用)/,"已$1");
        results.push({...summary,...result,...(!error && record.messageId?{messageId:record.messageId}:{}),
          message:prefix+result.message});
      };
      try {
        verifyIntent(intent,card,route);
        guard(expires);
        await recheck(ctx,card,"sender",route);
        guard(expires);
        mkdirSync(join(ctx.dir,"outgoing"),{recursive:true,mode:0o700});
        if (route === "r2") {
          const cloud = ctx.cloud!;
          const objectKey = shared?.objectKey ?? hex(32);
          const receiptKey = hex(32);
          Object.assign(record,{receiptKey,objectKey});
          persist();
          dispatched = true;
          if (!shared) {
            const {key,ciphertext} = encryptObject(bytes);
            shared = {objectKey,key,upload:ctx.lease ? grantPut(ctx.lease.put,ciphertext,timeout()) : cloudPut(cloud,objectKey,ciphertext,timeout())};
          }
          await shared.upload;
          record.phase = "stored";
          persist();
          await recheck(ctx,card,"sender",route);
          guard(expires);
          const seconds = Math.floor((expires - Date.now()) / 1000);
          const offer:Offer = {
            intent, contentKey:shared.key.toString("base64"),
            get:ctx.lease?.get ?? await cloudGrant(cloud,objectKey,"GET",seconds),
            put:ctx.lease?.ackPut ?? await cloudGrant(cloud,receiptKey,"PUT",seconds),
          };
          const token = await sealOffer(c.cert,await signed(ctx.store,offer));
          guard(expires);
          record.messageId = await notifyFile(ctx.store,c.receiver,id,token,sha256,intent.media,expires,()=>guard(expires));
          persist();
        } else {
          const {target,ip} = candidates.get(route)!;
          const current = await endpoint(c,route,ip,AbortSignal.timeout(fileProfile.connect));
          check(hash(current.target) === hash(target));
          guard(expires);
          persist();
          dispatched = true;
          const response = await direct(ctx,target,"put",intent,timeout(),bytes,()=>guard(expires));
          record.receipt = await verifyReceipt(card,intent,response);
          record.phase = "received";
          persist();
        }
        complete();
      } catch (e) {
        complete(code(e));
      }
    }
    return {results, cloudUploads:shared ? 1 : 0};
  } finally {
    shared?.key.fill(0);
  }
}

// Coalesce concurrent readers only within the same caller context. A new
// enrollment, route, card or private key cannot inherit another result.
const fetching = new WeakMap<FileContext,Map<string,ReturnType<typeof fetchOnce>>>();
export async function fetchFile(ctx:FileContext,card:FileCard,key:string,id:string) {
  validateId(id);
  const ref=hash([id,hash(card),sha(key),ctx.dir,ctx.policy,ctx.only??null,selfIdentity(ctx.store)]);
  const group=fetching.get(ctx)??new Map<string,ReturnType<typeof fetchOnce>>();
  const pending=group.get(ref);
  if(pending)return pending;
  const frozen=structuredClone(card);
  const guard=bindFileOperation(ctx,frozen,()=>card);
  const scoped={...ctx,active:()=>{guard();return true}};
  const task=fetchOnce(scoped,frozen,key,id);
  group.set(ref,task);
  fetching.set(ctx,group);
  try{return await task}
  finally{
    group.delete(ref);
    if(!group.size)fetching.delete(ctx);
  }
}
async function fetchOnce(ctx:FileContext,card:FileCard,key:string,id:string) {
  validateId(id);
  await recheck(ctx,card,"receiver","r2");
  const c = card.value;
  config(new X509Certificate(c.cert).checkPrivateKey(createPrivateKey(key)));
  const stillLive=()=>{if(ctx.active && !ctx.active())throw Error("denied")};
  const notice = await findFileNotice(ctx.store,c.sender,id,stillLive);
  stillLive();
  // HTTP ACK consumes the notice even when no WS copy was saved. Recover only
  // this transfer from its verified local receipt, never from a filename alone.
  const dir = join(ctx.dir,"received",id);
  if (!notice && !existsSync(join(dir,"receipt.json"))) {
    return {id,status:"pending",message:"尚未找到此传输的已验证通知，请核对传输 ID 和原收件设备。"};
  }
  const offer = notice ? await validate(c.sender,await openOffer(key,notice.token) as Signed<Offer>) : undefined;
  const i: Intent = offer ? offer.intent : read(join(dir,"file.json"));
  verifyIntent(i,card,"r2");
  check(i.id === id && (!notice || (notice.sha256 === i.sha256 && notice.media === i.media)));
  if (ctx.accept && !ctx.accept(i)) throw Error("denied");
  let receipt = await existing(ctx,card,i);
  activeReceiver(ctx,card,i);
  if (!receipt) {
    check(offer);
    await recheck(ctx,card,"receiver","r2");
    const ciphertext=await grantGet(offer.get,i.size+fileProfile.nonce+fileProfile.tag,timeout());
    activeReceiver(ctx,card,i);
    const keyBytes=Buffer.from(offer.contentKey,"base64");
    let bytes:Buffer;
    try{bytes=decryptObject(ciphertext,keyBytes)}finally{keyBytes.fill(0)}
    await recheck(ctx,card,"receiver","r2");
    receipt = await save(ctx,card,i,bytes);
  }
  const result = {id,route:"r2",sha256:i.sha256,bytes:i.size,path:dir};
  const marker = join(dir,"confirmed");
  const confirmation = {type:"aimp-file-receipt-uploaded/1",id,receipt:hash(receipt)};
  const pending = { ...result, status:"receipt_pending",
    message:"文件已校验并落盘，回执待确认。请发送方用 files status 查询原传输，暂不重传。" };
  const claim=join(dir,"uploading");
  const awaiting=ctx.accept&&ctx.active?{...pending,awaitSender:true}:pending;
  const state=bloodNumber("file_checkpoint",0,Number(existsSync(marker)),Number(existsSync(claim)),Number(!!offer),"");
  if(state===1){
    check(await verifyFile(c.receiver,confirmation,read(marker)));
  }else{
    if(state!==2 || !offer)return existsSync(claim)?awaiting:pending;
    activeReceiver(ctx,card,i);
    try{
      // This is a local exclusion marker, never proof of a successful PUT.
      // It contains only a receipt hash and is never treated as a signature.
      writeFileSync(claim,confirmation.receipt,{flag:"wx",mode:0o600});
    }catch(error){
      if((error as NodeJS.ErrnoException).code==="EEXIST")return awaiting;
      throw error;
    }
    try{
      await grantPut(offer.put,Buffer.from(JSON.stringify(receipt)),timeout());
    }catch(error){
      const retryable=bloodNumber("file_checkpoint",1,0,1,1,code(error))===4;
      if(retryable)rmSync(claim,{force:true});
      return {...(retryable?pending:awaiting),message:failure(error)+"。"+pending.message};
    }
    // A lost response, crash or failed signature must not cause another PUT.
    activeReceiver(ctx,card,i);
    try{
      const proof=await signFile(ctx.store,confirmation);
      activeReceiver(ctx,card,i);
      write(marker,proof);
    }
    catch{return awaiting}
    rmSync(claim,{force:true});
  }
  activeReceiver(ctx,card,i);
  const ack = notice ? await notice.ack().then(()=>true,()=>false) : undefined;
  return {...result,status:"received",noticeAck:ack,message:"文件已校验并保存，已提交签名回执。"};
}

// Session-only recovery, after the sender verified the original receipt
// and the coordinator reconciled every proof. No PUT, redelivery or new
// storage grant. A standalone fetch remains pending after an unknown PUT.
export async function settleFileNotice(ctx:FileContext,card:FileCard,proof:{intent:Intent;receipt:Receipt;messageId?:string}){
  const guard=bindFileOperation(ctx,[card,proof],()=>[card,proof]);
  const i=proof.intent;
  guard(i.expires);
  check(ctx.only==="r2"&&ctx.accept&&ctx.active&&proof.messageId);
  await recheck(ctx,card,"receiver","r2");
  verifyIntent(i,card,"r2");
  check(ctx.accept(i,"status"));
  const stored=await existing(ctx,card,i);
  check(stored&&hash(stored)===hash(proof.receipt));
  guard(i.expires);
  const notice=await findFileNotice(ctx.store,card.value.sender,i.id,()=>guard(i.expires));
  guard(i.expires);
  if(!notice)return;
  check(notice.packetId===proof.messageId&&notice.sha256===i.sha256&&notice.media===i.media);
  activeReceiver(ctx,card,i);
  await notice.ack();
}

export async function fileStatus(ctx: FileContext,id: string) {
  const file = outPath(ctx,id);
  const record: Journal = read(file);
  const revision=hash(record),guard=bindFileOperation(ctx,id,()=>id);
  const plan=journalPlan(record,id);
  const {card,intent:i} = record;
  check(i.id === id && i.card === hash(card) && hash(card.value.sender) === hash(selfIdentity(ctx.store)));
  await validate(card.value.receiver,card);
  const summary = {id,route:i.route,to:card.value.receiver.address,sha256:i.sha256,bytes:i.size};
  guard();
  if(plan===2){
    check(record.receipt);
    await verifyReceipt(card,i,record.receipt);
    guard();
    check(hash(read(file))===revision);
    return {...summary,status:"received",message:"已验证收件方的落盘回执。"};
  }
  guard(i.expires);
  await recheck(ctx,card,"sender",i.route);
  guard(i.expires);
  let receipt: Receipt | undefined;
  if (i.route === "r2") {
    if ((!ctx.cloud && !ctx.lease) || !record.receiptKey) throw Error("unconfigured");
    if (ctx.lease) validateUploadLease(ctx.lease);
    const raw = ctx.lease ? await delegatedReceipt(ctx.lease.ackGet,timeout()) :
      await cloudGet(ctx.cloud!,record.receiptKey,fileProfile.metadata,timeout());
    if(raw)receipt=json(new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(raw));
  } else {
    const {record:response} = await inspectDirect(ctx,card.value,i.route,"status",i,timeout(),fileProfile.request);
    if (response.value?.type === "stored") receipt = response;
    else {
      const pending = await validate<{type:string;digest:string}>(card.value.receiver,response);
      check(pending.type === "pending" && pending.digest === hash(i));
    }
  }
  guard(i.expires);
  if (!receipt) return {...summary,status:"pending",message:"尚无有效落盘回执，请核对原传输。暂不重传。"};
  record.receipt = await verifyReceipt(card,i,receipt);
  record.phase = "received";
  guard(i.expires);
  saveJournal(file,record,revision);
  return {...summary,status:"received",message:"收件方已校验并保存文件。"};
}
