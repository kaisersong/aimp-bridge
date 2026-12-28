import { createHash, createPrivateKey, randomBytes, X509Certificate } from "node:crypto";
import { existsSync, linkSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { basename, extname, join } from "node:path";
import { isIP } from "node:net";
import { networkInterfaces } from "node:os";
import { canonicalize, hasDuplicateJsonKeys } from "@aimp-relay/protocol";
import type { BridgeStore } from "./store.ts";
import { authorizeFile, type FilePeer, signFile, verifyFile, selfIdentity } from "./file-identity.ts";
import { directRequest, listenDirect, type DirectTarget } from "./file-direct.ts";
import { listenAttachment } from "./attachments/receiver.ts";
import { selectEndpoint, listenAddresses } from "./file-network.ts";
import { isPolicy, plan, type Policy, type Route } from "./file-route.ts";
import { type CloudConfig, cloudCheck, cloudGrant, cloudPut, cloudGet, grantGet, grantPut, validateUploadLease, delegatedReceipt } from "./file-cloud.ts";
import { openOffer, sealOffer, encryptObject, decryptObject } from "./file-seal.ts";
import { findFileNotice, notifyFile } from "./file-notice.ts";

const limit = 32 * 1024 * 1024;
const ttl = 3600_000;
const sha = (bytes: Buffer | string) => createHash("sha256").update(bytes).digest("hex");
const hex = (len: number) => randomBytes(len).toString("hex");
const hash = (value: unknown) => sha(canonicalize(value));
const config = (ok: unknown) => { if (!ok) throw Error("unconfigured"); };
function check(ok: unknown): asserts ok { if (!ok) throw Error("integrity_failed"); }
function fresh(time: number) {
  if (!Number.isSafeInteger(time) || time < Date.now()) throw Error("expired");
}
function validateId(id: string) { check(typeof id === "string" && /^[a-f0-9]{32}$/.test(id)); }
function json(text: string) {
  check(Buffer.byteLength(text) <= 64 * 1024 && !hasDuplicateJsonKeys(text));
  return JSON.parse(text);
}
function read(path: string) { return json(readFileSync(path, "utf8")); }
function write(path: string, value: unknown) {
  const tmp = path + "." + hex(8);
  writeFileSync(tmp, JSON.stringify(value), { mode: 0o600, flag: "wx" });
  renameSync(tmp, path);
}
const pictures = new Map([[".png","image/png"],[".jpg","image/jpeg"],[".jpeg","image/jpeg"],[".webp","image/webp"],[".gif","image/gif"]]);
function mime(name: string) {
  return pictures.get(extname(name).toLowerCase()) ?? "application/octet-stream";
}
type Signed<T> = { value: T; signature: string };
async function signed<T>(store: BridgeStore, value: T): Promise<Signed<T>> {
  return { value, signature: await signFile(store, value) };
}
async function validate<T>(peer: FilePeer, record: Signed<T>) {
  check(record && await verifyFile(peer, record.value, record.signature));
  return record.value;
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

export function readFileCard(path: string): FileCard { return read(path); }
export async function createFileCard(store: BridgeStore, sender: FilePeer, cert: string, port: number, policy: Policy, only?: "lan"|"tailscale"|"r2") {
  config(sender && Object.keys(sender).sort().join(",") === "address,deviceId,publicKeyB64" &&
    [sender.address, sender.deviceId, sender.publicKeyB64].every(v => typeof v === "string" && v.length <= 320));
  const {lan,tailscale} = await listenAddresses();
  const card: Card = {
    type: "aimp-file-card/1", receiver: selfIdentity(store), sender, cert, port, policy,
    expires: Math.min(Date.now() + 86400_000, Date.parse(new X509Certificate(cert).validTo)),
    lan: only==="tailscale" || policy === "cloud-only" || policy === "disabled" ? [] : lan,
    tailscale: ["auto","private-only"].includes(policy) ? tailscale : [],
  };
  const record = await signed(store, card);
  await validateCard(store, record, "receiver");
  return record;
}

export async function validateCard(store: BridgeStore, card: FileCard, role: "sender"|"receiver") {
  const c = await validate(card.value.receiver, card);
  fresh(c.expires);
  const cert = new X509Certificate(c.cert);
  config(c.type === "aimp-file-card/1" && isPolicy(c.policy) && Number.isSafeInteger(c.port) &&
    c.port >= 1024 && c.port <= 65535 && [c.lan,c.tailscale].every(ips =>
      Array.isArray(ips) && ips.length <= 16 && ips.every(ip => typeof ip === "string" && isIP(ip))) &&
    /^-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----\s*$/.test(c.cert) &&
    c.cert.match(/-----BEGIN/g)?.length === 1 && cert.publicKey.asymmetricKeyType === "rsa" &&
    [2048,3072].includes(cert.publicKey.asymmetricKeyDetails?.modulusLength ?? 0) &&
    Date.parse(cert.validFrom) <= Date.now() && Date.parse(cert.validTo) >= c.expires);
  if (hash(c[role]) !== hash(selfIdentity(store))) throw Error("identity_mismatch");
  return c;
}
function permits(policy: Policy, route: Route) {
  return policy === "auto" || (policy === "cloud-only" && route === "r2") ||
    (policy === "private-only" && route !== "r2") ||
    (policy === "lan-only" && (route === "local" || route === "lan"));
}
async function recheck(ctx: FileContext, card: FileCard, role: "sender"|"receiver", route: Route) {
  if (ctx.active && !ctx.active()) throw Error("denied");
  const c = await validateCard(ctx.store, card, role);
  if ((ctx.only&&ctx.only!==route)||!permits(c.policy, route) || !permits(ctx.policy, route)) throw Error("denied");
  const peer = role === "sender" ? c.receiver : c.sender;
  const code = await authorizeFile(ctx.store, peer, AbortSignal.timeout(12000));
  if (code !== "allowed") throw Error(code);
  if (ctx.active && !ctx.active()) throw Error("denied");
  check(hash(c[role]) === hash(selfIdentity(ctx.store)));
}
function verifyIntent(i: Intent, card: FileCard, route: Route) {
  validateId(i.id);
  fresh(i.expires);
  check(i.type === "aimp-file/1" && i.route === route && i.version === 1 && i.card === hash(card) &&
    i.expires <= card.value.expires && Number.isSafeInteger(i.size) && i.size > 0 && i.size <= limit &&
    typeof i.sha256 === "string" && /^[a-f0-9]{64}$/.test(i.sha256) &&
    typeof i.name === "string" && i.name.length > 0 && i.name.length <= 255 &&
    !/[\\/\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/u.test(i.name) && i.media === mime(i.name));
}
async function verifyReceipt(card: FileCard, i: Intent, receipt: Receipt) {
  const r = await validate(card.value.receiver, receipt);
  check(r.type === "stored" && r.id === i.id && r.digest === hash(i) &&
    Number.isSafeInteger(r.saved) && r.saved <= i.expires);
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
  check(sha(readFileSync(join(dir, "content"))) === i.sha256);
  return receipt;
}
// The original name is data. It never determines a path, extension, or executable bit.
async function save(ctx: FileContext, card: FileCard, i: Intent, bytes: Buffer) {
  check(bytes.length === i.size && sha(bytes) === i.sha256);
  const dir = receivedDir(ctx, i);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const old = await existing(ctx, card, i);
  if (old) return old;
  const tmp = join(dir, hex(12));
  try {
    writeFileSync(tmp, bytes, {flag:"wx",mode:0o600});
    fresh(i.expires);
    linkSync(tmp, join(dir,"content")); // exclusive publication, including concurrent attempts
  } finally { rmSync(tmp, { force: true }); }
  check(sha(readFileSync(join(dir, "content"))) === i.sha256);
  write(join(dir,"file.json"), i);
  const receipt = await signed(ctx.store, {type: "stored" as const, id:i.id, digest:hash(i), saved:Date.now()});
  write(join(dir,"receipt.json"), receipt);
  return receipt;
}

type Direct = Exclude<Route,"r2">;
export async function serveFiles(ctx: FileContext, card: FileCard, key: string, only?: Direct) {
  const c = await validateCard(ctx.store,card,"receiver");
  config(new X509Certificate(c.cert).checkPrivateKey(createPrivateKey(key)));
  if (ctx.accept) {
    check(ctx.active && only && only!=="local" && ctx.only===only && c.policy===ctx.policy);
    return listenAttachment({
      dir:ctx.dir, active:ctx.active, accept:ctx.accept,
      authorize:()=>recheck(ctx,card,"receiver",only),
      sign:value=>signFile(ctx.store,value),
    },card as import("./attachments/contract.ts").Card,key,only);
  }
  const current = await listenAddresses();
  const servers = [];
  try {
    for (const route of ["local","lan","tailscale"] as const) {
      if ((only && only !== route) || !permits(c.policy,route) || !permits(ctx.policy,route)) continue;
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
              const source = await selectEndpoint(route,remote,AbortSignal.timeout(5500));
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
      if (!["lan_not_found","peer_not_found","tailscale_unavailable","refused","unreachable","timeout",
        "handshake_timeout"].includes(reason)) throw error;
    }
  }
  throw Error(reason);
}
function outPath(ctx:FileContext,id:string) {
  validateId(id);
  return join(ctx.dir,"outgoing",id+".json");
}
async function direct(ctx:FileContext,target:DirectTarget,action:"probe"|"put"|"status",intent:Intent,signal:AbortSignal,bytes=Buffer.alloc(0) as Buffer) {
  const meta = await signed(ctx.store,{purpose:action,intent});
  return json(await directRequest(target,action,JSON.stringify(meta),bytes,signal));
}
function code(error: unknown) {
  return error instanceof Error && /^[a-z_]{1,40}$/.test(error.message) ? error.message : "unknown";
}

type Offer = { intent: Intent; get: string; put: string; contentKey: string };
const timeout = () => AbortSignal.timeout(60000);
const failure = (e: unknown) => {
  const messages = new Map([
    ["denied","文件授权或存储访问被拒绝"],["expired","文件授权已过期"],
    ["unconfigured","请检查文件传输配置"],["identity_mismatch","设备身份不匹配"],
    ["integrity_failed","签名或文件校验失败"],["timeout","连接超时"],
    ["unreachable","网络不可达"],["unavailable","通道或文件不可用"],
    ["auth_unavailable","无法核实授权，请检查 Relay 连接"],["refused","连接被拒绝"],
  ]);
  return messages.get(code(e)) ?? "操作结果无法确认";
};
export function readPayload(path: string) {
  const stat = statSync(path);
  config(stat.isFile() && stat.size > 0 && stat.size <= limit);
  const bytes = readFileSync(path);
  check(bytes.length === stat.size);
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
  await validateRecipients(ctx.store, cards);
  if (ctx.lease) {
    config(cards.length===1 && !ctx.cloud && ctx.policy==="cloud-only");
    validateUploadLease(ctx.lease);
  }
  const ids = cards.map(() => hex(16));
  if (!dryRun) await ticket?.claim?.(ids);
  const results = [];
  let shared: { objectKey:string; key:Buffer; upload:Promise<void> } | undefined;
  for (const [index,card] of cards.entries()) {
    const c = card.value;
    const id = ids[index]!;
    const expires = Math.min(Date.now() + ttl, c.expires);
    const common = { type:"aimp-file/1" as const, id, version:1 as const, card:hash(card), sha256, size:bytes.length,
      name, media:mime(name), expires };
    const candidates = new Map<Route,{target:DirectTarget;ip:string}>();
    const budgets = {auth:12000,local:4000,lan:10000,tailscale:12000,r2:8000};
    const decision = await plan({
      rules:[ctx.policy,c.policy],
      budgets,
      authorize: async (_route,signal) => {
        if (hash(selfIdentity(ctx.store)) !== hash(c.sender)) return "identity_mismatch";
        if (Date.now() >= expires) return "expired";
        return authorizeFile(ctx.store,c.receiver,signal);
      },
      probe: async (route,signal) => {
        if (ctx.only && ctx.only!==route) return {code:route==="local"?"not_local":route==="lan"?"lan_not_found":"denied"};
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
    let dispatched = false;
    try {
      verifyIntent(intent,card,route);
      await recheck(ctx,card,"sender",route);
      mkdirSync(join(ctx.dir,"outgoing"),{recursive:true,mode:0o700});
      if (route === "r2") {
        const cloud = ctx.cloud!;
        const objectKey = shared?.objectKey ?? hex(32);
        const receiptKey = hex(32);
        Object.assign(record,{receiptKey,objectKey});
        write(file,record);
        dispatched = true;
        if (!shared) {
          const {key,ciphertext} = encryptObject(bytes);
          shared = {objectKey,key,upload:ctx.lease ? grantPut(ctx.lease.put,ciphertext,timeout()) : cloudPut(cloud,objectKey,ciphertext,timeout())};
        }
        await shared.upload;
        record.phase = "stored";
        write(file,record);
        await recheck(ctx,card,"sender",route);
        const seconds = Math.floor((expires - Date.now()) / 1000);
        const offer:Offer = {
          intent, contentKey:shared.key.toString("base64"),
          get:ctx.lease?.get ?? await cloudGrant(cloud,objectKey,"GET",seconds),
          put:ctx.lease?.ackPut ?? await cloudGrant(cloud,receiptKey,"PUT",seconds),
        };
        const token = await sealOffer(c.cert,await signed(ctx.store,offer));
        record.messageId = await notifyFile(ctx.store,c.receiver,id,token,sha256,intent.media,expires);
        write(file,record);
        results.push({...summary,status:"waiting",messageId:record.messageId,
          message:decision.message.replace(/计划(改用|使用)/,"已$1")+"文件已加密存入 R2，等待接收方下载并校验。"});
      } else {
        const {target,ip} = candidates.get(route)!;
        const current = await endpoint(c,route,ip,AbortSignal.timeout(6000));
        check(hash(current.target) === hash(target));
        fresh(expires);
        write(file,record);
        dispatched = true;
        const response = await direct(ctx,target,"put",intent,timeout(),bytes);
        record.receipt = await verifyReceipt(card,intent,response);
        record.phase = "received";
        write(file,record);
        results.push({...summary,status:"received",message:decision.message.replace(/计划(改用|使用)/,"已$1")+"收件方已校验并保存文件。"});
      }
    } catch (e) {
      const hint = !dispatched ? "文件未发送。" : record.phase === "stored" ?
        "R2 已暂存，通知结果待确认。请查原传输，暂不重发。" : "传输结果待确认。请查原记录，暂不重传。";
      results.push({...summary,status:dispatched?"pending":"blocked",reason:code(e),message:decision.message+failure(e)+"。"+hint});
    }
  }
  return {results, cloudUploads:shared ? 1 : 0};
}

export async function fetchFile(ctx:FileContext,card:FileCard,key:string,id:string) {
  validateId(id);
  await recheck(ctx,card,"receiver","r2");
  const c = card.value;
  config(new X509Certificate(c.cert).checkPrivateKey(createPrivateKey(key)));
  const notice = await findFileNotice(ctx.store,c.sender,id);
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
  if (!receipt) {
    check(offer);
    await recheck(ctx,card,"receiver","r2");
    const ciphertext = await grantGet(offer.get, i.size+28,timeout());
    const bytes = decryptObject(ciphertext, Buffer.from(offer.contentKey,"base64"));
    await recheck(ctx,card,"receiver","r2");
    receipt = await save(ctx,card,i,bytes);
  }
  const result = {id,route:"r2",sha256:i.sha256,bytes:i.size,path:dir};
  const marker = join(dir,"confirmed");
  const confirmation = {type:"aimp-file-receipt-uploaded/1",id,receipt:hash(receipt)};
  const pending = { ...result, status:"receipt_pending",
    message:"文件已校验并落盘，回执待确认。请发送方用 files status 查询原传输，暂不重传。" };
  if (existsSync(marker)) {
    check(await verifyFile(c.receiver,confirmation,read(marker)));
  } else {
    if (!offer) return pending;
    try {
      await grantPut(offer.put,Buffer.from(JSON.stringify(receipt)),timeout());
      write(marker,await signFile(ctx.store,confirmation));
    } catch (error) {
      return {...pending,message:failure(error)+"。"+pending.message};
    }
  }
  const ack = notice ? await notice.ack().then(()=>true,()=>false) : undefined;
  return {...result,status:"received",noticeAck:ack,message:"文件已校验并保存，已提交签名回执。"};
}

export async function fileStatus(ctx: FileContext,id: string) {
  const file = outPath(ctx,id);
  const record: Journal = read(file);
  const {card,intent:i} = record;
  check(i.id === id && i.card === hash(card) && hash(card.value.sender) === hash(selfIdentity(ctx.store)));
  await validate(card.value.receiver,card);
  const summary = {id,route:i.route,to:card.value.receiver.address,sha256:i.sha256,bytes:i.size};
  if (record.receipt) {
    await verifyReceipt(card,i,record.receipt);
    return {...summary,status:"received",message:"已验证收件方的落盘回执。"};
  }
  await recheck(ctx,card,"sender",i.route);
  let receipt: Receipt | undefined;
  if (i.route === "r2") {
    if ((!ctx.cloud && !ctx.lease) || !record.receiptKey) throw Error("unconfigured");
    if (ctx.lease) validateUploadLease(ctx.lease);
    const raw = ctx.lease ? await delegatedReceipt(ctx.lease.ackGet,timeout()) :
      await cloudGet(ctx.cloud!,record.receiptKey,16384,timeout());
    if (raw) receipt = json(raw.toString("utf8"));
  } else {
    const {record:response} = await inspectDirect(ctx,card.value,i.route,"status",i,timeout(),60000);
    if (response.value?.type === "stored") receipt = response;
    else {
      const pending = await validate<{type:string;digest:string}>(card.value.receiver,response);
      check(pending.type === "pending" && pending.digest === hash(i));
    }
  }
  if (!receipt) return {...summary,status:"pending",message:"尚无有效落盘回执，请核对原传输。暂不重传。"};
  record.receipt = await verifyReceipt(card,i,receipt);
  record.phase = "received";
  write(file,record);
  return {...summary,status:"received",message:"收件方已校验并保存文件。"};
}
