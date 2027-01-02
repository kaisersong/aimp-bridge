import { createHash, createPrivateKey, randomBytes, X509Certificate } from "node:crypto";
import {fileConfiguration,readPrivate} from "./file-input.ts";
import {mcpRegistry,fileProfile,bloodNumber,bloodReal,fieldList,wireId,inspectFileRecord,MAX_FILE_RECORD} from "@aimp-relay/protocol";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import type { BridgeStore } from "./store.ts";
import { fileScope, selfIdentity, signFile, verifyFile } from "./file-identity.ts";
import type { Policy } from "./file-route.ts";
import {
  fetchFile, fileStatus, readPayload, sendFiles, validateCard, validateRecipients,
  type FileCard, type FileContext,
} from "./file-transfer.ts";

export const fileTools=mcpRegistry[4];

type Source = {path: string; sha256: string};
type Selection =
  | {action: "send"; cards: FileCard[]; file: Source; cloud?: Source}
  | {action: "fetch"; card: FileCard; key: Source; id: string};
type Plan = Selection & {relay: string; dir: string; policy: Policy; expires: number};
type Batch = Awaited<ReturnType<typeof sendFiles>>;
const digest = (s: string) => createHash("sha256").update(s).digest("hex");
const ticketDir = (store: BridgeStore, ref: string) => join(store.dataDir, "files", "mcp", ref);

// Store only the hash of the bearer ticket. A plan authorizes one operation,
// not a directory, listener, cloud credential or general Bridge capability.
async function putRecord(store: BridgeStore, ref: string, kind: string, data: unknown) {
  const value = {type:"aimp-local-file/1", ref, kind, data};
  const scope=fileScope(store);
  const signature = await signFile(store, value);
  if(fileScope(store)!==scope)throw Error("invalid_ticket");
  const json=JSON.stringify({value,signature});
  if(!inspectFileRecord(json).ok)throw Error("invalid_ticket");
  const path = join(ticketDir(store, ref), kind + ".json");
  try {
    writeFileSync(path, json, {flag:"wx", mode:0o600});
  } catch (error) {
    if (kind === "started" && (error as NodeJS.ErrnoException).code === "EEXIST") throw Error("already_started");
    throw error;
  }
}

async function record<T>(store: BridgeStore, ref: string, kind: string): Promise<T | undefined> {
  const path = join(ticketDir(store, ref), kind + ".json");
  if (!existsSync(path)) return;
  const scope=fileScope(store);
  const decoded=inspectFileRecord<{
    value:{type:string;ref:string;kind:string;data:T}; signature:string
  }>(readPrivate(path,MAX_FILE_RECORD,"invalid_ticket"));
  if(!decoded.ok)throw Error("invalid_ticket");
  const {value,signature}=decoded.data;
  const ok=value && await verifyFile(selfIdentity(store),value,signature);
  if (bloodNumber("file_record",kind,Number(value?.type==="aimp-local-file/1"),
      Number(value?.ref===ref),Number(value?.kind===kind),Number(!!ok),Number(fileScope(store)===scope))!==1){
    throw Error("invalid_ticket");
  }
  return value.data;
}

function pinned(source: Source) {
  const text = readPrivate(source.path);
  if (digest(text) !== source.sha256) throw Error("config_changed");
  return text;
}

export async function prepareFileTicket(ctx: FileContext, selection:
  | {action: "send"; cards: FileCard[]; file: string; cloud?: string}
  | {action: "fetch"; card: FileCard; key: string; id: string}) {
  const {store, policy} = ctx;
  const scope=fileScope(store);
  selection=structuredClone(selection);
  const action=bloodNumber("file_prepare",selection.action,policy,selection.action==="fetch"?selection.card.value.policy:"",
    selection.action==="send"?selection.cards.length:1,Number(selection.action==="fetch"&&wireId("nonce",selection.id)));
  if(action===0)throw Error("denied");
  const common = {relay:store.requireConfig().relayUrl, dir:resolve(ctx.dir), policy};
  let plan: Plan;
  let preview;
  const expiry = (...cards: FileCard[]) => Math.min(Date.now() + fileProfile.lifetime, ...cards.map(c => c.value.expires));
  if (selection.action === "send") {
    const {file, cards, cloud} = selection;
    await validateRecipients(store, cards);
    const {sha256, bytes} = readPayload(file);
    plan = {...common, action:"send", cards, expires:expiry(...cards), file:{path:resolve(file), sha256}};
    if (cloud) {
      const text = readPrivate(cloud);
      fileConfiguration(text);
      plan.cloud = {path:resolve(cloud), sha256:digest(text)};
    }
    preview = {to:cards.map(c => c.value.receiver.address), sha256, bytes:bytes.length};
  } else {
    const {card, key, id} = selection;
    const c = await validateCard(store, card, "receiver");
    const text = readPrivate(key);
    if (!new X509Certificate(c.cert).checkPrivateKey(createPrivateKey(text))) throw Error("identity_mismatch");
    plan = {...common, action:"fetch", id, card, expires:expiry(card), key:{path:resolve(key), sha256:digest(text)}};
    preview = {from:c.sender.address, id};
  }
  if(fileScope(store)!==scope)throw Error("identity_mismatch");
  const ticket = randomBytes(32).toString("hex");
  const ref = digest(ticket);
  mkdirSync(ticketDir(store, ref), {recursive:true, mode:0o700});
  await putRecord(store, ref, "plan", plan);
  return {ticket, action:plan.action, expires:plan.expires, policy, ...preview};
}

async function status(ctx: FileContext, ref: string, plan: Plan & {action:"send"}) {
  const ids = await record<string[]>(ctx.store, ref, "started");
  if (!ids) return {status:"not_started", results:[]};
  const batch = await record<Batch>(ctx.store, ref, "finished");
  const results = [];
  for (const [index, id] of ids.entries()) {
    const earlier = batch?.results[index];
    if (earlier && bloodNumber("file_recover",earlier.status,0,0,0)===1) {
      results.push(earlier);
      continue;
    }
    const to = plan.cards[index]!.value.receiver.address;
    try {
      const receipt = await fileStatus(ctx, id);
      if (bloodNumber("file_recover","",1,Number(receipt.to===to),Number(receipt.sha256===plan.file.sha256))!==3)
        throw Error("integrity_failed");
      results.push(receipt);
    } catch (error) {
      // Preserve other recipients' verified results even if one cannot be checked.
      const {reason, message} = fileError(error);
      results.push({id, to, status:"pending", reason, message});
    }
  }
  return {results};
}

export async function callFileTool(store: BridgeStore, tool: string, args: Record<string, unknown>) {
  const ticket=args?.ticket;
  const valid=fieldList(args)==="ticket" && wireId("challenge",ticket);
  const step=(plan?:Plan,owner=false,claimed=false)=>bloodNumber("file_tool",tool.length<=32?tool:"",
    Number(valid),Number(!!plan),plan?.action??"",Number(owner),
    bloodReal(Number.isSafeInteger(plan?.expires)?plan!.expires:NaN),bloodReal(Date.now()),Number(claimed));
  if (!valid || step()!==1)throw Error("invalid_file_arguments");
  const ref = digest(ticket);
  const scope = fileScope(store);
  const plan = await record<Plan>(store, ref, "plan");
  if (!plan)throw Error("invalid_ticket");
  const bound=()=>fileScope(store)===scope && store.requireConfig().relayUrl===plan.relay;
  const action=step(plan,bound(),existsSync(join(ticketDir(store,ref),"started.json")));
  if(action===3)throw Error("expired");
  if(action===4)throw Error("already_started");
  const ctx:FileContext={store,dir:plan.dir,policy:plan.policy,active:()=>bound() && Date.now()<plan.expires};
  if (action===8 && plan.action==="fetch") {
    const fetched = await fetchFile(ctx, plan.card, pinned(plan.key), plan.id);
    if (!("path" in fetched)) return fetched;
    const {path: _savedPath, ...result} = fetched;
    return result;
  }
  if(plan.action!=="send")throw Error("invalid_ticket");
  if (action===7) {
    // Local receipts remain independently verifiable after credentials rotate.
    if (plan.cloud) {
      try { ctx.cloud = fileConfiguration(pinned(plan.cloud)); } catch { /* uncached R2 receipts will report unconfigured */ }
    }
    return status(ctx, ref, plan);
  }
  if(action!==5 && action!==6)throw Error("invalid_ticket");
  if (plan.cloud) ctx.cloud=fileConfiguration(pinned(plan.cloud));
  const dry=action===5;
  const batch = await sendFiles(ctx, plan.cards, plan.file.path, dry, {
    sha256:plan.file.sha256,
    claim: async ids => {
      if(!bound())throw Error("invalid_ticket");
      if(Date.now()>=plan.expires)throw Error("expired");
      await putRecord(store,ref,"started",ids);
    },
  });
  if (!dry && bound()) await putRecord(store, ref, "finished", batch);
  return batch;
}

const messages: Record<string, string> = {
  invalid_ticket:"请使用本机为此操作签发的文件票据，工具只接受 ticket。",
  already_started:"此票据已启动过发送。请用 aimp_file_status 查询原传输，勿重发。",
  file_changed:"文件内容已变化，请重新核对文件并在本机准备新票据。",
  config_changed:"本机文件传输配置已变化，请核对配置。",
  denied:"文件访问被拒绝，请检查双向授权与接收策略。",
  auth_unavailable:"无法核实授权，请检查 Relay 网络连接。",
  integrity_failed:"签名、票据或文件校验失败。",
  identity_mismatch:"设备或证书不匹配。",
  expired:"授权或传输已过期。",
  unconfigured:"请核对配对卡、存储配置和文件大小（1 字节至 32 MiB）。",
  unavailable:"网络接口或文件当前不可用。",
  unreachable:"网络不可达，请检查接收端 Bridge 和 R2 连接。",
  refused:"目标端口拒绝连接，请检查接收端 Bridge。",
  timeout:"网络连接超时，请查询原记录，暂不重传。",
};

export function fileError(error: unknown) {
  const reason = error instanceof Error && Object.hasOwn(messages,error.message) ? error.message : "invalid_input";
  return {status:"blocked", reason, message:messages[reason] ?? "请检查文件路径、设备配置和服务连接，未确认结果前请勿重发。"};
}
