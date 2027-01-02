import {diagnostic} from "./diagnostics.ts";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { decodeRequest, envelope, mcpOrigin, parseError, receiveFrames, requestError } from "./mcp-transport.ts";
import { proposalReport, requireTaskReturn } from "./preflight.ts";
import { candidates, checkWait, relationship } from "./reply-access.ts";
import { readReply } from "./reply-reader.ts";
import { submitText, waitMillis } from "./reply-send.ts";
import { desktopAssistant, desktopTask } from "./native-hook.ts";
import { isDesktopApp, type DesktopApp } from "./desktop-host.ts";
import { trackingAvailable } from "./reply-store.ts";
import { formatInboxEntry, type AimpMcpEventPayload } from "./inbox-format.ts";
import metadata from "../package.json" with { type: "json" };
import { documentSnapshot, bloodNumber, bloodReal, bloodText, mcpManifest, mcpRegistry, mcpContactSchema, type DowngradedInboundMessage } from "@aimp-relay/protocol";
import { AimpBridgeClient, resolveRelayUrl, type FriendDirectory } from "./client.ts";
import {
  assertMcpSendAllowed,
  redactOutboundSecrets,
  sanitizeAndRedactAttachments,
} from "./security.ts";
import { eventSequenceValue, InboxEnrollmentChanged, type BridgeStore } from "./store.ts";
import { callFileTool, fileError, fileTools } from "./file-mcp.ts";
import { jointTools, type JointSession } from "./joint.ts";
import { GroupService } from "./group-service.ts";
import { formatRouteFailure } from "./group-route.ts";

// Project only the fields and scalar types authorized by Blood. A free-form
// nested object cannot pass as a name, tier, thread or other scalar.
function contactField(value:unknown,kind:string):unknown {
  if(kind.startsWith("?"))return value===null?null:contactField(value,kind.slice(1));
  if(kind.startsWith("*"))return Array.isArray(value)?
    value.map(item=>contactField(item,kind.slice(1))).filter(item=>item!==undefined):undefined;
  if(!Object.hasOwn(mcpContactSchema,kind))return typeof value===kind?value:undefined;
  if(!value || typeof value!=="object" || Array.isArray(value))return undefined;
  const result:Record<string,unknown>={};
  for(const [key,field] of Object.entries(mcpContactSchema[kind as keyof typeof mcpContactSchema])){
    if(!Object.hasOwn(value,key))continue;
    const projected=contactField((value as Record<string,unknown>)[key],field);
    if(projected!==undefined)result[key]=projected;
  }
  return result;
}
function contactView(data:FriendDirectory,address:string) {
  // Derive access from the original, complete record, never from a projection
  // that may have dropped malformed or duplicate permission evidence.
  const access=candidates(data,address);
  const fields=contactField(data,"directory") as Record<string,unknown>;
  return {...fields,address,...access};
}

/**
 * MCP Server Tool Registry (RL-04 + H2 + H3).
 * HARD SECURITY BOUNDARY:
 *   Exact 4 tools: [aimp_list_contacts, aimp_send, aimp_inbox, aimp_status].
 *   'approve', 'grant', 'exec', 'auto_approve', 'authorize' MUST NEVER be exposed via MCP.
 *   'relay_url' MUST NEVER be exposed as a tool argument (prevents SSRF & signature exfiltration).
 */
// The same Blood catalog supplies the native handshake and the JS transport.
// SQLite is a platform capability. It never changes the list of names.
export const MCP_TOOLS=mcpRegistry[trackingAvailable?1:0];
const desktopTools=mcpRegistry[trackingAvailable?3:2];
export const MCP_RESOURCES=mcpManifest.resources;
const {instructions:delegate,guidance:delegatedBody,protocolVersion}=mcpManifest;

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

export interface JsonRpcNotification {
  jsonrpc: "2.0";
  method: string;
  params: Record<string, unknown>;
}

export { formatInboxEntry, type AimpMcpEventPayload } from "./inbox-format.ts";

export type AimpEventSubscriber = (notification: JsonRpcNotification, eventId: string) => void | boolean;

export type AimpEventLog = (entry: Record<string, unknown>) => void;

export type AimpResyncReason =
  | "subscriber_error"
  | "slow_consumer"
  | "subscriber_disconnected"
  | "cursor_expired"
  | "transport_disconnected";

export interface AimpResyncSignal {
  resync_required: true;
  reason: AimpResyncReason;
  /** 客户端最后成功收到的事件游标；null 表示没有可用游标 */
  resume_from: string | null;
  /** 重连提示：以 Last-Event-ID / last_event_id = resume_from 续传，或先用 aimp_inbox 全量同步 */
  resume_hint: string;
  missed_event_id?: string;
  latest_event_id?: string | null;
}

interface SubscriberState {
  fn: AimpEventSubscriber;
  lastDelivered: string | null;
  resync: AimpResyncSignal | null;
}

const defaultEventLog: AimpEventLog = (entry) => {
  process.stderr.write(JSON.stringify({ ts: new Date().toISOString(), component: "AimpEventBus", ...entry }) + "\n");
};

function resumeHint(resumeFrom: string | null): string {
  return resumeFrom
    ? "resync_required: reconnect with Last-Event-ID=" + resumeFrom + " (or ?last_event_id=" + resumeFrom + "), or call aimp_inbox to reload."
    : "resync_required: no delivered cursor; call aimp_inbox {sync:true} to reload, then resume from the latest event_id.";
}

/**
 * Monotonic event bus with persisted cursor (M3), bounded deduplication set (M4),
 * and Last-Event-ID reconnect catch-up (RL-15).
 *
 * 0.7.0: 订阅者回调抛错、慢消费（回调返回 false 表示传输缓冲区已满）或断流时，
 * 输出结构化错误日志，并向该订阅者显式投递 notifications/aimp/resync_required
 * （含 resume_from 游标续传提示）；在客户端确认续传前暂停向其推送后续事件，杜绝静默漏收。
 */
export class AimpEventBus {
  private seq: number;
  private readonly history: AimpMcpEventPayload[] = [];
  private readonly seenEnvelopeIds = new Set<string>();
  private readonly subscribers = new Map<AimpEventSubscriber, SubscriberState>();
  private readonly outbound: { payload:AimpMcpEventPayload; targets:SubscriberState[] }[]=[];
  private delivering=false;
  private readonly maxHistory: number;
  private readonly maxSeen: number;
  private readonly store?: BridgeStore;
  private readonly log: AimpEventLog;
  private readonly view?:ReturnType<BridgeStore["inboxView"]>;
  private stale=false;
  enrollmentCurrent(store=this.store):boolean {
    if(this.stale)return false;
    if(!this.store)return true;
    try {
      if(store?.dataDir===this.store.dataDir && this.view?.tag===store.inboxView().tag)return true;
    }catch{ /* An unreadable or partially replaced config grants nothing. */ }
    return this.invalidate();
  }

  private invalidate():false {
    this.history.length=0;
    this.outbound.length=0;
    this.seenEnvelopeIds.clear();
    this.journalRevision=undefined;
    this.latestEventId=null;
    this.stale=true;
    return false;
  }
  private journalRevision?:string;
  private trimmed = false;
  private latestEventId: string | null = null;

  constructor(maxHistory = 500, store?: BridgeStore, opts?: { log?: AimpEventLog }) {
    const window=bloodText("event_window",16,bloodReal(typeof maxHistory==="number"?maxHistory:NaN));
    if (window==="!") throw RangeError("invalid_event_history_size");
    this.maxHistory = maxHistory;
    this.maxSeen = Number(window);
    this.store = store;
    this.view=store?.inboxView();
    this.seq = store ? store.loadEventSeq() : 0;
    this.log = opts?.log ?? defaultEventLog;
  }

  private emitLog(entry: Record<string, unknown>): void {
    try {
      this.log(entry);
    } catch (error) {
      // 日志接收器自身失败也必须可见，不能静默吞掉
      process.stderr.write(JSON.stringify({ component: "AimpEventBus", event: "log_sink_failed",
        error: diagnostic("subscriber",error).message }) + "\n");
    }
  }

  private nextEventId(msg: DowngradedInboundMessage): string {
    this.seq = this.store ? this.store.eventSequence(msg,this.view) : eventSequenceValue(1,this.seq);
    return "ev_" + this.seq;
  }

  private recordSeen(envelopeId: string): void {
    this.seenEnvelopeIds.add(envelopeId);
    while (this.seenEnvelopeIds.size > this.maxSeen) {
      const oldest = this.seenEnvelopeIds.values().next().value;
      if (oldest === undefined) break;
      this.seenEnvelopeIds.delete(oldest);
    }
  }

  private pushHistory(payload: AimpMcpEventPayload): void {
    const rows = this.history;
    const next = BigInt(payload.event_id.slice(3));
    const action = bloodNumber("event_keep",rows.length,this.maxHistory,
      BigInt(rows[0]?.event_id.slice(3) ?? 0),BigInt(rows.at(-1)?.event_id.slice(3) ?? 0),next);
    if (!action) throw Error("invalid_event_sequence");
    if (action === 8) return;
    if (action === 1) {
      this.trimmed = true;
      if (!this.maxHistory && next>BigInt(this.latestEventId?.slice(3)??0)) this.latestEventId=payload.event_id;
      return;
    }
    if (action & 1) {
      const pos = rows.findIndex(row=>BigInt(row.event_id.slice(3)) >= next);
      if (pos < 0) throw Error("invalid_event_order");
      if (rows[pos]!.event_id === payload.event_id) return;
      rows.splice(pos,0,payload);
    } else {
      rows.push(payload);
      this.latestEventId = payload.event_id;
    }
    if (action & 4) {
      rows.shift();
      this.trimmed = true;
    }
  }

  subscriberCount(): number {
    return this.subscribers.size;
  }

  /** 当前处于待重同步状态的订阅者数量（供 aimp_status 观测） */
  resyncPendingCount(): number {
    let n = 0;
    for (const state of this.subscribers.values()) if (state.resync) n++;
    return n;
  }

  subscribe(fn: AimpEventSubscriber): () => void {
    const state={ fn, lastDelivered: this.latestEventId, resync: null };
    this.subscribers.set(fn,state);
    return () => {
      if (this.subscribers.get(fn)===state) this.subscribers.delete(fn);
    };
  }

  private buildResync(reason: AimpResyncReason, resumeFrom: string | null, missed?: string): AimpResyncSignal {
    return {
      resync_required: true,
      reason,
      resume_from: resumeFrom,
      resume_hint: resumeHint(resumeFrom),
      ...(missed ? { missed_event_id: missed } : {}),
      latest_event_id: this.latestEventId,
    };
  }

  private deliverResync(state: SubscriberState): void {
    const gap=state.resync;
    if (!gap) return;
    const notification: JsonRpcNotification = {
      jsonrpc: "2.0",
      method: "notifications/aimp/resync_required",
      params: { ...gap },
    };
    try {
      const accepted = state.fn(notification, gap.resume_from ?? "");
      if (accepted === false) {
        this.emitLog({ level: "warn", event: "resync_notice_backpressured", reason: gap.reason,
          resume_from: gap.resume_from, resync_required: true });
      }
    } catch (error) {
      this.emitLog({ level: "error", event: "resync_notice_failed", reason: gap.reason,
        resume_from: gap.resume_from, resync_required: true,
        error: diagnostic("subscriber",error).message });
    }
  }

  private markResync(state: SubscriberState, reason: AimpResyncReason, missed: string, error?: unknown): void {
    const first = state.resync === null;
    if (first) state.resync = this.buildResync(reason, state.lastDelivered, missed);
    this.emitLog({ level: "error", event: "subscriber_delivery_failed", reason,
      event_id: missed, resume_from: state.resync!.resume_from, resync_required: true,
      ...(error !== undefined ? { error: diagnostic("subscriber",error).message } : {}) });
    if (first && this.subscribers.get(state.fn)===state && this.enrollmentCurrent()) this.deliverResync(state);
  }

  /** 客户端已按游标续传（例如带 Last-Event-ID 重连）后调用，恢复向该订阅者推送。 */
  acknowledgeResync(fn: AimpEventSubscriber, resumedFrom: string | null): void {
    const state = this.subscribers.get(fn);
    if (!state?.resync || this.cursor(resumedFrom)!==2 || !this.enrollmentCurrent()) return;
    state.resync = null;
    state.lastDelivered = this.latestEventId;
  }

  private cursor(id:string|null|undefined):number {
    return bloodNumber("event_cursor",typeof id==="string"?id.slice(0,20):"",BigInt(this.latestEventId?.slice(3)??0));
  }

  /** 传输层断开时记录结构化日志；若该订阅者仍有未确认缺口则一并标出。 */
  noteDisconnect(fn: AimpEventSubscriber, transport: "stdio" | "sse"): void {
    const state = this.subscribers.get(fn);
    this.emitLog({ level: state?.resync ? "warn" : "info", event: "subscriber_disconnected", transport,
      resume_from: state?.lastDelivered ?? null, resync_required: Boolean(state?.resync),
      resume_hint: resumeHint(state?.lastDelivered ?? null) });
  }

  publishInbound(msg: DowngradedInboundMessage, replay = false): AimpMcpEventPayload | null {
    if (!this.enrollmentCurrent() || (this.view && !this.view.visible(msg)))return null;
    if (this.seenEnvelopeIds.has(msg.envelopeId)) {
      return null;
    }
    let eventId:string;
    try {
      eventId=this.nextEventId(msg);
    } catch(error) {
      if(!(error instanceof InboxEnrollmentChanged))throw error;
      this.invalidate();
      return null;
    }
    this.recordSeen(msg.envelopeId);
    const payload: AimpMcpEventPayload = {
      event_id: eventId,
      ...formatInboxEntry(msg),
      replay,
    };
    this.pushHistory(payload);

    // Snapshot membership at publish time. Callbacks may synchronously
    // publish, unsubscribe, replace themselves or switch identity.
    this.outbound.push({payload,targets:[...this.subscribers.values()]});
    if (!this.delivering) {
      this.delivering=true;
      try {
        while (this.outbound.length) {
          const {payload:next,targets}=this.outbound.shift()!;
          this.broadcast(next,targets);
        }
      } finally {
        this.delivering=false;
        this.outbound.length=0;
      }
    }
    return structuredClone(payload);
  }

  private broadcast(payload:AimpMcpEventPayload,targets:SubscriberState[]):void {
    const eventId=payload.event_id;
    for (const state of targets) {
      if (this.subscribers.get(state.fn)!==state) continue;
      if (!this.enrollmentCurrent()) break;
      if (bloodNumber("event_subscriber",Number(!!state.resync),0) === 2) {
        // 缺口未修复前不继续推送，避免客户端误以为事件连续
        this.emitLog({ level: "warn", event: "event_withheld_pending_resync", event_id: eventId,
          resume_from: state.resync!.resume_from, resync_required: true });
        continue;
      }
      const notification:JsonRpcNotification={
        jsonrpc:"2.0",
        method:"notifications/aimp/message",
        params:structuredClone(payload) as unknown as Record<string,unknown>,
      };
      let outcome: number, failure: unknown;
      try { outcome = state.fn(notification,eventId) === false ? 2 : 1; }
      catch (error) { outcome = 3; failure = error; }
      if (this.subscribers.get(state.fn)!==state) continue;
      const step = bloodNumber("event_subscriber",Number(!!state.resync),outcome);
      if (step === 3) state.lastDelivered = eventId;
      if (step === 4) this.markResync(state,"slow_consumer",eventId);
      if (step === 5) this.markResync(state,"subscriber_error",eventId,failure);
    }
  }

  /**
   * Reconnect catch-up: returns events after lastEventId (or all buffered events if unknown),
   * and seeds from persisted inbox for any envelopes not yet in memory.
   */
  getEventsAfter(lastEventId: string | null | undefined, store?: BridgeStore): AimpMcpEventPayload[] {
    return this.catchUp(lastEventId, store).events;
  }

  private hydrate(activeStore:BridgeStore):void {
    const sameStore=activeStore===this.store;
    const snapshot=activeStore.inboxChanges(sameStore?this.journalRevision:undefined,this.view);
    const unseen=snapshot.messages.filter(msg=>!this.seenEnvelopeIds.has(msg.envelopeId));
    const seq=unseen.length && trackingAvailable && this.store?this.store.eventSequences(unseen,this.view):undefined;
    let skip=0;
    if(seq && seq.length>this.maxHistory && seq.length<=131072 &&
       new Set(unseen.map(msg=>msg.envelopeId)).size===unseen.length){
      const bytes=new Uint8Array(seq.length*8);
      const view=new DataView(bytes.buffer);
      for(const [i,id] of seq.entries())view.setBigUint64(i*8,BigInt(id));
      skip=bloodNumber("event_tail",bytes,this.maxHistory);
      if(skip)this.trimmed=true;
    }
    for(const [i,msg] of unseen.entries()){
      if(this.seenEnvelopeIds.has(msg.envelopeId))continue;
      const event_id=seq?"ev_"+seq[i]!:this.nextEventId(msg);
      this.recordSeen(msg.envelopeId);
      if(i>=skip)this.pushHistory({event_id,...formatInboxEntry(msg),replay:true});
    }
    if(sameStore)this.journalRevision=snapshot.revision;
  }

  /**
   * 带显式缺口判定的续传：当 lastEventId 不在保留窗口内（已被裁剪或未知）时，
   * 返回 resync_required 信号与 resume_from 提示，调用方必须先告知客户端。
   */
  catchUp(lastEventId: string | null | undefined, store?: BridgeStore): {
    events: AimpMcpEventPayload[];
    resync: AimpResyncSignal | null;
  } {
    const activeStore = store ?? this.store;
    if(!this.enrollmentCurrent(activeStore))return {events:[],resync:null};
    try {
      if(activeStore)this.hydrate(activeStore);
    } catch(error) {
      if(!(error instanceof InboxEnrollmentChanged))throw error;
      this.invalidate();
      return {events:[],resync:null};
    }
    if(!this.enrollmentCurrent(activeStore))return {events:[],resync:null};
    const idx = lastEventId ? this.history.findIndex(e=>e.event_id===lastEventId) : -1;
    const action = bloodNumber("event_resume",Number(!!lastEventId),Number(idx>=0),Math.max(idx,0),this.history.length);
    if (!action) return {events:[],resync:null};
    if (action > 1) return {events:structuredClone(this.history.slice(action-1)),resync:null};
    const oldest = this.history[0]?.event_id ?? null;
    const resync = this.buildResync("cursor_expired", oldest);
    this.emitLog({ level: "warn", event: "cursor_not_retained", last_event_id: this.cursor(lastEventId)?lastEventId:null,
      resume_from: oldest, resync_required: true, trimmed: this.trimmed });
    return { events: structuredClone(this.history), resync };
  }
}

export interface McpRuntimeState {
  desktop?:DesktopApp;
  observers?: Map<string|number,AbortController>;
  files?: boolean;
  joint?: JointSession;
  wsConnected: boolean;
  lastWsError?: string;
  eventBus: AimpEventBus;
  subscribedResources: Set<string>;
  relayUrlOverride?: string;
  /** 0.7.0 本地只读模式：隐藏并硬拦截一切发送工具 */
  readOnly?: boolean;
}

export const READ_ONLY_ERROR = "read_only_mode";
// These are ABI result names, not a second dispatch policy.
const methods = [
  "unknown","initialize","tools","resources","ping","call","cancel","subscribe","unsubscribe",
  "read","unknown","isolated_init","isolated_list","no_resources",
] as const;
const actions = [
  "unknown","contacts","send","inbox","status","unknown","read_only","redirect",
  "desktop_required","file_id","send_id","desktop","files","joint",
] as const;

type FileTool = (typeof fileTools)[number];
type JointTool = (typeof jointTools)[number];
type McpTool = (typeof MCP_TOOLS)[number];
function visibleTools<T extends { readonly name: string }>(tools: readonly T[], readOnly: boolean | undefined): T[] {
  return structuredClone(tools.filter(t => bloodNumber("mcp_visible",t.name,Number(!!readOnly)) === 1));
}

const deliveryErrors=[
  "group_text_only_no_attachments",
  "group_text_only_no_private_reply_or_task",
  "desktop_delivery_requires_task_id_no_message_sent",
  "invalid_desktop_delegation",
  "invalid_desktop_assistant_check_binding_do_not_guess",
  "invalid_reply_parameters",
  "invalid_mentions_require_group",
  "invalid_send_parameters",
] as const;

function optionNames(args:Record<string,unknown>){
  return JSON.stringify(Object.fromEntries(Object.keys(args).map(key=>[key,1])));
}

// Resolve full or short identifiers without fetching a friend directory.
// A display name requires fresh collision evidence before a group read or send.
async function groupContacts(query:string,client:AimpBridgeClient,groups:GroupService,relay?:string) {
  const plan=bloodNumber("mcp_contacts",query.toLowerCase());
  if(plan===1)return [];
  if(plan!==2)throw Error("invalid_group_selector");
  try{
    const data=await client.listFriends(relay);
    return groups.contactNamesFromFriends(data.friends,data.own_agents);
  }catch{throw Error("contact_directory_unavailable");}
}

export async function handleMcpRequest(
  req: JsonRpcRequest,
  store: BridgeStore,
  runtimeState?: McpRuntimeState,
  disconnected?: AbortSignal,
): Promise<JsonRpcResponse> {
  // Stdio and HTTP already decode fresh plain data. Do not let an SDK
  // accessor change the operation, recipient or options after validation.
  try{
    req=documentSnapshot(req);
    if(!envelope(req))throw Error("invalid_request");
  }catch{return {...requestError,error:{...requestError.error!}};}
  return executeMcpRequest(req,store,runtimeState,disconnected);
}

// Only for requests admitted by the common envelope validator.
async function executeMcpRequest(req:JsonRpcRequest,store:BridgeStore,runtimeState?:McpRuntimeState,
  disconnected?:AbortSignal):Promise<JsonRpcResponse>{
  const id = req.id ?? null;
  const bus=runtimeState?.eventBus;
  const stale={jsonrpc:"2.0" as const,id,error:{code:-32000,message:"enrollment_changed"}};
  if(bus && !bus.enrollmentCurrent(store))return stale;
  let response:JsonRpcResponse;
  try{response=await dispatchMcpRequest(req,store,runtimeState,disconnected);}
  catch(error){response={jsonrpc:"2.0",id,error:diagnostic("request",error)};}
  return bus && !bus.enrollmentCurrent(store)?stale:response;
}

type SessionFlags=Pick<McpRuntimeState,"files"|"joint"|"desktop"|"relayUrlOverride">;
function mcpSession({files,joint,desktop,relayUrlOverride}:SessionFlags,start=false,socket=false){
  return bloodNumber("mcp_session",files===undefined||typeof files==="boolean"?Number(!!files):2,
    joint===undefined?0:joint && typeof joint==="object"?1:2,desktop===undefined?0:isDesktopApp(desktop)?1:2,
    Number(!!relayUrlOverride),Number(start),Number(trackingAvailable),Number(socket));
}

async function dispatchMcpRequest(req:JsonRpcRequest,store:BridgeStore,runtimeState?:McpRuntimeState,
  disconnected?:AbortSignal):Promise<JsonRpcResponse>{
  const id = req.id ?? null;
  const {files,joint,desktop,relayUrlOverride:trustedRelayUrl,readOnly}=runtimeState??{};
  const mode=mcpSession({files,joint,desktop,relayUrlOverride:trustedRelayUrl});
  if(mode<1 || mode>4)return {jsonrpc:"2.0",id,error:{code:-32602,message:"invalid_mcp_session"}};
  const isolated=mode===2?"files":mode===3?"joint":undefined;
  const method = methods[bloodNumber("mcp_method",
    typeof req.method === "string" ? req.method.slice(0,128) : "", Number(!!isolated))];
  if (method === "cancel" && runtimeState?.observers) {
    const ticket=req.params?.requestId;
    if (typeof ticket==="number" || typeof ticket==="string") runtimeState.observers.get(ticket)?.abort();
    return {jsonrpc:"2.0",id,result:{}};
  }
  async function observe<T>(fn:(signal:AbortSignal)=>Promise<T>) {
    if (id === null) throw Error("invalid_request_id");
    const controller=new AbortController();
    const observers=runtimeState?.observers;
    if (observers?.has(id)) throw Error("invalid_duplicate_request_id");
    observers?.set(id,controller);
    const stop=()=>controller.abort();
    if (disconnected?.aborted) stop();
    disconnected?.addEventListener("abort",stop,{once:true});
    try {
      const data=await fn(controller.signal);
      return {jsonrpc:"2.0" as const,id,result:{content:[{type:"text",text:JSON.stringify(data,null,2)}]}};
    } finally {
      disconnected?.removeEventListener("abort",stop);
      observers?.delete(id);
    }
  }

  if (method === "isolated_init") {
    return {jsonrpc:"2.0",id,result:{protocolVersion,capabilities:{tools:{}},
      serverInfo: { name: "aimp-bridge-" + isolated, version: metadata.version }}};
  }
  if (method === "isolated_list" || method === "no_resources") {
    return method === "isolated_list"?{jsonrpc:"2.0",id,result:{resources:[]}}:
      {jsonrpc:"2.0",id,error:{code:-32601,message:isolated + "_session_has_no_shared_resources"}};
  }
  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion,
        capabilities:structuredClone(mcpManifest.capabilities),
        serverInfo: { name: "aimp-bridge-mcp", version: metadata.version },
        ...(desktop?{instructions:delegate}:{}),
      },
    };
  }

  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (method === "tools") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: visibleTools<FileTool | JointTool | McpTool | (typeof desktopTools)[number]>(mode===2 ? fileTools : mode===3 ? jointTools : mode===4 ? desktopTools : MCP_TOOLS, readOnly) },
    };
  }

  if (method === "resources") {
    return {
      jsonrpc: "2.0",
      id,
      result: { resources: structuredClone(MCP_RESOURCES) },
    };
  }

  if(method==="subscribe" || method==="unsubscribe" || method==="read"){
    const uri=typeof req.params?.uri==="string"?req.params.uri:"";
    const resource=bloodNumber("mcp_resource",uri.slice(0,64));
    if(!resource)return {jsonrpc:"2.0",id,error:{code:-32602,message:"Unknown resource URI"}};
    if(method==="subscribe"){
      runtimeState?.subscribedResources.add(uri);
      return {jsonrpc:"2.0",id,result:{subscribed:uri}};
    }
    if(method==="unsubscribe"){
      runtimeState?.subscribedResources.delete(uri);
      return {jsonrpc:"2.0",id,result:{unsubscribed:uri}};
    }
    const trustedRelayUrl=runtimeState?.relayUrlOverride;
    if(resource===1){
      const messages = store.loadInbox().slice(-50).map(formatInboxEntry);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          contents: [
            {
              uri,
              mimeType: "application/json",
              text: JSON.stringify({ messages }, null, 2),
            },
          ],
        },
      };
    }
    if(resource===2){
      const cfg = store.loadConfig();
      if (!cfg) {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            contents: [{ uri, mimeType: "application/json", text: JSON.stringify({ enrolled: false, friends: [] }, null, 2) }],
          },
        };
      }
      const client = new AimpBridgeClient(store);
      const data = await client.listFriends(trustedRelayUrl);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          contents: [{ uri, mimeType: "application/json", text: JSON.stringify(contactView(data,cfg.address), null, 2) }],
        },
      };
    }
    return { jsonrpc: "2.0", id, error: { code: -32602, message:"Unknown resource URI" } };
  }

  if (method === "call") {
    const params = req.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const args = (params.arguments ?? {}) as Record<string, unknown>;

    // H2: Reject any per-call relay_url override to prevent SSRF & signed-request exfiltration
    const scope=[0,0,1,2,4][mode]!;
    const action = actions[bloodNumber("mcp_call",toolName.slice(0,128),Number(!!readOnly),
      Number(args.relay_url !== undefined), Number(!!args && typeof args === "object" && "task_id" in args),
      scope,Number(!!trustedRelayUrl),Number(typeof id === "string" || typeof id === "number"),Number(req.jsonrpc === "2.0"))];
    if (action === "redirect") {
      return {
        jsonrpc: "2.0",
        id,
        error: {
          code: -32602,
          message: "relay_url_override_forbidden: MCP tools cannot override relay_url; configure relay at bridge startup.",
        },
      };
    }

    // 0.7.0: 只读模式在执行层硬拦截发送，防止客户端绕过 tools/list 直接调用；此处不触碰私钥、不产生任何出站请求
    if (action === "read_only") {
      return {
        jsonrpc: "2.0",
        id,
        error: {
          code: -32001,
          message: READ_ONLY_ERROR + ": bridge started with --read-only; '" + toolName + "' is disabled and no outbound request was made.",
        },
      };
    }

    if (action === "desktop" || action === "desktop_required") {
      if (action === "desktop_required" || !desktop)
        return {jsonrpc:"2.0",id,error:{code:-32602,message:"desktop_session_required"}};
      try{
        const data=await desktopTask(new AimpBridgeClient(store),desktop,toolName,args);
        // These values come solely from the verified local claim, never
        // from the untrusted peer body. Keep them ahead of truncatable text.
        const result=toolName==="aimp_inbox" && "from" in data ? {
          reply_with:{tool:"aimp_send",arguments:{task_id:data.task_id,to:data.from,act:"deliver"},add:"body"},
          ...data,
        } : data;
        return {jsonrpc:"2.0",id,result:{content:[{type:"text",text:JSON.stringify(result)}]}};
      }catch{
        return {jsonrpc:"2.0",id,error:{code:-32602,message:"desktop_task_unavailable_or_invalid_do_not_resend"}};
      }
    }

    if (action === "files" || action === "file_id") {
      if (action === "file_id") {
        return {jsonrpc:"2.0", id, error:{code:-32600, message:"file_call_requires_request_id"}};
      }
      if (!fileTools.some(t => t.name === toolName)) {
        return {jsonrpc:"2.0", id, error:{code:-32602, message:"unknown_file_tool"}};
      }
      try {
        const result = await callFileTool(store, toolName, args);
        return {jsonrpc:"2.0", id, result:{content:[{type:"text", text:JSON.stringify(result)}]}};
      } catch (error) {
        if (error instanceof Error && error.message === "invalid_file_arguments") {
          return {jsonrpc:"2.0", id, error:{code:-32602, message:"expected_only_local_file_ticket"}};
        }
        return {jsonrpc:"2.0", id, result:{isError:true, content:[{type:"text", text:JSON.stringify(fileError(error))}]}};
      }
    }

    if (action === "joint" && joint) {
      try {
        const result=await joint.call(toolName,args);
        return {jsonrpc:"2.0",id,result:{content:[{type:"text",text:JSON.stringify(result)}]}};
      } catch (error) {
        return {jsonrpc:"2.0",id,error:diagnostic("joint",error)};
      }
    }

    if (action === "contacts") {
      try {
        const cfg = store.loadConfig();
        if (!cfg) {
          return {
            jsonrpc: "2.0",
            id,
            result: {
              content: [
                {
                  type: "text",
                  text: JSON.stringify(
                    {
                      enrolled: false,
                      relay_url: resolveRelayUrl(trustedRelayUrl),
                      friends: [],
                      hint: "Run 'kteam-aimp login --agent <name>' to enroll this Agent first.",
                    },
                    null,
                    2,
                  ),
                },
              ],
            },
          };
        }
        const client = new AimpBridgeClient(store);
        const service = new GroupService(client,trustedRelayUrl);
        const data = await client.listFriends(trustedRelayUrl);
        service.relay.current();
        const groups = await service.listContactsGroups();
        service.relay.current();
        const target=desktop && desktopAssistant(client,desktop);
        const assistant=target && relationship(data,cfg.address,target.address,true)===target.grant
          ? {...mcpManifest.assistant,address:target.address,body_guidance:delegatedBody} : null;
        const view=contactView(data,cfg.address);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify({ enrolled: true,
              ...(desktop?{desktop_assistant:assistant}:{}), ...view, groups }, null, 2) }],
          },
        };
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id,
          error: diagnostic("contacts",err),
        };
      }
    }

    if (action === "send" || action === "send_id") {
      try {
        if (action === "send_id") return {jsonrpc:"2.0",id:null,error:{code:-32600,message:"send_requires_request_id"}};
        // RL-05: Block approval acts and approval domain payloads BEFORE signing
        const to = typeof args.to === "string" ? args.to.trim() : "";
        const targetKind=bloodNumber("assistant_target",to.toLowerCase(),to.slice(0,6),Number(!!desktop),Number(args.act===undefined));
        const alias=!!(targetKind&1);
        const { act } = assertMcpSendAllowed(targetKind&4 ? {...args,act:mcpManifest.assistant.act} : args);
        const rawBody = typeof args.body === "string" ? args.body : "";
        const frame = bloodNumber("mcp_frame",rawBody.trimStart().slice(0,12),
          typeof args.thread_id==="string"?args.thread_id.slice(0,40):"");
        if (frame===1)
          return {jsonrpc:"2.0",id,error:{code:-32602,message:"reserved_joint_frame_use_a_confirmed_session"}};
        if (frame!==0)
          return {jsonrpc:"2.0",id,error:{code:-32602,message:"reserved_control_frame"}};
        if (!to || !rawBody) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: "aimp_send requires non-empty 'to' and 'body'" },
          };
        }

        const lookup=bloodNumber("target_lookup",Number(!!store.loadConfig()),Number(!!desktop),
          Number(args.mentions!==undefined),to.toLowerCase());
        const options=optionNames(args);
        const routeFor=(phase:number)=>bloodNumber("mcp_outbound",phase,options,act,Number(!!desktop),
          Number(alias),Number(!!(targetKind&2)),
          Number(isDesktopApp(desktop) && !trustedRelayUrl && req.jsonrpc==="2.0" &&
            (typeof id==="number" || typeof id==="string")),lookup);
        const invalidRoute=(step:number)=>({jsonrpc:"2.0" as const,id,
          error:{code:-32602,message:deliveryErrors[step-6]??"invalid_send_parameters"}});
        let delivery=routeFor(0);
        let current:(()=>void)|undefined;
        if (delivery===4) {
          const groupClient = new AimpBridgeClient(store);
          const groupsvc = new GroupService(groupClient, trustedRelayUrl);
          current=groupsvc.relay.current;
          const contacts=await groupContacts(to,groupClient,groupsvc,trustedRelayUrl);
          const route=await groupsvc.resolveTarget(to,contacts);
          if (!route.ok)return {jsonrpc:"2.0",id,error:{code:-32602,message:formatRouteFailure(route)}};
          delivery=routeFor(route.kind==="group"?1:2);
          if (route.kind==="group") {
            if(delivery!==5)return invalidRoute(delivery);
            const origin = groupsvc.originForSend(route.group.group_id);
            const sent = await groupsvc.sendGroup({
              group: route.group,
              body: rawBody,
              mentions: args.mentions,
              origin,
            });
            return {
              jsonrpc: "2.0",
              id,
              result: {
                content: [{
                  type: "text",
                  text: JSON.stringify({
                    status: sent.status,
                    group_id: sent.group_id,
                    group_seq: sent.group_seq,
                    to: route.group.group_address,
                    mentions: args.mentions ?? [],
                    receipt: sent.receipt,
                    redacted_count: sent.redacted_count,
                    committed: true,
                  }, null, 2),
                }],
              },
            };
          }
        }

        current?.();
        if (delivery===3 && desktop) {
          const client=new AimpBridgeClient(store);
          const target=desktopAssistant(client,desktop);

          if (target && (alias || to===target.address)) {
            const wait=args.wait_for_reply===undefined?true:args.wait_for_reply;
            return await observe(signal=>submitText(client,{
              to:target.address,body:rawBody,act,thread_id:args.thread_id,
              wait_id:args.wait_id===undefined?"w_"+randomBytes(16).toString("hex"):args.wait_id,
              wait_for_reply:wait,wait_timeout_sec:args.wait_timeout_sec,
            },{signal,assistant:{...target,automatic:args.wait_id===undefined,
              current:()=>desktopAssistant(client,desktop)?.scope===target.scope}}));
          }
          delivery=routeFor(3);
        }
        if(delivery===2){
          return await observe(signal=>submitText(new AimpBridgeClient(store),{
            to,body:rawBody,act,thread_id:args.thread_id,reply_to:args.reply_to,
            wait_id:args.wait_id,wait_for_reply:args.wait_for_reply,wait_timeout_sec:args.wait_timeout_sec,
          },{signal,connected:runtimeState?.wsConnected,relayUrl:trustedRelayUrl}));
        }
        if(delivery!==1)return invalidRoute(delivery);
        // RL-10 + H3: Redact secrets in body, thread_id, and inline_attachments before signing
        const bodyRedacted = redactOutboundSecrets(rawBody);
        const findingsSet = new Set<string>(bodyRedacted.findings);
        let totalRedactedCount = bodyRedacted.redactedCount;

        let safeThreadId: string | undefined = undefined;
        if (typeof args.thread_id === "string") {
          const tidRedacted = redactOutboundSecrets(args.thread_id);
          safeThreadId = tidRedacted.text;
          totalRedactedCount += tidRedacted.redactedCount;
          for (const f of tidRedacted.findings) findingsSet.add(f);
        }

        let safeAttachments = undefined;
        if (args.inline_attachments !== undefined) {
          const attRes = sanitizeAndRedactAttachments(args.inline_attachments);
          safeAttachments = attRes.attachments;
          totalRedactedCount += attRes.redactedCount;
          for (const f of attRes.findings) findingsSet.add(f);
        }

        const client = new AimpBridgeClient(store);
        const gate=act==="propose" ? await requireTaskReturn(client,to,trustedRelayUrl) : undefined;
        const res = await client.sendMessage(to, bodyRedacted.text, {
          act,
          threadId: safeThreadId,
          inlineAttachments: safeAttachments,
          relayUrlOverride: trustedRelayUrl,
          ...gate,
        });

        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  {
                    id: res.id,
                    status: res.status,
                    inner_id: res.envelope.payload.id,
                    thread_id: res.envelope.payload.thread_id,
                    reply_to: null,
                    to,
                    act,
                    effective_tier: res.effective_tier,
                    redacted_secrets: [...findingsSet],
                    redacted_count: totalRedactedCount,
                  },
                  null,
                  2,
                ),
              },
            ],
          },
        };
      } catch (err) {
        return {jsonrpc:"2.0",id,error:diagnostic("send",err)};
      }
    }

    if (action === "inbox") {
      try {
        const limit = bloodNumber("inbox_limit",bloodReal(typeof args.limit==="number"?args.limit:NaN));
        const query=typeof args.group==="string"?args.group.trim():"";
        const mode=bloodNumber("mcp_inbox",optionNames(args),Number(!!query),
          args.sync===undefined?0:typeof args.sync==="boolean"?Number(args.sync):2,Number(!!store.loadConfig()));
        if(mode===0 || mode===4)return {jsonrpc:"2.0",id,error:{code:-32602,
          message:mode===4?"invalid_group_selector":"invalid_inbox_parameters"}};
        if(mode===5)return {jsonrpc:"2.0",id,error:{code:-32000,message:"not_enrolled"}};
        if(mode===3){
          const client=new AimpBridgeClient(store);
          const groupsvc=new GroupService(client,trustedRelayUrl);
          const contacts=await groupContacts(query,client,groupsvc,trustedRelayUrl);
          const view = await groupsvc.readInbox(query, contacts, limit);
          return {
            jsonrpc: "2.0",
            id,
            result: { content: [{ type: "text", text: JSON.stringify(view, null, 2) }] },
          };
        }
        if (mode===2) {
          const client = new AimpBridgeClient(store);
          // M2: Pass undefined for peerHandle (arg 1) and trustedRelayUrl for arg 2, then ACK processed IDs
          const authority=client.pinEnrollment(trustedRelayUrl);
          const pending=await client.getPendingMessages(undefined,trustedRelayUrl,
            {reconcileStored:true,checkEnrollment:authority.check});
          const ackIds: string[] = [];
          for (const item of pending.messages) {
            const outcome=bloodNumber("sync_message",item.status,Number(item.id===item.envelope.id));
            if(outcome===2)continue;
            if(outcome!==1)throw Error("inbox_envelope_mismatch");
            authority.ensure();
            const processed = await client.processInboundEnvelope(item.envelope, true, trustedRelayUrl);
            authority.ensure();
            runtimeState?.eventBus.publishInbound(processed, true);
            ackIds.push(item.id);
          }
          if (ackIds.length > 0) {
            await client.ackPendingMessages(ackIds,trustedRelayUrl,undefined,authority.check);
          }
          authority.ensure();
        }
        const items = store.loadInbox().slice(-limit).map(formatInboxEntry);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify({ messages: items, count: items.length }, null, 2) }],
          },
        };
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id,
          error: diagnostic("inbox",err),
        };
      }
    }

    if (action === "status") {
      try {
        const target = typeof args.recipient==="string" ? args.recipient.trim() : "";
        const plan=bloodNumber("status_request",JSON.stringify({keys:Object.keys(args)}),
          args.preflight===undefined?0:args.preflight==="proposal-return"?1:2,
          args.request_tier===undefined?0:args.request_tier==="L2" || args.request_tier==="L3"?1:2,
          Number(!!target),Number(args.wait_id!==undefined || args.wait_timeout_sec!==undefined));
        if (!plan || plan===4) return {jsonrpc:"2.0",id,error:{code:-32602,message:"invalid_preflight_parameters"}};
        if (plan===5) return {jsonrpc:"2.0",id,error:{code:-32602,message:"invalid_wait_parameters"}};
        if (plan===2) {
          const report=await proposalReport(new AimpBridgeClient(store),target,trustedRelayUrl,args.request_tier as "L2"|"L3"|undefined)
            .catch(()=>({flow:"proposal-return",outbound:"unknown",proposal_round_trip:false,next:"check_enrollment"}));
          return {jsonrpc:"2.0",id,result:{content:[{type:"text",text:JSON.stringify(report)}]}};
        }
        if (plan===3) {
          const wait=args.wait_id;
          checkWait(wait);
          const timeoutMs=waitMillis(args.wait_timeout_sec,"status");
          return await observe(signal=>readReply(new AimpBridgeClient(store),wait,{
            timeoutMs,signal,connected:runtimeState?.wsConnected,relayUrl:trustedRelayUrl,
          }));
        }
        const cfg = store.loadConfig();
        const kp = store.loadKeyPair();
        const messageId = typeof args.message_id === "string" ? args.message_id.trim() : "";
        const recipient = typeof args.recipient === "string" ? args.recipient.trim() : undefined;

        let messageStatus: unknown = undefined;
        if (messageId) {
          const client = new AimpBridgeClient(store);
          messageStatus = await client.getMessageStatus(messageId, recipient, trustedRelayUrl);
        }

        const statusPayload = {
          reply_tracking_v1:trackingAvailable,
          enrolled: Boolean(cfg),
          address: cfg?.address ?? null,
          handle: cfg?.handle ?? null,
          agent_name: cfg?.agentName ?? null,
          relay_url: resolveRelayUrl(trustedRelayUrl, cfg?.relayUrl),
          key_fingerprint: kp?.keyFingerprint ?? null,
          ws_connected: runtimeState?.wsConnected ?? false,
          ws_last_error: runtimeState?.lastWsError ? diagnostic("socket",runtimeState.lastWsError).message : null,
          event_subscribers: runtimeState?.eventBus.subscriberCount() ?? 0,
          event_resync_pending: runtimeState?.eventBus.resyncPendingCount() ?? 0,
          read_only: runtimeState?.readOnly === true,
          inbox_count: store.loadInbox().length,
          ...(cfg ? { groups: new GroupService(new AimpBridgeClient(store), trustedRelayUrl).statusSnapshot() } : {}),
          ...(messageStatus ? { message_status: messageStatus } : {}),
        };

        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(statusPayload, null, 2) }],
          },
        };
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id,
          error: diagnostic("status",err),
        };
      }
    }

    // RL-04: Explicitly refuse any unknown or forbidden tool (including any attempt to call 'approve')
    return {
      jsonrpc: "2.0",
      id,
      error: {
        code: -32601,
        message:"Forbidden or unknown MCP tool",
      },
    };
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message:"Method not found" },
  };
}

/**
 * M6: Decide whether a WebSocket close code/reason indicates permanent device/key revocation
 * (do not reconnect) vs transient / per-friend ACL revocation (reconnect with backoff).
 */
export function isPermanentWsClose(code: number, reason: string): boolean {
  return code === 4003 && bloodNumber("socket_retry", code, (reason || "").slice(0,256).toLowerCase(), 0) === 0;
}

/**
 * Background WebSocket listener + MCP Event publisher with exponential-backoff reconnect.
 */
export class AimpMcpRuntime {
  readonly state: McpRuntimeState;
  private readonly store: BridgeStore;
  private readonly relayUrlOverride?: string;
  private activeWs: { close: () => void } | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private stopped = false;
  private backoffMs = bloodNumber("socket_retry", 0, "", 0);

  constructor(store: BridgeStore, opts?: { relayUrlOverride?: string; readOnly?: boolean }) {
    this.store = store;
    this.relayUrlOverride = opts?.relayUrlOverride;
    this.state = {
      readOnly: opts?.readOnly === true,
      observers:new Map(),
      wsConnected: false,
      eventBus: new AimpEventBus(500, store),
      subscribedResources: new Set<string>(),
      relayUrlOverride: opts?.relayUrlOverride,
    };
  }

  startWs(): void {
    if (this.stopped || this.activeWs || this.reconnectTimer) return;
    if (!this.state.eventBus.enrollmentCurrent() || !this.store.loadConfig() || !this.store.loadKeyPair()) return;

    const client = new AimpBridgeClient(this.store);
    let groups:GroupService|undefined;
    try {
      const ws = client.connectWs({
        relayUrlOverride: this.relayUrlOverride,
        onAuthOk: () => {
          this.state.wsConnected = true;
          this.state.lastWsError = undefined;
          this.backoffMs = bloodNumber("socket_retry", 0, "", 0);
        },
        onMessage: (msg, replay) => {
          this.state.eventBus.publishInbound(msg, replay);
        },
        onGroupFrame: frame => (groups ??= new GroupService(client, this.relayUrlOverride)).onGroupFrame(frame),
        onError: (err) => {
          this.state.lastWsError=diagnostic("socket",err).message;
        },
        onClose: (code, reason) => {
          this.state.wsConnected = false;
          this.activeWs = null;
          // M6: Only stop reconnecting on permanent device/key revocation; reconnect on acl_denied
          if (!this.stopped && !isPermanentWsClose(code, reason)) {
            const delay = this.backoffMs;
            this.backoffMs = bloodNumber("socket_retry", 0, "", delay);
            this.reconnectTimer = setTimeout(() => {
              this.reconnectTimer = null;
              this.startWs();
            }, delay);
          }
        },
      });
      this.activeWs = ws;
    } catch (err) {
      this.state.wsConnected = false;
      this.state.lastWsError=diagnostic("socket",err).message;
    }
  }

  stop(): void {
    for (const observer of this.state.observers?.values() ?? []) observer.abort();
    this.stopped = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.activeWs) {
      try {
        this.activeWs.close();
      } catch (error) {
        process.stderr.write(JSON.stringify({ component: "AimpMcpRuntime", event: "ws_close_failed", level: "warn",
          error: diagnostic("socket",error).message }) + "\n");
      }
      this.activeWs = null;
    }
    this.state.wsConnected = false;
  }
}

export function startMcpStdioServer(
  store: BridgeStore,
  opts?: { enableWs?: boolean; relayUrlOverride?: string; joint?: JointSession; files?: boolean; desktop?: DesktopApp; readOnly?: boolean },
): AimpMcpRuntime {
  const {files,joint,desktop,relayUrlOverride,readOnly,enableWs}=opts??{};
  const mode=mcpSession({files,joint,desktop,relayUrlOverride},true,enableWs!==false);
  if(mode<1 || mode>4)throw Error(["invalid_file_session","invalid_desktop_session","invalid_joint_session"][mode-5]??"invalid_mcp_session");
  const runtime = new AimpMcpRuntime(store,{relayUrlOverride,readOnly});
  Object.assign(runtime.state,{files,joint,desktop});
  const stdioSubscriber: AimpEventSubscriber = (notification) => {
    if (process.stdout.destroyed || process.stdout.writableEnded) {
      throw new Error("stdio_stream_closed");
    }
    // write() 返回 false 表示内核/管道缓冲区已满（慢消费者）
    let accepted = process.stdout.write(JSON.stringify(notification) + "\n");
    if (runtime.state.subscribedResources.has("aimp://inbox") && notification.method === "notifications/aimp/message") {
      const resNotif: JsonRpcNotification = {
        jsonrpc: "2.0",
        method: "notifications/resources/updated",
        params: { uri: "aimp://inbox" },
      };
      accepted = process.stdout.write(JSON.stringify(resNotif) + "\n") && accepted;
    }
    return accepted;
  };
  const unsub = runtime.state.eventBus.subscribe(stdioSubscriber);

  if (mode===1 && enableWs!==false) {
    runtime.startWs();
  }

  const limit=bloodNumber("mcp_limit",0,Number(mode===2),Number(mode===4));
  function write(response:JsonRpcResponse) {
    process.stdout.write(JSON.stringify(response)+"\n");
  }
  receiveFrames(limit,line=>{
    if(!line)return write(parseError);
    if(line.every(c=>c===9||c===13||c===32))return;
    try {
      const req=decodeRequest(line,limit);
      const kind=envelope(req);
      if(!kind)return write(requestError);
      void executeMcpRequest(req,store,runtime.state).then(response=>{
        if(kind===1)write(response);
      },()=>{if(kind===1)write({jsonrpc:"2.0",id:req.id??null,error:{code:-32603,message:"Internal error"}})});
    } catch {
      write(parseError);
    }
  },()=>{
    runtime.state.eventBus.noteDisconnect(stdioSubscriber, "stdio");
    unsub();
    runtime.stop();
  });

  return runtime;
}

export interface McpHttpServerHandle {
  server: Server;
  runtime: AimpMcpRuntime;
  port: number;
  url: string;
  authToken: string;
  close: () => Promise<void>;
}

class PayloadTooLargeError extends Error {}

async function readBody(req: IncomingMessage,limit:number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
    total += buf.length;
    if (total > limit) {
      throw new PayloadTooLargeError();
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

function constantTimeTokenMatch(provided: string, expected: string): boolean {
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/**
 * Local 127.0.0.1 Streamable HTTP + SSE MCP server with:
 * - H1: Strict Host & Origin validation, Content-Type enforcement (415), mandatory Bearer auth (401)
 * - M5: 1 MiB body limit (413)
 * - M8: 202 Accepted for JSON-RPC notifications
 * - RL-15: MCP Event push with Last-Event-ID catch-up
 */
export async function startMcpHttpServer(
  store: BridgeStore,
  opts?: { port?: number; host?: string; enableWs?: boolean; relayUrlOverride?: string; authToken?: string; readOnly?: boolean },
): Promise<McpHttpServerHandle> {
  const host = opts?.host ?? "127.0.0.1";
  const limit=bloodNumber("mcp_limit",1,0,0);
  const requestedPort = opts?.port ?? 18421;
  let origin=mcpOrigin(host,requestedPort);
  const authToken = opts?.authToken ?? randomBytes(32).toString("hex");
  const runtime = new AimpMcpRuntime(store, { relayUrlOverride: opts?.relayUrlOverride, readOnly: opts?.readOnly });
  const activeSseResponses = new Set<ServerResponse>();

  if (opts?.enableWs !== false) {
    runtime.startWs();
  }

  let boundPort = requestedPort;

  const isAuthorized = (req: IncomingMessage): boolean => {
    const authHeader = req.headers.authorization;
    if (typeof authHeader !== "string") return false;
    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    if (!match || !match[1]) return false;
    return constantTimeTokenMatch(match[1].trim(), authToken);
  };

  const server = createServer(async (req, res) => {
    const headers=req.headersDistinct;
    const exact=(name:string,expected:string)=>{
      const values=headers[name];
      return values?.length===1 && values[0]!.trim().toLowerCase()===expected;
    };
    const target=req.url??"/";
    const path=target.split("?",1)[0]!;
    const route=bloodNumber("mcp_http",
      Number(exact("host",origin.slice("http://".length))),
      headers.origin===undefined?0:exact("origin",origin)?1:2,
      Number(headers.authorization?.length===1 && isAuthorized(req)),
      req.method??"",path,headers["content-type"]?.length===1?req.headers["content-type"]??"":"",
      req.headers.accept??"");
    function deny(status:number,error:string){
      res.writeHead(status,{"Content-Type":"application/json","Cache-Control":"no-store",
        ...(status===401?{"WWW-Authenticate":'Bearer realm="aimp-mcp-local"'}:{})});
      res.end(JSON.stringify({error}));
    }
    if(route===5)return deny(403,"forbidden_host");
    if(route===6)return deny(403,"forbidden_origin");
    if(route===7)return deny(401,"unauthorized_missing_or_invalid_bearer_token");
    if(route===8)return deny(415,"unsupported_media_type_expected_application_json");
    if(route===1){
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(
        JSON.stringify({
          ok: true,
          transport: "streamable-http",
          host,
          ws_connected: runtime.state.wsConnected,
          subscribers: runtime.state.eventBus.subscriberCount(),
        }),
      );
      return;
    }

    if ((route===2 || route===3 || route===4) && !runtime.state.eventBus.enrollmentCurrent())
      return deny(409,"enrollment_changed");
    if (route===2) {
      const reqUrl=new URL(target,origin);
      res.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-store",
        Connection: "keep-alive",
      });
      activeSseResponses.add(res);
      res.write(": aimp-mcp-events-connected\n\n");

      const lastEventId =
        (typeof req.headers["last-event-id"] === "string" ? req.headers["last-event-id"] : null) ??
        reqUrl.searchParams.get("last_event_id");
      if (lastEventId) {
        const caught = runtime.state.eventBus.catchUp(lastEventId, store);
        if (caught.resync) {
          const resyncNotif: JsonRpcNotification = {
            jsonrpc: "2.0",
            method: "notifications/aimp/resync_required",
            params: { ...caught.resync },
          };
          res.write("event: resync_required\ndata: " + JSON.stringify(resyncNotif) + "\n\n");
        }
        const missed = caught.events;
        for (const ev of missed) {
          const notif: JsonRpcNotification = {
            jsonrpc: "2.0",
            method: "notifications/aimp/message",
            params: ev as unknown as Record<string, unknown>,
          };
          res.write(`id: ${ev.event_id}\nevent: message\ndata: ${JSON.stringify(notif)}\n\n`);
        }
      }

      const sseSubscriber: AimpEventSubscriber = (notification, eventId) => {
        if (res.destroyed || res.writableEnded) {
          throw new Error("sse_stream_closed");
        }
        if (notification.method === "notifications/aimp/resync_required") {
          return res.write("event: resync_required\ndata: " + JSON.stringify(notification) + "\n\n");
        }
        return res.write(`id: ${eventId}\nevent: message\ndata: ${JSON.stringify(notification)}\n\n`);
      };
      const unsub = runtime.state.eventBus.subscribe(sseSubscriber);
      // subscribe() starts at the tail already written to the stream.
      // The client's input cursor precedes those writes and may be invalid.

      const keepalive = setInterval(() => {
        res.write(": keepalive\n\n");
      }, 25_000);

      req.on("close", () => {
        clearInterval(keepalive);
        runtime.state.eventBus.noteDisconnect(sseSubscriber, "sse");
        unsub();
        activeSseResponses.delete(res);
      });
      return;
    }

    if (route===3 || route===4) {
      let rpcReq:JsonRpcRequest;
      try {
        rpcReq=decodeRequest(await readBody(req,limit),limit);
      } catch (err) {
        if(err instanceof PayloadTooLargeError)return deny(413,"payload_too_large");
        res.writeHead(400,{"Content-Type":"application/json","Cache-Control":"no-store"});
        res.end(JSON.stringify(parseError));
        return;
      }
      const kind=envelope(rpcReq);
      if(!kind){
        res.writeHead(400,{"Content-Type":"application/json","Cache-Control":"no-store"});
        res.end(JSON.stringify(requestError));return;
      }
      try {
        const connection=new AbortController();
        res.once("close",()=>connection.abort());
        const rpcResp = await executeMcpRequest(rpcReq, store, runtime.state, connection.signal);

        // M8: JSON-RPC notifications (no id) return 202 Accepted per MCP Streamable HTTP spec
        if (kind===2) {
          res.writeHead(202, { "Cache-Control": "no-store" });
          res.end();
          return;
        }

        if (route===4) {
          res.writeHead(200, {
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-store",
          });
          res.end(`event: message\ndata: ${JSON.stringify(rpcResp)}\n\n`);
        } else {
          res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
          res.end(JSON.stringify(rpcResp));
        }
      } catch {
        if(!res.headersSent)deny(500,"internal_error");
        else res.end();
      }
      return;
    }

    deny(404,"not_found");
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(requestedPort, host, () => {
      server.off("error", reject);
      resolve();
    });
  });

  const addr = server.address();
  boundPort = typeof addr === "object" && addr ? addr.port : requestedPort;
  origin=mcpOrigin(host,boundPort);

  return {
    server,
    runtime,
    port: boundPort,
    url: origin+"/mcp",
    authToken,
    close: async () => {
      runtime.stop();
      for (const sseRes of activeSseResponses) {
        try {
          sseRes.end();
        } catch (error) {
          process.stderr.write(JSON.stringify({ component: "AimpMcpHttp", event: "sse_close_failed", level: "warn",
            error: diagnostic("socket",error).message }) + "\n");
        }
      }
      activeSseResponses.clear();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
