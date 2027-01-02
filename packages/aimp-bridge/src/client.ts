import { apiPath, apiPaths } from "@aimp-relay/protocol";
import { consentResponse } from "./consent-reply.ts";
import { friendReceipt } from "./friend-receipt.ts";
import { readEnrollment } from "./enrollment.ts";
import { directoryFingerprint,selectDevice } from "./device-directory.ts";
import type { BilateralRequest, PermissionAction, PermissionRequest } from "./permissions.ts";
import type WebSocket from "ws";
import {socketConstructor} from "./socket.ts";
import { safeId } from "./reply-wire.ts";
import { failureId, failureText, type TaskFailure } from "./task-failure.ts";
import { rememberReply } from "./reply-reader.ts";
import {
  documentSnapshot, bloodNumber, bloodText, bloodReal, planConsent, jsonStructure, readObjectPage, readWireText,
  AIMP_VERSION, createSignedRelayEnvelope,
  downgradeInboundMessage,
  formatDeviceCode, generateEd25519KeyPair,
  isSameOwner,
  normalizeFederatedAddress,
  parseFederatedAddress,
  randomHex,
  signHttpRequest,
  signLinkPoll,
  signWsAuth,
  toAimpAgentUri,
  verifyRelayEnvelope,
  type AimpEnvelope,
  type ArtifactRef,
  type DeliveryStatus,
  type DowngradedInboundMessage,
  type InlineAttachment,
  type PermissionTier,
  type SpeechAct,
  type RelayEnvelope,
  type SerializedKeyPair,
} from "@aimp-relay/protocol";
import type { BridgeConfig, BridgeStore, EvidenceScope, OwnerCredentials } from "./store.ts";

type EnrollmentCheck = (config: BridgeConfig, keyFingerprint: string) => boolean;

// Only the enrollment guard is executable. Inspect own descriptors before
// reading a single option and sign a plain snapshot including all nested data.
function captureSend<T extends {checkEnrollment?:EnrollmentCheck}>(options:T):T{
  try{
    const proto=Object.getPrototypeOf(options);
    if(proto!==null && proto!==Object.prototype)throw Error();
    const entries=Object.entries(Object.getOwnPropertyDescriptors(options));
    if(entries.some(([,d])=>!("value" in d)))throw Error();
    const guard=entries.find(([key])=>key==="checkEnrollment")?.[1].value;
    if(guard!==undefined && typeof guard!=="function")throw Error();
    const data=Object.fromEntries(entries.filter(([key])=>key!=="checkEnrollment").map(([k,d])=>[k,d.value]));
    return {...documentSnapshot(data),checkEnrollment:guard} as T;
  }catch{throw Error("invalid_reply_parameters");}
}

import { resolveRelayUrl } from "./relay-url.ts";
export { DEFAULT_RELAY_URL, resolveRelayUrl } from "./relay-url.ts";

// Read the original response bytes before parsing can collapse ambiguous
// properties. An empty body or a decoding failure supplies no evidence.
async function readReceipt(res:Response) {
  try {
    const text=await readWireText(res);
    if (!text || jsonStructure(text)) return null;
    const data:unknown=JSON.parse(text);
    return data && typeof data==="object" && !Array.isArray(data)?data:null;
  } catch { return null; }
}

// Error details can contain addresses, credentials or message bodies. The
// client exposes only the finite set of public refusal codes.
function relayError(status:number,code:unknown,fallback="invalid_receipt"){
  return typeof code==="string" && code.length<=80 && bloodNumber("client_error",status,code)===1 ? code : fallback;
}

export class MessageSubmissionError extends Error {
  constructor(readonly status: number, readonly code: string) {
    super(`sendMessage failed (${status}): ${code}`);
  }
}

export interface DeviceEnrollmentStart {
  device_code: string;
  user_code: string;
  verification_url: string;
  verification_url_complete: string;
  key_fingerprint: string;
  expires_in: number;
  poll_interval: number;
}

export interface LinkRequestMetadata {
  user_code: string;
  agent_name: string;
  requested_handle: string | null;
  key_fingerprint: string;
  runtime: string;
  alias: string | null;
  status: string;
  expires_at_ms: number;
  relay_domain: string;
}

export interface OwnerLink {
  id: string;
  status: "pending" | "active";
  requester: string;
  expires_at: number | null;
}

export interface FriendDirectory {
  bilateral_v1?: boolean;
  own_agents?: Array<{agent_id: string; address: string; tier: "L3"}>;
  friends: Array<{
    handle: string;
    status: string;
    owner_link?: OwnerLink;
    permission_requests?: PermissionRequest[];
    bilateral_requests?: BilateralRequest[];
    granted_tier?: PermissionTier;
    peer_granted_tier?: PermissionTier;
    my_exposed_agents?: Array<{ agent_id: string; address: string; tier: PermissionTier }>;
    peer_exposed_agents?: Array<{ agent_id: string; owner_handle: string; address: string; tier: PermissionTier }>;
    since: string;
  }>;
}

export class AimpBridgeClient {
  readonly store: BridgeStore;
  private lastPollTs = 0;

  constructor(store: BridgeStore) {
    this.store = store;
  }

  async initKeyPair(force = false): Promise<SerializedKeyPair> {
    const existing = this.store.loadKeyPair();
    if (existing && !force) return existing;
    const kp = await generateEd25519KeyPair();
    return this.store.initializeKey(kp,existing,force);
  }

  async requestEmailCode(handle:string, email:string, relayUrl?:string, inviteCode?:string):Promise<string> {
    const base=resolveRelayUrl(relayUrl,this.store.loadOwnerCredentials()?.relayUrl);
    const res=await fetch(base+apiPaths.signupCode,{
      method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({handle,email,invite_code:inviteCode}),
    });
    const data=await readEnrollment(res,"challenge",{});
    return data.challenge_id;
  }

  async registerOwner(
    handle: string,
    opts?: { email?: string; relayUrl?: string; inviteCode?: string; challenge_id?:string;email_code?:string },
  ): Promise<OwnerCredentials> {
    const previous = this.store.loadOwnerCredentials();
    const relayUrl = resolveRelayUrl(opts?.relayUrl, previous?.relayUrl);
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (opts?.inviteCode) {
      headers["X-Invite-Code"] = opts.inviteCode;
    }
    const res = await fetch(relayUrl+apiPaths.ownerRegister, {
      method: "POST",
      headers,
      body: JSON.stringify({
        handle: handle.trim().toLowerCase(),
        challenge_id:opts?.challenge_id,email_code:opts?.email_code,
        ...(opts?.email ? { email: opts.email.trim().toLowerCase() } : {}),
        ...(opts?.inviteCode ? { invite_code: opts.inviteCode } : {}),
      }),
    });
    const data=await readEnrollment(res,"account",{handle:handle.trim().toLowerCase()});
    const creds: OwnerCredentials = {
      relayUrl,
      handle: data.handle,
      domain: data.domain,
      ownerToken: data.owner_token,
      savedAt: new Date().toISOString(),
    };
    this.store.saveOwnerCredentials(creds,previous);
    return creds;
  }

  async getLinkRequest(userCode: string, relayUrl?: string): Promise<LinkRequestMetadata> {
    const base = resolveRelayUrl(relayUrl, this.store.loadOwnerCredentials()?.relayUrl);
    const res = await fetch(base+apiPath("linkInfo",formatDeviceCode(userCode)));
    return readEnrollment(res,"metadata",{code:formatDeviceCode(userCode)});
  }

  async approveLinkRequest(
    userCode: string,
    expectedFingerprint: string,
    opts?: { relayUrl?: string; handle?: string; ownerToken?: string; agentName?: string },
  ): Promise<{ status: string; address: string; device_id: string; key_fingerprint: string }> {
    const saved = this.store.loadOwnerCredentials();
    const relayUrl = resolveRelayUrl(opts?.relayUrl, saved?.relayUrl);
    const handle = (opts?.handle ?? saved?.handle ?? "").trim().toLowerCase();
    const ownerToken = (opts?.ownerToken ?? saved?.ownerToken ?? "").trim();
    if (!handle || !ownerToken) {
      throw new Error("Missing owner credentials. Run 'aimp-bridge owner-register --handle <handle>' or pass --handle and --token.");
    }

    const res = await fetch(
      relayUrl+apiPath("linkApproveCode",formatDeviceCode(userCode)),
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Owner ${handle}:${ownerToken}`,
        },
        body: JSON.stringify({
          expected_fingerprint: expectedFingerprint.trim(),
          ...(opts?.agentName ? { agent_name: opts.agentName } : {}),
        }),
      },
    );
    const data=await readEnrollment(res,"approve",{
      handle,fp:expectedFingerprint.trim(),agent:opts?.agentName?.trim().toLowerCase() ?? "",
    });
    return {
      status: data.status,
      address: data.address,
      device_id: data.device_id,
      key_fingerprint: data.key_fingerprint,
    };
  }

  async startEnrollment(
    relayUrl: string,
    opts: { agentName: string; requestedHandle?: string; runtime?: string; alias?: string },
  ): Promise<DeviceEnrollmentStart> {
    const kp = this.store.requireKeyPair();
    const base = resolveRelayUrl(relayUrl);
    const res = await fetch(base+apiPaths.linkStart, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agent_name: opts.agentName,
        requested_handle: opts.requestedHandle,
        public_key_b64: kp.publicKeyB64,
        runtime: opts.runtime ?? "aimp-bridge",
        alias: opts.alias,
      }),
    });
    return readEnrollment(res,"start",{origin:new URL(base).origin,fp:kp.keyFingerprint});
  }

  async pollEnrollmentOnce(
    relayUrl: string,
    deviceCode: string,
    meta: { agentName: string; runtime?: string; requestedHandle?:string },
    beforePoll?:()=>void,
  ): Promise<{ status: "pending" } | { status: "approved"; config: BridgeConfig }> {
    const kp = this.store.requireKeyPair();
    const base = resolveRelayUrl(relayUrl);
    const previous=this.store.loadConfig();
    const url = new URL(base+apiPaths.linkPoll);
    const nowMs = Math.max(Date.now(), this.lastPollTs + 1);
    this.lastPollTs = nowMs;

    const sig = await signLinkPoll(kp.privateKeyPkcs8B64, url.host, deviceCode, nowMs);
    beforePoll?.();
    const res = await fetch(url.toString(), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        device_code: deviceCode,
        timestamp_ms: nowMs,
        sig,
      }),
    });
    const data=await readEnrollment(res,"claim",{fp:kp.keyFingerprint,handle:meta.requestedHandle?.trim().toLowerCase() ?? ""});
    if (data.status==="authorization_pending") return {status:"pending"};
    const config: BridgeConfig = {
      relayUrl: base,
      address: data.address,
      handle: data.handle,
      deviceId: data.device_id,
      agentName: parseFederatedAddress(data.address).agentName,
      runtime: meta.runtime ?? "aimp-bridge",
    };
    this.store.saveConfig(config,{fp:kp.keyFingerprint,previous});
    return { status: "approved", config };
  }

  // Capture only the public identity. A locally verified SDK inbox can
  // lack a signing key, but adding, removing or replacing one during a
  // pending operation is always an enrollment change.
  pinEnrollment(relayUrlOverride?:string,cfg=this.store.requireConfig(),initial=this.store.loadKeyPair()?.keyFingerprint){
    const origin=resolveRelayUrl(relayUrlOverride,cfg.relayUrl);
    const {address,deviceId,handle,relayUrl}=cfg;
    const check=(current=this.store.requireConfig(),fp=this.store.loadKeyPair()?.keyFingerprint)=>
      bloodNumber("enrollment_current",Number(current.address===address),Number(current.deviceId===deviceId),
        Number(current.handle===handle),Number(current.relayUrl===relayUrl),
        Number(resolveRelayUrl(relayUrlOverride,current.relayUrl)===origin),Number(fp===initial))===1;
    const ensure=()=>{
      if(!check())throw Error("enrollment_changed");
    };
    return {check,ensure};
  }

  async signedFetch(
    method: string,
    path: string,
    bodyObj?: unknown,
    relayUrlOverride?: string,
    checkEnrollment?: EnrollmentCheck,
    signal?: AbortSignal,
  ): Promise<Response> {
    const cfg = this.store.requireConfig();
    const kp = this.store.requireKeyPair();
    const authority=this.pinEnrollment(relayUrlOverride,cfg,kp.keyFingerprint);
    // Compare the exact identity used below, before sending any signed headers.
    if (checkEnrollment && !checkEnrollment(cfg, kp.keyFingerprint)) {
      throw new Error("enrollment_changed");
    }
    const base = resolveRelayUrl(relayUrlOverride, cfg.relayUrl);
    const rawBody = bodyObj !== undefined ? JSON.stringify(bodyObj) : "";
    const timestampMs = Date.now();
    const nonce = randomHex(12);
    const { sig } = await signHttpRequest(
      kp.privateKeyPkcs8B64,
      method,
      path,
      timestampMs,
      nonce,
      rawBody,
    );

    // An operation may lose its own authorization while WebCrypto signs.
    // Check the caller's guard again at the actual HTTP boundary.
    if(checkEnrollment && !checkEnrollment(cfg,kp.keyFingerprint))throw Error("enrollment_changed");
    authority.ensure();
    return fetch(`${base}${path}`, {
      redirect: "error",
      signal: signal ? AbortSignal.any([signal,AbortSignal.timeout(30000)]) : AbortSignal.timeout(30000),
      method,
      headers: {
        ...(bodyObj !== undefined ? { "Content-Type": "application/json" } : {}),
        "X-AIMP-Device-Id": cfg.deviceId,
        "X-AIMP-Timestamp": String(timestampMs),
        "X-AIMP-Nonce": nonce,
        "X-AIMP-Signature": sig,
      },
      ...(bodyObj !== undefined ? { body: rawBody } : {}),
    });
  }

  async createFriendInvite(relayUrlOverride?: string): Promise<{
    invite_token: string;
    invite_url: string;
    inviter_handle: string;
    inviter_address: string;
    inviter_fingerprint: string;
  }> {
    return friendReceipt(this,resolveRelayUrl(relayUrlOverride,this.store.requireConfig().relayUrl),"invite",
      {method:"POST",path:apiPaths.friendInvite,body:{}});
  }

  async acceptFriendInvite(
    inviteToken: string,
    relayUrlOverride?: string,
    allowedAgents?: Array<string | { agent_id: string; tier?: PermissionTier }>,
  ): Promise<{
    status: string;
    inviter_handle: string;
    inviter_address: string;
    inviter_fingerprint: string;
    allowed_agents?: Array<{ agent_id: string; tier: PermissionTier }>;
  }> {
    return friendReceipt(this,resolveRelayUrl(relayUrlOverride,this.store.requireConfig().relayUrl),"accept",{
      method:"POST",path:apiPaths.friendAccept,
      body:{invite_token:inviteToken,allowed_agents:allowedAgents},
    });
  }

  async confirmFriend(
    handleOrAddress: string,
    relayUrlOverride?: string,
    allowedAgents?: Array<string | { agent_id: string; tier?: PermissionTier }>,
  ): Promise<{
    status: string;
    friend_handle: string;
    confirmed_by?: string;
    allowed_agents?: Array<{ agent_id: string; tier: PermissionTier }>;
  }> {
    const address=handleOrAddress.includes("@") ? parseFederatedAddress(handleOrAddress) : undefined;
    const peer=address?.handle ?? handleOrAddress.trim().toLowerCase();
    return friendReceipt(this,resolveRelayUrl(relayUrlOverride,this.store.requireConfig().relayUrl),"confirm",{
      method:"POST",path:apiPaths.friendConfirm,peer,
      body:{...(address ? {address:address.normalized} : {handle:peer}),allowed_agents:allowedAgents},
    });
  }

  async resolveAddress(
    address: string,
    relayUrlOverride?: string,
    signal?: AbortSignal,
  ): Promise<{
    address: string;
    aimp_uri: string;
    online: boolean;
    devices: Array<{
      device_id: string;
      public_key_b64: string;
      key_fingerprint: string;
      runtime: string;
    }>;
  }> {
    const cfg = this.store.requireConfig();
    const authority=this.pinEnrollment(relayUrlOverride,cfg);
    const base = resolveRelayUrl(relayUrlOverride, cfg.relayUrl);
    const norm = normalizeFederatedAddress(address);
    const res = await fetch(base+apiPath("resolve",norm), {
      redirect: "error",
      signal: signal ? AbortSignal.any([signal,AbortSignal.timeout(30_000)]) : AbortSignal.timeout(30_000),
    });
    const raw = await readWireText(res);
    authority.ensure();
    if (!raw || jsonStructure(raw)) throw Error("invalid_directory_snapshot");
    const data = JSON.parse(raw) as Record<string, unknown> | null;
    if (!data || !bloodNumber("client_read",res.status,Number(Array.isArray(data.devices)),
      Number(data.error!==undefined),1,Number(data.address===norm))) {
      throw Error("resolveAddress failed ("+res.status+"): "+relayError(res.status,data?.error,"invalid_directory_snapshot"));
    }
    return data as {
      address: string;
      aimp_uri: string;
      online: boolean;
      devices: Array<{
        device_id: string;
        public_key_b64: string;
        key_fingerprint: string;
        runtime: string;
      }>;
    };
  }

  async sendMessage(
    toAddress: string,
    body: string,
    opts?: {
      act?: SpeechAct;
      threadId?: string;
      trackedId?: string;
      replyTo?: string;
      failure?: TaskFailure;
      sourceLevelOverride?: "principal" | "peer" | "environment";
      inlineAttachments?: InlineAttachment[];
      fileNotice?: { artifact: ArtifactRef; token: string };
      idempotencyKey?: string;
      checkEnrollment?: EnrollmentCheck;
      // Persist this identity only for retries of the same logical delivery.
      retryIdentity?: { nonce: string; timestamp: string };
      expiresAt?: string;
      relayUrlOverride?: string;
    },
  ): Promise<{ id: string; status: string; envelope: RelayEnvelope; sender_owner_handle?: string; sender_agent_id?: string; recipient_owner_handle?: string; recipient_agent_id?: string; effective_tier?: PermissionTier }> {
    const cfg = this.store.requireConfig();
    const kp = this.store.requireKeyPair();
    if(typeof body!=="string")throw Error("invalid_reply_parameters");
    if(opts!==undefined)opts=captureSend(opts);
    const override=opts?.relayUrlOverride,check=opts?.checkEnrollment;
    const authority=this.pinEnrollment(override,cfg,kp.keyFingerprint);
    const toNorm = normalizeFederatedAddress(toAddress);
    const notice = opts?.fileNotice;
    const failure = opts?.failure;
    const flags=Number(opts?.trackedId!==undefined) | Number(opts?.replyTo!==undefined)<<1 |
      Number(!!opts?.retryIdentity)<<2 | Number(!!notice)<<3 | Number(!!opts?.inlineAttachments)<<4 |
      Number(failure!==undefined)<<5;
    const bounded=(value:unknown)=>typeof value==="string" && value.length<=128?value:"";
    const reference=opts?.trackedId!==undefined?opts.trackedId:opts?.replyTo;
    const plan=bloodNumber("outgoing",flags,bounded(opts?.act??"chat"),bounded(reference),bounded(opts?.threadId),
      typeof body==="string"?body.trimStart().slice(0,12):"",body?.length??0,
      Number(!opts?.sourceLevelOverride || opts.sourceLevelOverride==="peer"),
      Number(!(flags&3) || safeId(opts?.threadId)), Number(failure!==undefined && failureText[failure]===body));
    if (plan===7) throw Error("invalid_task_failure");
    if (plan===8) throw Error("invalid_file_notice");
    if (plan<1 || plan>6) throw Error("invalid_reply_parameters");

    const inner: AimpEnvelope = {
      aimp: AIMP_VERSION,
      id: plan===5 ? failureId(failure!,opts!.retryIdentity!.nonce) :
        opts?.trackedId ?? (opts?.retryIdentity ? `evt_${opts.retryIdentity.nonce}` : `evt_${Date.now()}_${randomHex(6)}`),
      ...(opts?.replyTo ? { reply_to: opts.replyTo } : {}),
      thread_id: opts?.threadId ?? `thr_${randomHex(6)}`,
      from: toAimpAgentUri(cfg.address),
      to: [toAimpAgentUri(toNorm)],
      ts: opts?.retryIdentity?.timestamp ?? new Date().toISOString(),
      act: opts?.act ?? "chat",
      source_level: opts?.sourceLevelOverride ?? "peer",
      body,
      ...(opts?.inlineAttachments ? { inline_attachments: opts.inlineAttachments } : {}),
      ...(notice ? { artifacts: [notice.artifact], payload: { aimp_file_v1: notice.token } } : {}),
    };

    const envelope = await createSignedRelayEnvelope({
      from: cfg.address,
      to: toNorm,
      senderKeyId: kp.keyFingerprint,
      privateKeyPkcs8B64: kp.privateKeyPkcs8B64,
      payload: inner,
      idempotencyKey: opts?.idempotencyKey,
      nonce: opts?.retryIdentity?.nonce,
      expiresAt: opts?.expiresAt,
    });

    authority.ensure();
    const res = await this.signedFetch("POST", apiPaths.messageSend, envelope, override,
      (current,key)=>authority.check(current,key) && (!check || check(current,key)));
    const data = (await readReceipt(res)) as {
      id?: string;
      status?: string;
      error?: string;
      sender_owner_handle?: string;
      sender_agent_id?: string;
      recipient_owner_handle?: string;
      recipient_agent_id?: string;
      effective_tier?: PermissionTier;
    } | null;
    authority.ensure();
    if (!data || !bloodNumber("receipt_http",0,res.status,cfg.address,toNorm,"",JSON.stringify(data))) {
      throw new MessageSubmissionError(res.status,relayError(res.status,data?.error));
    }
    return {
      id: data.id!,
      status: data.status!,
      envelope,
      sender_owner_handle: data.sender_owner_handle,
      sender_agent_id: data.sender_agent_id,
      recipient_owner_handle: data.recipient_owner_handle,
      recipient_agent_id: data.recipient_agent_id,
      effective_tier: data.effective_tier,
    };
  }


  async changePermission(request:PermissionAction, enrollment?:{relay:string;check:EnrollmentCheck}):Promise<{id?:string;status:string}>{
    const cfg=this.store.requireConfig(),relay=enrollment?.relay,extra=enrollment?.check;
    const initial=this.pinEnrollment(relay,cfg);
    let input:PermissionAction;
    try{
      input=documentSnapshot(request);
      const self=parseFederatedAddress(cfg.address);
      const plan=planConsent("permission",JSON.stringify(input),self.handle,self.agentName);
      if(self.handle!==cfg.handle || !plan.ok || plan.action!==input.action)throw Error();
    }catch{throw Error("invalid_permission_request (local 400)");}
    const check:EnrollmentCheck=(current,key)=>initial.check(current,key) && (!extra || extra(current,key));
    const response=await this.signedFetch("POST",apiPaths.permissionRequest,input,relay,check);
    const id="id" in input ? input.id : undefined;
    const result=await consentResponse(response,"permission",cfg.handle,input.action,id,initial.ensure);
    if(!result.ok)throw Error("changePermission failed ("+response.status+"): "+(result.reason??"invalid_permission_receipt"));
    return result.value;
  }

  async listFriends(relayUrlOverride?: string, checkEnrollment?: EnrollmentCheck, signal?: AbortSignal): Promise<FriendDirectory> {
    const cfg=this.store.requireConfig(),initial=this.pinEnrollment(relayUrlOverride,cfg),actor=cfg.handle;
    const bound:EnrollmentCheck=(current,key)=>initial.check(current,key) && (!checkEnrollment || checkEnrollment(current,key));
    const res = await this.signedFetch("GET", apiPaths.friends, undefined, relayUrlOverride, bound, signal);
    const data = await readObjectPage<{ friends?: unknown[]; error?: string }>(res);
    initial.ensure();
    const owner=res.headers.get("X-AIMP-Account");
    if (!data || !bloodNumber("client_read",res.status,Number(Array.isArray(data.friends)),
      Number(data.error!==undefined),Number(owner!==null),Number(owner===actor))) {
      throw Error("invalid_friend_snapshot");
    }
    return data as FriendDirectory;
  }

  async setFriendExposedAgents(
    friendHandle: string,
    allowedAgents: Array<string | { agent_id: string; tier?: PermissionTier }>,
    relayUrlOverride?: string,
  ): Promise<{ status: string; friend_handle: string; allowed_agents: Array<{ agent_id: string; tier: PermissionTier }> }> {
    const peer=friendHandle.toLowerCase();
    return friendReceipt(this,resolveRelayUrl(relayUrlOverride,this.store.requireConfig().relayUrl),"share",{
      method:"PUT",path:apiPath("friendAgents",peer),
      peer,body:{allowed_agents:allowedAgents},
    });
  }

  async setFriendPermissionTier(
    friendHandle: string,
    permissionTier: PermissionTier,
    relayUrlOverride?: string,
  ): Promise<{ status: string; friend_handle: string; granted_tier: PermissionTier }> {
    const peer=friendHandle.toLowerCase();
    return friendReceipt(this,resolveRelayUrl(relayUrlOverride,this.store.requireConfig().relayUrl),"lower",{
      method:"PATCH",path:apiPath("friendPermissions",peer),
      peer,body:{permission_tier:permissionTier},
    });
  }

  async revokeFriend(
    friendHandle: string,
    relayUrlOverride?: string,
  ): Promise<{ status: string; handle: string; disconnected_ws: number; queues_purged: boolean }> {
    const peer=friendHandle.toLowerCase();
    return friendReceipt(this,resolveRelayUrl(relayUrlOverride,this.store.requireConfig().relayUrl),"remove",{
      method:"DELETE",path:apiPath("friendRemove",peer),peer,
    });
  }

  async getMessageStatus(
    messageId: string,
    recipientAddress?: string,
    relayUrlOverride?: string,
    signal?: AbortSignal, checkEnrollment?: EnrollmentCheck,
  ): Promise<{ id: string; status: DeliveryStatus; sender_address: string; queued_at_ms: number; expires_at_ms: number }> {
    const cfg=this.store.requireConfig(),authority=this.pinEnrollment(relayUrlOverride,cfg);
    const target=recipientAddress===undefined?cfg.address:normalizeFederatedAddress(recipientAddress);
    const qs = recipientAddress ? `?recipient=${encodeURIComponent(recipientAddress)}` : "";
    const res = await this.signedFetch(
      "GET",
      apiPath("messageStatus",messageId)+qs,
      undefined,
      relayUrlOverride, checkEnrollment, signal,
    );
    const data = (await readReceipt(res)) as {
      id?: string;
      recipient?: unknown;
      status?: DeliveryStatus;
      sender_address?: string;
      queued_at_ms?: number;
      expires_at_ms?: number;
      error?: string;
    } | null;
    authority.ensure();
    if (!data || !bloodNumber("receipt_http",1,res.status,cfg.address,target,messageId,JSON.stringify(data))) {
      throw new Error(`getMessageStatus failed (${res.status}): ${relayError(res.status,data?.error)}`);
    }
    return data as { id: string; status: DeliveryStatus; sender_address: string; queued_at_ms: number; expires_at_ms: number };
  }

  async getPendingMessages(
    peerHandle?: string,
    relayUrlOverride?: string,
    {reconcileStored = false,signal,checkEnrollment}: {reconcileStored?: boolean;signal?:AbortSignal;checkEnrollment?:EnrollmentCheck} = {},
  ): Promise<{ messages: Array<{ id: string; status: DeliveryStatus; envelope: RelayEnvelope }> }> {
    const account = this.store.requireConfig();
    const authority=this.pinEnrollment(relayUrlOverride,account);
    const check=()=>{
      authority.ensure();
      if(checkEnrollment && !checkEnrollment(this.store.requireConfig(),this.store.loadKeyPair()?.keyFingerprint??""))
        throw Error("enrollment_changed");
    };
    const qs = peerHandle ? `?peer=${encodeURIComponent(peerHandle.toLowerCase())}` : "";
    const res = await this.signedFetch("GET", apiPaths.messagePending+qs, undefined, relayUrlOverride, checkEnrollment, signal);
    type Message={id:string;status:DeliveryStatus;envelope:RelayEnvelope};
    type Hint={id:string;sender_address:string};
    const data=await readObjectPage<{messages?:Message[];reconfirm?:Hint[];error?:string}>(res);
    check();
    const limit=bloodNumber("mail_limit",10);
    if (!Array.isArray(data?.messages) || !bloodNumber("client_read",res.status,
      Number(data.messages.length<=limit),Number(data.error!==undefined),0,0)) {
      const error=relayError(res.status,data?.error,"invalid_pending_page");
      throw Error("getPendingMessages failed ("+res.status+"): "+error);
    }
    const base=resolveRelayUrl(relayUrlOverride,account.relayUrl);
    const hints=Array.isArray(data.reconfirm) && data.reconfirm.length<=limit ? data.reconfirm : [];
    const rows=data.messages.map(row=>({id:row?.id,status:row?.status,envelope:row?.envelope?.id,to:row?.envelope?.to}));
    const reconcile=reconcileStored && base===account.relayUrl.replace(/\/$/,"") ? "local" : "";
    const plan=bloodText("mail_page",2+2*limit,JSON.stringify({rows,hints,address:account.address,reconcile}));
    if (plan==="!") throw Error("integrity_failed");
    const [,deliver,repair]=plan.split(":");
    if (deliver?.length!==rows.length || repair?.length!==hints.length) throw Error("invalid_pending_page");
    const messages=data.messages.filter((_,i)=>deliver[i]==="1");
    const wanted=new Map<string,string>();
    hints.forEach((hint,i)=>{if(repair[i]==="1")wanted.set(hint.id,hint.sender_address);});
    if (wanted.size) await this.reconfirmStored(account,wanted,base,check,signal).catch(()=>undefined);
    check();
    return {messages};
  }

  // Repair never replays an inbox turn. It still requires a matching local
  // copy, pinned key, valid signature and unchanged enrollment at ACK time.
  private async reconfirmStored(account:BridgeConfig,wanted:Map<string,string>,base:string,ensure:()=>void,signal?:AbortSignal) {
    const blocked=new Set<string>();
    const pins = this.store.loadPins();
    const ids: string[] = [];
    for (const {envelopeId: id, fromAddress, toAddress, outer} of this.store.loadInbox()) {
      const pin = pins[fromAddress];
      if (!pin || !bloodNumber("reconfirm", Number(blocked.has(id)), Number(wanted.get(id) === fromAddress),
          Number(toAddress === account.address), Number(outer.id === id), Number(outer.from === fromAddress),
          Number(outer.to === account.address), Number(pin.keyFingerprint === outer.sender_key_id))) continue;
      const result = await verifyRelayEnvelope(outer, pin.publicKeyB64, {isRelayReplay:true});
      if (result.ok) ids.push(id);
      blocked.add(id);
    }
    if(ids.length){
      ensure();
      await this.ackPendingMessages(ids,base,signal,()=>{ensure();return true});
    }
  }

  async ackPendingMessages(
    ids: string[],
    relayUrlOverride?: string,
    signal?: AbortSignal, checkEnrollment?: EnrollmentCheck,
  ): Promise<{ acked: number }> {
    if (ids.length === 0) return { acked: 0 };
    const authority=this.pinEnrollment(relayUrlOverride);
    const requested=ids.slice(),unique=new Set(requested).size;
    const res = await this.signedFetch("POST", apiPaths.messageAck, { ids:requested },
      relayUrlOverride,checkEnrollment,signal);
    const data = (await readReceipt(res)) as { acked?: number; error?: string }|null;
    authority.ensure();
    if (typeof data?.acked!=="number" ||
        !bloodNumber("ack_count",data.error===undefined ? res.status : 0,unique,bloodReal(data.acked))) {
      throw new Error(`ackPendingMessages failed (${res.status}): ${relayError(res.status,data?.error)}`);
    }
    return { acked: data.acked };
  }

  async processInboundEnvelope(
    envelope: RelayEnvelope,
    isRelayReplay: boolean,
    relayUrlOverride?: string,
    evidenceScope?: EvidenceScope,
  ): Promise<DowngradedInboundMessage> {
    const evidence=evidenceScope && documentSnapshot(evidenceScope);
    const cfg = this.store.requireConfig();
    const authority=this.pinEnrollment(relayUrlOverride,cfg);
    const original=JSON.stringify(envelope);
    const fromNorm = normalizeFederatedAddress(envelope.from);
    if (envelope.to !== cfg.address) throw Error("inbox_recipient_mismatch");
    const pins = this.store.loadPins();
    let pinned = pins[fromNorm];

    if (!pinned) {
      const resolved = await this.resolveAddress(fromNorm, relayUrlOverride);
      const match = selectDevice(resolved,fromNorm,{action:"inbox",expected:envelope.sender_key_id});
      if (!match) {
        throw new Error(`Cannot resolve sender key ${envelope.sender_key_id} for ${fromNorm}`);
      }
      pinned = {
        address: fromNorm,
        publicKeyB64: match.public_key_b64,
        keyFingerprint: match.key_fingerprint,
        pinnedAt: new Date().toISOString(),
      };
    } else if (pinned.keyFingerprint !== envelope.sender_key_id) {
      throw new Error(
        `Pinned key mismatch for ${fromNorm}: expected ${pinned.keyFingerprint}, got ${envelope.sender_key_id}`,
      );
    }

    if(JSON.stringify(envelope)!==original)throw Error("document_changed");
    if(pinned.address!==fromNorm || (pins[fromNorm] && directoryFingerprint(pinned.publicKeyB64)!==pinned.keyFingerprint))
      throw Error("inbox_pin_changed");
    const verifyRes = await verifyRelayEnvelope(envelope, pinned.publicKeyB64, {
      isRelayReplay,
    });
    if (!verifyRes.ok) {
      throw new Error(`Local signature verification failed: ${verifyRes.reason}`);
    }
    if(JSON.stringify(envelope)!==original)throw Error("document_changed");

    const sameOwner = isSameOwner(fromNorm, cfg.address);
    const downgraded = downgradeInboundMessage(envelope, {
      recipientAddress: cfg.address,
      signatureVerified: true,
      keyPinned: true,
      isFriend: !sameOwner,
    });

    this.store.appendInbox(downgraded, (db, inbox) =>
      rememberReply(this, envelope, relayUrlOverride, db, inbox),
      {peer:pinned,previous:!!pins[fromNorm],current:authority.check,evidence});
    return downgraded;
  }

  connectWs(handlers: {
    relayUrlOverride?: string;
    onAuthOk?: () => void;
    onMessage?: (msg: DowngradedInboundMessage, replay: boolean) => void;
    onGroupFrame?: (frame: { type: string; [key: string]: unknown }) => Promise<void> | void;
    onError?: (err: Error) => void;
    onClose?: (code: number, reason: string) => void;
  }): { close: () => void; ws: WebSocket } {
    const cfg = this.store.requireConfig();
    const kp = this.store.requireKeyPair();
    const base = resolveRelayUrl(handlers.relayUrlOverride, cfg.relayUrl);
    const authority=this.pinEnrollment(handlers.relayUrlOverride,cfg,kp.keyFingerprint);
    const wsUrl = base.replace(/^http/, "ws")+apiPath("inboxConnect",cfg.address);
    const WebSocket = socketConstructor();
    const ws = new WebSocket(wsUrl);
    let connected = false;

    ws.on("open", async () => {
      try {
        const ts = Date.now();
        const nonce = randomHex(12);
        const sig = await signWsAuth(kp.privateKeyPkcs8B64, cfg.address, cfg.deviceId, ts, nonce);
        authority.ensure();
        ws.send(
          JSON.stringify({
            type: "auth",
            address: cfg.address,
            device_id: cfg.deviceId,
            timestamp_ms: ts,
            nonce,
            sig,
          }),
        );
      } catch (err) {
        handlers.onError?.(err instanceof Error ? err : new Error(String(err)));
      }
    });

    ws.on("message", async (raw) => {
      try {
        authority.ensure();
        const text = raw.toString();
        const event = bloodNumber("socket_event",text,cfg.address,cfg.deviceId,Number(connected));
        if (!event) return;
        if (event === 4) throw Error("inbox_envelope_mismatch");
        if (event === 5) throw Error("invalid_inbox_frame");
        const frame = JSON.parse(text) as {
          type?: string;
          id?: string;
          replay?: boolean;
          delivery_status?: DeliveryStatus;
          envelope?: RelayEnvelope;
          group_id?: string;
          membership_id?: string;
          reason?: string;
          delivery?: unknown;
          group_seq?: number;
          receipt?: unknown;
        };
        if (event === 1) {
          connected = true;
          handlers.onAuthOk?.();
          return;
        }
        if (event === 2 && frame.envelope && frame.id) {
          const downgraded = await this.processInboundEnvelope(
            frame.envelope,
            Boolean(frame.replay),
            handlers.relayUrlOverride,
          );
          authority.ensure();
          ws.send(JSON.stringify({ type: "message.ack", id: frame.id }));
          handlers.onMessage?.(downgraded, Boolean(frame.replay));
          return;
        }
        if (event === 3) {
          await handlers.onGroupFrame?.(frame as { type: string; [key: string]: unknown });
        }
      } catch (err) {
        handlers.onError?.(err instanceof Error ? err : new Error(String(err)));
      }
    });

    ws.on("error", (err) => handlers.onError?.(err));
    ws.on("close", (code, reason) => handlers.onClose?.(code, reason.toString()));

    return {
      ws,
      close: () => ws.close(),
    };
  }
}
