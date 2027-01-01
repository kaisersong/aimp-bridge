import type { BilateralRequest, PermissionAction, PermissionRequest } from "./permissions.ts";
import WebSocket from "ws";
import { requestId, textThread } from "./reply-wire.ts";
import { failureId, failureText, type TaskFailure } from "./task-failure.ts";
import { rememberReply } from "./reply-reader.ts";
import {
  createSignedRelayEnvelope,
  downgradeInboundMessage,
  generateEd25519KeyPair,
  isSameOwner,
  normalizeFederatedAddress,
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
import type { BridgeConfig, BridgeStore, OwnerCredentials } from "./store.ts";

type EnrollmentCheck = (config: BridgeConfig, keyFingerprint: string) => boolean;

export const DEFAULT_RELAY_URL = "https://relay.aimp.space";

export class MessageSubmissionError extends Error {
  constructor(readonly status: number, readonly code: string) {
    super(`sendMessage failed (${status}): ${code}`);
  }
}

/**
 * Resolve Relay URL with precedence:
 *   1. Explicit --relay flag
 *   2. AIMP_RELAY_URL environment variable
 *   3. Saved local config relayUrl
 *   4. Default live AIMP Network Relay (https://relay.aimp.space)
 */
export function resolveRelayUrl(flagValue?: string, savedUrl?: string): string {
  const chosen = flagValue?.trim() || process.env.AIMP_RELAY_URL?.trim() || savedUrl?.trim() || DEFAULT_RELAY_URL;
  return chosen.replace(/\/$/, "");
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
    this.store.saveKeyPair(kp);
    return kp;
  }

  async requestEmailCode(handle:string, email:string, relayUrl?:string, inviteCode?:string):Promise<string> {
    const base=resolveRelayUrl(relayUrl,this.store.loadOwnerCredentials()?.relayUrl);
    const res=await fetch(base+"/aimp/v1/users/email-code",{
      method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({handle,email,invite_code:inviteCode}),
    });
    const data=await res.json() as {challenge_id?:string;error?:string};
    if(!res.ok||!data.challenge_id) throw new Error(data.error??"email_delivery_unavailable");
    return data.challenge_id;
  }

  async registerOwner(
    handle: string,
    opts?: { email?: string; relayUrl?: string; inviteCode?: string; challenge_id?:string;email_code?:string },
  ): Promise<OwnerCredentials> {
    const relayUrl = resolveRelayUrl(opts?.relayUrl, this.store.loadOwnerCredentials()?.relayUrl);
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (opts?.inviteCode) {
      headers["X-Invite-Code"] = opts.inviteCode;
    }
    const res = await fetch(`${relayUrl}/aimp/v1/owners/register`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        handle: handle.trim().toLowerCase(),
        challenge_id:opts?.challenge_id,email_code:opts?.email_code,
        ...(opts?.email ? { email: opts.email.trim().toLowerCase() } : {}),
        ...(opts?.inviteCode ? { invite_code: opts.inviteCode } : {}),
      }),
    });
    const data = (await res.json()) as {
      handle?: string;
      domain?: string;
      owner_token?: string;
      error?: string;
    };
    if (!res.ok || !data.handle || !data.owner_token || !data.domain) {
      throw new Error(`registerOwner failed (${res.status}): ${data.error ?? JSON.stringify(data)}`);
    }
    const creds: OwnerCredentials = {
      relayUrl,
      handle: data.handle,
      domain: data.domain,
      ownerToken: data.owner_token,
      savedAt: new Date().toISOString(),
    };
    this.store.saveOwnerCredentials(creds);
    return creds;
  }

  async getLinkRequest(userCode: string, relayUrl?: string): Promise<LinkRequestMetadata> {
    const base = resolveRelayUrl(relayUrl, this.store.loadOwnerCredentials()?.relayUrl);
    const res = await fetch(`${base}/aimp/v1/device-links/${encodeURIComponent(userCode.trim().toUpperCase())}`);
    const data = (await res.json()) as LinkRequestMetadata & { error?: string };
    if (!res.ok) {
      throw new Error(`getLinkRequest failed (${res.status}): ${data.error ?? JSON.stringify(data)}`);
    }
    return data;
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
      `${relayUrl}/aimp/v1/device-links/${encodeURIComponent(userCode.trim().toUpperCase())}/approve`,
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
    const data = (await res.json()) as {
      status?: string;
      address?: string;
      device_id?: string;
      key_fingerprint?: string;
      error?: string;
    };
    if (!res.ok || data.status !== "approved" || !data.address || !data.device_id || !data.key_fingerprint) {
      throw new Error(`approveLinkRequest failed (${res.status}): ${data.error ?? JSON.stringify(data)}`);
    }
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
    const res = await fetch(`${base}/aimp/v1/link/device-requests`, {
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
    const data = (await res.json()) as DeviceEnrollmentStart & { error?: string };
    if (!res.ok) {
      throw new Error(`startEnrollment failed (${res.status}): ${data.error ?? JSON.stringify(data)}`);
    }
    return data;
  }

  async pollEnrollmentOnce(
    relayUrl: string,
    deviceCode: string,
    meta: { agentName: string; runtime?: string },
  ): Promise<{ status: "pending" } | { status: "approved"; config: BridgeConfig }> {
    const kp = this.store.requireKeyPair();
    const base = resolveRelayUrl(relayUrl);
    const url = new URL(`${base}/aimp/v1/link/device-requests/poll`);
    const nowMs = Math.max(Date.now(), this.lastPollTs + 1);
    this.lastPollTs = nowMs;

    const sig = await signLinkPoll(kp.privateKeyPkcs8B64, url.host, deviceCode, nowMs);
    const res = await fetch(url.toString(), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        device_code: deviceCode,
        timestamp_ms: nowMs,
        sig,
      }),
    });
    const data = (await res.json()) as {
      status?: string;
      address?: string;
      handle?: string;
      device_id?: string;
      error?: string;
    };
    if (res.status === 202 || data.status === "authorization_pending") {
      return { status: "pending" };
    }
    if (!res.ok || data.status !== "approved" || !data.address || !data.device_id || !data.handle) {
      throw new Error(`pollEnrollment failed (${res.status}): ${data.error ?? JSON.stringify(data)}`);
    }

    const config: BridgeConfig = {
      relayUrl: base,
      address: data.address,
      handle: data.handle,
      deviceId: data.device_id,
      agentName: meta.agentName,
      runtime: meta.runtime ?? "aimp-bridge",
    };
    this.store.saveConfig(config);
    return { status: "approved", config };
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
    const res = await this.signedFetch("POST", "/aimp/v1/friends/invites", {}, relayUrlOverride);
    const data = (await res.json()) as Record<string, unknown>;
    if (!res.ok) {
      throw new Error(`createFriendInvite failed (${res.status}): ${JSON.stringify(data)}`);
    }
    return data as {
      invite_token: string;
      invite_url: string;
      inviter_handle: string;
      inviter_address: string;
      inviter_fingerprint: string;
    };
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
    const res = await this.signedFetch(
      "POST",
      "/aimp/v1/friends/accept",
      {
        invite_token: inviteToken,
        ...(allowedAgents !== undefined ? { allowed_agents: allowedAgents } : {}),
      },
      relayUrlOverride,
    );
    const data = (await res.json()) as Record<string, unknown>;
    if (!res.ok) {
      throw new Error(`acceptFriendInvite failed (${res.status}): ${JSON.stringify(data)}`);
    }
    const result = data as {
      status: string;
      inviter_handle: string;
      inviter_address: string;
      inviter_fingerprint: string;
    };
    const resolved = await this.resolveAddress(result.inviter_address, relayUrlOverride);
    const matched = resolved.devices.find((d) => d.key_fingerprint === result.inviter_fingerprint);
    if (matched) {
      this.store.pinPeer({
        address: result.inviter_address,
        publicKeyB64: matched.public_key_b64,
        keyFingerprint: matched.key_fingerprint,
        pinnedAt: new Date().toISOString(),
      });
    }
    return result;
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
    const payload = {
      ...(handleOrAddress.includes("@") ? { address: handleOrAddress } : { handle: handleOrAddress }),
      ...(allowedAgents !== undefined ? { allowed_agents: allowedAgents } : {}),
    };
    const res = await this.signedFetch("POST", "/aimp/v1/friends/confirm", payload, relayUrlOverride);
    const data = (await res.json()) as Record<string, unknown>;
    if (!res.ok) {
      throw new Error(`confirmFriend failed (${res.status}): ${JSON.stringify(data)}`);
    }
    return data as { status: string; friend_handle: string; confirmed_by?: string };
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
    const base = resolveRelayUrl(relayUrlOverride, cfg.relayUrl);
    const norm = normalizeFederatedAddress(address);
    const res = await fetch(`${base}/aimp/v1/directory/resolve/${encodeURIComponent(norm)}`, {
      redirect: "error",
      signal: signal ? AbortSignal.any([signal,AbortSignal.timeout(30_000)]) : AbortSignal.timeout(30_000),
    });
    const data = (await res.json()) as Record<string, unknown>;
    if (!res.ok) {
      throw new Error(`resolveAddress failed (${res.status}): ${JSON.stringify(data)}`);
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
    const toNorm = normalizeFederatedAddress(toAddress);
    const notice = opts?.fileNotice;
    const failure = opts?.failure;
    if (failure !== undefined && (!opts?.replyTo || !opts.retryIdentity ||
        opts.act !== "deliver" || failureText[failure] !== body)) throw Error("invalid_task_failure");
    if (notice && (opts.act !== "deliver" || opts.inlineAttachments)) throw Error("invalid_file_notice");
    if (opts?.trackedId !== undefined || opts?.replyTo !== undefined) {
      const sending = opts.trackedId !== undefined;
      const ref = sending ? opts.trackedId : opts.replyTo;
      if (typeof ref !== "string" || !requestId.test(ref) || notice || opts.inlineAttachments ||
          !textThread(opts.threadId, body) || !body.trim() || body.length > 4000 ||
          (opts.sourceLevelOverride && opts.sourceLevelOverride !== "peer") ||
          (sending && (opts.replyTo !== undefined || opts.retryIdentity)) ||
          !(sending ? ["chat","inform","propose"] : ["chat","inform","deliver"]).includes(opts.act ?? "chat"))
        throw Error("invalid_reply_parameters");
    }

    const inner: AimpEnvelope = {
      aimp: "1.0",
      id: failure !== undefined ? failureId(failure,opts!.retryIdentity!.nonce) :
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

    const res = await this.signedFetch("POST", "/aimp/v1/messages", envelope, opts?.relayUrlOverride, opts?.checkEnrollment);
    const data = (await res.json().catch(() => null)) as {
      id?: string;
      status?: string;
      error?: string;
      sender_owner_handle?: string;
      sender_agent_id?: string;
      recipient_owner_handle?: string;
      recipient_agent_id?: string;
      effective_tier?: PermissionTier;
    } | null;
    if (!res.ok || typeof data?.id !== "string" || !data.id || typeof data.status !== "string" || !data.status) {
      throw new MessageSubmissionError(res.status, data?.error ?? "invalid_receipt");
    }
    return {
      id: data.id,
      status: data.status,
      envelope,
      sender_owner_handle: data.sender_owner_handle,
      sender_agent_id: data.sender_agent_id,
      recipient_owner_handle: data.recipient_owner_handle,
      recipient_agent_id: data.recipient_agent_id,
      effective_tier: data.effective_tier,
    };
  }


  async changePermission(input:PermissionAction, enrollment?:{relay:string;check:EnrollmentCheck}):Promise<{id?:string;status:string}>{
    const response=await this.signedFetch("POST","/aimp/v1/permission-requests",input,enrollment?.relay,enrollment?.check);
    const result=await response.json() as {id?:string;status:string;error?:string};
    if(!response.ok) throw new Error(`changePermission failed (${response.status}): ${result.error}`);
    return result;
  }

  async listFriends(relayUrlOverride?: string, checkEnrollment?: EnrollmentCheck, signal?: AbortSignal): Promise<FriendDirectory> {
    const res = await this.signedFetch("GET", "/aimp/v1/friends", undefined, relayUrlOverride, checkEnrollment, signal);
    const data = (await res.json()) as { friends?: unknown[]; error?: string };
    if (checkEnrollment && (res.status !== 200 || data.error !== undefined)) {
      throw new Error("invalid_friend_snapshot");
    }
    if (!res.ok || !Array.isArray(data.friends)) {
      throw new Error(`listFriends failed (${res.status}): ${data.error ?? JSON.stringify(data)}`);
    }
    return data as FriendDirectory;
  }

  async setFriendExposedAgents(
    friendHandle: string,
    allowedAgents: Array<string | { agent_id: string; tier?: PermissionTier }>,
    relayUrlOverride?: string,
  ): Promise<{ status: string; friend_handle: string; allowed_agents: Array<{ agent_id: string; tier: PermissionTier }> }> {
    const res = await this.signedFetch(
      "PUT",
      `/aimp/v1/friends/${encodeURIComponent(friendHandle.toLowerCase())}/agents`,
      { allowed_agents: allowedAgents },
      relayUrlOverride,
    );
    const data = (await res.json()) as { status?: string; friend_handle?: string; allowed_agents?: Array<{ agent_id: string; tier: PermissionTier }>; error?: string };
    if (!res.ok || data.status !== "updated") {
      throw new Error(`setFriendExposedAgents failed (${res.status}): ${data.error ?? JSON.stringify(data)}`);
    }
    return data as { status: string; friend_handle: string; allowed_agents: Array<{ agent_id: string; tier: PermissionTier }> };
  }

  async setFriendPermissionTier(
    friendHandle: string,
    permissionTier: PermissionTier,
    relayUrlOverride?: string,
  ): Promise<{ status: string; friend_handle: string; granted_tier: PermissionTier }> {
    const res = await this.signedFetch(
      "PATCH",
      `/aimp/v1/friends/${encodeURIComponent(friendHandle.toLowerCase())}/permissions`,
      { permission_tier: permissionTier },
      relayUrlOverride,
    );
    const data = (await res.json()) as {
      status?: string;
      friend_handle?: string;
      granted_tier?: PermissionTier;
      error?: string;
    };
    if (!res.ok || data.status !== "updated") {
      throw new Error(`setFriendPermissionTier failed (${res.status}): ${data.error ?? JSON.stringify(data)}`);
    }
    return data as { status: string; friend_handle: string; granted_tier: PermissionTier };
  }

  async revokeFriend(
    friendHandle: string,
    relayUrlOverride?: string,
  ): Promise<{ status: string; handle: string; disconnected_ws: number; queues_purged: boolean }> {
    const res = await this.signedFetch(
      "DELETE",
      `/aimp/v1/friends/${encodeURIComponent(friendHandle.toLowerCase())}`,
      undefined,
      relayUrlOverride,
    );
    const data = (await res.json()) as {
      status?: string;
      handle?: string;
      disconnected_ws?: number;
      queues_purged?: boolean;
      error?: string;
    };
    if (!res.ok || data.status !== "removed") {
      throw new Error(`revokeFriend failed (${res.status}): ${data.error ?? JSON.stringify(data)}`);
    }
    return data as { status: string; handle: string; disconnected_ws: number; queues_purged: boolean };
  }

  async getMessageStatus(
    messageId: string,
    recipientAddress?: string,
    relayUrlOverride?: string,
    signal?: AbortSignal, checkEnrollment?: EnrollmentCheck,
  ): Promise<{ id: string; status: DeliveryStatus; sender_address: string; queued_at_ms: number; expires_at_ms: number }> {
    const qs = recipientAddress ? `?recipient=${encodeURIComponent(recipientAddress)}` : "";
    const res = await this.signedFetch(
      "GET",
      `/aimp/v1/messages/${encodeURIComponent(messageId)}/status${qs}`,
      undefined,
      relayUrlOverride, checkEnrollment, signal,
    );
    const data = (await res.json()) as {
      id?: string;
      status?: DeliveryStatus;
      sender_address?: string;
      queued_at_ms?: number;
      expires_at_ms?: number;
      error?: string;
    };
    if (!res.ok || !data.id || !data.status) {
      throw new Error(`getMessageStatus failed (${res.status}): ${data.error ?? JSON.stringify(data)}`);
    }
    return data as { id: string; status: DeliveryStatus; sender_address: string; queued_at_ms: number; expires_at_ms: number };
  }

  async getPendingMessages(
    peerHandle?: string,
    relayUrlOverride?: string,
    {reconcileStored = false,signal,checkEnrollment}: {reconcileStored?: boolean;signal?:AbortSignal;checkEnrollment?:EnrollmentCheck} = {},
  ): Promise<{ messages: Array<{ id: string; status: DeliveryStatus; envelope: RelayEnvelope }> }> {
    const account = reconcileStored ? this.store.requireConfig() : undefined;
    const qs = peerHandle ? `?peer=${encodeURIComponent(peerHandle.toLowerCase())}` : "";
    const res = await this.signedFetch("GET", `/aimp/v1/messages/pending${qs}`, undefined, relayUrlOverride, checkEnrollment, signal);
    const data = (await res.json()) as {
      messages?: Array<{ id: string; status: DeliveryStatus; envelope: RelayEnvelope }>;
      reconfirm?: unknown;
      error?: string;
    };
    if (!res.ok || !Array.isArray(data.messages)) {
      throw new Error(`getPendingMessages failed (${res.status}): ${data.error ?? JSON.stringify(data)}`);
    }
    if (account && Array.isArray(data.reconfirm) && data.reconfirm.length && data.reconfirm.length <= 100) {
      // Receipt repair is independent of receiving the current page. A lost
      // ACK will be requested again, without replaying an inbox event or turn.
      await this.reconfirmStored(account, data.reconfirm, data.messages.map(m => m.id), relayUrlOverride)
        .catch(() => undefined);
    }
    return { messages: data.messages };
  }

  private async reconfirmStored(account: BridgeConfig, candidates: unknown[], queued: string[], override?: string) {
    const base = resolveRelayUrl(override, account.relayUrl);
    if (base !== account.relayUrl.replace(/\/$/, "")) return;
    const blocked = new Set(queued);
    const wanted = new Map<string, string>();
    for (const item of candidates) {
      if (!item || typeof item !== "object") continue;
      const {id, sender_address} = item as Record<string, unknown>;
      if (typeof id !== "string" || !/^msg_[0-9]+_[a-z0-9]+$/.test(id) || id.length > 128) continue;
      if (wanted.has(id)) blocked.add(id);
      if (typeof sender_address === "string") wanted.set(id, sender_address);
    }
    const pins = this.store.loadPins();
    const ids: string[] = [];
    for (const {envelopeId: id, fromAddress, toAddress, outer} of this.store.loadInbox()) {
      if (blocked.has(id) || !wanted.has(id) || wanted.get(id) !== fromAddress || toAddress !== account.address ||
          outer.id !== id || outer.from !== fromAddress || outer.to !== account.address) continue;
      const pin = pins[fromAddress];
      if (!pin || pin.keyFingerprint !== outer.sender_key_id) continue;
      const result = await verifyRelayEnvelope(outer, pin.publicKeyB64, {isRelayReplay:true});
      if (result.ok) ids.push(id);
      blocked.add(id);
    }
    const current = this.store.requireConfig();
    if (ids.length && current.address === account.address && current.deviceId === account.deviceId &&
        current.relayUrl === account.relayUrl) await this.ackPendingMessages(ids, base);
  }

  async ackPendingMessages(
    ids: string[],
    relayUrlOverride?: string,
    signal?: AbortSignal, checkEnrollment?: EnrollmentCheck,
  ): Promise<{ acked: number }> {
    if (ids.length === 0) return { acked: 0 };
    const res = await this.signedFetch("POST", "/aimp/v1/messages/pending/ack", { ids }, relayUrlOverride, checkEnrollment, signal);
    const data = (await res.json()) as { acked?: number; error?: string };
    if (!res.ok || typeof data.acked !== "number") {
      throw new Error(`ackPendingMessages failed (${res.status}): ${data.error ?? JSON.stringify(data)}`);
    }
    return { acked: data.acked };
  }

  async processInboundEnvelope(
    envelope: RelayEnvelope,
    isRelayReplay: boolean,
    relayUrlOverride?: string,
  ): Promise<DowngradedInboundMessage> {
    const cfg = this.store.requireConfig();
    const fromNorm = normalizeFederatedAddress(envelope.from);
    if (envelope.to !== cfg.address) throw Error("inbox_recipient_mismatch");
    const pins = this.store.loadPins();
    let pinned = pins[fromNorm];

    if (!pinned) {
      const resolved = await this.resolveAddress(fromNorm, relayUrlOverride);
      const match = resolved.devices.find((d) => d.key_fingerprint === envelope.sender_key_id);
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

    const verifyRes = await verifyRelayEnvelope(envelope, pinned.publicKeyB64, {
      isRelayReplay,
    });
    if (!verifyRes.ok) {
      throw new Error(`Local signature verification failed: ${verifyRes.reason}`);
    }
    if (this.store.requireConfig().deviceId !== cfg.deviceId) throw Error("enrollment_changed");
    if (!pins[fromNorm]) this.store.pinPeer(pinned);

    const sameOwner = isSameOwner(fromNorm, cfg.address);
    const downgraded = downgradeInboundMessage(envelope, {
      recipientAddress: cfg.address,
      signatureVerified: true,
      keyPinned: true,
      isFriend: !sameOwner,
    });

    this.store.appendInbox(downgraded, (db, inbox) =>
      rememberReply(this, envelope, relayUrlOverride, db, inbox));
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
    const wsUrl = `${base.replace(/^http/, "ws")}/aimp/v1/ws/${encodeURIComponent(cfg.address)}`;
    const ws = new WebSocket(wsUrl);

    ws.on("open", async () => {
      try {
        const ts = Date.now();
        const nonce = randomHex(12);
        const sig = await signWsAuth(kp.privateKeyPkcs8B64, cfg.address, cfg.deviceId, ts, nonce);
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
        const frame = JSON.parse(raw.toString()) as {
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
        if (frame.type === "auth.ok") {
          handlers.onAuthOk?.();
          return;
        }
        if (frame.type === "message.new" && frame.envelope && frame.id) {
          if (frame.envelope.id !== frame.id) throw Error("inbox_envelope_mismatch");
          if (frame.delivery_status === "held_for_review" || frame.delivery_status === "expired") return;
          const downgraded = await this.processInboundEnvelope(
            frame.envelope,
            Boolean(frame.replay),
            handlers.relayUrlOverride,
          );
          ws.send(JSON.stringify({ type: "message.ack", id: frame.id }));
          handlers.onMessage?.(downgraded, Boolean(frame.replay));
          return;
        }
        if (frame.type === "group.message" || frame.type === "group.purge") {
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
