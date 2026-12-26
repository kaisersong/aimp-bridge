/**
 * Shared protocol types for AIMP Cloud Relay (Phase 0)
 * Strictly aligned with AIMP v3.3 (spec/aimp/v3.3) and AMP-inspired transport security.
 */

export const AIMP_RELAY_VERSION = "0.1-draft" as const;
export const AIMP_VERSION = "1.0" as const;
export const AIMP_CONTENT_TYPE = "application/aimp+json" as const;
export const MAX_ENVELOPE_BYTES = 256 * 1024; // 256 KiB hard limit in Phase 1
export const MAX_OFFLINE_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
export const MAX_MAILBOX_MESSAGES = 1000;

export type SourceLevel = "principal" | "peer" | "environment";
export type Irreversibility = "reversible" | "costly-reversible" | "irreversible";
export type TrustLabel = "same-owner" | "external" | "untrusted";

export type PermissionTier = "L1" | "L2" | "L3";
export type PermissionTierName =
  | "read_only_qa"
  | "collaborative_proposal"
  | "approval_gated_exec";

export const DEFAULT_FRIEND_PERMISSION_TIER: PermissionTier = "L1";
export const PERMISSION_TIER_NAMES: Record<PermissionTier, PermissionTierName> = {
  L1: "read_only_qa",
  L2: "collaborative_proposal",
  L3: "approval_gated_exec",
};

export type DeliveryStatus = "delivered" | "waiting" | "held_for_review" | "expired";
export type MessageIntentCategory =
  | "discussion"
  | "proposal"
  | "execution_intent"
  | "forbidden_approval";

export interface InlineAttachment {
  name: string;
  media_type: string;
  content_b64: string;
  sha256: string;
  byte_length?: number;
}


export type SpeechAct =
  | "chat"
  | "inform"
  | "request"
  | "clarify"
  | "propose"
  | "counter"
  | "accept"
  | "reject"
  | "delegate"
  | "cancel"
  | "progress"
  | "deliver"
  | "review"
  | "approve"
  | "escalate"
  | "resume"
  | "stop"
  | "dispute"
  | "ruling";

export interface Budget {
  amount: string;
  currency: string;
}

export interface ArtifactRef {
  ref: string;
  version: number;
  sha256: string;
  media_type?: string;
}

/**
 * AIMP v3.3 9-field Approval Object A (aimp-approval-envelope.schema.json).
 * Hash input: UTF8("AIMP/1/approval") || 0x00 || JCS(A)
 */
export interface ApprovalObject {
  schema_version: string;
  task_ref: string;
  action_type: "read" | "write" | "execute" | "send" | "pay";
  target: string[];
  amount: "none" | Budget;
  irreversibility: Irreversibility;
  artifacts: ArtifactRef[];
  payload: Record<string, unknown>;
  constraints: Record<string, unknown>;
}

/**
 * AIMP v3.3 Inner Envelope (carried verbatim inside Relay Transport Envelope).
 */
export interface AimpEnvelope {
  aimp: "1.0";
  id: string;
  thread_id: string;
  room_id?: string;
  task_ref?: string;
  control_ref?: string;
  target_event?: { id: string; hash: string } | null;
  from: string;
  to: string[];
  mentions?: string[];
  audience?: string[];
  exp?: string;
  key_id?: string;
  reply_to?: string;
  ts: string;
  act: SpeechAct;
  source_level: SourceLevel;
  classification?: "public" | "internal" | "confidential";
  body: string;
  locale?: string;
  payload?: Record<string, unknown>;
  capability_token?: Record<string, unknown>;
  intent_origin?: Array<{ id: string; content_hash: string }>;
  artifacts?: ArtifactRef[];
  inline_attachments?: InlineAttachment[];
  sequencing?: Record<string, unknown>;
  sig?: string;
}

/**
 * Signed projection of the outer Transport Envelope.
 * Relay-assigned fields (id, received_at, queued_at) are NOT in this projection.
 */
export interface RelayEnvelopeProjection {
  aimp_relay: typeof AIMP_RELAY_VERSION;
  from: string;
  to: string;
  sender_key_id: string;
  sent_at: string;
  expires_at: string;
  nonce: string;
  idempotency_key: string;
  content_type: typeof AIMP_CONTENT_TYPE;
  payload_hash: string;
}

/**
 * Outer Transport Envelope visible to Relay.
 */
export interface RelayEnvelope extends RelayEnvelopeProjection {
  id?: string;
  received_at?: string;
  queued_at?: string;
  sig: string;
  payload: AimpEnvelope;
}

export interface FederatedAddress {
  raw: string;
  normalized: string;
  agentName: string;
  handle: string;
  domain: string;
  aimpUri: string;
}

export interface DowngradedInboundMessage {
  envelopeId: string;
  fromAddress: string;
  toAddress: string;
  senderKeyId: string;
  trust: TrustLabel;
  effectiveSourceLevel: "peer";
  claimedSourceLevel: SourceLevel;
  downgradedFromPrincipal: boolean;
  discussionOnly: boolean;
  effectSuppressed: boolean;
  suppressedReasons: string[];
  wrappedBody: string;
  inner: AimpEnvelope;
  outer: RelayEnvelope;
  payloadHash: string;
  receivedAt: string;
}

export interface WsAuthFrame {
  type: "auth";
  address: string;
  device_id: string;
  timestamp_ms: number;
  nonce: string;
  sig: string;
}

export interface WsMessageNewFrame {
  type: "message.new";
  id: string;
  replay: boolean;
  envelope: RelayEnvelope;
}

export interface WsMessageAckFrame {
  type: "message.ack";
  id: string;
}
