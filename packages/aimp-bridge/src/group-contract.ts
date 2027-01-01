/**
 * AIMP Group G1 Bridge ↔ Relay HTTP/WS contract (PR-G1-3).
 *
 * Paths follow the live Relay prefix `/aimp/v1/...` (same style as
 * `/aimp/v1/messages`, `/aimp/v1/friends`). PR-G1-2 should implement these
 * endpoints; the Bridge stays independently compilable and is tested against
 * a Mock Relay.
 *
 * Canonical paths (also accepted aliases listed in GROUP_RELAY_PATH_ALIASES):
 *   GET  /aimp/v1/groups
 *   GET  /aimp/v1/groups/:id
 *   POST /aimp/v1/groups/:id/messages
 *   GET  /aimp/v1/groups/:id/messages?after_seq=&limit=
 *   GET  /aimp/v1/groups/:id/roster
 *   POST /aimp/v1/groups/:id/wake-grants
 *   GET  /aimp/v1/groups/:id/pull?from_seq=&to_seq=
 *   POST /aimp/v1/groups/:id/ack
 *   GET  /aimp/v1/groups/relay-key
 *
 * WS frames on the existing `/aimp/v1/ws/{address}` socket:
 *   { type: "group.message", ...GroupDelivery }
 *   { type: "group.purge", group_id, membership_id, reason }
 */

import type { GroupEnvelope, GroupReceipt, GroupRoster } from "@aimp-relay/protocol";

export const GROUP_NAME_CACHE_TTL_MS = 5 * 60 * 1000;
export const GROUP_MEMBER_FULL_LIST_MAX = 15;
export const GROUP_MEMBER_TOP_ACTIVE = 10;
export const GROUP_HISTORY_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;
export const GROUP_AGENT_WAKE_WINDOW_MS = 10 * 60 * 1000;
export const GROUP_AGENT_WAKE_MAX = 5;
export const GROUP_AGENT_SEND_WINDOW_MS = 60 * 1000;
export const GROUP_AGENT_SEND_MAX = 5;
export const GROUP_AUTO_WAKE_TTL_MS = 10 * 60 * 1000;

export const GROUP_RELAY_PATHS = {
  list: "/aimp/v1/groups",
  relayKey: "/aimp/v1/groups/relay-key",
  detail: (groupId: string) => `/aimp/v1/groups/${encodeURIComponent(groupId)}`,
  messages: (groupId: string) => `/aimp/v1/groups/${encodeURIComponent(groupId)}/messages`,
  roster: (groupId: string) => `/aimp/v1/groups/${encodeURIComponent(groupId)}/roster`,
  wakeGrants: (groupId: string) => `/aimp/v1/groups/${encodeURIComponent(groupId)}/wake-grants`,
  pull: (groupId: string) => `/aimp/v1/groups/${encodeURIComponent(groupId)}/pull`,
  ack: (groupId: string) => `/aimp/v1/groups/${encodeURIComponent(groupId)}/ack`,
} as const;

/** User-facing aliases documented for PR-G1-2 alignment (`/v1/groups...`). */
export const GROUP_RELAY_PATH_ALIASES = {
  list: "/v1/groups",
  messages: "/v1/groups/:id/messages",
  roster: "/v1/groups/:id/roster",
  wakeGrants: "/v1/groups/:id/wake-grants",
  pull: "/v1/groups/:id/pull",
} as const;

export type GroupWakeMode = "silent" | "mention_only";
export type GroupStatus = "active" | "frozen" | "dissolved";
export type GroupWakeBudgetState = "ok" | "exhausted" | "braked";
export type GroupSendOrigin = "owner_explicit" | "auto_wake";

export type GroupBrakeReason =
  | "silent"
  | "not_mentioned"
  | "global_budget"
  | "agent_wake_rate"
  | "agent_send_rate"
  | "no_wake_grant"
  | "brake"
  | "purged"
  | "frozen"
  | "dissolved";

export interface GroupRelayKey {
  relay_public_key_b64: string;
  relay_key_fingerprint: string;
}

export interface GroupMemberSummary {
  membership_id: string;
  agent_address: string;
  owner_handle: string;
  last_active_at?: string;
}

export interface GroupSummary {
  group_id: string;
  short_id: string;
  name: string;
  group_address: string;
  member_count: number;
  membership_id: string;
  membership_version: number;
  my_wake_mode: GroupWakeMode;
  wake_budget_state: GroupWakeBudgetState;
  brake_paused: boolean;
  status: GroupStatus;
  joined_seq: number;
  last_seq: number;
  members?: GroupMemberSummary[];
}

export interface GroupListResponse {
  groups: GroupSummary[];
  relay_public_key_b64?: string;
  relay_key_fingerprint?: string;
}

export interface GroupDelivery {
  group_id: string;
  group_seq: number;
  membership_id: string;
  membership_version: number;
  envelope: GroupEnvelope;
  receipt: GroupReceipt;
  trace_id?: string;
}

export interface GroupSendRequest {
  envelope: GroupEnvelope;
}

export interface GroupSendResponse {
  status: "committed";
  group_id: string;
  group_seq: number;
  membership_version: number;
  receipt: GroupReceipt;
  trace_id?: string;
}

export interface GroupPullResponse {
  group_id: string;
  messages: GroupDelivery[];
  history_expired?: boolean;
  expired_before_seq?: number;
  joined_seq?: number;
}

export interface GroupWakeGrantRequest {
  group_seq: number;
  membership_id: string;
}

export interface GroupWakeGrantResponse {
  granted: boolean;
  reason?: GroupBrakeReason | "already_granted" | "ok";
  brake_epoch?: number;
  wake_budget_state?: GroupWakeBudgetState;
}

export interface GroupAckRequest {
  membership_id: string;
  acked_seq: number;
}

export interface GroupPurgeFrame {
  type: "group.purge";
  group_id: string;
  membership_id: string;
  reason: string;
}

export interface GroupMessageFrame {
  type: "group.message";
  delivery: GroupDelivery;
}

export interface GroupRosterResponse {
  roster: GroupRoster;
  relay_public_key_b64?: string;
  relay_key_fingerprint?: string;
}

export class GroupRelayError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly retryAfterSec?: number,
  ) {
    super(`group_relay_${status}:${code}`);
  }
}
