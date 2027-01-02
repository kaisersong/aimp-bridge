import { apiPath, apiPaths } from "@aimp-relay/protocol";
/**
 * AIMP Group G1 Bridge ↔ Relay HTTP/WS contract (PR-G1-3).
 *
 * The Blood endpoint table is checked against the Relay router at build time.
 * Both workspace builds also exercise the client against a mock transport.
 *
 * Canonical paths (GROUP_RELAY_PATH_ALIASES is a legacy display-only export):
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

import { groupLimits, MAX_OFFLINE_TTL_MS } from "@aimp-relay/protocol";
import type { GroupEnvelope, GroupReceipt, GroupRoster } from "@aimp-relay/protocol";

export const GROUP_NAME_CACHE_TTL_MS:number = groupLimits[11];
export const GROUP_MEMBER_FULL_LIST_MAX:number = groupLimits[12];
export const GROUP_MEMBER_TOP_ACTIVE:number = groupLimits[13];
export const GROUP_HISTORY_RETENTION_MS = MAX_OFFLINE_TTL_MS;
export const GROUP_AGENT_WAKE_WINDOW_MS:number = groupLimits[1];
export const GROUP_AGENT_SEND_WINDOW_MS:number = groupLimits[9];
export const GROUP_AUTO_WAKE_TTL_MS = GROUP_AGENT_WAKE_WINDOW_MS;

export const GROUP_RELAY_PATHS = {
  list: apiPaths.groupList,
  relayKey: apiPaths.groupKey,
  detail: (groupId: string) => apiPath("groupDetail",groupId),
  messages: (groupId: string) => apiPath("groupSend",groupId),
  roster: (groupId: string) => apiPath("groupRoster",groupId),
  wakeGrants: (groupId: string) => apiPath("groupGrant",groupId),
  pull: (groupId: string) => apiPath("groupPull",groupId),
  ack: (groupId: string) => apiPath("groupAck",groupId),
} as const;

/** Legacy presentation aliases. The signed client always uses GROUP_RELAY_PATHS. */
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
  envelope_json?:string;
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
