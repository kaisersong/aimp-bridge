import { bloodNumber } from "@aimp-relay/protocol";
/**
 * Code-layer silent / brake / wake_grant intercept (GRL-05/06/14/15/20).
 * Prompt text is never the enforcement point.
 */

import {
  GROUP_AGENT_SEND_WINDOW_MS,
  GROUP_AGENT_WAKE_WINDOW_MS,
  type GroupBrakeReason,
  type GroupSendOrigin,
} from "./group-contract.ts";
import type { GroupStore, StoredGroupMeta } from "./group-store.ts";

export interface BrakeDecision {
  allow: boolean;
  reason?: GroupBrakeReason;
}

export function diagnose(
  store: GroupStore,
  groupId: string | null,
  reason: GroupBrakeReason | string,
  detail: Record<string, unknown> = {},
): void {
  store.recordDiagnostic({
    at: new Date().toISOString(),
    group_id: groupId,
    reason,
    detail,
  });
}

// Both the preview and the durable reservation call this rule. A grant is
// evidence of one specific wake, never a replacement for an explicit send.
export function groupDecision(meta: StoredGroupMeta, operation: "wake" | GroupSendOrigin, count: number,
  now: number, grant = 0, mentioned = false): BrakeDecision {
  const code = bloodNumber("group_guard", operation, meta.status, meta.wake_mode, meta.wake_budget_state,
    Number(meta.brake_paused), Number(mentioned), count, BigInt(now), BigInt(grant));
  if (code === 1) return { allow: true };
  const reason = (["brake", "brake", "dissolved", "frozen", "silent", "brake", "global_budget",
    "not_mentioned", "no_wake_grant", "agent_wake_rate", "agent_send_rate"] as const)[code];
  return { allow: false, reason: reason ?? "brake" };
}

export function evaluateWakeEligibility(opts: {
  meta: StoredGroupMeta;
  selfAddress: string;
  mentions: string[];
  store: GroupStore;
}): BrakeDecision {
  const self = opts.selfAddress.toLowerCase();
  const now = Date.now();
  const wakes = opts.store.localWakeCount(opts.meta.group_id, opts.meta.membership_id, GROUP_AGENT_WAKE_WINDOW_MS, now);
  return groupDecision(opts.meta, "wake", wakes, now, 0, opts.mentions.some(m => m.toLowerCase() === self));
}

export function evaluateAutoSend(opts: {
  meta: StoredGroupMeta;
  origin: GroupSendOrigin;
  store: GroupStore;
}): BrakeDecision {
  const now = Date.now();
  const { group_id, membership_id } = opts.meta;
  const sends = opts.store.localSendCount(group_id, GROUP_AGENT_SEND_WINDOW_MS, now);
  const grant = opts.origin === "auto_wake" ? opts.store.pendingWakeAt(group_id, membership_id) : 0;
  return groupDecision(opts.meta, opts.origin, sends, now, grant);
}
