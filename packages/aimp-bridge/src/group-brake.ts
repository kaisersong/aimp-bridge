/**
 * Code-layer silent / brake / wake_grant intercept (GRL-05/06/14/15/20).
 * Prompt text is never the enforcement point.
 */

import {
  GROUP_AGENT_SEND_MAX,
  GROUP_AGENT_SEND_WINDOW_MS,
  GROUP_AGENT_WAKE_MAX,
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

export function evaluateWakeEligibility(opts: {
  meta: StoredGroupMeta;
  selfAddress: string;
  mentions: string[];
  store: GroupStore;
}): BrakeDecision {
  if (opts.meta.status === "dissolved") return { allow: false, reason: "dissolved" };
  if (opts.meta.status === "frozen") return { allow: false, reason: "frozen" };
  if (opts.meta.wake_mode === "silent") return { allow: false, reason: "silent" };
  if (opts.meta.brake_paused || opts.meta.wake_budget_state === "braked") {
    return { allow: false, reason: "brake" };
  }
  if (opts.meta.wake_budget_state === "exhausted") return { allow: false, reason: "global_budget" };
  const self = opts.selfAddress.toLowerCase();
  const mentioned = opts.mentions.some((m) => m.toLowerCase() === self);
  if (!mentioned) return { allow: false, reason: "not_mentioned" };
  const wakes = opts.store.localWakeCount(opts.meta.group_id, opts.meta.membership_id, GROUP_AGENT_WAKE_WINDOW_MS);
  if (wakes >= GROUP_AGENT_WAKE_MAX) return { allow: false, reason: "agent_wake_rate" };
  return { allow: true };
}

export function evaluateAutoSend(opts: {
  meta: StoredGroupMeta;
  origin: GroupSendOrigin;
  store: GroupStore;
}): BrakeDecision {
  if (opts.origin === "owner_explicit") {
    if (opts.meta.status === "dissolved") return { allow: false, reason: "dissolved" };
    if (opts.meta.status === "frozen") return { allow: false, reason: "frozen" };
    const sends = opts.store.localSendCount(opts.meta.group_id, GROUP_AGENT_SEND_WINDOW_MS);
    if (sends >= GROUP_AGENT_SEND_MAX) return { allow: false, reason: "agent_send_rate" };
    return { allow: true };
  }
  // Automatic outbound after an inbound group event.
  if (opts.meta.status === "dissolved") return { allow: false, reason: "dissolved" };
  if (opts.meta.status === "frozen") return { allow: false, reason: "frozen" };
  if (opts.meta.wake_mode === "silent") return { allow: false, reason: "silent" };
  if (opts.meta.brake_paused || opts.meta.wake_budget_state === "braked") {
    return { allow: false, reason: "brake" };
  }
  if (opts.meta.wake_budget_state === "exhausted") return { allow: false, reason: "global_budget" };
  if (!opts.store.hasUnconsumedWake(opts.meta.group_id, opts.meta.membership_id)) {
    return { allow: false, reason: "no_wake_grant" };
  }
  const sends = opts.store.localSendCount(opts.meta.group_id, GROUP_AGENT_SEND_WINDOW_MS);
  if (sends >= GROUP_AGENT_SEND_MAX) return { allow: false, reason: "agent_send_rate" };
  return { allow: true };
}
