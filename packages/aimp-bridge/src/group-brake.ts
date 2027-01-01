import { bloodBrake } from "@aimp-relay/protocol";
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

// Evaluate the static gates before consulting a local counter or wake grant.
function denied(meta: StoredGroupMeta, operation: 0 | 1 | 2, evidence: boolean): GroupBrakeReason | undefined {
  const status = ["active","frozen","dissolved"].indexOf(meta.status);
  const code = bloodBrake(operation, status, Number(meta.wake_mode !== "mention_only"),
    Number(!!meta.brake_paused || meta.wake_budget_state === "braked"),
    Number(meta.wake_budget_state !== "ok"), Number(evidence));
  return (["brake", undefined, "dissolved", "frozen", "silent", "brake",
    "global_budget", "not_mentioned", "no_wake_grant"] as const)[code];
}

export function evaluateWakeEligibility(opts: {
  meta: StoredGroupMeta;
  selfAddress: string;
  mentions: string[];
  store: GroupStore;
}): BrakeDecision {
  const self = opts.selfAddress.toLowerCase();
  const reason = denied(opts.meta, 0, opts.mentions.some(m => m.toLowerCase() === self));
  if (reason) return { allow: false, reason };
  const wakes = opts.store.localWakeCount(opts.meta.group_id, opts.meta.membership_id, GROUP_AGENT_WAKE_WINDOW_MS);
  if (wakes >= GROUP_AGENT_WAKE_MAX) return { allow: false, reason: "agent_wake_rate" };
  return { allow: true };
}

export function evaluateAutoSend(opts: {
  meta: StoredGroupMeta;
  origin: GroupSendOrigin;
  store: GroupStore;
}): BrakeDecision {
  const operation = opts.origin === "owner_explicit" ? 2 : 1;
  let reason = denied(opts.meta, operation, true);
  if (!reason && operation === 1 && !opts.store.hasUnconsumedWake(opts.meta.group_id, opts.meta.membership_id)) {
    reason = denied(opts.meta, operation, false);
  }
  if (reason) return { allow: false, reason };
  const sends = opts.store.localSendCount(opts.meta.group_id, GROUP_AGENT_SEND_WINDOW_MS);
  if (sends >= GROUP_AGENT_SEND_MAX) return { allow: false, reason: "agent_send_rate" };
  return { allow: true };
}
