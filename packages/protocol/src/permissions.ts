import { bloodPermission } from "./blood.generated.ts";
import {
  MAX_ENVELOPE_BYTES,
  PERMISSION_TIER_NAMES,
  type AimpEnvelope,
  type DeliveryStatus,
  type InlineAttachment,
  type MessageIntentCategory,
  type PermissionTier,
  type PermissionTierName,
  type SpeechAct,
} from "./types.ts";
import { base64ToBytes, sha256Hex, timingSafeEqualStrings } from "./crypto.ts";

const DISCUSSION_ACTS = new Set<string>(["chat", "inform", "clarify", "progress"]);
const PROPOSAL_ACTS = new Set<string>(["propose", "counter", "deliver", "review"]);

export function normalizePermissionTier(input: unknown): PermissionTier | null {
  if (typeof input !== "string") return null;
  const norm = input.normalize("NFKC").trim().toLowerCase();
  if (norm === "l1" || norm === "read_only_qa") return "L1";
  if (norm === "l2" || norm === "collaborative_proposal") return "L2";
  if (norm === "l3" || norm === "approval_gated_exec") return "L3";
  return null;
}

export function permissionTierName(tier: PermissionTier): PermissionTierName {
  return PERMISSION_TIER_NAMES[tier];
}

export function normalizeSpeechAct(act: SpeechAct | string): string {
  return String(act).normalize("NFKC").trim().toLowerCase();
}

export function classifySpeechAct(act: SpeechAct | string): MessageIntentCategory {
  const norm = normalizeSpeechAct(act);
  if (norm === "approve") return "forbidden_approval";
  if (DISCUSSION_ACTS.has(norm)) return "discussion";
  if (PROPOSAL_ACTS.has(norm)) return "proposal";
  return "execution_intent";
}

function hasForgedApprovalDomain(payload: Record<string, unknown> | undefined): boolean {
  if (!payload || typeof payload !== "object") return false;
  for (const key of ["domain", "aimp_domain", "approval_domain"]) {
    if (key in payload && payload[key] !== undefined && payload[key] !== null) {
      const val = payload[key];
      const serialized = typeof val === "string" ? val : JSON.stringify(val);
      if (serialized.normalize("NFKC").toLowerCase().includes("approval")) {
        return true;
      }
    }
  }
  return false;
}

export interface PermissionGateDecision {
  allowed: boolean;
  category: MessageIntentCategory;
  effectiveTier: PermissionTier;
  requiredTier?: PermissionTier;
  deliveryStatusOverride?: Extract<DeliveryStatus, "held_for_review">;
  requiresLocalReview?: boolean;
  requiresLocalApproval?: boolean;
  code?:
    | "cross_user_approval_forbidden"
    | "permission_denied_tier_l1"
    | "permission_denied_tier_l2";
  reason?: string;
}

/**
 * Evaluate AIMP Phase 1 L1/L2/L3 permission gate (RL-03, RL-05, RL-14).
 * - Cross-user `approve` act (after NFKC+trim+lowercase) or approval-domain payload
 *   is unconditionally rejected (RL-05).
 * - L1 (read_only_qa): discussion only; rejects proposals and execution intents.
 * - L2 (collaborative_proposal): discussion + proposals (review queue only); rejects execution intents.
 * - L3 (approval_gated_exec): discussion + proposals + execution intents; execution intents MUST be
 *   marked `held_for_review` and only trigger a local approval card on the recipient device (RL-03).
 */
export function evaluatePermissionGate(
  tier: PermissionTier,
  inner: Pick<AimpEnvelope, "act" | "payload">,
  opts?: { isSameOwner?: boolean },
): PermissionGateDecision {
  const isSameOwner = opts?.isSameOwner === true;
  const category = classifySpeechAct(inner.act);
  const forgedApprovalDomain = hasForgedApprovalDomain(inner.payload);

  const verdict = [
    "invalid", "forbidden", "same", "discuss", "deny_proposal", "review",
    "deny_execution_l1", "deny_execution_l2", "hold",
  ][bloodPermission(
    ["L1", "L2", "L3"].indexOf(tier) + 1,
    ["discussion", "proposal", "execution_intent", "forbidden_approval"].indexOf(category),
    Number(isSameOwner), Number(forgedApprovalDomain),
  )];
  if (verdict === "forbidden") {
    return {
      allowed: false,
      category: "forbidden_approval",
      effectiveTier: tier,
      code: "cross_user_approval_forbidden",
      reason: "Cross-user approval domain issuance is strictly forbidden (RL-05)",
    };
  }

  if (verdict === "same") {
    return {
      allowed: true,
      category,
      effectiveTier: "L3",
      requiresLocalApproval: category === "execution_intent",
    };
  }

  if (verdict === "discuss") {
    return {
      allowed: true,
      category,
      effectiveTier: tier,
    };
  }

  if (verdict === "deny_proposal" || verdict === "review") {
    if (verdict === "deny_proposal") {
      return {
        allowed: false,
        category,
        effectiveTier: tier,
        requiredTier: "L2",
        code: "permission_denied_tier_l1",
        reason: `Tier L1 (read_only_qa) rejects proposal act "${inner.act}"; requires L2 or higher`,
      };
    }
    return {
      allowed: true,
      category,
      effectiveTier: tier,
      requiresLocalReview: true,
    };
  }

  // execution_intent
  if (verdict === "deny_execution_l1") {
    return {
      allowed: false,
      category,
      effectiveTier: tier,
      requiredTier: "L3",
      code: "permission_denied_tier_l1",
      reason: `Tier L1 (read_only_qa) rejects execution intent "${inner.act}"; requires L3`,
    };
  }
  if (verdict === "deny_execution_l2") {
    return {
      allowed: false,
      category,
      effectiveTier: tier,
      requiredTier: "L3",
      code: "permission_denied_tier_l2",
      reason: `Tier L2 (collaborative_proposal) rejects execution intent "${inner.act}"; requires L3`,
    };
  }

  if (verdict !== "hold") throw new Error("invalid_permission_facts");
  return {
    allowed: true,
    category,
    effectiveTier: "L3",
    deliveryStatusOverride: "held_for_review",
    requiresLocalApproval: true,
  };
}

export type InlineAttachmentValidationResult =
  | { ok: true; totalBytes: number }
  | {
      ok: false;
      code: "payload_too_large" | "attachment_hash_mismatch" | "invalid_attachment";
      reason: string;
    };

/**
 * Validate inline attachments against the Phase 1 256 KiB cap and SHA-256 integrity (RL-11).
 */
export async function validateInlineAttachments(
  attachments: InlineAttachment[] | unknown,
): Promise<InlineAttachmentValidationResult> {
  if (attachments === undefined) {
    return { ok: true, totalBytes: 0 };
  }
  if (!Array.isArray(attachments)) {
    return {
      ok: false,
      code: "invalid_attachment",
      reason: "inline_attachments must be an array",
    };
  }
  if (attachments.length === 0) {
    return { ok: true, totalBytes: 0 };
  }

  let totalBytes = 0;
  for (let i = 0; i < attachments.length; i++) {
    const att = attachments[i] as Partial<InlineAttachment> | null | undefined;
    if (
      !att ||
      typeof att.name !== "string" ||
      att.name.length === 0 ||
      typeof att.media_type !== "string" ||
      att.media_type.length === 0 ||
      typeof att.content_b64 !== "string" ||
      typeof att.sha256 !== "string" ||
      !/^[0-9a-fA-F]{64}$/.test(att.sha256)
    ) {
      return {
        ok: false,
        code: "invalid_attachment",
        reason: `Inline attachment[${i}] is malformed or missing valid 64-hex sha256`,
      };
    }

    let decoded: Uint8Array<ArrayBuffer>;
    try {
      decoded = base64ToBytes(att.content_b64);
    } catch {
      return {
        ok: false,
        code: "invalid_attachment",
        reason: `Inline attachment[${i}] has invalid base64 content`,
      };
    }

    if (decoded.byteLength > MAX_ENVELOPE_BYTES) {
      return {
        ok: false,
        code: "payload_too_large",
        reason: `Inline attachment[${i}] size ${decoded.byteLength} exceeds 256 KiB limit (${MAX_ENVELOPE_BYTES} bytes)`,
      };
    }

    totalBytes += decoded.byteLength;
    if (totalBytes > MAX_ENVELOPE_BYTES) {
      return {
        ok: false,
        code: "payload_too_large",
        reason: `Total inline attachments size ${totalBytes} exceeds 256 KiB limit (${MAX_ENVELOPE_BYTES} bytes)`,
      };
    }

    const actualSha256 = await sha256Hex(decoded);
    if (!timingSafeEqualStrings(actualSha256, att.sha256.toLowerCase())) {
      return {
        ok: false,
        code: "attachment_hash_mismatch",
        reason: `Inline attachment[${i}] SHA-256 mismatch (expected ${att.sha256.toLowerCase()}, got ${actualSha256})`,
      };
    }
  }

  return { ok: true, totalBytes };
}
