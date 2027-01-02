import { bloodNumber, bloodReal } from "./network-core.ts";
import vocabulary from "./vocabulary.generated.json" with {type:"json"};
import { documentCodes, materialOutcomes, permissionOutcomes } from "./outcomes.generated.ts";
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

// Only aliases enumerated by the compiled Blood module are specialized.
// Unknown words are checked by the live classifier and never retained.
const tiers = new Map(Object.entries(vocabulary.tier));
const acts = new Map(Object.entries(vocabulary.speech));

export function normalizePermissionTier(input: unknown): PermissionTier | null {
  if (typeof input !== "string") return null;
  const norm = input.normalize("NFKC").trim().toLowerCase();
  if (norm.length > 32) return null;
  return ([null,"L1","L2","L3"] as const)[tiers.get(norm) ?? bloodNumber("tier",norm)] ?? null;
}

export function permissionTierName(tier: PermissionTier): PermissionTierName {
  return PERMISSION_TIER_NAMES[tier];
}

export function normalizeSpeechAct(act: SpeechAct | string): string {
  return String(act).normalize("NFKC").trim().toLowerCase();
}

export function classifySpeechAct(act: SpeechAct | string): MessageIntentCategory {
  const norm = normalizeSpeechAct(act);
  const categories = ["discussion","proposal","execution_intent","forbidden_approval"] as const;
  // Unknown acts retain the most conservative classification.
  const code = acts.get(norm) ?? bloodNumber("speech",norm.length <= 32 ? norm : "");
  return categories[code-1] ?? "execution_intent";
}

function hasForgedApprovalDomain(payload: Record<string, unknown> | undefined): boolean {
  if (!payload || typeof payload !== "object") return false;
  for (const key of documentCodes.domains) {
    if (key in payload && payload[key] !== undefined && payload[key] !== null) {
      const val = payload[key];
      let serialized:string;
      try { serialized=typeof val==="string"?val:JSON.stringify(val); } catch { return true; }
      if(typeof serialized!=="string") return true;
      const normalized = serialized.normalize("NFKC").toLowerCase();
      if (normalized.length > MAX_ENVELOPE_BYTES || bloodNumber("forged_domain",normalized) !== 0) {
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
  inner: Pick<AimpEnvelope, "act" | "payload" | "artifacts" | "inline_attachments">,
  opts?: { isSameOwner?: boolean },
): PermissionGateDecision {
  const isSameOwner = opts?.isSameOwner === true;
  const category = classifySpeechAct(inner.act);
  const forgedApprovalDomain = hasForgedApprovalDomain(inner.payload);

  const level = ["L1", "L2", "L3"].indexOf(tier);
  const intent = ["discussion", "proposal", "execution_intent", "forbidden_approval"].indexOf(category);
  const count = (values?:unknown[]) => values === undefined ? 0 : Array.isArray(values) ? values.length : 1;
  const table = bloodNumber("material_context", count(inner.inline_attachments), count(inner.artifacts),
    Number(inner.payload?.aimp_file_v1 !== undefined)) ? materialOutcomes : permissionOutcomes;
  const record = table[level]?.[intent]?.[Number(isSameOwner)]?.[Number(forgedApprovalDomain)];
  if (!record) throw new Error("invalid_permission_facts");
  // A copy belongs to this invocation. Interpolate the display text only
  // after the complete authorization record has been selected.
  const result:PermissionGateDecision = {...record};
  if (result.reason) result.reason = result.reason.replace("{act}", () => String(inner.act));
  return result;
}

export type InlineAttachmentValidationResult =
  | { ok: true; totalBytes: number }
  | {
      ok: false;
      code: "payload_too_large" | "attachment_hash_mismatch" | "invalid_attachment";
      reason: string;
    };

/** Shared by the sender before redaction and by both signed-wire checks.
 * Only the host decodes bytes and hashes the final, possibly redacted data. */
export function readInlineAttachment(value: unknown, index: number, totalBytes: number) {
  const invalid = (reason: string) => ({ ok: false, code:"invalid_attachment", reason } as const);
  const label = `Inline attachment[${index}]`;
  if (!value || typeof value !== "object" || Array.isArray(value)) return invalid(label + " must be a plain object");
  const row = value as Record<string, unknown>;
  const names = Object.keys(row);
  const shape = Object.fromEntries(names.map(key => [key, typeof row[key]]));
  const media = typeof row.media_type === "string" ? row.media_type : "";
  let kind = 0;
  try {
    kind = bloodNumber("inline_form", JSON.stringify(shape), media);
  } catch (err) {
    if (!(err instanceof RangeError)) throw err;
  }
  if (kind >= 16) return invalid(`unexpected property "${names[kind-16]}" in attachment[${index}]`);
  if (kind === 3) return invalid(label + " has invalid byte_length");
  if (kind !== 1 && kind !== 2) return invalid(label + " requires string fields name, media_type, content_b64, sha256");
  const attachment = value as InlineAttachment;
  let decoded: Uint8Array<ArrayBuffer>;
  try { decoded = base64ToBytes(attachment.content_b64); }
  catch { return invalid(label + " has invalid base64 content"); }
  const size = bloodNumber("inline_size", decoded.byteLength, totalBytes);
  if (size !== 1) {
    const subject = size === 2 ? `${label} size ${decoded.byteLength}` : `Total inline attachments size ${totalBytes + decoded.byteLength}`;
    return { ok:false, code:"payload_too_large",
      reason: `${subject} exceeds 256 KiB limit (${MAX_ENVELOPE_BYTES} bytes)` } as const;
  }
  if (attachment.byte_length !== undefined &&
      !bloodNumber("inline_length", bloodReal(attachment.byte_length), decoded.byteLength)) {
    return invalid(label + " byte_length does not match decoded content");
  }
  return { ok:true, text:kind === 2, attachment, decoded } as const;
}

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
    const result = readInlineAttachment(attachments[i], i, totalBytes);
    if (!result.ok) return result;
    const { attachment: att, decoded } = result;
    if (!bloodNumber("inline_meta", att.name.length, att.media_type.length, att.sha256.slice(0,65))) {
      return { ok:false, code:"invalid_attachment",
        reason: `Inline attachment[${i}] is malformed or missing valid 64-hex sha256` };
    }
    totalBytes += decoded.byteLength;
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
