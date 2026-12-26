import type { ApprovalObject } from "./types.ts";
import { canonicalize, utf8Bytes } from "./jcs.ts";
import { concatBytes, sha256Hex, timingSafeEqualStrings } from "./crypto.ts";

export const AIMP_APPROVAL_DOMAIN = "AIMP/1/approval";
const ZERO_BYTE = new Uint8Array([0x00]);

const REQUIRED_FIELDS = [
  "schema_version",
  "task_ref",
  "action_type",
  "target",
  "amount",
  "irreversibility",
  "artifacts",
  "payload",
  "constraints",
] as const;

const VALID_ACTION_TYPES = new Set(["read", "write", "execute", "send", "pay"]);
const VALID_IRREVERSIBILITY = new Set(["reversible", "costly-reversible", "irreversible"]);

/**
 * Strict validator for AIMP v3.3 9-field Approval Object A (additionalProperties: false).
 */
export function validateApprovalObject(obj: unknown): { ok: true; value: ApprovalObject } | { ok: false; errors: string[] } {
  const errors: string[] = [];
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return { ok: false, errors: ["approval_object must be a non-null object"] };
  }
  const rec = obj as Record<string, unknown>;
  const keys = Object.keys(rec);
  const allowed = new Set<string>(REQUIRED_FIELDS);

  for (const field of REQUIRED_FIELDS) {
    if (!(field in rec) || rec[field] === undefined) {
      errors.push(`missing required field: ${field}`);
    }
  }
  for (const key of keys) {
    if (!allowed.has(key)) {
      errors.push(`unexpected additional property: ${key} (additionalProperties: false)`);
    }
  }

  if (typeof rec.schema_version !== "string" || rec.schema_version.length === 0) {
    errors.push("schema_version must be a non-empty string");
  }
  if (typeof rec.task_ref !== "string" || rec.task_ref.length === 0) {
    errors.push("task_ref must be a non-empty string");
  }
  if (typeof rec.action_type !== "string" || !VALID_ACTION_TYPES.has(rec.action_type)) {
    errors.push("action_type must be one of read|write|execute|send|pay");
  }
  if (
    !Array.isArray(rec.target) ||
    rec.target.length === 0 ||
    !rec.target.every((t) => typeof t === "string" && t.length > 0)
  ) {
    errors.push("target must be a non-empty array of non-empty strings");
  }
  if (rec.amount !== "none") {
    if (
      !rec.amount ||
      typeof rec.amount !== "object" ||
      Array.isArray(rec.amount) ||
      typeof (rec.amount as Record<string, unknown>).amount !== "string" ||
      typeof (rec.amount as Record<string, unknown>).currency !== "string"
    ) {
      errors.push('amount must be "none" or { amount: string, currency: string }');
    }
  }
  if (typeof rec.irreversibility !== "string" || !VALID_IRREVERSIBILITY.has(rec.irreversibility)) {
    errors.push("irreversibility must be reversible|costly-reversible|irreversible");
  }
  if (!Array.isArray(rec.artifacts)) {
    errors.push("artifacts must be an array");
  }
  if (!rec.payload || typeof rec.payload !== "object" || Array.isArray(rec.payload)) {
    errors.push("payload must be an object");
  }
  if (!rec.constraints || typeof rec.constraints !== "object" || Array.isArray(rec.constraints)) {
    errors.push("constraints must be an object");
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, value: rec as unknown as ApprovalObject };
}

/**
 * Hash input per AIMP v3.3 §13.1:
 *   UTF8("AIMP/1/approval") || 0x00 || UTF8(JCS(A))
 */
export function approvalObjectHashInput(obj: ApprovalObject): Uint8Array<ArrayBuffer> {
  const checked = validateApprovalObject(obj);
  if (!checked.ok) {
    throw new Error(`Invalid ApprovalObject: ${checked.errors.join("; ")}`);
  }
  return concatBytes(
    utf8Bytes(AIMP_APPROVAL_DOMAIN),
    ZERO_BYTE,
    utf8Bytes(canonicalize(checked.value)),
  );
}

/**
 * Compute AIMP v3.3 9-field Approval Object hash:
 *   SHA-256(UTF8("AIMP/1/approval") || 0x00 || JCS(A)) as lowercase hex.
 */
export async function computeApprovalObjectHash(obj: ApprovalObject): Promise<string> {
  return sha256Hex(approvalObjectHashInput(obj));
}

export async function verifyApprovalObjectHash(
  obj: ApprovalObject,
  expectedHashHex: string,
): Promise<boolean> {
  try {
    const actual = await computeApprovalObjectHash(obj);
    return timingSafeEqualStrings(actual, expectedHashHex.toLowerCase());
  } catch {
    return false;
  }
}
