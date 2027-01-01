/**
 * AIMP Group G1 protocol primitives:
 *  - Signed GroupEnvelope (client Ed25519 signature over JCS projection)
 *  - Signed GroupReceipt (Relay Ed25519 ordering & commit receipt)
 *  - Signed GroupRoster (Relay Ed25519 member public-key manifest)
 *
 * All signature algorithms fail closed: only absent or "ed25519" is accepted in G1.
 */

import { AIMP_RELAY_VERSION, MAX_ENVELOPE_BYTES, MAX_OFFLINE_TTL_MS } from "./types.ts";
import { canonicalize, utf8ByteLength, utf8Bytes } from "./jcs.ts";
import { concatBytes, ed25519SignB64, ed25519VerifyB64, randomHex, sha256Hex } from "./crypto.ts";
import { normalizeFederatedAddress } from "./address.ts";

export const GROUP_ENVELOPE_DOMAIN = "AIMP-RELAY/1/group-envelope";
export const GROUP_RECEIPT_DOMAIN = "AIMP-RELAY/1/group-receipt";
export const GROUP_ROSTER_DOMAIN = "AIMP-RELAY/1/group-roster";

export const GROUP_MAX_ACTIVE_MEMBERS = 100;
export const GROUP_MAX_MENTIONS = 5;
export const GROUP_MAX_BODY_BYTES = 32 * 1024; // 32 KiB pure-text G1 cap
export const GROUP_SUPPORTED_SIG_ALG = "ed25519" as const;

const ZERO_BYTE = new Uint8Array([0x00]);
const GROUP_ID_RE = /^grp_[0-9a-f]{32}$/;
const SHORT_GROUP_ID_RE = /^g[0-9a-f]{7,12}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const FORBIDDEN_MENTIONS = new Set(["@all", "all", "@everyone", "everyone", "@here", "here"]);

export type GroupSigAlg = typeof GROUP_SUPPORTED_SIG_ALG;

export function generateGroupId(): string {
  return `grp_${randomHex(16)}`; // 128-bit non-enumerable
}

export function deriveShortGroupId(groupId: string): string {
  if (!validateGroupId(groupId)) {
    throw new Error(`Invalid group_id: ${groupId}`);
  }
  return `g${groupId.slice(4, 12)}`;
}

export function validateGroupId(groupId: string): boolean {
  return typeof groupId === "string" && GROUP_ID_RE.test(groupId);
}

export function validateShortGroupId(shortId: string): boolean {
  return typeof shortId === "string" && SHORT_GROUP_ID_RE.test(shortId);
}

export function formatGroupAddress(groupId: string, relayDomain: string): string {
  if (!validateGroupId(groupId)) {
    throw new Error(`Invalid group_id: ${groupId}`);
  }
  const dom = relayDomain.trim().toLowerCase();
  if (!dom) throw new Error("relayDomain is required");
  return `${groupId}@groups.${dom}`;
}

export type ValidateMentionsResult =
  | { ok: true; normalized: string[] }
  | { ok: false; code: "mention_all_forbidden" | "too_many_mentions" | "invalid_mention"; reason: string };

export function validateGroupMentions(mentions: unknown): ValidateMentionsResult {
  if (mentions === undefined) return { ok: true, normalized: [] };
  if (!Array.isArray(mentions)) {
    return { ok: false, code: "invalid_mention", reason: "mentions must be an array" };
  }
  const dedup = new Set<string>();
  for (const raw of mentions) {
    if (typeof raw !== "string") {
      return { ok: false, code: "invalid_mention", reason: "mention entry must be a string" };
    }
    const trimmed = raw.trim().toLowerCase();
    if (!trimmed) {
      return { ok: false, code: "invalid_mention", reason: "empty mention entry" };
    }
    if (FORBIDDEN_MENTIONS.has(trimmed)) {
      return { ok: false, code: "mention_all_forbidden", reason: `Broadcast mention "${raw}" is forbidden (GRL-05)` };
    }
    const withoutAt = trimmed.startsWith("@") ? trimmed.slice(1) : trimmed;
    if (FORBIDDEN_MENTIONS.has(withoutAt)) {
      return { ok: false, code: "mention_all_forbidden", reason: `Broadcast mention "${raw}" is forbidden (GRL-05)` };
    }
    let normalized: string;
    try {
      normalized = normalizeFederatedAddress(withoutAt);
    } catch {
      return { ok: false, code: "invalid_mention", reason: `Invalid federated mention address: ${raw}` };
    }
    dedup.add(normalized);
    if (dedup.size > GROUP_MAX_MENTIONS) {
      return {
        ok: false,
        code: "too_many_mentions",
        reason: `Mentions exceed maximum of ${GROUP_MAX_MENTIONS} per message (GRL-05)`,
      };
    }
  }
  return { ok: true, normalized: Array.from(dedup).sort() };
}

function isSupportedSigAlg(alg: unknown): alg is GroupSigAlg | undefined {
  return alg === undefined || alg === GROUP_SUPPORTED_SIG_ALG;
}

export interface GroupEnvelopeProjection {
  scope: "group";
  aimp_relay: typeof AIMP_RELAY_VERSION;
  group_id: string;
  group_address: string;
  sender_membership_id: string;
  sender_agent: string;
  sender_key_id: string;
  idempotency_key: string;
  sent_at: string;
  expires_at: string;
  mentions: string[];
  body_sha256: string;
  sig_alg: GroupSigAlg;
}

export interface GroupEnvelope extends GroupEnvelopeProjection {
  body: string;
  sig: string;
}

export function buildGroupEnvelopeProjection(env: GroupEnvelopeProjection): GroupEnvelopeProjection {
  return {
    scope: env.scope,
    aimp_relay: env.aimp_relay,
    group_id: env.group_id,
    group_address: env.group_address,
    sender_membership_id: env.sender_membership_id,
    sender_agent: env.sender_agent,
    sender_key_id: env.sender_key_id,
    idempotency_key: env.idempotency_key,
    sent_at: env.sent_at,
    expires_at: env.expires_at,
    mentions: env.mentions,
    body_sha256: env.body_sha256,
    sig_alg: env.sig_alg,
  };
}

export function groupEnvelopeSigningBytes(projection: GroupEnvelopeProjection): Uint8Array<ArrayBuffer> {
  const canonical = canonicalize(buildGroupEnvelopeProjection(projection));
  return concatBytes(utf8Bytes(GROUP_ENVELOPE_DOMAIN), ZERO_BYTE, utf8Bytes(canonical));
}

export interface CreateGroupEnvelopeInput {
  groupId: string;
  groupAddress: string;
  senderMembershipId: string;
  senderAgent: string;
  senderKeyId: string;
  privateKeyPkcs8B64: string;
  body: string;
  mentions?: string[];
  idempotencyKey?: string;
  sentAt?: string;
  expiresAt?: string;
}

export async function createSignedGroupEnvelope(input: CreateGroupEnvelopeInput): Promise<GroupEnvelope> {
  if (!validateGroupId(input.groupId)) {
    throw new Error(`Invalid group_id: ${input.groupId}`);
  }
  if (!input.senderMembershipId.trim()) {
    throw new Error("senderMembershipId is required");
  }
  if (typeof input.body !== "string" || input.body.length === 0) {
    throw new Error("Group message body must be a non-empty string");
  }
  const bodyBytes = utf8ByteLength(input.body);
  if (bodyBytes > GROUP_MAX_BODY_BYTES) {
    throw new Error(`Group message body ${bodyBytes} bytes exceeds ${GROUP_MAX_BODY_BYTES} byte limit`);
  }
  const mentionCheck = validateGroupMentions(input.mentions);
  if (!mentionCheck.ok) {
    throw new Error(`${mentionCheck.code}: ${mentionCheck.reason}`);
  }
  const senderAgent = normalizeFederatedAddress(input.senderAgent);
  const nowMs = input.sentAt ? Date.parse(input.sentAt) : Date.now();
  if (!Number.isFinite(nowMs)) throw new Error("Invalid sentAt timestamp");
  const sentAt = input.sentAt ?? new Date(nowMs).toISOString();
  const expiresAt = input.expiresAt ?? new Date(nowMs + MAX_OFFLINE_TTL_MS).toISOString();
  const idempotencyKey = input.idempotencyKey ?? `gidk_${randomHex(16)}`;
  const bodySha256 = await sha256Hex(input.body);

  const projection: GroupEnvelopeProjection = {
    scope: "group",
    aimp_relay: AIMP_RELAY_VERSION,
    group_id: input.groupId,
    group_address: input.groupAddress.trim().toLowerCase(),
    sender_membership_id: input.senderMembershipId.trim(),
    sender_agent: senderAgent,
    sender_key_id: input.senderKeyId,
    idempotency_key: idempotencyKey,
    sent_at: sentAt,
    expires_at: expiresAt,
    mentions: mentionCheck.normalized,
    body_sha256: bodySha256,
    sig_alg: GROUP_SUPPORTED_SIG_ALG,
  };

  const sig = await ed25519SignB64(input.privateKeyPkcs8B64, groupEnvelopeSigningBytes(projection));
  const envelope: GroupEnvelope = { ...projection, body: input.body, sig };
  const serializedBytes = utf8ByteLength(JSON.stringify(envelope));
  if (serializedBytes > MAX_ENVELOPE_BYTES) {
    throw new Error(`Group envelope ${serializedBytes} bytes exceeds ${MAX_ENVELOPE_BYTES} byte limit`);
  }
  return envelope;
}

export interface VerifyGroupResult {
  ok: boolean;
  reason?: string;
}

export async function verifyGroupEnvelope(
  envelope: GroupEnvelope,
  senderPublicKeyB64: string,
  opts?: { nowMs?: number; maxFutureSkewMs?: number; maxTtlMs?: number; expectedGroupAddress?: string },
): Promise<VerifyGroupResult> {
  if (!envelope || typeof envelope !== "object") return { ok: false, reason: "invalid_envelope" };
  if (envelope.scope !== "group") return { ok: false, reason: "invalid_scope" };
  if (envelope.aimp_relay !== AIMP_RELAY_VERSION) return { ok: false, reason: "unsupported_version" };
  if (!isSupportedSigAlg((envelope as { sig_alg?: unknown }).sig_alg)) {
    return { ok: false, reason: "unsupported_sig_alg" };
  }
  if (!validateGroupId(envelope.group_id)) return { ok: false, reason: "invalid_group_id" };
  if (typeof envelope.group_address !== "string" || !envelope.group_address.startsWith(`${envelope.group_id}@groups.`)) {
    return { ok: false, reason: "invalid_group_address" };
  }
  if (opts?.expectedGroupAddress !== undefined && envelope.group_address !== opts.expectedGroupAddress) {
    return { ok: false, reason: "group_address_mismatch" };
  }
  if (typeof envelope.sender_membership_id !== "string" || !envelope.sender_membership_id.trim()) {
    return { ok: false, reason: "missing_sender_membership_id" };
  }
  if (typeof envelope.idempotency_key !== "string" || !envelope.idempotency_key.trim() || envelope.idempotency_key.length > 128) {
    return { ok: false, reason: "invalid_idempotency_key" };
  }
  if (typeof envelope.body !== "string" || envelope.body.length === 0) {
    return { ok: false, reason: "empty_body" };
  }
  if (utf8ByteLength(envelope.body) > GROUP_MAX_BODY_BYTES) {
    return { ok: false, reason: "body_too_large" };
  }
  if (utf8ByteLength(JSON.stringify(envelope)) > MAX_ENVELOPE_BYTES) {
    return { ok: false, reason: "payload_too_large" };
  }
  const mentionCheck = validateGroupMentions(envelope.mentions);
  if (!mentionCheck.ok) return { ok: false, reason: mentionCheck.code };

  const sentMs = Date.parse(envelope.sent_at);
  const expMs = Date.parse(envelope.expires_at);
  if (!Number.isFinite(sentMs) || !Number.isFinite(expMs) || expMs <= sentMs) {
    return { ok: false, reason: "invalid_timestamps" };
  }
  const nowMs = opts?.nowMs ?? Date.now();
  const maxFutureSkewMs = opts?.maxFutureSkewMs ?? 5 * 60_000;
  if (sentMs - nowMs > maxFutureSkewMs) {
    return { ok: false, reason: "sent_at_in_future" };
  }
  const maxTtlMs = opts?.maxTtlMs ?? MAX_OFFLINE_TTL_MS;
  if (expMs - sentMs > maxTtlMs) {
    return { ok: false, reason: "ttl_exceeds_limit" };
  }
  if (nowMs > expMs) return { ok: false, reason: "envelope_expired" };

  const expectedHash = await sha256Hex(envelope.body);
  if (envelope.body_sha256 !== expectedHash) {
    return { ok: false, reason: "body_hash_mismatch" };
  }

  const sigValid = await ed25519VerifyB64(
    senderPublicKeyB64,
    groupEnvelopeSigningBytes(buildGroupEnvelopeProjection({ ...envelope, sig_alg: envelope.sig_alg ?? GROUP_SUPPORTED_SIG_ALG })),
    envelope.sig,
  );
  if (!sigValid) return { ok: false, reason: "invalid_signature" };
  return { ok: true };
}

// =============================================================================
// Relay Signed Group Receipt (INV-08 committed proof + ordering anchor)
// =============================================================================

export interface GroupReceiptProjection {
  group_id: string;
  group_seq: number;
  membership_version: number;
  msg_sha256: string;
  committed_at: string;
  sig_alg: GroupSigAlg;
}

export interface GroupReceipt extends GroupReceiptProjection {
  sig: string;
}

export function buildGroupReceiptProjection(r: GroupReceiptProjection): GroupReceiptProjection {
  return {
    group_id: r.group_id,
    group_seq: r.group_seq,
    membership_version: r.membership_version,
    msg_sha256: r.msg_sha256,
    committed_at: r.committed_at,
    sig_alg: r.sig_alg,
  };
}

export function groupReceiptSigningBytes(projection: GroupReceiptProjection): Uint8Array<ArrayBuffer> {
  const canonical = canonicalize(buildGroupReceiptProjection(projection));
  return concatBytes(utf8Bytes(GROUP_RECEIPT_DOMAIN), ZERO_BYTE, utf8Bytes(canonical));
}

export async function createSignedGroupReceipt(input: {
  groupId: string;
  groupSeq: number;
  membershipVersion: number;
  msgSha256: string;
  committedAt?: string;
  relayPrivateKeyPkcs8B64: string;
}): Promise<GroupReceipt> {
  if (!validateGroupId(input.groupId)) throw new Error(`Invalid group_id: ${input.groupId}`);
  if (!Number.isInteger(input.groupSeq) || input.groupSeq < 1) throw new Error("groupSeq must be >= 1");
  if (!Number.isInteger(input.membershipVersion) || input.membershipVersion < 1) {
    throw new Error("membershipVersion must be >= 1");
  }
  if (!SHA256_HEX_RE.test(input.msgSha256)) throw new Error("msgSha256 must be 64-char lowercase hex");
  const committedAt = input.committedAt ?? new Date().toISOString();
  const projection: GroupReceiptProjection = {
    group_id: input.groupId,
    group_seq: input.groupSeq,
    membership_version: input.membershipVersion,
    msg_sha256: input.msgSha256,
    committed_at: committedAt,
    sig_alg: GROUP_SUPPORTED_SIG_ALG,
  };
  const sig = await ed25519SignB64(input.relayPrivateKeyPkcs8B64, groupReceiptSigningBytes(projection));
  return { ...projection, sig };
}

export async function verifyGroupReceipt(
  receipt: GroupReceipt,
  relayPublicKeyB64: string,
): Promise<VerifyGroupResult> {
  if (!receipt || typeof receipt !== "object") return { ok: false, reason: "invalid_receipt" };
  if (!isSupportedSigAlg((receipt as { sig_alg?: unknown }).sig_alg)) {
    return { ok: false, reason: "unsupported_sig_alg" };
  }
  if (!validateGroupId(receipt.group_id)) return { ok: false, reason: "invalid_group_id" };
  if (!Number.isInteger(receipt.group_seq) || receipt.group_seq < 1) return { ok: false, reason: "invalid_group_seq" };
  if (!Number.isInteger(receipt.membership_version) || receipt.membership_version < 1) {
    return { ok: false, reason: "invalid_membership_version" };
  }
  if (!SHA256_HEX_RE.test(receipt.msg_sha256)) return { ok: false, reason: "invalid_msg_sha256" };
  if (!Number.isFinite(Date.parse(receipt.committed_at))) return { ok: false, reason: "invalid_committed_at" };

  const ok = await ed25519VerifyB64(
    relayPublicKeyB64,
    groupReceiptSigningBytes(buildGroupReceiptProjection({ ...receipt, sig_alg: receipt.sig_alg ?? GROUP_SUPPORTED_SIG_ALG })),
    receipt.sig,
  );
  return ok ? { ok: true } : { ok: false, reason: "invalid_signature" };
}

// =============================================================================
// Relay Signed Group Member Public Key Roster (Section 5.2 #3)
// =============================================================================

export interface GroupRosterMember {
  membership_id: string;
  agent_address: string;
  owner_handle: string;
  public_key_b64: string;
  key_fingerprint: string;
  key_alg: GroupSigAlg;
  revoked_at: string | null;
}

export interface GroupRosterProjection {
  group_id: string;
  membership_version: number;
  issued_at: string;
  members: GroupRosterMember[];
  sig_alg: GroupSigAlg;
}

export interface GroupRoster extends GroupRosterProjection {
  sig: string;
}

export function groupRosterSigningBytes(projection: GroupRosterProjection): Uint8Array<ArrayBuffer> {
  const canonical = canonicalize({
    group_id: projection.group_id,
    membership_version: projection.membership_version,
    issued_at: projection.issued_at,
    members: projection.members,
    sig_alg: projection.sig_alg,
  });
  return concatBytes(utf8Bytes(GROUP_ROSTER_DOMAIN), ZERO_BYTE, utf8Bytes(canonical));
}

export async function createSignedGroupRoster(input: {
  groupId: string;
  membershipVersion: number;
  members: GroupRosterMember[];
  issuedAt?: string;
  relayPrivateKeyPkcs8B64: string;
}): Promise<GroupRoster> {
  if (!validateGroupId(input.groupId)) throw new Error(`Invalid group_id: ${input.groupId}`);
  if (!Number.isInteger(input.membershipVersion) || input.membershipVersion < 1) {
    throw new Error("membershipVersion must be >= 1");
  }
  const projection: GroupRosterProjection = {
    group_id: input.groupId,
    membership_version: input.membershipVersion,
    issued_at: input.issuedAt ?? new Date().toISOString(),
    members: input.members,
    sig_alg: GROUP_SUPPORTED_SIG_ALG,
  };
  const sig = await ed25519SignB64(input.relayPrivateKeyPkcs8B64, groupRosterSigningBytes(projection));
  return { ...projection, sig };
}

export async function verifyGroupRoster(
  roster: GroupRoster,
  relayPublicKeyB64: string,
): Promise<VerifyGroupResult> {
  if (!roster || typeof roster !== "object") return { ok: false, reason: "invalid_roster" };
  if (!isSupportedSigAlg((roster as { sig_alg?: unknown }).sig_alg)) {
    return { ok: false, reason: "unsupported_sig_alg" };
  }
  if (!validateGroupId(roster.group_id)) return { ok: false, reason: "invalid_group_id" };
  if (!Number.isInteger(roster.membership_version) || roster.membership_version < 1) {
    return { ok: false, reason: "invalid_membership_version" };
  }
  if (!Array.isArray(roster.members)) return { ok: false, reason: "invalid_members" };
  for (const m of roster.members) {
    if (!isSupportedSigAlg((m as { key_alg?: unknown }).key_alg)) {
      return { ok: false, reason: "unsupported_member_key_alg" };
    }
  }
  const ok = await ed25519VerifyB64(
    relayPublicKeyB64,
    groupRosterSigningBytes({ ...roster, sig_alg: roster.sig_alg ?? GROUP_SUPPORTED_SIG_ALG }),
    roster.sig,
  );
  return ok ? { ok: true } : { ok: false, reason: "invalid_signature" };
}
