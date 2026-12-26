import {
  AIMP_CONTENT_TYPE,
  AIMP_RELAY_VERSION,
  MAX_ENVELOPE_BYTES,
  MAX_OFFLINE_TTL_MS,
  type AimpEnvelope,
  type RelayEnvelope,
  type RelayEnvelopeProjection,
} from "./types.ts";
import { canonicalize, utf8ByteLength, utf8Bytes } from "./jcs.ts";
import {
  concatBytes,
  ed25519SignB64,
  ed25519VerifyB64,
  randomHex,
  sha256Hex,
} from "./crypto.ts";
import { normalizeFederatedAddress } from "./address.ts";
import { validateInlineAttachments } from "./permissions.ts";

export const ENVELOPE_DOMAIN = "AIMP-RELAY/1/envelope";
export const LINK_POLL_DOMAIN = "AIMP-RELAY/1/link-poll";
export const WS_AUTH_DOMAIN = "AIMP-RELAY/1/ws-auth";
export const HTTP_REQ_DOMAIN = "AIMP-RELAY/1/http-req";

const ZERO_BYTE = new Uint8Array([0x00]);

export async function computePayloadHash(inner: AimpEnvelope): Promise<string> {
  return sha256Hex(canonicalize(inner));
}

export function buildEnvelopeProjection(env: RelayEnvelopeProjection): RelayEnvelopeProjection {
  return {
    aimp_relay: env.aimp_relay,
    from: env.from,
    to: env.to,
    sender_key_id: env.sender_key_id,
    sent_at: env.sent_at,
    expires_at: env.expires_at,
    nonce: env.nonce,
    idempotency_key: env.idempotency_key,
    content_type: env.content_type,
    payload_hash: env.payload_hash,
  };
}

/**
 * Domain-separated signing input:
 *   UTF8("AIMP-RELAY/1/envelope") || 0x00 || UTF8(JCS(projection))
 */
export function envelopeSigningBytes(projection: RelayEnvelopeProjection): Uint8Array<ArrayBuffer> {
  const canonical = canonicalize(buildEnvelopeProjection(projection));
  return concatBytes(utf8Bytes(ENVELOPE_DOMAIN), ZERO_BYTE, utf8Bytes(canonical));
}

export interface CreateRelayEnvelopeInput {
  from: string;
  to: string;
  senderKeyId: string;
  privateKeyPkcs8B64: string;
  payload: AimpEnvelope;
  sentAt?: string;
  expiresAt?: string;
  nonce?: string;
  idempotencyKey?: string;
}

export async function createSignedRelayEnvelope(
  input: CreateRelayEnvelopeInput,
): Promise<RelayEnvelope> {
  const from = normalizeFederatedAddress(input.from);
  const to = normalizeFederatedAddress(input.to);
  const nowMs = input.sentAt ? Date.parse(input.sentAt) : Date.now();
  const sentAt = input.sentAt ?? new Date(nowMs).toISOString();
  const expiresAt = input.expiresAt ?? new Date(nowMs + MAX_OFFLINE_TTL_MS).toISOString();
  const nonce = input.nonce ?? randomHex(16); // 128-bit random nonce
  const idempotencyKey = input.idempotencyKey ?? `idk_${randomHex(16)}`;
  const attCheck = await validateInlineAttachments(input.payload.inline_attachments);
  if (!attCheck.ok) {
    throw new Error(`${attCheck.code}: ${attCheck.reason}`);
  }
  const payloadHash = await computePayloadHash(input.payload);

  const projection: RelayEnvelopeProjection = {
    aimp_relay: AIMP_RELAY_VERSION,
    from,
    to,
    sender_key_id: input.senderKeyId,
    sent_at: sentAt,
    expires_at: expiresAt,
    nonce,
    idempotency_key: idempotencyKey,
    content_type: AIMP_CONTENT_TYPE,
    payload_hash: payloadHash,
  };

  const signingInput = envelopeSigningBytes(projection);
  const sig = await ed25519SignB64(input.privateKeyPkcs8B64, signingInput);

  const envelope: RelayEnvelope = {
    ...projection,
    sig,
    payload: input.payload,
  };

  const serializedBytes = utf8ByteLength(JSON.stringify(envelope));
  if (serializedBytes > MAX_ENVELOPE_BYTES) {
    throw new Error(
      `Envelope size ${serializedBytes} bytes exceeds Phase 1 limit of ${MAX_ENVELOPE_BYTES} bytes (256 KiB)`,
    );
  }

  return envelope;
}

export interface VerifyEnvelopeResult {
  ok: boolean;
  reason?: string;
  computedPayloadHash?: string;
}

export async function verifyRelayEnvelope(
  envelope: RelayEnvelope,
  senderPublicKeyB64: string,
  opts?: { nowMs?: number; isRelayReplay?: boolean; maxPastMs?: number; maxFutureMs?: number },
): Promise<VerifyEnvelopeResult> {
  const serializedBytes = utf8ByteLength(JSON.stringify(envelope));
  if (serializedBytes > MAX_ENVELOPE_BYTES) {
    return { ok: false, reason: `payload_too_large: ${serializedBytes} > ${MAX_ENVELOPE_BYTES}` };
  }
  if (envelope.aimp_relay !== AIMP_RELAY_VERSION) {
    return { ok: false, reason: `unsupported_relay_version: ${envelope.aimp_relay}` };
  }
  if (envelope.content_type !== AIMP_CONTENT_TYPE) {
    return { ok: false, reason: `unsupported_content_type: ${envelope.content_type}` };
  }

  const nowMs = opts?.nowMs ?? Date.now();
  const sentMs = Date.parse(envelope.sent_at);
  const expMs = Date.parse(envelope.expires_at);
  if (!Number.isFinite(sentMs) || !Number.isFinite(expMs)) {
    return { ok: false, reason: "invalid_timestamp" };
  }
  if (expMs <= sentMs) {
    return { ok: false, reason: "expires_before_sent" };
  }
  if (nowMs > expMs) {
    return { ok: false, reason: "envelope_expired" };
  }

  const maxFutureMs = opts?.maxFutureMs ?? 60_000; // +60s clock skew
  if (sentMs - nowMs > maxFutureMs) {
    return { ok: false, reason: "sent_at_too_far_in_future" };
  }

  if (!opts?.isRelayReplay) {
    const maxPastMs = opts?.maxPastMs ?? 5 * 60_000; // -5m anti-replay window for direct submission
    if (nowMs - sentMs > maxPastMs) {
      return { ok: false, reason: "sent_at_too_old" };
    }
  }

  const attCheck = await validateInlineAttachments(envelope.payload.inline_attachments);
  if (!attCheck.ok) {
    return { ok: false, reason: attCheck.code };
  }

  const computedHash = await computePayloadHash(envelope.payload);
  if (computedHash !== envelope.payload_hash) {
    return { ok: false, reason: "payload_hash_mismatch", computedPayloadHash: computedHash };
  }

  const signingInput = envelopeSigningBytes(envelope);
  const sigValid = await ed25519VerifyB64(senderPublicKeyB64, signingInput, envelope.sig);
  if (!sigValid) {
    return { ok: false, reason: "invalid_signature", computedPayloadHash: computedHash };
  }

  return { ok: true, computedPayloadHash: computedHash };
}

// --- Link Poll Signing ---
export function linkPollSigningBytes(
  host: string,
  deviceCode: string,
  timestampMs: number,
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8Bytes(LINK_POLL_DOMAIN),
    ZERO_BYTE,
    utf8Bytes(`${host}|${deviceCode}|${timestampMs}`),
  );
}

export async function signLinkPoll(
  privateKeyPkcs8B64: string,
  host: string,
  deviceCode: string,
  timestampMs: number,
): Promise<string> {
  return ed25519SignB64(privateKeyPkcs8B64, linkPollSigningBytes(host, deviceCode, timestampMs));
}

export async function verifyLinkPoll(
  publicKeyB64: string,
  host: string,
  deviceCode: string,
  timestampMs: number,
  sigB64: string,
): Promise<boolean> {
  return ed25519VerifyB64(
    publicKeyB64,
    linkPollSigningBytes(host, deviceCode, timestampMs),
    sigB64,
  );
}

// --- WebSocket In-Band First-Frame Auth Signing ---
export function wsAuthSigningBytes(
  address: string,
  deviceId: string,
  timestampMs: number,
  nonce: string,
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8Bytes(WS_AUTH_DOMAIN),
    ZERO_BYTE,
    utf8Bytes(`${address}|${deviceId}|${timestampMs}|${nonce}`),
  );
}

export async function signWsAuth(
  privateKeyPkcs8B64: string,
  address: string,
  deviceId: string,
  timestampMs: number,
  nonce: string,
): Promise<string> {
  return ed25519SignB64(
    privateKeyPkcs8B64,
    wsAuthSigningBytes(address, deviceId, timestampMs, nonce),
  );
}

export async function verifyWsAuth(
  publicKeyB64: string,
  address: string,
  deviceId: string,
  timestampMs: number,
  nonce: string,
  sigB64: string,
): Promise<boolean> {
  return ed25519VerifyB64(
    publicKeyB64,
    wsAuthSigningBytes(address, deviceId, timestampMs, nonce),
    sigB64,
  );
}

// --- HTTP Request Signing (Zero Long-Lived API Keys) ---
export function httpReqSigningBytes(
  method: string,
  path: string,
  timestampMs: number,
  nonce: string,
  bodySha256Hex: string,
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8Bytes(HTTP_REQ_DOMAIN),
    ZERO_BYTE,
    utf8Bytes(`${method.toUpperCase()}|${path}|${timestampMs}|${nonce}|${bodySha256Hex}`),
  );
}

export async function signHttpRequest(
  privateKeyPkcs8B64: string,
  method: string,
  path: string,
  timestampMs: number,
  nonce: string,
  bodyRaw: string,
): Promise<{ sig: string; bodySha256: string }> {
  const bodySha256 = await sha256Hex(bodyRaw);
  const sig = await ed25519SignB64(
    privateKeyPkcs8B64,
    httpReqSigningBytes(method, path, timestampMs, nonce, bodySha256),
  );
  return { sig, bodySha256 };
}

export async function verifyHttpRequest(
  publicKeyB64: string,
  method: string,
  path: string,
  timestampMs: number,
  nonce: string,
  bodyRaw: string,
  sigB64: string,
): Promise<boolean> {
  const bodySha256 = await sha256Hex(bodyRaw);
  return ed25519VerifyB64(
    publicKeyB64,
    httpReqSigningBytes(method, path, timestampMs, nonce, bodySha256),
    sigB64,
  );
}
