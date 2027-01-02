import {directApi, protocolSpec as spec} from "./outcomes.generated.ts";
import { domain, project, documentBytes, verifyDocument } from "./signing.ts";
import { bloodReal, bloodNumber, bloodSessionBytes } from "./network-core.ts";
import {
  AIMP_CONTENT_TYPE,
  AIMP_RELAY_VERSION,
  MAX_ENVELOPE_BYTES,
  MAX_OFFLINE_TTL_MS,
  type AimpEnvelope,
  type RelayEnvelope,
  type RelayEnvelopeProjection,
} from "./types.ts";
import {documentSnapshot, canonicalize, utf8ByteLength } from "./jcs.ts";
import {
  ed25519SignB64,
  ed25519VerifyB64,
  randomHex,
  sha256Hex,
} from "./crypto.ts";
import { normalizeFederatedAddress } from "./address.ts";
import { validateInlineAttachments } from "./permissions.ts";

export const ENVELOPE_DOMAIN = domain(0) as "AIMP-RELAY/1/envelope";
export const LINK_POLL_DOMAIN = domain(4) as "AIMP-RELAY/1/link-poll";
export const WS_AUTH_DOMAIN = domain(5) as "AIMP-RELAY/1/ws-auth";
export const HTTP_REQ_DOMAIN = domain(6) as "AIMP-RELAY/1/http-req";


export async function computePayloadHash(inner: AimpEnvelope): Promise<string> {
  return sha256Hex(canonicalize(inner));
}

export function buildEnvelopeProjection(env: RelayEnvelopeProjection): RelayEnvelopeProjection {
  return project(0,env);
}

/**
 * Domain-separated signing input:
 *   UTF8("AIMP-RELAY/1/envelope") || 0x00 || UTF8(JCS(projection))
 */
export function envelopeSigningBytes(projection: RelayEnvelopeProjection): Uint8Array<ArrayBuffer> {
  return documentBytes(0,projection);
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
  input=documentSnapshot(input);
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
  if (!bloodNumber("direct_limit",0,serializedBytes,0)) {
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
  if (!envelope || typeof envelope!=="object") return {ok:false,reason:"invalid_envelope"};
  const original=envelope;
  try{envelope=documentSnapshot(original);}catch{return {ok:false,reason:"invalid_envelope"};}
  const raw=JSON.stringify(envelope);
  const serializedBytes=utf8ByteLength(raw);
  const width=(value:unknown)=>typeof value==="string"?value.length:0;
  const header=bloodNumber("direct_check",serializedBytes,
    typeof envelope.aimp_relay==="string"?envelope.aimp_relay.slice(0,64):"",
    typeof envelope.content_type==="string"?envelope.content_type.slice(0,64):"",
    Number(!!opts?.isRelayReplay),bloodReal(Date.parse(envelope.sent_at)),bloodReal(Date.parse(envelope.expires_at)),
    bloodReal(opts?.nowMs??Date.now()),bloodReal(opts?.maxFutureMs??spec.future),bloodReal(opts?.maxPastMs??spec.past),
    Number(!!envelope.payload && typeof envelope.payload==="object" && !Array.isArray(envelope.payload)),
    width(envelope.nonce),width(envelope.idempotency_key),width(envelope.sig));
  if (header===2) {
    return { ok: false, reason: `payload_too_large: ${serializedBytes} > ${MAX_ENVELOPE_BYTES}` };
  }
  if (header===3) {
    return { ok: false, reason: `unsupported_relay_version: ${envelope.aimp_relay}` };
  }
  if (header===4) {
    return { ok: false, reason: `unsupported_content_type: ${envelope.content_type}` };
  }

  if(header>=32)return {ok:false,reason:directApi.missing[header-32]??"invalid_envelope"};
  if(header>=16)return {ok:false,reason:spec.clock[header-18]??"invalid_timestamp"};
  if(header!==1)return {ok:false,reason:"invalid_envelope"};
  const attCheck=await validateInlineAttachments(envelope.payload.inline_attachments);
  if(!attCheck.ok)return {ok:false,reason:attCheck.code};
  const computedPayloadHash=await computePayloadHash(envelope.payload);
  const result=await verifyDocument(0,senderPublicKeyB64,original,raw,envelope,envelope.sig,
    computedPayloadHash===envelope.payload_hash);
  return {...result,computedPayloadHash};
}

// --- Link Poll Signing ---
export function linkPollSigningBytes(
  host: string,
  deviceCode: string,
  timestampMs: number,
): Uint8Array<ArrayBuffer> {
  return bloodSessionBytes(4,host,deviceCode,String(timestampMs));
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
  return bloodSessionBytes(5,address,deviceId,String(timestampMs),nonce);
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
  return bloodSessionBytes(6,method.toUpperCase(),path,String(timestampMs),nonce,bodySha256Hex);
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
