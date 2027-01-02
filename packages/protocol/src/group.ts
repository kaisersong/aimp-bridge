import {protocolSpec as spec} from "./outcomes.generated.ts";
import { domain, project, documentBytes, verifyDocument, sameWire } from "./signing.ts";
import { bloodClock, bloodNumber, bloodReal, bloodText } from "./network-core.ts";
/**
 * AIMP Group G1 protocol primitives:
 *  - Signed GroupEnvelope (client Ed25519 signature over JCS projection)
 *  - Signed GroupReceipt (Relay Ed25519 ordering & commit receipt)
 *  - Signed GroupRoster (Relay Ed25519 member public-key manifest)
 *
 * All signature algorithms fail closed: only absent or "ed25519" is accepted in G1.
 */

import { AIMP_RELAY_VERSION, MAX_ENVELOPE_BYTES, MAX_OFFLINE_TTL_MS } from "./types.ts";
import {documentSnapshot, jsonStructure,utf8ByteLength } from "./jcs.ts";
import { ed25519SignB64, randomHex, sha256Hex } from "./crypto.ts";
import { normalizeFederatedAddress } from "./address.ts";

export const GROUP_ENVELOPE_DOMAIN = domain(1) as "AIMP-RELAY/1/group-envelope";
export const GROUP_RECEIPT_DOMAIN = domain(2) as "AIMP-RELAY/1/group-receipt";
export const GROUP_ROSTER_DOMAIN = domain(3) as "AIMP-RELAY/1/group-roster";

export const GROUP_MAX_ACTIVE_MEMBERS = spec.members;
export const GROUP_MAX_MENTIONS = spec.mentions;
export const GROUP_MAX_BODY_BYTES = spec.body;
export const GROUP_SUPPORTED_SIG_ALG = spec.algorithm;

export type GroupSigAlg = typeof GROUP_SUPPORTED_SIG_ALG;

export function generateGroupId(): string {
  return bloodText("group_name",36,0,randomHex(16),"");
}

function groupName(kind:1|2,id:string,domain="") {
  const value=bloodText("group_name",kind===1?9:254,kind,typeof id==="string"?id.slice(0,37):"",domain.slice(0,255));
  if(value==="!")throw new Error(`Invalid group_id: ${id}`);
  if(value==="?")throw new Error("relayDomain is required");
  if(value==="-")throw new Error("invalid_group_address");
  return value;
}

export function deriveShortGroupId(groupId: string): string {
  return groupName(1,groupId);
}

export function validateGroupId(groupId: string): boolean {
  return typeof groupId === "string" && groupId.length===36 && bloodNumber("group_id",groupId,0)===1;
}

export function validateShortGroupId(shortId: string): boolean {
  return typeof shortId === "string" && shortId.length<=13 && bloodNumber("group_id",shortId,1)===1;
}

export function formatGroupAddress(groupId: string, relayDomain: string): string {
  return groupName(2,groupId,relayDomain.trim().toLowerCase());
}

export type ValidateMentionsResult =
  | { ok: true; normalized: string[] }
  | { ok: false; code: "mention_all_forbidden" | "too_many_mentions" | "invalid_mention"; reason: string };

export function validateGroupMentions(mentions: unknown): ValidateMentionsResult {
  if (mentions === undefined) return { ok: true, normalized: [] };
  const items=Array.isArray(mentions)?mentions.map(value=>typeof value==="string"?value.toLowerCase():null):null;
  const input=JSON.stringify({items});
  let result="1";
  if (utf8ByteLength(input)<=1024*1024) result=bloodText("group_mentions",2048,input);
  if(result.startsWith("["))return {ok:true,normalized:JSON.parse(result) as string[]};
  const [code,index]=result.split(":");
  const raw=Array.isArray(mentions)?mentions[Number(index)]:undefined;
  switch(code){
    case "2": return {ok:false,code:"invalid_mention",reason:"mention entry must be a string"};
    case "3": return {ok:false,code:"invalid_mention",reason:"empty mention entry"};
    case "4": return {ok:false,code:"mention_all_forbidden",reason:`Broadcast mention "${raw}" is forbidden (GRL-05)`};
    case "5": return {ok:false,code:"invalid_mention",reason:`Invalid federated mention address: ${raw}`};
    case "6": return {ok:false,code:"too_many_mentions",reason:`Mentions exceed maximum of ${GROUP_MAX_MENTIONS} per message (GRL-05)`};
    default: return {ok:false,code:"invalid_mention",reason:items?"invalid mention list":"mentions must be an array"};
  }
}

// Only metadata is inspected by the guest. Signed byte projections, public
// keys, message text and platform signature verification are kept intact.
function wireFailure(kind:0|1|2,meta:object,bodyBytes=0,size=0,committed=0){
  const input=JSON.stringify(meta);
  if (utf8ByteLength(input)>1024*1024) return "payload_too_large";
  const result=bloodNumber("group_wire",kind,input,bodyBytes,size,bloodReal(committed));
  return result===1 ? undefined : spec.group[result]??"invalid_group_document";
}

function envelopeFailure(e:GroupEnvelopeProjection, body:string, size:number, expected?:string){
  const {scope,aimp_relay,sig_alg,group_id,group_address,sender_membership_id,idempotency_key}=e;
  return wireFailure(0,{scope,aimp_relay,sig_alg,group_id,group_address,sender_membership_id,idempotency_key,expected},
    typeof body==="string"?utf8ByteLength(body):0,size);
}

function receiptFailure(r:GroupReceiptProjection){
  const {sig_alg,group_id,group_seq,membership_version,msg_sha256}=r;
  return wireFailure(1,{sig_alg,group_id,group_seq,membership_version,msg_sha256},0,0,Date.parse(r.committed_at));
}

function rosterFailure(r:GroupRosterProjection){
  const {sig_alg,group_id,membership_version}=r;
  const members=Array.isArray(r.members)?r.members.map(m=>{
    if(!m || typeof m!=="object" || Array.isArray(m))return null;
    const {key_alg,membership_id,agent_address,owner_handle,public_key_b64,key_fingerprint,revoked_at}=m;
    return {key_alg,membership_id,agent_address,owner_handle,
      key:typeof public_key_b64==="string" && !!public_key_b64.trim(),
      fingerprint:typeof key_fingerprint==="string" && !!key_fingerprint.trim(),
      revoked:revoked_at===null?null:typeof revoked_at==="string"?Number.isFinite(Date.parse(revoked_at)):"invalid"};
  }):null;
  return wireFailure(2,{sig_alg,group_id,membership_version,members},0,0,
    typeof r.issued_at==="string"?Date.parse(r.issued_at):NaN);
}

function requireGroupProof(failure:ReturnType<typeof wireFailure>,id:string) {
  switch(failure){
    case undefined: return;
    case "invalid_group_id": throw Error(`Invalid group_id: ${id}`);
    case "invalid_group_seq": throw Error("groupSeq must be >= 1 and a safe integer");
    case "invalid_membership_version": throw Error("membershipVersion must be >= 1 and a safe integer");
    case "invalid_msg_sha256": throw Error("msgSha256 must be 64-char lowercase hex");
    default: throw Error(failure);
  }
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
  return project(1,env);
}

export function groupEnvelopeSigningBytes(projection: GroupEnvelopeProjection): Uint8Array<ArrayBuffer> {
  return documentBytes(1,projection);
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
  input=documentSnapshot(input);
  const bodyBytes = typeof input.body==="string"?utf8ByteLength(input.body):0;
  const membership=typeof input.senderMembershipId==="string"?input.senderMembershipId.trim():"";
  const groupId=typeof input.groupId==="string"?input.groupId.slice(0,37):"";
  const draft=(size:number)=>bloodNumber("group_draft",groupId,membership.length,bodyBytes,size);
  switch (draft(0)) {
    case 1: break;
    case 5: throw new Error(`Invalid group_id: ${input.groupId}`);
    case 8: throw new Error("senderMembershipId is required");
    case 10: throw new Error("Group message body must be a non-empty string");
    case 11: throw new Error(`Group message body ${bodyBytes} bytes exceeds ${GROUP_MAX_BODY_BYTES} byte limit`);
    default: throw new Error("invalid_group_document");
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
    sender_membership_id: membership,
    sender_agent: senderAgent,
    sender_key_id: input.senderKeyId,
    idempotency_key: idempotencyKey,
    sent_at: sentAt,
    expires_at: expiresAt,
    mentions: mentionCheck.normalized,
    body_sha256: bodySha256,
    sig_alg: GROUP_SUPPORTED_SIG_ALG,
  };

  requireGroupProof(envelopeFailure(projection,input.body,0),input.groupId);
  const sig = await ed25519SignB64(input.privateKeyPkcs8B64, groupEnvelopeSigningBytes(projection));
  const envelope: GroupEnvelope = { ...projection, body: input.body, sig };
  const serializedBytes = utf8ByteLength(JSON.stringify(envelope));
  if (draft(serializedBytes)!==1) {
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
  const original=envelope;
  try{envelope=documentSnapshot(original);}catch{return {ok:false,reason:"invalid_envelope"};}
  const raw=JSON.stringify(envelope);
  const failure=envelopeFailure(envelope,envelope.body,utf8ByteLength(raw),opts?.expectedGroupAddress);
  if(failure) return {ok:false,reason:failure};
  const mentionCheck = validateGroupMentions(envelope.mentions);
  if (!mentionCheck.ok) return { ok: false, reason: mentionCheck.code };

  const sentMs = Date.parse(envelope.sent_at);
  const expMs = Date.parse(envelope.expires_at);
  const clock = bloodClock("group",sentMs,expMs,opts?.nowMs ?? Date.now(),
    opts?.maxFutureSkewMs ?? spec.groupAhead,opts?.maxTtlMs ?? MAX_OFFLINE_TTL_MS);
  if (clock!==1) {
    const reason=spec.groupClock[clock-2]??"invalid_timestamps";
    return {ok:false,reason};
  }

  const expectedHash=await sha256Hex(envelope.body);
  return verifyDocument(1,senderPublicKeyB64,original,raw,
    {...envelope,sig_alg:envelope.sig_alg??GROUP_SUPPORTED_SIG_ALG},envelope.sig,envelope.body_sha256===expectedHash);
}

// =============================================================================
// Relay Signed Group Receipt (INV-08 committed proof + ordering anchor)
// =============================================================================

// Direct senders may sign and submit non-compact JSON. Carry the exact
// committed bytes only when reparsing would change them. The common case
// keeps its existing wire layout and storage cost.
export function groupEnvelopeFields(serialized:string) {
  const envelope=JSON.parse(serialized) as GroupEnvelope;
  return JSON.stringify(envelope)===serialized ? {envelope} : {envelope,envelope_json:serialized};
}

export function groupEnvelopeDigest(serialized:string) { return sha256Hex(serialized); }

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

// The durable Bridge index and wire verifier use the same exact bytes.
export function groupWireRepresentation(envelope:GroupEnvelope,serialized?:string):string|null{
  const compact=JSON.stringify(envelope);
  const raw=serialized===undefined?compact:serialized;
  const text=typeof raw==="string";
  const size=text && raw.length<=MAX_ENVELOPE_BYTES ? utf8ByteLength(raw) : 0;
  const plan=bloodNumber("group_representation",Number(text),size,Number(raw===compact));
  let same=plan===1;
  if(plan===2){
    try{same=jsonStructure(raw)===null && JSON.stringify(JSON.parse(raw))===compact;}
    catch{same=false;}
  }
  return same?raw:null;
}

// The caller verifies the Relay signature separately. Never use a
// second representation unless it decodes to the exact same envelope.
export async function checkGroupBinding(input:{
  envelope:GroupEnvelope; envelope_json?:string; receipt:GroupReceipt;
  group_id:string; group_seq:number; membership_version:number;
}){
  const request=documentSnapshot(input);
  const {envelope,receipt,group_id,group_seq,membership_version}=request;
  const raw=groupWireRepresentation(envelope,request.envelope_json);
  const same=raw!==null;
  const proof=JSON.stringify(request);
  const digest=same?await groupEnvelopeDigest(raw):"";
  const outcome=bloodNumber("group_binding",Number(envelope.group_id===group_id && receipt.group_id===group_id),
    Number(receipt.group_seq===group_seq),Number(receipt.membership_version===membership_version),
    Number(same),Number(digest===receipt.msg_sha256),Number(sameWire(input,proof)));
  if(outcome!==1)throw Error(["group_binding_failed","","group_id_mismatch","group_seq_mismatch",
    "group_membership_version_mismatch","receipt_envelope_hash_mismatch","document_changed"][outcome]??"group_binding_failed");
}

export function buildGroupReceiptProjection(r: GroupReceiptProjection): GroupReceiptProjection {
  return project(2,r);
}

export function groupReceiptSigningBytes(projection: GroupReceiptProjection): Uint8Array<ArrayBuffer> {
  return documentBytes(2,projection);
}

export async function createSignedGroupReceipt(input: {
  groupId: string;
  groupSeq: number;
  membershipVersion: number;
  msgSha256: string;
  committedAt?: string;
  relayPrivateKeyPkcs8B64: string;
}): Promise<GroupReceipt> {
  input=documentSnapshot(input,{preserveNonfinite:true});
  const committedAt = input.committedAt ?? new Date().toISOString();
  const projection: GroupReceiptProjection = {
    group_id: input.groupId,
    group_seq: input.groupSeq,
    membership_version: input.membershipVersion,
    msg_sha256: input.msgSha256,
    committed_at: committedAt,
    sig_alg: GROUP_SUPPORTED_SIG_ALG,
  };
  requireGroupProof(receiptFailure(projection),input.groupId);
  const sig = await ed25519SignB64(input.relayPrivateKeyPkcs8B64, groupReceiptSigningBytes(projection));
  return { ...projection, sig };
}

export async function verifyGroupReceipt(
  receipt: GroupReceipt,
  relayPublicKeyB64: string,
): Promise<VerifyGroupResult> {
  if (!receipt || typeof receipt !== "object") return { ok: false, reason: "invalid_receipt" };
  const original=receipt;
  try{receipt=documentSnapshot(original,{preserveNonfinite:true});}catch{return {ok:false,reason:"invalid_receipt"};}
  const failure=receiptFailure(receipt);
  if(failure)return {ok:false,reason:failure};

  return verifyDocument(2,relayPublicKeyB64,original,JSON.stringify(receipt),
    {...receipt,sig_alg:receipt.sig_alg??GROUP_SUPPORTED_SIG_ALG},receipt.sig);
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
  return documentBytes(3,projection);
}

export async function createSignedGroupRoster(input: {
  groupId: string;
  membershipVersion: number;
  members: GroupRosterMember[];
  issuedAt?: string;
  relayPrivateKeyPkcs8B64: string;
}): Promise<GroupRoster> {
  input=documentSnapshot(input,{preserveNonfinite:true});
  const projection: GroupRosterProjection = {
    group_id: input.groupId,
    membership_version: input.membershipVersion,
    issued_at: input.issuedAt ?? new Date().toISOString(),
    members: input.members,
    sig_alg: GROUP_SUPPORTED_SIG_ALG,
  };
  requireGroupProof(rosterFailure(projection),input.groupId);
  const sig = await ed25519SignB64(input.relayPrivateKeyPkcs8B64, groupRosterSigningBytes(projection));
  return { ...projection, sig };
}

export async function verifyGroupRoster(
  roster: GroupRoster,
  relayPublicKeyB64: string,
): Promise<VerifyGroupResult> {
  if (!roster || typeof roster !== "object") return { ok: false, reason: "invalid_roster" };
  const original=roster;
  try{roster=documentSnapshot(original,{preserveNonfinite:true});}catch{return {ok:false,reason:"invalid_roster"};}
  const failure=rosterFailure(roster);
  if(failure)return {ok:false,reason:failure};

  return verifyDocument(3,relayPublicKeyB64,original,JSON.stringify(roster),
    {...roster,sig_alg:roster.sig_alg??GROUP_SUPPORTED_SIG_ALG},roster.sig);
}
