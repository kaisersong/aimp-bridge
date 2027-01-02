import { createHash } from "node:crypto";
import {
  fileProfile, MAX_ENVELOPE_BYTES, bloodNumber, bloodText, bloodReal, wireId, canonicalize, parseFederatedAddress, toAimpAgentUri, verifyRelayEnvelope,
  type RelayEnvelope,
} from "@aimp-relay/protocol";
import { AimpBridgeClient, MessageSubmissionError } from "./client.ts";
import { noticeAuthority, type FilePeer } from "./file-identity.ts";
import type { BridgeStore } from "./store.ts";

const lifetime = fileProfile.lifetime;
const body = (id: string) => "文件待接收，传输编号 " + id;
const packet = (id: unknown): id is string =>
  typeof id === "string" && id.length <= 128 && bloodNumber("mail_id",id) === 1;
const thread = (id: string, from: FilePeer, to: FilePeer) =>
  "file_" + id + "_" + createHash("sha256").update(canonicalize([from, to])).digest("hex");
const fields = (token: unknown, sha256: unknown, media: unknown) =>
  typeof sha256 === "string" && sha256.length===64 && typeof media === "string" && media.length <= 161 &&
  typeof token === "string" && token.length <= fileProfile.token && bloodNumber("notice_fields",token,sha256,media) === 1;

// A failed response can include private mailbox data. Only report local categories.
function noticeFailure(error: unknown): never {
  const status=error instanceof MessageSubmissionError?error.status:0;
  const code=error instanceof Error && /^[a-z_]{1,32}$/.test(error.message)?error.message:"";
  throw Error(bloodText("file_mail_error",32,status,code,Number(error instanceof Error && error.name==="TimeoutError"),
    Number(error instanceof TypeError && error.message==="fetch failed")));
}

function mailState(status:unknown,tier?:unknown) {
  const text=(value:unknown)=>typeof value==="string" && value.length<=32?value:"";
  return bloodNumber("file_mail_state",text(status),text(tier),Number(tier!==undefined))===1;
}

function scope(store: BridgeStore, peer: FilePeer, id: string) {
  if (!wireId("nonce",id)) throw Error("integrity_failed");
  return { ...noticeAuthority(store,peer), client: new AimpBridgeClient(store) };
}

export async function notifyFile(store: BridgeStore, destination: FilePeer, id: string, token: string,
  sha256: string, media: string, expires: number, authorize?:()=>void): Promise<string> {
  const { self, current, relay, client, peer } = scope(store, destination, id);
  if (!fields(token, sha256, media)) throw Error("integrity_failed");
  authorize?.();
  const now = Date.now();
  if (bloodNumber("offer_window",bloodReal(expires),bloodReal(now),1)!==1) throw Error("expired");
  const receipt = await client.sendMessage(peer.address, body(id), {
    act: "deliver",
    threadId: thread(id, self, peer),
    idempotencyKey: "file_" + id,
    // Fixed inner event for one version. Do not regenerate the ticket on retry.
    retryIdentity: { nonce: id, timestamp: new Date(expires - lifetime).toISOString() },
    expiresAt: new Date(expires).toISOString(),
    fileNotice: { artifact: { ref: "aimp:file:" + id, version: 1, sha256, media_type: media }, token },
    relayUrlOverride: relay,
    checkEnrollment: () => { current(); authorize?.(); return Date.now() < expires; },
  }).catch(noticeFailure);
  current();
  if(!packet(receipt.id) || !mailState(receipt.status,receipt.effective_tier))throw Error("integrity_failed");
  return receipt.id;
}

type Notice = { packetId:string; token: string; sha256: string; media: string; ack: () => Promise<void> };

export async function findFileNotice(store: BridgeStore, source: FilePeer, id: string, authorize?:()=>void): Promise<Notice | null> {
  const { self, current, relay, client, peer, fingerprint:sender } = scope(store, source, id);
  const live=()=>{current();authorize?.();return true};
  const selected = thread(id, peer, self);
  // Never ask the generic inbox sync to reconcile unrelated receipts.
  const { messages } = await client.getPendingMessages(parseFederatedAddress(peer.address).handle, relay,{checkEnrollment:live}).catch(noticeFailure);
  current();
  let found: { token: string; sha256: string; media: string; signature: string; packetId: string; expires: number } | undefined;
  let pending: string | undefined;
  async function consider(e: RelayEnvelope, messageId: string, remote: boolean) {
    const p = e?.payload;
    if(!p || !bloodNumber("file_mail_route",Number(e.from===peer.address),Number(e.to===self.address),
      Number(e.sender_key_id===sender),Number(p.thread_id===selected),Number(e.idempotency_key==="file_"+id),
      Number(packet(messageId)&&messageId===e.id),Number(e.nonce===id)))return;
    const a = p.artifacts?.[0];
    const token = p.payload?.aimp_file_v1;
    const expires = Date.parse(e.expires_at);
    const frame = JSON.stringify(p);
    if (!a || typeof token !== "string" || !a.media_type || Buffer.byteLength(frame)>MAX_ENVELOPE_BYTES ||
        bloodNumber("file_notice",frame,id,toAimpAgentUri(peer.address),toAimpAgentUri(self.address),selected,
          bloodReal(Date.parse(p.ts)),bloodReal(Date.parse(e.sent_at)),bloodReal(expires),bloodReal(Date.now())) !== 1 ||
        !(await verifyRelayEnvelope(e, peer.publicKeyB64, { isRelayReplay: true })).ok) return;
    if(!bloodNumber("file_mail_copy",Number(!found),Number(found?.signature===e.sig),Number(found?.packetId===messageId)))
      throw Error("integrity_failed");
    found = { token, media: a.media_type, sha256: a.sha256, signature: e.sig, packetId: messageId, expires };
    if (remote) pending = messageId;
  }
  for (const { id: packetId, status, envelope } of messages) {
    if (mailState(status)) await consider(envelope, packetId, true);
  }
  // A WS receiver may have stored and ACKed this notice during the HTTP read.
  for (const item of store.loadInbox()) {
    if (item.fromAddress === peer.address && item.toAddress === self.address && item.senderKeyId === sender) {
      await consider(item.outer, item.envelopeId, false);
    }
  }
  current();
  if (!found) return null;
  const { token, sha256, media, expires } = found;
  const target = pending;
  if (target && messages.filter(m => m.id === target).length !== 1) throw Error("integrity_failed");
  let sent: Promise<void> | undefined;
  return {
    token, sha256, media, packetId:found.packetId,
    async ack() {
      if (!target) return;
      current();
      if(bloodNumber("offer_window",bloodReal(expires),bloodReal(Date.now()),0)!==1)throw Error("expired");
      sent ??= client.ackPendingMessages([target],relay,undefined,()=>live() && Date.now()<expires).then(() => undefined).catch(noticeFailure);
      await sent;
    },
  };
}
