import { createHash } from "node:crypto";
import {
  canonicalize, parseFederatedAddress, toAimpAgentUri, verifyRelayEnvelope,
  type RelayEnvelope,
} from "@aimp-relay/protocol";
import { AimpBridgeClient, MessageSubmissionError } from "./client.ts";
import { selfIdentity, type FilePeer } from "./file-identity.ts";
import type { BridgeStore } from "./store.ts";

const lifetime = 3600_000;
const body = (id: string) => "文件待接收，传输编号 " + id;
const packet = (id: unknown): id is string =>
  typeof id === "string" && id.length <= 128 && /^msg_[0-9]+_[0-9a-z]+$/.test(id);
const exact = (value: unknown, keys: string) => value !== null && typeof value === "object" &&
  !Array.isArray(value) && Object.keys(value).sort().join(",") === keys;
const fingerprint = (peer: FilePeer) =>
  "SHA256:" + createHash("sha256").update(Buffer.from(peer.publicKeyB64, "base64")).digest("base64");
const thread = (id: string, from: FilePeer, to: FilePeer) =>
  "file_" + id + "_" + createHash("sha256").update(canonicalize([from, to])).digest("hex");
const fields = (token: unknown, sha256: unknown, media: unknown) =>
  typeof sha256 === "string" && /^[a-f0-9]{64}$/.test(sha256) &&
  typeof media === "string" && /^[a-z0-9][a-z0-9.+-]{0,63}\/[a-z0-9][a-z0-9.+-]{0,95}$/i.test(media) &&
  typeof token === "string" && token.length <= 45 * 1024 && /^[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+){4}$/.test(token);

// A failed response can include private mailbox data. Only report local categories.
function noticeFailure(error: unknown): never {
  if (error instanceof MessageSubmissionError && [401, 403].includes(error.status)) throw Error("denied");
  if (error instanceof Error && error.message === "identity_mismatch") throw Error("identity_mismatch");
  if (error instanceof Error && error.name === "TimeoutError") throw Error("timeout");
  if (error instanceof TypeError && error.message === "fetch failed") throw Error("unreachable");
  throw Error("unavailable");
}

function scope(store: BridgeStore, peer: FilePeer, id: string) {
  if (typeof id !== "string" || !/^[a-f0-9]{32}$/.test(id)) throw Error("integrity_failed");
  const self = selfIdentity(store);
  const relay = store.requireConfig().relayUrl;
  const binding = canonicalize(peer);
  const current = () => {
    const pin = store.loadPins()[peer.address];
    if (store.requireConfig().relayUrl !== relay || canonicalize(selfIdentity(store)) !== canonicalize(self) ||
        canonicalize(peer) !== binding || (pin !== undefined && (!pin || pin.address !== peer.address ||
          pin.publicKeyB64 !== peer.publicKeyB64 || pin.keyFingerprint !== fingerprint(peer)))) {
      throw Error("identity_mismatch");
    }
  };
  current();
  return { self, current, relay, client: new AimpBridgeClient(store) };
}

export async function notifyFile(store: BridgeStore, peer: FilePeer, id: string, token: string,
  sha256: string, media: string, expires: number): Promise<string> {
  const { self, current, relay, client } = scope(store, peer, id);
  if (!fields(token, sha256, media)) throw Error("integrity_failed");
  const now = Date.now();
  if (!Number.isSafeInteger(expires) || expires <= now || expires > now + lifetime) throw Error("expired");
  const receipt = await client.sendMessage(peer.address, body(id), {
    act: "deliver",
    threadId: thread(id, self, peer),
    idempotencyKey: "file_" + id,
    // Fixed inner event for one version. Do not regenerate the ticket on retry.
    retryIdentity: { nonce: id, timestamp: new Date(expires - lifetime).toISOString() },
    expiresAt: new Date(expires).toISOString(),
    fileNotice: { artifact: { ref: "aimp:file:" + id, version: 1, sha256, media_type: media }, token },
    relayUrlOverride: relay,
    checkEnrollment: () => { current(); return Date.now() < expires; },
  }).catch(noticeFailure);
  current();
  if (!packet(receipt.id) || !["waiting", "delivered"].includes(receipt.status) ||
      (receipt.effective_tier !== undefined && !["L2","L3"].includes(receipt.effective_tier))) {
    throw Error("integrity_failed");
  }
  return receipt.id;
}

type Notice = { token: string; sha256: string; media: string; ack: () => Promise<void> };

export async function findFileNotice(store: BridgeStore, peer: FilePeer, id: string): Promise<Notice | null> {
  const { self, current, relay, client } = scope(store, peer, id);
  const selected = thread(id, peer, self);
  const sender = fingerprint(peer);
  // Never ask the generic inbox sync to reconcile unrelated receipts.
  const { messages } = await client.getPendingMessages(parseFederatedAddress(peer.address).handle, relay).catch(noticeFailure);
  current();
  let found: { token: string; sha256: string; media: string; signature: string; packetId: string; expires: number } | undefined;
  let pending: string | undefined;
  async function consider(e: RelayEnvelope, messageId: string, remote: boolean) {
    const p = e?.payload;
    if (!p || e.from !== peer.address || e.to !== self.address || e.sender_key_id !== sender ||
        p.thread_id !== selected || e.idempotency_key !== "file_" + id ||
        !packet(messageId) || messageId !== e.id || e.nonce !== id) return;
    const a = p.artifacts?.[0];
    const token = p.payload?.aimp_file_v1;
    const expires = Date.parse(e.expires_at);
    if (p.aimp !== "1.0" || p.act !== "deliver" || p.source_level !== "peer" || p.body !== body(id) ||
        !exact(p, "act,aimp,artifacts,body,from,id,payload,source_level,thread_id,to,ts") ||
        p.from !== toAimpAgentUri(peer.address) || !Array.isArray(p.to) || p.to.length !== 1 ||
        p.to[0] !== toAimpAgentUri(self.address) || p.id !== "evt_" + id ||
        !(Date.now() < expires && Date.parse(p.ts) === expires - lifetime && Date.parse(p.ts) <= Date.parse(e.sent_at)) ||
        !exact(p.payload, "aimp_file_v1") || !Array.isArray(p.artifacts) || p.artifacts.length !== 1 ||
        !exact(a, "media_type,ref,sha256,version") || !a || a.ref !== "aimp:file:" + id || a.version !== 1 ||
        typeof token !== "string" || !a.media_type || !fields(token, a.sha256, a.media_type) ||
        !(await verifyRelayEnvelope(e, peer.publicKeyB64, { isRelayReplay: true })).ok) return;
    if (found && (found.signature !== e.sig || found.packetId !== messageId)) throw Error("integrity_failed");
    found = { token, media: a.media_type, sha256: a.sha256, signature: e.sig, packetId: messageId, expires };
    if (remote) pending = messageId;
  }
  for (const { id: packetId, status, envelope } of messages) {
    if (status === "waiting" || status === "delivered") await consider(envelope, packetId, true);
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
    token, sha256, media,
    async ack() {
      if (!target) return;
      current();
      if (Date.now() >= expires) throw Error("expired");
      sent ??= client.ackPendingMessages([target], relay).then(() => undefined).catch(noticeFailure);
      await sent;
    },
  };
}
