import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import {
  createSignedRelayEnvelope, downgradeInboundMessage, generateEd25519KeyPair,
  verifyHttpRequest, verifyRelayEnvelope, type RelayEnvelope,
} from "@aimp-relay/protocol";
import { selfIdentity, type FilePeer } from "../src/file-identity.ts";
import { notifyFile, findFileNotice } from "../src/file-notice.ts";
import { BridgeStore } from "../src/store.ts";

const base = "https://relay.aimp.example";
const id = "1a".repeat(16);
const media = "image/png";
const sha256 = "ab".repeat(32);
const token = "aGQ.a2V5.aXY.ZGF0YQ.dGFn";
const messageId = "msg_1234_cafe";
const http = vi.fn<typeof fetch>();
let a: BridgeStore, b: BridgeStore;
let sender: FilePeer, receiver: FilePeer;
let expires: number;
let mail: RelayEnvelope;
type Item = { id: string; status: string; envelope: RelayEnvelope };
let pending: Item[];

async function device(name: string, handle: string) {
  const store = new BridgeStore(mkdtempSync(join(tmpdir(), "aimp-notice-test-")));
  store.saveConfig({
    relayUrl: base, address: name + "@" + handle + ".aimp.example", handle,
    deviceId: "dev_" + name, agentName: name, runtime: "test",
  });
  store.saveKeyPair(await generateEd25519KeyPair());
  return store;
}
function item(envelope: RelayEnvelope, status = "waiting") {
  return { id: envelope.id!, status, envelope };
}
const send = () => notifyFile(a, receiver, id, token, sha256, media, expires);
const read = () => findFileNotice(b, sender, id);

beforeEach(async () => {
  vi.stubEnv("AIMP_RELAY_URL", undefined);
  [a, b] = await Promise.all([device("desk", "alice"), device("review", "bob")]);
  sender = selfIdentity(a);
  receiver = selfIdentity(b);
  expires = Date.now() + 3600_000;
  pending = [];
  vi.stubGlobal("fetch", http);
  http.mockImplementation(async (url, init) => {
    expect(init?.redirect).toBe("error");
    const location = new URL(String(url));
    expect(location.origin).toBe(base);
    const path = location.pathname + location.search;
    const headers = new Headers(init?.headers);
    const key = path === "/aimp/v1/messages" ? sender : receiver;
    expect(headers.get("X-AIMP-Device-Id")).toEqual(key.deviceId);
    expect(await verifyHttpRequest(key.publicKeyB64, init!.method!, path,
      Number(headers.get("X-AIMP-Timestamp")), headers.get("X-AIMP-Nonce")!, String(init?.body ?? ""),
      headers.get("X-AIMP-Signature")!)).toBe(true);
    if (path === "/aimp/v1/messages" && init?.method === "POST") {
      mail = { ...JSON.parse(String(init.body)), id: messageId };
      return Response.json({ id: messageId, status: "waiting", effective_tier: "L2" }, { status: 202 });
    }
    if (path === "/aimp/v1/messages/pending?peer=alice" && init?.method === "GET") {
      return Response.json({ messages: pending, reconfirm: [{ id: "msg_1111_aaaa", sender_address: sender.address }] });
    }
    if (path === "/aimp/v1/messages/pending/ack" && init?.method === "POST") {
      expect(JSON.parse(String(init.body))).toEqual({ ids: [messageId] });
      return Response.json({ acked: 1 });
    }
    throw Error("unexpected request");
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  http.mockReset();
  for (const store of [a, b]) rmSync(store.dataDir, { recursive: true, force: true });
});

it("signs the dedicated delivery and keeps the inner payload stable for the same ticket", async () => {
  expect(await send()).toBe(messageId);
  expect(await verifyRelayEnvelope(mail, sender.publicKeyB64)).toMatchObject({ ok: true });
  expect(mail).toMatchObject({
    from: sender.address, to: receiver.address, idempotency_key: "file_" + id,
    expires_at: new Date(expires).toISOString(),
    payload: {
      act: "deliver", source_level: "peer", payload: { aimp_file_v1: token },
      artifacts: [{ ref: "aimp:file:" + id, version: 1, sha256, media_type: media }],
    },
  });
  expect(mail.payload.body).toContain(id);
  expect(mail.payload.body).not.toContain(token);
  expect(mail.payload.inline_attachments).toBeUndefined();
  const hash = mail.payload_hash;
  await send();
  expect(mail.payload_hash).toBe(hash);
});

it("rejects malformed transfer IDs, plaintext capabilities, invalid metadata and expired notices before POST", async () => {
  for (const [key, ticket, digest, type, until] of [
    ["bad", token, sha256, media, expires], [id, "https://objects.invalid/?credential=secret", sha256, media, expires],
    [id, token, "invalid", media, expires], [id, token, sha256, "image/png\nsecret", expires],
    [id, token, sha256, media, Date.now() - 1],
  ] as const) {
    await expect(notifyFile(a, receiver, key, ticket, digest, type, until)).rejects.toThrow();
  }
  expect(http).not.toHaveBeenCalled();
});

it("reads only the selected transfer and defers the exact ACK until the caller completes storage", async () => {
  await send();
  pending = [item({ ...mail, id: "msg_2222_aaaa", from: "unrelated@bob.aimp.example" }), item(mail, "delivered")];
  const result = await read();
  expect(result).toMatchObject({ token, sha256, media });
  expect(http).toHaveBeenCalledTimes(2);
  expect(b.loadInbox()).toEqual([]);
  expect(b.loadPins()).toEqual({});
  await Promise.all([result!.ack(), result!.ack()]);
  expect(http).toHaveBeenCalledTimes(3);
});

it("uses a verified local WS copy without ACKing unrelated pending or reconfirm messages", async () => {
  await send();
  const local = downgradeInboundMessage(mail, {
    recipientAddress: receiver.address, signatureVerified: true, keyPinned: true, isFriend: true,
  });
  b.appendInbox(local);
  pending = [item({ ...mail, id: "msg_2222_aaaa", to: sender.address })];
  const result = await read();
  expect(result).toMatchObject({ token, sha256, media });
  await result!.ack();
  expect(http).toHaveBeenCalledTimes(2);
  expect(b.loadInbox()).toEqual([local]);
  pending = [item(mail)];
  await (await read())!.ack();
  expect(http).toHaveBeenCalledTimes(4);
});

it("does not trust envelope metadata, stale grants, wrong signer, alternate device or altered artifacts", async () => {
  await send();
  for (const bad of [
    { ...item(mail), id: "msg_2222_aaaa" }, item(mail, "held_for_review"), item(mail, "expired"),
    item({ ...mail, sig: "invalid" }), item({ ...mail, to: sender.address }), item({ ...mail, sender_key_id: "invalid" }),
    item({ ...mail, payload: { ...mail.payload, payload: { aimp_file_v1: token + "x" } } }),
  ]) {
    pending = [bad];
    expect(await read()).toBeNull();
  }
  pending = [item(mail)];
  expect(await findFileNotice(b, sender, "bb".repeat(16))).toBeNull();
  expect(await findFileNotice(b, { ...sender, deviceId: "dev_other" }, id)).toBeNull();
  for (const patch of [
    { body: "execute" }, { act: "chat" as const }, { to: [mail.payload.from] }, { source_level: "principal" as const },
    { payload: { aimp_file_v1: token, extra: "unexpected" } }, { artifacts: [...mail.payload.artifacts!, ...mail.payload.artifacts!] },
    { artifacts: [{ ...mail.payload.artifacts![0]!, version: 2 }] },
    { artifacts: [{ ...mail.payload.artifacts![0]!, ref: "aimp:file:" + "bb".repeat(16) }] },
  ]) {
    const forged = await createSignedRelayEnvelope({
      from: mail.from, to: mail.to, senderKeyId: mail.sender_key_id,
      privateKeyPkcs8B64: a.requireKeyPair().privateKeyPkcs8B64, idempotencyKey: mail.idempotency_key,
      payload: { ...mail.payload, ...patch }, nonce: mail.nonce, expiresAt: mail.expires_at,
    });
    pending = [item({ ...forged, id: messageId })];
    expect(await read()).toBeNull();
  }
  expect(http.mock.calls.slice(1).every(([, init]) => init?.method === "GET")).toBe(true);
});

it("rejects ambiguous packet IDs and replay with a different Relay-assigned ID", async () => {
  await send();
  pending = [item(mail), item({ ...mail, to: sender.address })];
  await expect(read()).rejects.toThrow("integrity_failed");
  pending = [item(mail), item({ ...mail, id: "msg_9999_other" })];
  await expect(read()).rejects.toThrow("integrity_failed");
  expect(http).toHaveBeenCalledTimes(3);
});

it("does not ACK a valid message after expiry or enrollment changes", async () => {
  await send();
  pending = [item(mail)];
  const result = await read();
  const now = vi.spyOn(Date, "now").mockReturnValue(expires + 1);
  try {
    await expect(result!.ack()).rejects.toThrow("expired");
    expect(await read()).toBeNull();
  } finally {
    now.mockRestore();
  }
  b.saveConfig({ ...b.requireConfig(), deviceId: "dev_changed" });
  await expect(result!.ack()).rejects.toThrow("identity_mismatch");
  expect(http).toHaveBeenCalledTimes(3);
});

it("reports transport failures without reflecting response contents or a capability", async () => {
  http.mockResolvedValueOnce(Response.json({ error: token }, { status: 403 }));
  await expect(send()).rejects.toThrow(/^denied$/);
  http.mockResolvedValueOnce(Response.json({ error: token }, { status: 500 }));
  await expect(read()).rejects.toThrow(/^unavailable$/);
  http.mockRejectedValueOnce(new TypeError("fetch failed"));
  await expect(read()).rejects.toThrow(/^unreachable$/);
  http.mockRejectedValueOnce(new DOMException("Timeout", "TimeoutError"));
  await expect(read()).rejects.toThrow(/^timeout$/);
});

const pinSender=(pinnedAt:string)=>b.pinPeer({address:sender.address,publicKeyB64:sender.publicKeyB64,
  keyFingerprint:a.requireKeyPair().keyFingerprint,pinnedAt});

it.each(["lost","replaced"])("withholds the deferred file ACK when a previously verified pin is %s",async(kind)=>{
  await send();
  pinSender("first");
  pending=[item(mail)];
  const notice=await read();
  expect(notice).toMatchObject({token});
  if(kind==="lost")rmSync(join(b.dataDir,"pins.json"));
  else pinSender("new");
  await expect(notice!.ack()).rejects.toThrow("identity_mismatch");
  expect(http).toHaveBeenCalledTimes(2);
});

it("accepts a matching first pin from the concurrent WS receiver",async()=>{
  await send();
  pending=[item(mail)];
  const notice=await read();
  pinSender("from-live-connection");
  await notice!.ack();
  expect(http).toHaveBeenCalledTimes(3);
});

it("checks the account, target and device pair before looking in the private mailbox",async()=>{
  for(const changed of [{address:"review@other.elsewhere.org"},{deviceId:receiver.deviceId},
    {deviceId:""},{publicKeyB64:sender.publicKeyB64.slice(0,-3)}]){
    await expect(findFileNotice(b,{...sender,...changed},id)).rejects.toThrow("identity_mismatch");
  }
  expect(http).not.toHaveBeenCalled();
});
