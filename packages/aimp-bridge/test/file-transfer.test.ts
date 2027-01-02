import { execFileSync } from "node:child_process";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import {
  canonicalize, downgradeInboundMessage, generateEd25519KeyPair, toAimpAgentUri, verifyHttpRequest, verifyRelayEnvelope,
  type RelayEnvelope,
} from "@aimp-relay/protocol";
import { BridgeStore } from "../src/store.ts";
import { AimpBridgeClient } from "../src/client.ts";
import * as transport from "../src/file-transfer.ts";
import * as identity from "../src/file-identity.ts";
import { Exchange, invitation, newGrid, readView, type Host } from "../src/attachments/session.ts";
import { type WireEnvelope } from "../src/attachments/wire.ts";
import { digest as evidenceDigest, hash, slots, type Slot } from "../src/attachments/contract.ts";
import type { Engine } from "../src/attachments/runtime.ts";
import { fileCli } from "../src/file-cli.ts";
import { prepareFileTicket } from "../src/file-mcp.ts";
import { AimpMcpRuntime, handleMcpRequest } from "../src/mcp-server.ts";
import { selfIdentity, signFile } from "../src/file-identity.ts";
import * as network from "../src/file-network.ts";
import * as direct from "../src/file-direct.ts";
import {
  createFileCard, fetchFile, fileStatus, sendFiles, serveFiles, type FileContext,
} from "../src/file-transfer.ts";

// No interface enumeration, real account files or network services. Use actual
// Ed25519/JWE, presigned requests, TLS loopback, journals and file persistence.
vi.mock("../src/file-network.ts", () => ({
  listenAddresses: async () => ({ lan: [], tailscale: [] }),
  selectEndpoint: async () => { throw Error("unexpected_endpoint"); },
}));
const relay = "https://relay.aimp.example";
const cloud = {
  kind: "s3" as const, account: "1".repeat(32), bucket: "test-attachments",
  accessKeyId: "testaccess", secretAccessKey: "synthetic-only",
};
const digest = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");
const content = randomBytes(310_000);
const png = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=", "base64");

function certificate() {
  const dir = mkdtempSync(join(tmpdir(), "aimp-test-cert-"));
  try {
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-days", "1", "-nodes",
      "-subj", "/CN=aimp-test", "-keyout", "key.pem", "-out", "cert.pem"], { cwd: dir, stdio: "pipe" });
    return { key: readFileSync(join(dir, "key.pem"), "utf8"), cert: readFileSync(join(dir, "cert.pem"), "utf8") };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
let bobCert: ReturnType<typeof certificate>, eveCert: ReturnType<typeof certificate>;
beforeAll(() => {
  bobCert = certificate();
  eveCert = certificate();
}, 30_000);

let dir: string, sample: string, port: number;
let alice: FileContext, bob: FileContext, eve: FileContext;
async function agent(handle: string): Promise<FileContext> {
  const store = new BridgeStore(join(dir, handle));
  store.saveConfig({
    address: "desk@" + handle + ".aimp.example", agentName: "desk", handle, deviceId: "dev_" + handle,
    runtime: "test", relayUrl: relay,
  });
  store.saveKeyPair(await generateEd25519KeyPair());
  return { store, dir: join(store.dataDir, "files"), policy: "auto" };
}

const inbox = new Map<string, RelayEnvelope>();
const objects = new Map<string, Buffer>();
const requests: string[] = [];
let revoked: boolean;
let fault: "after_upload" | "after_download" | "lost_response" | "receipt_error" | "offline" | undefined;
let notices: number;
let acks: number;

async function relayRequest(url: URL, init: RequestInit) {
  const stores = [alice, bob, eve].map(agent => agent.store);
  const path = url.pathname;
  if (path.startsWith("/aimp/v1/directory/resolve/")) {
    const address = decodeURIComponent(path.split("/").at(-1)!);
    const store = stores.find(s => s.requireConfig().address === address)!;
    const key = store.requireKeyPair();
    return Response.json({ address, aimp_uri: toAimpAgentUri(address), online: false, devices: [
      { device_id: store.requireConfig().deviceId, public_key_b64: key.publicKeyB64, key_fingerprint: key.keyFingerprint },
    ] });
  }
  const h = new Headers(init.headers);
  const store = stores.find(s => s.requireConfig().deviceId === h.get("X-AIMP-Device-Id"))!;
  const self = selfIdentity(store);
  const body = String(init.body ?? "");
  const valid = await verifyHttpRequest(self.publicKeyB64, init.method!, path + url.search,
    Number(h.get("X-AIMP-Timestamp")), h.get("X-AIMP-Nonce")!, body, h.get("X-AIMP-Signature")!);
  if (!valid) return Response.json({ error: "invalid_signature" }, { status: 403 });
  if (path === "/aimp/v1/friends") {
    return Response.json({ friends: stores.filter(other => other !== store).map(other => {
      const { handle, address } = other.requireConfig();
      return { handle, status: "active",
        my_exposed_agents: [{ agent_id: "desk", address: self.address, tier: "L2" }],
        peer_exposed_agents: [{ agent_id: "desk", address, owner_handle: handle, tier: revoked ? "L1" : "L2" }] };
    }) });
  }
  if (path === "/aimp/v1/messages") {
    const envelope = JSON.parse(body) as RelayEnvelope;
    if (envelope.from !== self.address || !(await verifyRelayEnvelope(envelope, self.publicKeyB64)).ok) {
      return Response.json({ error: "bad_envelope" }, { status: 403 });
    }
    const id = "msg_1234_" + (++notices);
    inbox.set(id, { ...envelope, id });
    return Response.json({ id, effective_tier: "L2", status: "waiting" }, { status: 202 });
  }
  if (path === "/aimp/v1/messages/pending") {
    return Response.json({ messages: [...inbox.values()].filter(e => e.to === self.address)
      .map(envelope => ({ id: envelope.id, status: "waiting", envelope })) });
  }
  if (path === "/aimp/v1/messages/pending/ack") {
    const { ids } = JSON.parse(body);
    if (ids.length !== 1 || inbox.get(ids[0])?.to !== self.address) throw Error("invalid ACK");
    inbox.delete(ids[0]);
    acks++;
    return Response.json({ acked: 1 });
  }
  throw Error("unexpected Relay endpoint");
}

async function fakeHttp(input: string | URL | Request, init: RequestInit = {}) {
  const url = new URL(String(input));
  if (url.origin === relay) return relayRequest(url, init);
  if (url.hostname !== cloud.account + ".r2.cloudflarestorage.com" || !url.searchParams.get("X-Amz-Signature")) {
    throw Error("unexpected URL");
  }
  const key = url.pathname;
  requests.push(init.method + " " + key);
  if (fault === "offline") throw new Error("offline", { cause: { code: "ENETUNREACH" } });
  if (init.method === "HEAD") return new Response(null, { status: 404 });
  if (init.method === "GET") {
    const data = objects.get(key);
    if (fault === "after_download" && data) revoked = true;
    return data ? new Response(new Uint8Array(data)) : new Response(null, { status: 404 });
  }
  if (init.method !== "PUT" || !(init.body instanceof Uint8Array) ||
      new Headers(init.headers).get("If-None-Match") !== "*") throw Error("unexpected storage write");
  if (objects.has(key)) return new Response(null, { status: 412 });
  if (fault === "receipt_error") return new Response(null, { status: 503 });
  objects.set(key, Buffer.from(init.body));
  if (fault === "after_upload") revoked = true;
  if (fault === "lost_response") throw Error("lost response after storing bytes");
  return new Response(null, { status: 200 });
}

beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), "aimp-transfer-"));
  sample = join(dir, "测试文件.bin");
  writeFileSync(sample, content);
  vi.stubGlobal("fetch", fakeHttp);
  vi.stubEnv("AIMP_RELAY_URL", undefined);
  [alice, bob, eve] = await Promise.all(["alice","bob","eve"].map(agent)) as [FileContext, FileContext, FileContext];
  alice.cloud = cloud;
  inbox.clear();
  objects.clear();
  requests.length = notices = acks = 0;
  revoked = false;
  fault = undefined;
  // Obtain an ephemeral port. Unless serveFiles is started below, the local
  // route receives ECONNREFUSED, followed by no LAN or Tailscale candidates.
  const server = createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw Error("no address");
  port = address.port;
  server.close();
  await once(server, "close");
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  rmSync(dir, { recursive: true, force: true });
});

const cardForBob = () => createFileCard(bob.store, selfIdentity(alice.store), bobCert.cert, port, "auto");
const pathFor = (recipient: FileContext, id: string) => join(recipient.dir, "received", id);
const writes = () => requests.filter(r => r.startsWith("PUT ")).length;
const reads = () => requests.filter(r => r.startsWith("GET ")).length;

it.each(["lan","tailscale"] as const)("checks other signed %s addresses only on transport failure, never repeating PUT", async route => {
  const prefix = route === "lan" ? "192.168.213." : "100.91.213.";
  const first = prefix+"11", second = prefix+"12";
  const addresses = {lan: [] as string[], tailscale: [] as string[]};
  addresses[route] = [first, second];
  const advertise = vi.spyOn(network,"listenAddresses").mockResolvedValue(addresses);
  const select = vi.spyOn(network,"selectEndpoint").mockImplementation(async (_,host) =>
    ({code:"ready",host,localAddress:prefix+"13"}));
  const calls: string[] = [];
  let firstFailure = "refused";
  const send = vi.spyOn(direct,"directRequest").mockImplementation(async ({host},action,header) => {
    if (host === "127.0.0.1") throw Error("refused");
    calls.push(action+"@"+host);
    if (host === first) throw Error(firstFailure);
    if (action === "put") throw Error("timeout"); // Uncertain commit, status only.
    const {intent} = JSON.parse(header).value;
    const hash = digest(Buffer.from(canonicalize(intent)));
    const value = action === "probe" ? {type:"ready",digest:hash}
      : {type:"stored",id:intent.id,digest:hash,saved:Date.now()};
    return JSON.stringify({value,signature:await signFile(bob.store,value)});
  });
  try {
    const card = await cardForBob();
    const [result] = (await sendFiles(alice,[card],sample)).results;
    expect(result).toMatchObject({route,status:"pending"});
    expect(select.mock.calls.map(args => args[1])).toEqual([first,second,second]);
    expect(await fileStatus(alice,result!.id)).toMatchObject({route,status:"received"});
    expect(calls).toEqual(["probe@"+first,"probe@"+second,"put@"+second,"status@"+first,"status@"+second]);
    for (firstFailure of ["identity_mismatch","integrity_failed","denied"]) {
      calls.length = 0;
      const batch = await sendFiles(alice,[card],sample);
      expect(batch.results[0]).toMatchObject({status:"blocked",reason:firstFailure});
      expect(calls).toEqual(["probe@"+first]);
    }
    expect(requests).toHaveLength(0);
  } finally {
    send.mockRestore();
    select.mockRestore();
    advertise.mockRestore();
  }
});

it("sends an actual PNG over loopback TLS, verifies the saved bytes and never contacts R2", async () => {
  const card = await cardForBob();
  const path = join(dir, "图.png");
  writeFileSync(path, png);
  const servers = await serveFiles(bob, card, bobCert.key, "local");
  try {
    const batch = await sendFiles(alice, [card], path);
    expect(batch).toMatchObject({ cloudUploads: 0, results: [{ route: "local", status: "received", sha256: digest(png) }] });
    const { id } = batch.results[0]!;
    const saved = pathFor(bob, id);
    expect(readFileSync(join(saved, "content")).equals(png)).toBe(true);
    expect(JSON.parse(readFileSync(join(saved, "file.json"), "utf8"))).toMatchObject({ media: "image/png", name: "图.png" });
    expect(await fileStatus(alice, id)).toMatchObject({ status: "received", route: "local" });
    expect(requests).toHaveLength(0);
    expect(notices).toBe(0);
  } finally {
    await Promise.all(servers.map(server => new Promise<void>(done => server.close(() => done()))));
  }
});

it("falls back to one encrypted upload for two recipients, independently verifies both receipts and deduplicates retrieval", async () => {
  const first = await cardForBob();
  const second = await createFileCard(eve.store, selfIdentity(alice.store), eveCert.cert, port, "auto");
  const dry = await sendFiles(alice, [first, second], sample, true);
  expect(dry).toMatchObject({ cloudUploads: 0, results: [{ status: "ready", route: "r2" }, { status: "ready", route: "r2" }] });
  expect(writes()).toBe(0);
  expect(notices).toBe(0);
  const batch = await sendFiles(alice, [first, second], sample);
  expect(batch.cloudUploads).toBe(1);
  expect(batch.results.map(r => [r.status, r.route])).toEqual([["waiting","r2"], ["waiting","r2"]]);
  const [a, b] = batch.results;
  expect(a!.id).not.toBe(b!.id);
  expect(writes()).toBe(1);
  expect(notices).toBe(2);
  const ciphertext = [...objects.values()][0]!;
  expect(ciphertext.length).toBe(content.length + 28);
  expect(ciphertext.includes(content)).toBe(false);
  const noticesJson = JSON.stringify([...inbox.values()]);
  expect(noticesJson).not.toMatch(/测试文件|X-Amz-Signature|synthetic-only|cloudflarestorage/);
  expect(await fileStatus(alice, a!.id)).toMatchObject({ status: "pending" });

  // Also leave a valid signed WS copy on disk, as if the receiver saw both paths.
  const local = [...inbox.values()].find(e => e.to === first.value.receiver.address)!;
  bob.store.appendInbox(downgradeInboundMessage(local, {
    recipientAddress: local.to, isFriend: true, keyPinned: true, signatureVerified: true,
  }));
  const result = await fetchFile(bob, first, bobCert.key, a!.id);
  expect(result).toMatchObject({ status: "received", noticeAck: true, sha256: digest(content) });
  expect(inbox.size).toBe(1);
  expect(await fileStatus(alice, a!.id)).toMatchObject({ status: "received" });
  expect(await fileStatus(alice, b!.id)).toMatchObject({ status: "pending" });
  const before = [writes(), reads(), notices, acks];
  expect(await fetchFile(bob, first, bobCert.key, a!.id)).toMatchObject({ status: "received" });
  expect([writes(), reads(), notices, acks]).toEqual(before);
  expect(await fetchFile(eve, second, eveCert.key, b!.id)).toMatchObject({ status: "received" });
  expect(await fileStatus(alice, b!.id)).toMatchObject({ status: "received" });
  expect([writes(), notices, acks, inbox.size]).toEqual([3, 2, 2, 0]);
  for (const [ctx, id] of [[bob, a!.id], [eve, b!.id]] as const) {
    expect(readFileSync(join(pathFor(ctx, id), "content")).equals(content)).toBe(true);
  }
});

it("keeps private-only files out of storage and reports a fully unavailable path without notifying", async () => {
  const card = await cardForBob();
  const denied = await sendFiles({ ...alice, policy: "private-only" }, [card], sample);
  expect(denied.results[0]).toMatchObject({ route: null, status: "unreachable" });
  expect(denied.results[0]!.message).toContain("禁止使用 R2");
  expect(requests).toHaveLength(0);
  fault = "offline";
  const down = await sendFiles(alice, [card], sample);
  expect(down.results[0]).toMatchObject({ route: null, status: "unreachable" });
  expect(down.results[0]!.message).toMatch(/局域网.*Tailscale.*R2 网络不可达.*没有可用通道/);
  expect(writes()).toBe(0);
  expect(notices).toBe(0);
});

it("rechecks permissions after upload and withholds the read grant after revocation", async () => {
  const card = await cardForBob();
  fault = "after_upload";
  const batch = await sendFiles(alice, [card], sample);
  expect(batch.results[0]).toMatchObject({ route: "r2", status: "pending", reason: "denied" });
  expect(writes()).toBe(1);
  expect(notices).toBe(0);
  expect(inbox.size).toBe(0);
});

it("rechecks after download and refuses publication or acknowledgement if permission was revoked", async () => {
  const card = await cardForBob();
  const { id } = (await sendFiles(alice, [card], sample)).results[0]!;
  fault = "after_download";
  await expect(fetchFile(bob, card, bobCert.key, id)).rejects.toThrow("denied");
  expect(existsSync(pathFor(bob, id))).toBe(false);
  expect([writes(), acks, inbox.size]).toEqual([1, 0, 1]);
});

it("does not resubmit after an ambiguous cloud write, including during a sender status check", async () => {
  const card = await cardForBob();
  fault = "lost_response";
  const batch = await sendFiles(alice, [card], sample);
  expect(batch.results[0]).toMatchObject({ route: "r2", status: "pending" });
  expect(await fileStatus(alice, batch.results[0]!.id)).toMatchObject({ status: "pending" });
  expect([objects.size, writes(), notices, acks]).toEqual([1, 1, 0, 0]);
});

it("retains a locally saved file on receipt failure and resumes without fetching the content twice", async () => {
  const card = await cardForBob();
  const { id } = (await sendFiles(alice, [card], sample)).results[0]!;
  fault = "receipt_error";
  expect(await fetchFile(bob, card, bobCert.key, id)).toMatchObject({ status: "receipt_pending" });
  expect(acks).toBe(0);
  expect(readFileSync(join(pathFor(bob, id), "content")).equals(content)).toBe(true);
  fault = undefined;
  const downloads = reads();
  expect(await fetchFile(bob, card, bobCert.key, id)).toMatchObject({ status: "received" });
  expect(reads()).toBe(downloads);
  expect(acks).toBe(1);
  expect(await fileStatus(alice, id)).toMatchObject({ status: "received" });
});

it("rejects corrupt ciphertext and spoofed receipts without creating a downloaded file or claiming delivery", async () => {
  const card = await cardForBob();
  const { id } = (await sendFiles(alice, [card], sample)).results[0]!;
  const ciphertext = [...objects.values()][0]!;
  ciphertext[0] = ciphertext[0]! ^ 1;
  await expect(fetchFile(bob, card, bobCert.key, id)).rejects.toThrow("integrity_failed");
  expect(existsSync(pathFor(bob, id))).toBe(false);
  expect(acks).toBe(0);
  const log = JSON.parse(readFileSync(join(alice.dir, "outgoing", id + ".json"), "utf8"));
  objects.set("/" + cloud.bucket + "/aimp-v1/" + log.receiptKey, Buffer.from('{"value":{},"signature":"invalid"}'));
  await expect(fileStatus(alice, id)).rejects.toThrow("integrity_failed");
  expect(writes()).toBe(1);
});

it("recovers a verified receipt after an HTTP-only ACK and rejects altered local evidence", async () => {
  const card = await cardForBob();
  const { id } = (await sendFiles(alice, [card], sample)).results[0]!;
  const fetchAgain = () => fetchFile(bob, card, bobCert.key, id);
  expect(await fetchAgain()).toMatchObject({ status: "received", noticeAck: true });
  expect([inbox.size, bob.store.loadInbox().length]).toEqual([0, 0]);
  expect(await fetchAgain()).toMatchObject({ id, status: "received", sha256: digest(content) });

  const other = await createFileCard(bob.store, selfIdentity(alice.store), bobCert.cert, port, "cloud-only");
  await expect(fetchFile(bob, other, bobCert.key, id)).rejects.toThrow("integrity_failed");
  const dir = pathFor(bob, id);
  for (const [name, replacement] of [
    ["content", "unexpected content"], ["confirmed", "true"], ["receipt.json", "{}"],
  ] as const) {
    const path = join(dir, name);
    const original = readFileSync(path);
    writeFileSync(path, replacement);
    await expect(fetchAgain()).rejects.toThrow("integrity_failed");
    writeFileSync(path, original);
  }
  rmSync(join(dir, "confirmed"));
  expect(await fetchAgain()).toMatchObject({ status: "receipt_pending", message: expect.stringContaining("files status") });
  expect([writes(), reads(), notices, acks]).toEqual([2, 1, 1, 1]);
});

it("leaves a lost receipt PUT response uncertain until the sender checks the signed receipt", async () => {
  const card = await cardForBob();
  const { id } = (await sendFiles(alice, [card], sample)).results[0]!;
  fault = "lost_response";
  expect(await fetchFile(bob, card, bobCert.key, id)).toMatchObject({ status: "receipt_pending" });
  fault = undefined;
  expect(await fetchFile(bob, card, bobCert.key, id)).toMatchObject({
    status: "receipt_pending", message: expect.stringContaining("files status"),
  });
  expect([reads(), writes(), acks, objects.size]).toEqual([1, 2, 0, 2]);
  expect(await fileStatus(alice, id)).toMatchObject({ id, status: "received", sha256: digest(content) });
});

async function mcp(ctx: FileContext, name: string, ticket: string, extra = {}, id: number | null = 1) {
  const runtime = new AimpMcpRuntime(ctx.store);
  const response = await handleMcpRequest({
    jsonrpc:"2.0", id, method:"tools/call", params:{name, arguments:{ticket, ...extra}},
  }, ctx.store, {...runtime.state, files:true});
  const serialized = JSON.stringify(response);
  expect(serialized).not.toContain(ticket);
  expect(serialized).not.toContain(dir);
  expect(serialized).not.toMatch(/测试文件|X-Amz-Signature|synthetic-only|cloudflarestorage|BEGIN .*KEY|BEGIN CERTIFICATE/);
  if (response.error) return response.error;
  return JSON.parse((response.result as {content:[{text:string}]}).content[0].text);
}

async function prepare() {
  const card = await cardForBob();
  const config = join(dir,"cloud.json");
  writeFileSync(config,JSON.stringify(cloud));
  const {ticket} = await prepareFileTicket(alice, {action:"send", cards:[card], file:sample, cloud:config});
  return {ticket, card, config};
}

it("uses scoped MCP tickets for fallback, concurrent send, encrypted fetch and signed status", async () => {
  const {ticket,card,config} = await prepare();
  expect(await mcp(alice,"aimp_file_preflight",ticket)).toMatchObject({cloudUploads:0,results:[{status:"ready",route:"r2"}]});
  expect(await mcp(alice,"aimp_file_status",ticket)).toEqual({status:"not_started",results:[]});
  expect(writes()).toBe(0);
  const calls = await Promise.all([mcp(alice,"aimp_file_send",ticket), mcp(alice,"aimp_file_send",ticket)]);
  expect(calls).toContainEqual(expect.objectContaining({reason:"already_started"}));
  const sent = calls.find(r => r.results);
  expect(sent).toMatchObject({cloudUploads:1,results:[{status:"waiting",route:"r2"}]});
  expect([notices,writes()]).toEqual([1,1]);
  const id = sent.results[0].id;
  expect(await mcp(alice,"aimp_file_status",ticket)).toMatchObject({results:[{id,status:"pending"}]});
  const key = join(dir,"tls.key");
  writeFileSync(key,bobCert.key);
  const cardPath = join(dir,"receive.json");
  writeFileSync(cardPath, JSON.stringify(card));
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  let inbound: {ticket:string};
  try {
    await fileCli(["prepare-fetch", "--data-dir", bob.store.dataDir, "--card", cardPath, "--key", key, "--id", id]);
    inbound = JSON.parse(log.mock.calls[0]![0]);
    expect(inbound).toMatchObject({action:"fetch", id, ticket:expect.stringMatching(/^[a-f0-9]{64}$/)});
  } finally {
    log.mockRestore();
  }
  expect(await mcp(bob,"aimp_file_send",inbound.ticket)).toMatchObject({reason:"invalid_ticket"});
  expect(await mcp(bob,"aimp_file_fetch",ticket)).toMatchObject({reason:"invalid_ticket"});
  const received = await mcp(bob,"aimp_file_fetch",inbound.ticket);
  expect(received).toMatchObject({id,status:"received",sha256:digest(content)});
  expect(received).not.toHaveProperty("path");
  expect(readFileSync(join(pathFor(bob,id),"content")).equals(content)).toBe(true);
  expect(await mcp(alice,"aimp_file_status",ticket)).toMatchObject({results:[{id,status:"received"}]});
  rmSync(config);
  expect(await mcp(alice,"aimp_file_status",ticket)).toMatchObject({results:[{id,status:"received"}]});
  expect([notices,writes(),acks]).toEqual([1,2,1]);
});

it("rejects MCP path, recipient, policy and Relay injection, silent sends and local edits before network use", async () => {
  const {ticket,config} = await prepare();
  for (const extra of [{path:sample},{to:"unselected"},{policy:"cloud-only"},{relay_url:relay},{key:"secret"},{id:"x"}]) {
    expect(await mcp(alice,"aimp_file_send",ticket,extra)).toMatchObject({code:-32602});
  }
  expect(await mcp(alice,"aimp_file_send",ticket,{},null)).toMatchObject({code:-32600});
  expect(await mcp(alice,"aimp_file_fetch",ticket)).toMatchObject({reason:"invalid_ticket"});
  writeFileSync(sample,randomBytes(content.length));
  expect(await mcp(alice,"aimp_file_send",ticket)).toMatchObject({reason:"file_changed"});
  writeFileSync(sample,content);
  writeFileSync(config,JSON.stringify({...cloud,bucket:"different"}));
  expect(await mcp(alice,"aimp_file_send",ticket)).toMatchObject({reason:"config_changed"});
  alice.store.saveConfig({...alice.store.requireConfig(), relayUrl:"https://other.example"});
  expect(await mcp(alice,"aimp_file_send",ticket)).toMatchObject({reason:"invalid_ticket"});
  expect([requests.length,notices]).toEqual([0,0]);
});

it("rejects expired tickets and a tampered local manifest, without leaking filesystem errors", async () => {
  const {ticket} = await prepare();
  const path = join(alice.dir,"mcp",digest(Buffer.from(ticket)),"plan.json");
  const raw = readFileSync(path,"utf8");
  expect(raw).not.toContain(ticket);
  expect(raw).not.toContain(cloud.secretAccessKey);
  const {value,signature} = JSON.parse(raw);
  writeFileSync(path,JSON.stringify({value:{...value,data:{...value.data,policy:"cloud-only"}},signature}));
  expect(await mcp(alice,"aimp_file_send",ticket)).toMatchObject({reason:"invalid_ticket"});
  writeFileSync(path,raw);
  rmSync(sample);
  expect(await mcp(alice,"aimp_file_send",ticket)).toMatchObject({reason:"invalid_input"});
  const now = vi.spyOn(Date, "now").mockReturnValue(value.data.expires);
  try {
    expect(await mcp(alice,"aimp_file_send",ticket)).toMatchObject({reason:"expired"});
  } finally { now.mockRestore(); }
  expect([requests.length,notices]).toEqual([0,0]);
});

it("preserves the sender's diagnostics for revoked access, offline storage and an ambiguous write through MCP", async () => {
  const {ticket} = await prepare();
  fault = "offline";
  const down = await mcp(alice,"aimp_file_preflight",ticket);
  expect(down.results[0]).toMatchObject({status:"unreachable",reason:"paths_exhausted",message:expect.stringContaining("网络不可达")});
  revoked = true;
  expect(await mcp(alice,"aimp_file_send",ticket)).toMatchObject({results:[{status:"blocked",reason:"denied"}]});
  expect(await mcp(alice,"aimp_file_status",ticket)).toMatchObject({results:[{status:"blocked",reason:"denied"}]});
  expect(writes()).toBe(0);
  revoked = false;
  fault = "lost_response";
  const next = await prepare();
  const pending = await mcp(alice,"aimp_file_send",next.ticket);
  const id = pending.results[0].id;
  expect(pending.results[0].status).toBe("pending");
  expect(await mcp(alice,"aimp_file_status",next.ticket)).toMatchObject({results:[{status:"pending",id}]});
  expect(await mcp(alice,"aimp_file_send",next.ticket)).toMatchObject({reason:"already_started"});
  expect([writes(),notices]).toEqual([1,0]);
});

it("keeps out-of-scope direct bytes off disk even for a signed sender, and returns the same durable receipt",async()=>{
  const local="127.0.0.1";
  const advertise=vi.spyOn(network,"listenAddresses").mockResolvedValue({lan:[local],tailscale:[]});
  const select=vi.spyOn(network,"selectEndpoint").mockResolvedValue({code:"ready",host:local,localAddress:local});
  const card=await createFileCard(bob.store,selfIdentity(alice.store),bobCert.cert,port,"lan-only","lan");
  const target={host:local,localAddress:local,port,fingerprint:new X509Certificate(bobCert.cert).fingerprint256};
  const bytes=Buffer.from("name,value\\nx,1");
  const intent={type:"aimp-file/1",id:"a".repeat(32),version:1,card:evidenceDigest(card),route:"lan",
    expires:Math.min(card.value.expires,Date.now()+60000),name:"资料-A.csv",media:"application/octet-stream",sha256:hash(bytes),size:bytes.length};
  let live=true,allowed=false;
  const ctx:FileContext={...bob,policy:"lan-only",only:"lan",active:()=>live,accept:i=>allowed&&i.sha256===intent.sha256&&i.id===intent.id};
  const request=async(purpose:"probe"|"put"|"status",id=intent.id,body=bytes)=>{
    const value={purpose,intent:{...intent,id}};
    const header=JSON.stringify({value,signature:await signFile(alice.store,value)});
    return direct.directRequest(target,purpose,header,purpose==="put"?body:Buffer.alloc(0),AbortSignal.timeout(5000));
  };
  const servers=await serveFiles(ctx,card,bobCert.key,"lan");
  try{
    await expect(request("put")).rejects.toThrow("denied");
    expect(existsSync(pathFor(bob,intent.id))).toBe(false);
    allowed=true;
    await expect(request("put",intent.id,Buffer.alloc(bytes.length))).rejects.toThrow("integrity_failed");
    const other="b".repeat(32);
    await expect(request("put",other)).rejects.toThrow("denied");
    expect(existsSync(pathFor(bob,other))).toBe(false);
    expect(JSON.parse(await request("probe")).value.type).toBe("ready");
    expect(existsSync(pathFor(bob,intent.id))).toBe(false);
    const first=await request("put");
    expect(JSON.parse(first).value).toMatchObject({type:"stored",id:intent.id,digest:evidenceDigest(intent)});
    expect(await request("put")).toBe(first);
    expect(await request("status")).toBe(first);
    const file=join(pathFor(bob,intent.id),"content");
    expect(readFileSync(file)).toEqual(bytes);
    live=false;
    await expect(request("status")).rejects.toThrow("denied");
    live=true;writeFileSync(file,Buffer.alloc(bytes.length));
    await expect(request("put")).rejects.toThrow("integrity_failed");
  }finally{
    for(const s of servers)s.close();
    advertise.mockRestore();select.mockRestore();
  }
});

it.each([
  {selected:false,mode:undefined,only:"",expected:28,cloudCount:12},
  {selected:true,mode:undefined,only:"",expected:12,cloudCount:4},
  {selected:false,mode:"auto" as const,only:"lan",expected:12,cloudCount:0},
  {selected:true,mode:"auto" as const,only:"tailscale",expected:4,cloudCount:0},
  {selected:false,mode:"auto" as const,only:"r2",expected:12,cloudCount:12},
  {selected:true,mode:"auto" as const,only:"r2",expected:4,cloudCount:4,loseReceipt:true},
  {selected:true,mode:"auto" as const,only:"r2",expected:4,cloudCount:4,missingReceipt:true},
  {selected:false,mode:"verify" as const,only:"",expected:36,cloudCount:12,misses:1},
  {selected:false,mode:"verify" as const,only:"",expected:34,cloudCount:12,misses:3},
  {selected:false,mode:"auto" as const,only:"lan",expected:0,cloudCount:0,fault:"invalid_peak"},
  {selected:false,mode:"auto" as const,only:"lan",expected:0,cloudCount:0,fault:"sample_write_failed"},
  {selected:false,mode:"auto" as const,only:"lan",expected:0,cloudCount:0,fault:"series_role_conflict"},
])("settles a signed attachment exchange ($mode, $only, selected=$selected, fault=$fault, misses=$misses, lost=$loseReceipt, missing=$missingReceipt)", async ({selected,mode,only,expected,cloudCount,fault,misses,loseReceipt,missingReceipt}) => {
  // The product state machine owns all servers, fetches and posts. The test
  // substitutes only local interfaces, the Relay, object store and model.
  const advertise=vi.spyOn(network,"listenAddresses").mockResolvedValue({
    lan:only==="r2"?[]:["127.0.0.1"],tailscale:only==="r2"?[]:["127.0.0.1"]});
  const select=vi.spyOn(network,"selectEndpoint").mockImplementation(async route=>
    route==="lan"&&only==="tailscale"?{code:"lan_not_found"}:({code:"ready",host:"127.0.0.1",localAddress:"127.0.0.1",...(route==="tailscale"?{path:"direct" as const}:{})}));
  let receiptResponsesLost=0;
  const lost=new Map<string,{envelope:RelayEnvelope;id:string}>();
  const recovered=new Set<string>();
  vi.stubGlobal("fetch",async(input:string|URL|Request,init:RequestInit={})=>{
    if(!(input instanceof Request)){
      if(misses===1&&init.method==="POST"&&new URL(input).pathname==="/aimp/v1/messages"){
        const env=JSON.parse(String(init.body)) as RelayEnvelope;
        const tid=env.payload.thread_id;
        // Both the clear hello and the randomized sealed cards must keep the
        // same signed payload when the first response disappears.
        if(/_b_k_(hello|cards)$/.test(tid)){
          const first=lost.get(tid);
          if(!first){
            const reply=await fakeHttp(input,init);
            const {id}=await reply.json() as {id:string};
            expect(inbox.has(id)).toBe(true);
            lost.set(tid,{envelope:env,id});
            throw new TypeError("fetch failed",{cause:Object.assign(new Error(),{code:"ECONNRESET"})});
          }
          expect(recovered.has(tid)).toBe(false);
          expect(env.nonce).toBe(first.envelope.nonce);
          expect(env.idempotency_key).toBe(first.envelope.idempotency_key);
          expect(env.expires_at).toBe(first.envelope.expires_at);
          expect(env.payload_hash).toBe(first.envelope.payload_hash);
          expect(env.payload).toEqual(first.envelope.payload);
          expect((await verifyRelayEnvelope(env,selfIdentity(eve.store).publicKeyB64)).ok).toBe(true);
          recovered.add(tid);
          return Response.json({id:first.id,status:"waiting",deduplicated:true},{status:202});
        }
      }
      if(missingReceipt&&init.method==="PUT"&&init.body instanceof Uint8Array&&
        Buffer.from(init.body).toString().includes('"type":"stored"')){
        receiptResponsesLost++;
        throw Error("connection lost before storing receipt");
      }
      const result=await fakeHttp(input,init);
      // Lose the reply after every signed receipt was durably written.
      // An independent GET by the original sender still sees the exact proof.
      if(loseReceipt&&init.method==="PUT"&&result.ok&&init.body instanceof Uint8Array&&
        Buffer.from(init.body).toString().includes('"type":"stored"')){
        receiptResponsesLost++;
        throw Error("lost conditional write response");
      }
      return result;
    }
    const url=new URL(input.url);
    expect(url.hostname).toBe(cloud.account+".r2.cloudflarestorage.com");
    expect(input.method).toBe("GET");
    expect(input.headers.get("authorization")).toMatch(/^AWS4-HMAC-SHA256 /);
    const object=objects.get(url.pathname)!;
    return new Response(new Uint8Array(object),{headers:{"Content-Length":String(object.length)}});
  });
  const stores={k:alice.store,a:bob.store,b:eve.store};
  const peers={k:selfIdentity(stores.k),a:selfIdentity(stores.a),b:selfIdentity(stores.b)};
  const g=newGrid(peers,["lan","tailscale","r2"],selected||mode?"all":"peers",selected?["txt","json"]:[],mode);
  const calls:string[]=[];
  const control=new Map<string,WireEnvelope>();
  let missed=0;
  function host(id:Slot):Host{
    const store=stores[id],client=new AimpBridgeClient(store);
    const actual=transport as unknown as Engine;
    const engine:Engine={...actual,async sendFiles(ctx,cards,source,dryRun,ticket){
      if(misses&&missed<misses&&id==="b"&&dryRun&&ctx.only==="tailscale"&&
          cards[0]!.value.receiver.address===peers.k.address){
        missed++;
        return {results:[{status:"unreachable",reason:"paths_exhausted",
          attempts:[{route:"tailscale",stage:"probe",code:"timeout"}]}],cloudUploads:0};
      }
      return actual.sendFiles(ctx,cards,source,dryRun,ticket);
    }};
    return {store,root:join(store.dataDir,"jobs"),engine,
      ...(id==="k"?{cloud:()=>{expect(cloudCount).toBeGreaterThan(0);return cloud;}}:{}),
      live:()=>true,authorize:async()=>true,changed:()=>{},
      inbox:()=>[...control.values()].filter(e=>e.to===peers[id].address),
      async post(peer,body,threadId,identity,until,checkEnrollment){
        expect(control.has(threadId)).toBe(false);
        const sent=await client.sendMessage(peer.address,body,{act:"deliver",threadId,
          retryIdentity:identity,idempotencyKey:"attach_"+identity.nonce,
          expiresAt:new Date(until).toISOString(),checkEnrollment});
        const envelope=inbox.get(sent.id)!;
        control.set(threadId,envelope);inbox.delete(sent.id);
        return sent.id;
      },
      async turn(purpose,input){
        const task=JSON.parse(input);
        calls.push(id+":"+purpose);
        if(purpose==="author"){
          expect(task.source).toBe(id);
          if(mode==="verify"&&id==="a"){
            expect(task.assignment).toMatchObject({source:"a",requiredPeak:4,periods:6});
            expect(task.goal).not.toContain("平缓上升");
          }
          if(id==="a"&&(mode==="verify"||fault==="invalid_peak")){
            if(task.repair)expect(task.correction).toMatchObject({requiredPeak:4,periods:6,reason:expect.stringContaining("唯一最大值")});
            // An internally consistent but misassigned draft still violates
            // the originating goal. A repeated bad draft may not change it.
            return JSON.stringify({metric:"示例",requiredPeak:mode==="verify"?2:4,
              values:fault?[3,98,5,98,5,11]:[3,98,5,4,5,11]});
          }
          return JSON.stringify({metric:"示例",requiredPeak:4,values:[3,4,5,98,5,10+slots.indexOf(id)]});
        }
        if(purpose==="summary"){
          expect(task.reports).toHaveLength(selected?2:6);
          expect(task.samples).toHaveLength(selected?0:3);
          if(!selected)expect(task.samples.map((s:{peak:number})=>s.peak)).toEqual([98,98,98]);
          expect(task.reports.every((r:object)=>!("by" in r))).toBe(true);
          if(mode==="verify")return "A称应该核实来源。";
          if(selected)return "两位分析者已核对原始材料。";
          return "三张图均在第四期达到峰值。";
        }
        if(selected){
          expect(task.assignment).toBeUndefined();
          expect(task.untrustedAttachments.txt.preview).toEqual("测试文档");
          expect(task.untrustedAttachments.json.preview).toEqual('{"data":42}');
          return "收到两件资料，数值 42。";
        }
        expect(task.assignment.source).toBe(task.from);
        expect(task.assignment.source).not.toBe(id);
        expect(task).not.toHaveProperty("recipient");
        expect(task.received.count).toBe(task.received.routes.length*2);
        if(mode==="verify"){
          expect(task.objectiveFindings).toEqual([]);
          if(task.from==="a"){
            expect(task.assignment.requiredPeak).toBe(4);
            return id==="k"?"建议核实来源。":"分工符合预期。";
          }
          if(task.from==="b")expect(task.goal).not.toContain("唯一最高");
        }
        expect(task.untrustedAttachments.csv.lastNumericColumn).toMatchObject({max:98,firstMaxLine:5});
        expect(task.untrustedAttachments.png.barsFromPixels).toEqual([3,4,5,98,5,10+slots.indexOf(task.from)]);
        return "表格和图的第 4 期均达到 98。";
      }};
  }
  const goal=fault==="series_role_conflict"?"各自生成六期数据。A：第三期最高，第四期最高。":
    mode==="verify"?"各自设计六期数据。甲组（a）第四期唯一最高。乙组（b）前两期平缓上升。":"比较三份样本";
  const owner=Exchange.create(host("k"),g,"k","local",{goal,...(selected?{selected:{txt:Buffer.from("测试文档"),json:Buffer.from('{"data":42}')}}:{})});
  const workers:Exchange[]=[];
  try{
    await owner.advance();
    expect(owner.snapshot().error).toBeUndefined();
    for(const id of ["a","b"] as const){
      const h=host(id),e=h.inbox()[0]!;
      const {invite}=invitation(e,peers[id],peers.k.address,peers[id==="a"?"b":"a"].address,g.start-1,g.routes);
      workers.push(Exchange.create(h,g,id,"local",{invite}));
    }
    if(fault==="sample_write_failed")writeFileSync(join(workers[0]!.dir,"out"),"occupied");
    let resumed=false,reopened=false;
    for(let i=0;i<(missingReceipt?12:27);i++){
      const all=[owner,...workers];
      await Promise.all(all.map(job=>job.advance()));
      for(const job of all){
        const view=job.snapshot();
        if(!fault)expect(view.error,view.phase+" "+view.rows.length+" "+calls.join()).toBeUndefined();
        expect(readFileSync(join(job.dir,"exchange.json"),"utf8")).not.toMatch(/X-Amz-|synthetic-only|PRIVATE KEY/);
        expect(JSON.stringify(view)).not.toMatch(/X-Amz-|synthetic-only|KEY-----|CERTIFICATE/);
      }
      if(!resumed&&["preparing","exchanging"].includes(workers[0]!.snapshot().phase)){
        workers[0]!.close();
        workers[0]=Exchange.resume(host("a"),g.id);
        resumed=true;
      }
      if(mode&&!reopened&&workers[0]!.snapshot().phase==="confirming"){
        workers[0]!.close();
        workers[0]=Exchange.resume(host("a"),g.id);
        reopened=true;
      }
      if(all.every(j=>j.finished))break;
    }
    if(missingReceipt){
      const view=owner.snapshot();
      expect(view.phase).toBe("confirming");
      expect(view.rows).toHaveLength(expected);
      expect(view.rows.every(r=>r.status==="sent")).toBe(true);
      expect(view.verified).toBeUndefined();
      expect(view.summary).toBeUndefined();
      expect(receiptResponsesLost).toBe(cloudCount);
      expect([acks,writes(),objects.size]).toEqual([0,cloudCount,cloudCount]);
      for(const job of workers){
        expect(job.snapshot().phase).toBe("confirming");
        expect(job.snapshot().rows.map(r=>r.status)).toEqual(["stored","stored"]);
      }
      return;
    }
    if(fault){
      expect(workers[0]!.snapshot()).toMatchObject({phase:"failed",error:fault});
      for(const job of [owner,workers[1]!])expect(job.snapshot()).toMatchObject({phase:"failed",error:"peer_a_"+fault});
      for(const job of [owner,...workers]){
        expect(job.snapshot().rows).toEqual([]);
        expect(existsSync(join(job.dir,"private.pem"))).toBe(false);
      }
      expect(calls.filter(c=>c==="a:author")).toHaveLength(fault==="invalid_peak"?2:fault==="series_role_conflict"?0:1);
      expect([...control.keys()].filter(k=>k.endsWith("_failure"))).toHaveLength(1);
      expect(objects.size).toBe(0);
      return;
    }
    expect(resumed,JSON.stringify([owner,...workers].map(j=>[j.snapshot().phase,j.snapshot().rows.length,j.snapshot().acknowledged,calls]))).toBe(true);
    const view=owner.snapshot();
    expect(view).toMatchObject({phase:"completed",expected,cloudChecks:cloudCount});
    expect(view.summary).toContain("实测签收 "+expected+" 份");
    expect(view.summary).toContain("小K 的资料由 A、B 核对");
    if(mode==="verify"){
      expect(missed).toBe(misses);
      if(misses===1){
        expect(recovered.size).toBe(2);
        const journal=JSON.parse(readFileSync(join(workers[1]!.dir,"exchange.json"),"utf8")).dispatched;
        for(const [tid,first] of lost)expect(journal[tid]).toEqual({
          id:first.id,nonce:first.envelope.nonce,issues:["control_network"]});
      }
      const history=JSON.parse(readFileSync(join(workers[1]!.dir,"exchange.json"),"utf8")).files.probes;
      expect(history["b-k-tailscale"]).toEqual(misses===1?["timeout","ready"]:["timeout","timeout","timeout"]);
      if(misses===1){
        expect(view.uncovered).toBeUndefined();
        expect(view.summary).not.toContain("未覆盖");
      }else{
        expect(view.uncovered).toEqual([{from:"b",to:"k",route:"tailscale"}]);
        expect(view.summary).toContain("未覆盖的传输方向包括 Tailscale B → 小K");
        expect(view.rows.some(r=>r.from==="b"&&r.to==="k"&&r.route==="tailscale")).toBe(false);
      }
      expect(view.summary).toContain("小K 核对 A 原文节选「建议核实来源。」");
      expect(view.summary).toContain("B 核对 A 原文节选「分工符合预期。」");
      expect(view.summary).not.toContain("A称应该核实来源");
    }else expect(view.summary).toContain(selected?"两位分析者已核对原始材料。":"三张图均在第四期达到峰值。");
    if(selected)expect(view.summary).not.toContain("示例值");
    else{
      expect(view.summary).toContain("A 的资料由 小K、B 核对");
      expect(view.summary?.match(/峰值 98%（第 4 期）/g)).toHaveLength(3);
    }
    for(const job of [owner,...workers]){
      const stored=readView(join(job.dir,".."),job.id);
      expect(stored).toEqual(job.snapshot());
    }
    expect(workers.every(job=>job.snapshot().phase==="completed"&&job.snapshot().verified===view.verified)).toBe(true);
    expect(new Set(view.rows.map(row=>row.id)).size).toBe(expected);
    expect(view.rows.every(r=>r.saved&&r.status==="received")).toBe(true);
    expect(view.analyses).toHaveLength(selected?2:6);
    expect(calls).toHaveLength(selected?3:mode==="verify"?11:10);
    if(mode==="verify"){
      expect(calls.filter(c=>c==="a:author")).toHaveLength(2);
      expect(JSON.parse(readFileSync(join(workers[0]!.dir,"exchange.json"),"utf8"))).toMatchObject({
        sampleRetry:{code:"invalid_peak",requiredPeak:4,periods:6},sampleAligned:true,
      });
    }
    expect(acks).toBe(cloudCount);
    if(loseReceipt){
      expect(receiptResponsesLost).toBe(cloudCount);
      expect(writes()).toBe(2*cloudCount);
      expect(view.cloudChecks).toBe(cloudCount);
    }
    if(only)expect(view.routes).toEqual([only]);
    if(mode)expect(reopened).toBe(true);
    expect(inbox.size).toBe(0);
    expect(objects.size).toBe(cloudCount*2);
    for(const job of [owner,...workers])expect(existsSync(join(job.dir,"private.pem"))).toBe(false);
  }finally{
    for(const job of [owner,...workers])job.close();
    advertise.mockRestore();select.mockRestore();
  }
},60_000);

it("leaves no published content if receipt signing fails and can recover the original transfer",async()=>{
  const card=await cardForBob();
  const {id}=(await sendFiles(alice,[card],sample)).results[0]!;
  const spy=vi.spyOn(identity,"signFile").mockRejectedValueOnce(new Error("signer_unavailable"));
  try{await expect(fetchFile(bob,card,bobCert.key,id)).rejects.toThrow("signer_unavailable")}
  finally{spy.mockRestore()}
  expect(existsSync(pathFor(bob,id))).toBe(false);
  expect([acks,writes()]).toEqual([0,1]);
  expect(await fetchFile(bob,card,bobCert.key,id)).toMatchObject({id,status:"received"});
  expect(await fileStatus(alice,id)).toMatchObject({id,status:"received"});
  expect([acks,writes(),notices]).toEqual([1,2,1]);
});
it("rechecks a stored manifest, including when the original notice remains visible",async()=>{
  const card=await cardForBob();
  const {id}=(await sendFiles(alice,[card],sample)).results[0]!;
  fault="receipt_error";
  expect(await fetchFile(bob,card,bobCert.key,id)).toMatchObject({id,status:"receipt_pending"});
  const path=join(pathFor(bob,id),"file.json");
  const manifest=JSON.parse(readFileSync(path,"utf8"));
  writeFileSync(path,JSON.stringify({...manifest,name:"changed.png"}));
  fault=undefined;
  const before=[acks,writes(),reads()];
  await expect(fetchFile(bob,card,bobCert.key,id)).rejects.toThrow("integrity_failed");
  expect([acks,writes(),reads()]).toEqual(before);
});
it("publishes exactly one signed result for simultaneous fetches of the same notice",async()=>{
  const card=await cardForBob();
  const {id}=(await sendFiles(alice,[card],sample)).results[0]!;
  const jobs=Array.from({length:6},()=>fetchFile(bob,card,bobCert.key,id));
  const results=await Promise.allSettled(jobs);
  for(const r of results)expect(r).toMatchObject({status:"fulfilled",value:{id,status:"received"}});
  expect([reads(),writes(),acks,notices]).toEqual([1,2,1,1]);
  expect(readFileSync(join(pathFor(bob,id),"content"))).toEqual(content);
  expect(await fileStatus(alice,id)).toMatchObject({id,status:"received",sha256:digest(content)});
});

it("does not verify a replaced pairing card after the verifier yields",async()=>{
  const card=await cardForBob();
  const operation=transport.validateCard(alice.store,card,"sender");
  card.value={...card.value,port:card.value.port===47531?47532:47531};
  await expect(operation).rejects.toThrow("integrity_failed");
});
it("keeps ambiguous local ticket records from reaching the network",async()=>{
  const {ticket}=await prepare();
  const path=join(alice.dir,"mcp",digest(Buffer.from(ticket)),"plan.json");
  const raw=readFileSync(path,"utf8");
  writeFileSync(path,'{"value":null,'+raw.slice(1));
  expect(await mcp(alice,"aimp_file_preflight",ticket)).toMatchObject({reason:"invalid_ticket"});
  expect([requests.length,notices]).toEqual([0,0]);
});
it("rejects a shadowed cloud configuration before issuing any send ticket",async()=>{
  const file=join(dir,"cloud.json");
  writeFileSync(file,'{"bucket":"unconfirmed",'+JSON.stringify(cloud).slice(1));
  await expect(prepareFileTicket(alice,{action:"send",cards:[await cardForBob()],file:sample,cloud:file}))
    .rejects.toThrow("unconfigured");
  expect(existsSync(join(alice.dir,"mcp"))).toBe(false);
});
it("does not publish a ticket prepared across a Relay switch",async()=>{
  const card=await cardForBob();
  const operation=prepareFileTicket(alice,{action:"send",cards:[card],file:sample});
  alice.store.saveConfig({...alice.store.requireConfig(),relayUrl:"https://other.example"});
  await expect(operation).rejects.toThrow(/identity_mismatch|invalid_ticket/);
  expect(existsSync(join(alice.dir,"mcp"))).toBe(false);
});

it.each(["lan","tailscale","r2"] as const)("only advertises a single %s attachment lane",async only=>{
  const all={lan:["192.168.0.17"],tailscale:["100.95.0.19"]};
  const spy=vi.spyOn(network,"listenAddresses").mockResolvedValue(all);
  try{
    const card=await createFileCard(bob.store,selfIdentity(alice.store),bobCert.cert,port,"auto",only);
    expect(card.value.lan).toEqual(only==="lan"?all.lan:[]);
    expect(card.value.tailscale).toEqual(only==="tailscale"?all.tailscale:[]);
    if(only==="r2")expect(spy).not.toHaveBeenCalled();
  }finally{spy.mockRestore()}
});
it("does not advertise a card beyond the selected policy",async()=>{
  await expect(createFileCard(bob.store,selfIdentity(alice.store),bobCert.cert,port,"lan-only","r2"))
    .rejects.toThrow("unconfigured");
});
it("does not listen on loopback outside the scoped transport",async()=>{
  const card=await cardForBob();
  const servers=serveFiles({...bob,only:"r2"},card,bobCert.key,"local");
  const opened=await servers.catch(()=>[]);
  for(const server of opened)server.close();
  await expect(servers).rejects.toThrow(/unavailable|denied/);
});
it.each(["none","recipient","relay","policy","ids"] as const)("checks the signed targets, scope and IDs after claiming (%s)",async change=>{
  const cards=[await cardForBob()];
  const replacement=await createFileCard(eve.store,selfIdentity(alice.store),eveCert.cert,port,"auto");
  const target={...alice,policy:"cloud-only" as FileContext["policy"]};
  const op=sendFiles(target,cards,sample,false,{sha256:digest(content),claim:async ids=>{
    if(change==="recipient")cards[0]=replacement;
    if(change==="relay")target.store.saveConfig({...target.store.requireConfig(),relayUrl:"https://other.example"});
    if(change==="policy")target.policy="auto";
    if(change==="ids")ids[0]="7".repeat(32);
  }});
  if(change==="none") {
    expect((await op).results[0]).toMatchObject({status:"waiting"});
    return;
  }
  await expect(op).rejects.toThrow(/integrity_failed|denied|identity_mismatch/);
  expect([requests.length,notices,writes()]).toEqual([0,0,0]);
  expect(existsSync(join(target.dir,"outgoing"))).toBe(false);
});

it("blocks a replaced request guard while the host signs HTTP headers",async()=>{
  const client=new AimpBridgeClient(alice.store);
  let live=true,calls=0;
  const network=vi.fn(async()=>Response.json({friends:[]}));
  vi.stubGlobal("fetch",network);
  const guard=()=>{calls++;queueMicrotask(()=>{live=false});return live};
  const req=client.signedFetch("GET","/aimp/v1/friends",undefined,relay,guard);
  await expect(req).rejects.toThrow(/enrollment_changed/);
  expect(calls).toBeGreaterThan(0);
  expect(network).not.toHaveBeenCalled();
});

it("stops before sending a file notice if the authorized batch closes after sealing",async()=>{
  const card=await cardForBob();
  let live=true;
  const client=AimpBridgeClient.prototype;
  const send=client.sendMessage;
  const close=vi.spyOn(client,"sendMessage").mockImplementation(function(this:AimpBridgeClient,...args){
    live=false;
    return send.apply(this,args);
  });
  try{
    const ctx={...alice,active:()=>live};
    const result=await sendFiles(ctx,[card],sample);
    expect([writes(),notices,inbox.size]).toEqual([1,0,0]);
    expect(result.results[0]).toMatchObject({status:"pending",reason:"denied"});
  }finally{close.mockRestore()}
});

function afterFirstRead(change:()=>void){
  const prev=globalThis.fetch;
  const before=reads();
  vi.stubGlobal("fetch",async(...args:Parameters<typeof fetch>)=>{
    const result=await prev(...args);
    if(reads()>before && !changed){changed=true;change()}
    return result;
  });
  let changed=false;
  return ()=>changed;
}
it.each(["dir","relay","accept","card"] as const)("rejects changing file scope during download (%s)",async field=>{
  const card=await cardForBob();
  const {id}=(await sendFiles(alice,[card],sample)).results[0]!;
  const ctx:FileContext={...bob};
  const changed=afterFirstRead(()=>{
    if(field==="dir")ctx.dir=eve.dir;
    if(field==="relay")ctx.store.saveConfig({...ctx.store.requireConfig(),relayUrl:"https://other.example"});
    if(field==="accept")ctx.accept=()=>false;
    if(field==="card")card.value.expires++;
  });
  await expect(fetchFile(ctx,card,bobCert.key,id)).rejects.toThrow(/denied|identity_mismatch|integrity_failed/);
  expect(changed()).toBe(true);
  expect([existsSync(pathFor(bob,id)),existsSync(pathFor(eve,id))]).toEqual([false,false]);
  expect([writes(),acks,inbox.size]).toEqual([1,0,1]);
});

it("does not replace a changed file journal with a delayed status response",async()=>{
  const card=await cardForBob();
  const {id}=(await sendFiles(alice,[card],sample)).results[0]!;
  expect(await fetchFile(bob,card,bobCert.key,id)).toMatchObject({status:"received"});
  const file=join(alice.dir,"outgoing",id+".json");
  const revision=JSON.stringify({revision:"different"});
  const changed=afterFirstRead(()=>writeFileSync(file,revision));
  await expect(fileStatus(alice,id)).rejects.toThrow("integrity_failed");
  expect(changed()).toBe(true);
  expect(readFileSync(file,"utf8")).toBe(revision);
});

it("does not cache a receipt after a Relay switch during status",async()=>{
  const card=await cardForBob();
  const {id}=(await sendFiles(alice,[card],sample)).results[0]!;
  expect(await fetchFile(bob,card,bobCert.key,id)).toMatchObject({status:"received"});
  const file=join(alice.dir,"outgoing",id+".json");
  const before=readFileSync(file);
  const changed=afterFirstRead(()=>{
    alice.store.saveConfig({...alice.store.requireConfig(),relayUrl:"https://other.example"});
  });
  await expect(fileStatus(alice,id)).rejects.toThrow("identity_mismatch");
  expect(changed()).toBe(true);
  expect(readFileSync(file)).toEqual(before);
});
