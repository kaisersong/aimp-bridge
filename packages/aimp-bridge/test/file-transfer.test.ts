import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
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
  expect([reads(), acks, objects.size]).toEqual([1, 0, 2]);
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
