import metadata from "../package.json" with { type: "json" };
import { execFile, execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { promisify } from "node:util";
import { build } from "esbuild";
import { expect, it, vi } from "vitest";
import { generateEd25519KeyPair, toAimpAgentUri, verifyHttpRequest } from "@aimp-relay/protocol";
import { selfIdentity } from "../src/file-identity.ts";
import { createFileCard, serveFiles } from "../src/file-transfer.ts";
import { BridgeStore } from "../src/store.ts";

// Issue a loopback-only card without inspecting the machine's real interfaces.
vi.mock("../src/file-network.ts", () => ({
  listenAddresses: async () => ({ lan: [], tailscale: [] }),
}));

async function listen(server: ReturnType<typeof createServer>) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const addr = server.address();
  if (!addr || typeof addr === "string") throw Error("no test port");
  return addr.port;
}

it("isolates file MCP over stdio and delivers a prepared PNG with a verifiable receipt", async ({ onTestFinished }) => {
  const dir = mkdtempSync(join(tmpdir(), "aimp-file-mcp-"));
  onTestFinished(() => rmSync(dir, { recursive: true, force: true }));
  const cli = join(dir, "cli.mjs");
  symlinkSync(join(process.cwd(), "node_modules"), join(dir, "node_modules"), "junction");
  await build({ entryPoints: ["src/cli.ts"], outfile: cli, bundle: true, platform: "node", format: "esm", external: ["ws"] });
  const env = { HOME: dir, USERPROFILE: dir, PATH: process.env.PATH };
  vi.stubEnv("AIMP_RELAY_URL", undefined);
  onTestFinished(() => { vi.unstubAllEnvs(); });

  const alice = new BridgeStore(join(dir, "alice"));
  const bob = new BridgeStore(join(dir, "bob"));
  const stores = [alice, bob];
  const signedReads = new Set<string>();
  const relay = createServer(async (req, res) => {
    const path = req.url!;
    res.setHeader("Content-Type", "application/json");
    for (const store of stores) {
      const { address, deviceId } = store.requireConfig();
      if (path === "/aimp/v1/directory/resolve/" + encodeURIComponent(address)) {
        const key = store.requireKeyPair();
        return res.end(JSON.stringify({ address, aimp_uri: toAimpAgentUri(address), devices: [
          { device_id: deviceId, public_key_b64: key.publicKeyB64, key_fingerprint: key.keyFingerprint },
        ] }));
      }
      const h = req.headers;
      if (path !== "/aimp/v1/friends" || h["x-aimp-device-id"] !== deviceId || req.method !== "GET") continue;
      if (!await verifyHttpRequest(selfIdentity(store).publicKeyB64, "GET", path, Number(h["x-aimp-timestamp"]),
        String(h["x-aimp-nonce"]), "", String(h["x-aimp-signature"]))) break;
      signedReads.add(deviceId);
      const peer = (store === alice ? bob : alice).requireConfig();
      return res.end(JSON.stringify({ friends: [{
        handle: peer.handle, status: "active",
        my_exposed_agents: [{ agent_id: "desk", address, tier: "L2" }],
        peer_exposed_agents: [{ agent_id: "desk", address: peer.address, owner_handle: peer.handle, tier: "L2" }],
      }] }));
    }
    res.writeHead(403).end();
  });
  const relayUrl = "http://127.0.0.1:" + await listen(relay);
  onTestFinished(() => { relay.close(); });
  for (const [store, handle] of [[alice, "alice"], [bob, "bob"]] as const) {
    store.saveConfig({ address: "desk@" + handle + ".aimp.example", agentName: "desk", handle,
      deviceId: "dev_" + handle, runtime: "test", relayUrl });
    store.saveKeyPair(await generateEd25519KeyPair());
  }

  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-days", "1", "-nodes",
    "-subj", "/CN=aimp-test", "-keyout", "key.pem", "-out", "cert.pem"], { cwd: dir, stdio: "pipe" });
  const reservation = createServer();
  const port = await listen(reservation);
  reservation.close();
  await once(reservation, "close");
  const card = await createFileCard(bob, selfIdentity(alice), readFileSync(join(dir, "cert.pem"), "utf8"), port, "private-only");
  const cardPath = join(dir, "receive.json");
  writeFileSync(cardPath, JSON.stringify(card));
  const receiver = { store: bob, dir: join(bob.dataDir, "files"), policy: "private-only" as const };
  const servers = await serveFiles(receiver, card, readFileSync(join(dir, "key.pem"), "utf8"), "local");
  onTestFinished(() => { for (const server of servers) server.close(); });

  const png = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=", "base64");
  const path = join(dir, "图.png");
  writeFileSync(path, png);
  const prepared = await promisify(execFile)(process.execPath, [cli, "files", "prepare", "--data-dir", alice.dataDir,
    "--card", cardPath, "--file", path, "--policy", "private-only"], { env, encoding: "utf8", timeout: 5000 });
  const { ticket } = JSON.parse(prepared.stdout);
  expect(ticket).toMatch(/^[a-f0-9]{64}$/);
  const args = [cli, "mcp", "--files", "--data-dir", alice.dataDir];
  const http = spawnSync(process.execPath, [...args, "--transport", "http"], { env, timeout: 3000 });
  expect(http.error).toBeUndefined();
  expect(http.status).toBe(1);

  async function openSession() {
    const proc = spawn(process.execPath, args, { env, timeout: 15000 });
    onTestFinished(() => { if (proc.exitCode === null) proc.kill(); });
    const lines = createInterface({ input: proc.stdout })[Symbol.asyncIterator]();
    let id = 0;
    async function rpc(method: string, params = {}) {
      proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }) + "\n");
      const line = await lines.next();
      expect(line.done).toBe(false);
      const response = JSON.parse(line.value);
      expect(response.id).toBe(id);
      expect(line.value).not.toContain(dir);
      expect(line.value).not.toContain(ticket);
      return response;
    }
    async function call(name: string, expectError = false) {
      const response = await rpc("tools/call", { name, arguments: { ticket } });
      expect(response.error).toBeUndefined();
      expect(response.result.isError ?? false).toBe(expectError);
      return JSON.parse(response.result.content[0].text);
    }
    async function close() {
      proc.stdin.end();
      expect((await once(proc, "close"))[0]).toBe(0);
    }
    const hello = (await rpc("initialize")).result;
    expect(hello.serverInfo).toEqual({ name: "aimp-bridge-files", version: metadata.version });
    expect(hello.capabilities).not.toHaveProperty("resources");
    proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
    return { rpc, call, close };
  }
  const { rpc, call, close } = await openSession();
  const { tools } = (await rpc("tools/list")).result;
  expect(tools.map((tool: { name: string }) => tool.name).sort()).toEqual([
    "aimp_file_fetch", "aimp_file_preflight", "aimp_file_send", "aimp_file_status",
  ]);
  for (const tool of tools) {
    expect(tool.inputSchema).toMatchObject({ additionalProperties: false, required: ["ticket"] });
    expect(Object.keys(tool.inputSchema.properties)).toEqual(["ticket"]);
  }
  expect((await rpc("resources/list")).result.resources).toEqual([]);
  expect((await rpc("resources/read", { uri: "aimp://inbox" })).error).toBeDefined();
  expect((await rpc("tools/call", { name: "aimp_inbox", arguments: {} })).error).toBeDefined();
  const rejected = await rpc("tools/call", { name: "aimp_file_send", arguments: { ticket, file: path } });
  expect(rejected.error.code).toBe(-32602);
  expect(await call("aimp_file_preflight")).toMatchObject({ results: [{ status: "ready", route: "local" }] });
  expect(existsSync(join(receiver.dir, "received"))).toBe(false);
  const sha256 = createHash("sha256").update(png).digest("hex");
  const sent = await call("aimp_file_send");
  expect(sent).toMatchObject({ results: [{ status: "received", route: "local", sha256 }] });
  const transfer = sent.results[0].id;
  expect(readFileSync(join(receiver.dir, "received", transfer, "content"))).toEqual(png);
  expect(await call("aimp_file_status")).toMatchObject({ results: [{ id: transfer, status: "received", sha256 }] });
  expect(signedReads).toEqual(new Set(["dev_alice", "dev_bob"]));
  await close();

  const restarted = await openSession();
  expect(await restarted.call("aimp_file_send", true)).toMatchObject({ status: "blocked", reason: "already_started" });
  expect(await restarted.call("aimp_file_status")).toMatchObject({ results: [{ id: transfer, status: "received", sha256 }] });
  expect(readdirSync(join(receiver.dir, "received"))).toEqual([transfer]);
  await restarted.close();
}, 30000);
