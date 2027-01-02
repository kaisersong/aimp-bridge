import { execFileSync } from "node:child_process";
import { X509Certificate, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { connect, createServer, type Server } from "node:net";
import { request } from "node:https";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { afterEach, beforeAll, expect, it, vi } from "vitest";
import { directRequest, listenDirect } from "../src/file-direct.ts";

const host = "127.0.0.1";
const servers: Server[] = [];
let key: string, cert: string, fingerprint: string;
beforeAll(() => {
  const dir = mkdtempSync(join(tmpdir(), "aimp-direct-"));
  try {
    execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
      "-subj", "/CN=aimp-test", "-days", "1", "-nodes", "-keyout", "key.pem", "-out", "cert.pem"],
      { cwd: dir, stdio: "pipe" });
    key = readFileSync(join(dir, "key.pem"), "utf8");
    cert = readFileSync(join(dir, "cert.pem"), "utf8");
    fingerprint = new X509Certificate(cert).fingerprint256;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
afterEach(() => {
  for (const server of servers.splice(0)) server.close();
});

function target(server: Server) {
  const address = server.address();
  if (!address || typeof address === "string") throw Error("missing address");
  return { host, localAddress: host, fingerprint, port: address.port };
}

async function start(handle: Parameters<typeof listenDirect>[0]["handle"]) {
  const server = await listenDirect({ host, key, cert, port: 0, handle });
  servers.push(server);
  return target(server);
}

const empty = Buffer.alloc(0);
const signal = () => AbortSignal.timeout(2000);

it("exchanges one pinned request per connection, preserving UTF-8 and raw bytes", async () => {
  const handle = vi.fn(async () => "签名回执");
  const dest = await start(handle);
  const data = randomBytes(400_000);
  const header = JSON.stringify({ name: "设计稿.png" });
  for (const action of ["probe", "put", "status"] as const) {
    const payload = action === "put" ? data : empty;
    expect(await directRequest(dest, action, header, payload, signal())).toBe("签名回执");
    expect(handle).toHaveBeenLastCalledWith(action, header, payload, host);
  }
  expect(handle).toHaveBeenCalledTimes(3);
});

it("honors an attachment receiver's narrower size limit before passing any bytes to the handler", async () => {
  const handle = vi.fn(async () => "ok");
  const server = await listenDirect({ host, key, cert, port: 0, maxFileBytes: 16, handle });
  servers.push(server);
  await expect(directRequest(target(server), "put", "header", randomBytes(17), signal())).rejects.toThrow("integrity_failed");
  expect(handle).not.toHaveBeenCalled();
  expect(await directRequest(target(server), "put", "header", randomBytes(16), signal())).toBe("ok");
  expect(handle).toHaveBeenCalledOnce();
  await expect(listenDirect({ host, key, cert, port: 0, maxFileBytes: Infinity, handle })).rejects.toThrow("unconfigured");
});

it("does not issue any HTTP request on a pin mismatch", async () => {
  const handle = vi.fn(async () => "bad");
  const dest = await start(handle);
  const request = vi.fn();
  servers[0]!.on("request", request);
  dest.fingerprint = Array(32).fill("AB").join(":");
  await expect(directRequest(dest, "put", "{}", randomBytes(1024), signal())).rejects.toThrow("identity_mismatch");
  expect(request).not.toHaveBeenCalled();
  expect(handle).not.toHaveBeenCalled();
});

it("carries explicit security rejections without echoing handler exceptions or allowing fallback", async () => {
  const dest = await start(async (_action, header) => { throw Error(header); });
  for (const code of ["denied", "identity_mismatch", "integrity_failed", "auth_unavailable", "timeout", "private detail"]) {
    await expect(directRequest(dest, "probe", code, empty, signal())).rejects.toThrow(
      ["timeout", "private detail"].includes(code) ? "unknown" : code);
  }
});

it("blocks unsafe binds, oversized metadata, invalid data lengths and oversized responses", async () => {
  const handle = vi.fn(async () => "x".repeat(16385));
  for (const invalid of ["", "0.0.0.0", "::", "example.invalid", "8.8.8.8"]) {
    await expect(listenDirect({ host: invalid, cert, key, port: 0, handle })).rejects.toThrow("unconfigured");
  }
  const dest = await start(handle);
  await expect(directRequest(dest, "put", "图".repeat(7000), empty, signal())).rejects.toThrow("integrity_failed");
  await expect(directRequest(dest, "put", "{}", Buffer.alloc(32 * 1024 * 1024 + 1), signal())).rejects.toThrow("integrity_failed");
  await expect(directRequest(dest, "probe", "{}", randomBytes(1), signal())).rejects.toThrow("integrity_failed");
  expect(handle).not.toHaveBeenCalled();
  await expect(directRequest(dest, "status", "{}", empty, signal())).rejects.toThrow("integrity_failed");
});

it("rejects oversized declared frames before accepting a body or invoking the handler", async () => {
  const handle = vi.fn(async () => "unexpected");
  const { port } = await start(handle);
  for (const [header, total] of [[16385, 16385], [1024, 12], [1, 32 * 1024 * 1024 + 2]]) {
    const reply = await new Promise<number | undefined>((resolve, reject) => {
      const req = request({
        host, port, method: "POST", path: "/aimp-file/v1/put", agent: false,
        rejectUnauthorized: false, signal: signal(),
        headers: { "X-Aimp-Header-Bytes": header, "Content-Length": total },
      }, res => { res.resume(); resolve(res.statusCode); });
      req.on("error", reject);
      req.end();
    });
    expect(reply).toBe(403);
  }
  expect(handle).not.toHaveBeenCalled();
});

it("honours cancellation after the verified channel is established", async () => {
  const controller = new AbortController();
  const dest = await start(async () => {
    controller.abort();
    return "late response";
  });
  await expect(directRequest(dest, "probe", "{}", empty, controller.signal)).rejects.toThrow("timeout");
});

it("separates TCP refusal from an accepted connection with no TLS response", async () => {
  const server = createServer(socket => socket.resume());
  server.listen(0, host);
  await once(server, "listening");
  const dest = target(server);
  await expect(directRequest(dest, "probe", "{}", empty, AbortSignal.timeout(120))).rejects.toThrow("handshake_timeout");
  // A released ephemeral port can be reassigned to a parallel test before
  // connect(). Keep a client source port bound with no listener instead.
  const client = connect({ host, port: dest.port, localAddress: host });
  try {
    await once(client, "connect");
    const port = client.localPort;
    if (!port) throw Error("missing client port");
    await expect(directRequest({ ...dest, port }, "probe", "{}", empty, signal())).rejects.toThrow("refused");
  } finally {
    client.destroy();
    server.close();
    await once(server, "close");
  }
});

it("keeps the original TLS peer while waiting for a connection",async()=>{
  const handle=vi.fn(async()=>"ok");
  const destination=await start(handle);
  destination.fingerprint=Array(32).fill("AB").join(":");
  const attempt=directRequest(destination,"probe","{}",empty,signal());
  destination.fingerprint=fingerprint;
  await expect(attempt).rejects.toThrow("identity_mismatch");
  expect(handle).not.toHaveBeenCalled();
});
it("checks revocation at the TLS boundary before writing even the request header",async()=>{
  const handle=vi.fn(async()=>"ok");
  const destination=await start(handle);
  const request=vi.fn();
  servers.at(-1)!.on("request",request);
  let live=true;
  const attempt=directRequest(destination,"put","{}",randomBytes(1024),signal(),()=>{
    if(!live)throw Error("denied")
  });
  live=false;
  await expect(attempt).rejects.toThrow("denied");
  expect(request).not.toHaveBeenCalled();
  expect(handle).not.toHaveBeenCalled();
});
it("rejects an empty PUT without opening the channel",async()=>{
  const handle=vi.fn(async()=>"ok");
  const destination=await start(handle);
  await expect(directRequest(destination,"put","{}",empty,signal())).rejects.toThrow("integrity_failed");
  expect(handle).not.toHaveBeenCalled();
});
it("rejects an empty PUT and duplicate length fields at the receiving endpoint",async()=>{
  const handle=vi.fn(async()=>"ok");
  const {port}=await start(handle);
  for(const headers of [["2"],["1","1"]]){
    const code=await new Promise<number|undefined>((resolve,reject)=>{
      const req=request({host,port,method:"POST",path:"/aimp-file/v1/put",agent:false,rejectUnauthorized:false,signal:signal(),
        headers:{"X-Aimp-Header-Bytes":headers,"Content-Length":2}},res=>{res.resume();resolve(res.statusCode)});
      req.on("error",reject);req.end("{}");
    });
    expect(code).toBe(403);
  }
  expect(handle).not.toHaveBeenCalled();
});
