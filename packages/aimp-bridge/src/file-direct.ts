import { Agent, createServer, request, type Server } from "node:https";
import type { IncomingMessage, ServerResponse } from "node:http";
import { fileProfile, bloodNumber, bloodReal, bloodText } from "@aimp-relay/protocol";
import { SocketAddress, connect, isIP } from "node:net";
import { connect as secure, type TLSSocket } from "node:tls";
import { once } from "node:events";

export type DirectTarget = { host: string; localAddress: string; port: number; fingerprint: string };
type Action = "probe" | "put" | "status";
type Listener = {
  host: string; port: number; cert: string; key: string; maxFileBytes?: number;
  handle: (action: Action, header: string, data: Buffer, remoteAddress: string) => Promise<string>;
};

const MAX_FILE = fileProfile.file;
const PREFIX = "/aimp-file/v1/";
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const unsigned=(n:number)=>Number.isSafeInteger(n) && n>=0 && n<=0xffffffff?n:0xffffffff;
function ioError(stage:number,aborted:boolean,error:unknown) {
  const code=(error as NodeJS.ErrnoException)?.code;
  const msg=error instanceof Error?error.message:"";
  return bloodText("file_io_error",32,stage,Number(aborted),
    typeof code==="string" && /^[A-Z_]{1,32}$/.test(code)?code:"",
    /^[a-z_]{1,32}$/.test(msg)?msg:"");
}
function address(ip:string) {
  const family=isIP(ip);
  if(!family || ip.includes("%") || (family===6 && ip.includes(".")))return 0;
  const host=family===6 ? new SocketAddress({family:"ipv6",address:ip}).address : ip;
  return bloodNumber("socket_class",host,family);
}
function frame(action:Action|"reply", header:unknown, length:unknown, limit:number=MAX_FILE) {
  const raw=(v:unknown)=>typeof v==="string" && v.length<=8?v:"";
  const result=bloodNumber("file_frame",action,raw(header),raw(length),limit);
  if(!result)throw Error("integrity_failed");
  return result;
}

async function read(message: IncomingMessage, size: number) {
  const data = Buffer.allocUnsafe(size);
  let offset = 0;
  for await (const chunk of message) {
    if (!Buffer.isBuffer(chunk) || offset + chunk.length > size) throw Error("integrity_failed");
    offset += chunk.copy(data, offset);
  }
  if (!message.complete || offset !== size) throw Error("integrity_failed");
  return data;
}

function write(response: ServerResponse, status: number, text: string) {
  const size = Buffer.byteLength(text);
  frame("reply","",String(size));
  response.writeHead(status, {
    "Content-Type": "application/octet-stream", "Content-Length": size, "Cache-Control": "no-store", Connection: "close",
  });
  response.end(text);
}

export async function listenDirect({ host, port, key, cert, handle, maxFileBytes = MAX_FILE }: Listener): Promise<Server> {
  if (!bloodNumber("file_listen",address(host),unsigned(port),unsigned(maxFileBytes))) throw Error("unconfigured");
  let active = 0;
  const server = createServer({
    key, cert, minVersion: "TLSv1.3", handshakeTimeout: 5000, maxHeaderSize: 4096,
    headersTimeout: 5000, requestTimeout: fileProfile.request, connectionsCheckingInterval: 1000,
  }, async (req, res) => {
    if (active >= 4) return write(res, 429, "quota");
    active++;
    try {
      const remote = req.socket.remoteAddress;
      const verdict=bloodNumber("file_request",address(remote??""),req.method??"",req.url??"",
        Number(req.headers["transfer-encoding"]!==undefined || req.headers["content-encoding"]!==undefined));
      const action=([null,"probe","put","status"] as const)[verdict];
      if(!action || !remote)throw Error(verdict===5?"unsupported":"denied");
      const total=req.headers["content-length"];
      const headerSize=frame(action,req.headers["x-aimp-header-bytes"],total,maxFileBytes);
      const size=Number(total);
      const body = await read(req, size);
      const header = utf8.decode(body.subarray(0, headerSize));
      const result = await handle(action, header, body.subarray(headerSize), remote);
      write(res, 200, result);
    } catch (error) {
      if (!res.destroyed && !res.headersSent) write(res, 403, ioError(3,false,error));
    } finally {
      active--;
    }
  });
  server.maxConnections = 8;
  server.maxRequestsPerSocket = 1;
  server.setTimeout(30000);
  server.listen({ host, port, exclusive: true });
  await once(server, "listening");
  return server;
}

function exchange(socket: TLSSocket, target: DirectTarget, action: Action, meta: Buffer, data: Buffer, signal: AbortSignal) {
  // This one-shot agent has no DNS, proxy or new socket fallback. Its sole
  // connection has already presented the precise certificate we paired with.
  const agent = new Agent({ keepAlive: false, maxCachedSessions: 0 });
  agent.createConnection = () => socket;
  return new Promise<string>((resolve, reject) => {
    const req = request({
      hostname: target.host, port: target.port, agent, path: PREFIX + action, method: "POST", signal,
      maxHeaderSize: 4096, headers: {
        "X-Aimp-Header-Bytes": meta.length, "Content-Length": meta.length + data.length,
        "Content-Type": "application/octet-stream", Connection: "close",
      },
    }, async res => {
      try {
        const size=frame("reply","",res.headers["content-length"]);
        const result = utf8.decode(await read(res, size));
        if (res.statusCode !== 200) reject(Error(ioError(3,false,Error(result))));
        else resolve(result);
      } catch { reject(Error("integrity_failed")); }
    });
    req.on("error", reject);
    req.write(meta);
    req.end(data);
  }).finally(() => agent.destroy());
}

export async function directRequest(input: DirectTarget, action: Action, header: string, data: Buffer,
  signal: AbortSignal, beforeWrite?:()=>void): Promise<string> {
  const target={...input};
  const valid=typeof target.fingerprint==="string" && /^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(target.fingerprint);
  const channel=bloodNumber("file_channel",address(target.host),address(target.localAddress),
    Number(isIP(target.host)===isIP(target.localAddress)),unsigned(target.port),Number(valid));
  if(channel!==1)throw Error(channel===2?"identity_mismatch":"unconfigured");
  const meta=Buffer.byteLength(header);
  // "reply" is an internal size check and must never select an HTTP request.
  if(typeof action!=="string" || (action as string)==="reply")throw Error("integrity_failed");
  frame(action,String(meta),String(meta+data.length));

  const deadline = AbortSignal.any([signal, AbortSignal.timeout(fileProfile.direct)]);
  if (deadline.aborted) throw Error("timeout");
  // Cancel the wait and destroy in finally. Aborting the raw socket itself
  // after TLS has taken it over can emit a second, unhandled ABORT_ERR.
  const tcp = connect({ host: target.host, port: target.port, localAddress: target.localAddress });
  let tls: TLSSocket | undefined;
  let pinned = false;
  try {
    await once(tcp, "connect", { signal: deadline });
    // Pairing pins a leaf certificate, including self-signed certificates.
    // No HTTP headers, manifests or file bytes are written before this check.
    tls = secure({ socket: tcp, minVersion: "TLSv1.3", rejectUnauthorized: false });
    await once(tls, "secureConnect", { signal: deadline });
    const cert = tls.getPeerX509Certificate();
    if (!cert || !bloodNumber("file_pinned",Number(cert.fingerprint256===target.fingerprint),
        bloodReal(Date.parse(cert.validFrom)),bloodReal(Date.parse(cert.validTo)),bloodReal(Date.now())))
      throw Error("identity_mismatch");
    pinned = true;
    beforeWrite?.();
    return await exchange(tls, target, action, Buffer.from(header), data, deadline);
  } catch (error) {
    throw Error(ioError(pinned?2:tls?1:0,deadline.aborted,error));
  } finally {
    tls?.destroy();
    tcp.destroy();
  }
}
