import { apiPath, apiPaths } from "@aimp-relay/protocol";
import { selectDevice, directoryFingerprint } from "./device-directory.ts";
import { createPrivateKey, createPublicKey } from "node:crypto";
import {
  bloodNumber, bloodText, wireId, documentSnapshot, canonicalize, ed25519SignB64, ed25519VerifyB64, readObjectPage, readWireText, jsonStructure,
  parseFederatedAddress, randomHex, signHttpRequest, fileSigningBytes,
} from "@aimp-relay/protocol";
import { resolveRelayUrl, type FriendDirectory } from "./client.ts";
import { proposalRoute } from "./preflight.ts";
import type { BridgeStore } from "./store.ts";

export type FilePeer = { address: string; deviceId: string; publicKeyB64: string };
class Mismatch extends Error {
  constructor() { super("identity_mismatch"); }
}
class Denied extends Error {}

function keyFingerprint(key: string): string {
  const fingerprint=directoryFingerprint(key);
  if (!fingerprint) throw new Mismatch();
  return fingerprint;
}

function identity({ address, deviceId, publicKeyB64 }: FilePeer): FilePeer {
  try {
    if (parseFederatedAddress(address).normalized !== address ||
        !wireId("field",deviceId)) throw new Mismatch();
    keyFingerprint(publicKeyB64);
    return { address, deviceId, publicKeyB64 };
  } catch {
    throw new Mismatch();
  }
}

function enrollment(store: BridgeStore) {
  const { address, deviceId, handle, relayUrl } = store.requireConfig();
  const { publicKeyB64, privateKeyPkcs8B64, keyFingerprint: fingerprint } = store.requireKeyPair();
  const self = identity({ address, deviceId, publicKeyB64 });
  const base = resolveRelayUrl(relayUrl);
  const url = new URL(base);
  if(bloodNumber("file_origin",url.protocol,url.hostname,Number(base===url.origin),
    Number(resolveRelayUrl(undefined,relayUrl)===base),Number(handle===parseFederatedAddress(address).handle),
    Number(!!relayUrl.trim()),Number(fingerprint===keyFingerprint(publicKeyB64)))!==1)throw new Mismatch();

  const key = createPrivateKey({ key: Buffer.from(privateKeyPkcs8B64, "base64"), format: "der", type: "pkcs8" });
  if (key.asymmetricKeyType !== "ed25519" ||
      createPublicKey(key).export({ format: "jwk" }).x !== Buffer.from(publicKeyB64, "base64").toString("base64url")) {
    throw new Mismatch();
  }
  return { self, privateKeyPkcs8B64, relayUrl, base };
}

export function selfIdentity(store: BridgeStore): FilePeer {
  return enrollment(store).self;
}

// Public snapshot for local asynchronous operations. The private key is
// never persisted in a ticket or passed to the policy interpreter.
export function fileScope(store:BridgeStore){
  const {self,relayUrl}=enrollment(store);
  return canonicalize({self,relayUrl});
}

export async function signFile(store: BridgeStore, value: unknown): Promise<string> {
  const {self,relayUrl,privateKeyPkcs8B64}=enrollment(store);
  const bytes=fileSigningBytes(self,value);
  const signature=await ed25519SignB64(privateKeyPkcs8B64,bytes);
  const next=enrollment(store);
  const current=Buffer.from(bytes).equals(fileSigningBytes(self,value));
  const result=bloodNumber("file_signature",1,Number(current),Number(canonicalize(self)===canonicalize(next.self)),
    Number(relayUrl===next.relayUrl && privateKeyPkcs8B64===next.privateKeyPkcs8B64));
  if (result===2) throw new Mismatch();
  if (result!==1) throw Error("integrity_failed");
  return signature;
}

export async function verifyFile(peer: FilePeer, value: unknown, signature: string): Promise<boolean> {
  try {
    const signer = identity(peer);
    if (typeof signature !== "string" || signature.length !== 88 ||
        Buffer.from(signature, "base64").toString("base64") !== signature) return false;
    const bytes=fileSigningBytes(signer,value);
    const verified=await ed25519VerifyB64(signer.publicKeyB64,bytes,signature);
    const current=Buffer.from(bytes).equals(fileSigningBytes(signer,value));
    return bloodNumber("file_signature",Number(verified),Number(current),
      Number(canonicalize(signer)===canonicalize(identity(peer))),1)===1;
  } catch {
    return false;
  }
}

// A directory lookup requires the same snapshot throughout. Notice reads
// also accept the first matching pin from a concurrent WS receiver.
function bindTransfer(store:BridgeStore,peer:FilePeer,notice:boolean) {
  const state=enrollment(store);
  const {self,relayUrl}=state;
  const target=identity(documentSnapshot(peer));
  if(bloodNumber("file_pair",self.address,target.address,Number(target.deviceId!==self.deviceId))!==1){
    if(notice)throw new Mismatch();
    throw new Denied();
  }
  const fingerprint=keyFingerprint(target.publicKeyB64);
  let pinned:string|undefined;
  function checkPin(initial:boolean) {
    const pins=store.loadPins();
    if(!pins || typeof pins!=="object" || Array.isArray(pins)) throw new Mismatch();
    const present=Object.hasOwn(pins,target.address);
    const pin=pins[target.address];
    const next=present && pin ? canonicalize(pin) : undefined;
    const step=bloodNumber("file_pin",Number(initial || notice),Number(pinned!==undefined),Number(present),
      Number(pin?.address===target.address),Number(pin?.publicKeyB64===target.publicKeyB64),
      Number(pin?.keyFingerprint===fingerprint),Number(pinned===next));
    if(step===2)pinned=next;
    else if(step!==1)throw new Mismatch();
  }
  checkPin(true);
  const current=()=>{
    const next=enrollment(store);
    if(!bloodNumber("file_current",Number(next.relayUrl===relayUrl),Number(canonicalize(next.self)===canonicalize(self)),
      Number(next.privateKeyPkcs8B64===state.privateKeyPkcs8B64),
      Number(canonicalize(identity(documentSnapshot(peer)))===canonicalize(target))))throw new Mismatch();
    checkPin(false);
  };
  return {state,target,fingerprint,current};
}

// No private key, file content or pairing material is returned to the notice
// adapter. A malformed or unreadable local record cannot authorize an ACK.
export function noticeAuthority(store:BridgeStore,peer:FilePeer) {
  try {
    const {state,target,fingerprint,current}=bindTransfer(store,peer,true);
    return {self:state.self,relay:state.relayUrl,peer:target,fingerprint,
      current:()=>{try{current();}catch{throw new Mismatch();}}};
  } catch { throw new Mismatch(); }
}

function matchDirectory(data: Record<string, unknown>, peer: FilePeer) {
  if (!selectDevice(data,peer.address,{action:"file",deviceId:peer.deviceId,
    key:peer.publicKeyB64,expected:keyFingerprint(peer.publicKeyB64)})) throw new Mismatch();
}

function checkDirectory(directory: FriendDirectory, self: FilePeer, peer: FilePeer) {
  const source = parseFederatedAddress(self.address);
  const target = parseFederatedAddress(peer.address);
  const decision=proposalRoute(directory,source.normalized,target.normalized);
  return bloodText("file_permission",32,decision.outbound,decision.return??"");
}

/** Read fresh, abortable authorization snapshots. Do not pin, reconfigure, or consume any messages. */
export async function authorizeFile(store: BridgeStore, peer: FilePeer, signal: AbortSignal): Promise<string> {
  try {
    signal.throwIfAborted();
    const {state,target,current}=bindTransfer(store,peer,false);
    const {self,base,privateKeyPkcs8B64}=state;
    const assertCurrent=()=>{
      signal.throwIfAborted();
      current();
    };

    // Share one deadline across the authenticated ACL snapshot and both public
    // directory lookups. Never forward device headers to a redirect or a peer.
    const read = async (path: string, headers?: Record<string, string>) => {
      const response = await fetch(base + path, { method: "GET", redirect: "error", cache: "no-store", signal, headers });
      const action=bloodNumber("file_http",response.status,Number(response.redirected));
      if(action!==1){
        void response.body?.cancel().catch(()=>{});
        if(action===2)throw new Denied();
        throw Error("invalid_snapshot");
      }
      // Use the normal authenticated directory reader. Response.text() would
      // silently replace malformed UTF-8 before authorization saw it.
      if(headers){
        const data=await readObjectPage<Record<string,unknown>>(response);
        const actor=response.headers.get("X-AIMP-Account");
        if(!data || !bloodNumber("client_read",response.status,Number(Array.isArray(data.friends)),
          Number(data.error!==undefined),Number(actor!==null),Number(actor===parseFederatedAddress(self.address).handle)))
          throw Error("invalid_snapshot");
        return data;
      }
      const raw=await readWireText(response);
      if(!raw || jsonStructure(raw))throw Error("invalid_snapshot");
      const data=JSON.parse(raw);
      if(!data || typeof data!=="object" || Array.isArray(data) || "error" in data)throw Error("invalid_snapshot");
      return data;
    };
    const resolve = async (agent: FilePeer) => {
      const row = await read(apiPath("resolve",agent.address));
      matchDirectory(row, agent);
    };
    const path = apiPaths.friends;
    const now = Date.now();
    const nonce = randomHex(12);
    const { sig } = await signHttpRequest(privateKeyPkcs8B64, "GET", path, now, nonce, "");
    assertCurrent();
    const [directory] = await Promise.all([
      read(path, {
        "X-AIMP-Device-Id": self.deviceId,
        "X-AIMP-Timestamp": String(now),
        "X-AIMP-Nonce": nonce,
        "X-AIMP-Signature": sig,
      }),
      resolve(self), resolve(target),
    ]);
    assertCurrent();
    return checkDirectory(directory, self, target);
  } catch (error) {
    if (error instanceof Mismatch) return "identity_mismatch";
    if (error instanceof Denied) return "denied";
    return "auth_unavailable";
  }
}
