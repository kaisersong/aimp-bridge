import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import {
  canonicalize, ed25519SignB64, ed25519VerifyB64, hasDuplicateJsonKeys,
  parseFederatedAddress, randomHex, signHttpRequest, utf8Bytes,
} from "@aimp-relay/protocol";
import { resolveRelayUrl, type FriendDirectory } from "./client.ts";
import { diagnose } from "./preflight.ts";
import type { BridgeStore } from "./store.ts";

export type FilePeer = { address: string; deviceId: string; publicKeyB64: string };
class Mismatch extends Error {
  constructor() { super("identity_mismatch"); }
}
class Denied extends Error {}

function keyFingerprint(key: string): string {
  if (typeof key !== "string" || key.length !== 44) throw new Mismatch();
  const raw = Buffer.from(key, "base64");
  if (raw.length !== 32 || raw.toString("base64") !== key) throw new Mismatch();
  return "SHA256:" + createHash("sha256").update(raw).digest("base64");
}

function identity({ address, deviceId, publicKeyB64 }: FilePeer): FilePeer {
  try {
    if (parseFederatedAddress(address).normalized !== address ||
        typeof deviceId !== "string" || !/^[a-zA-Z0-9_-]{1,128}$/.test(deviceId)) throw new Mismatch();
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
  const loopback = url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (handle !== parseFederatedAddress(address).handle || !relayUrl.trim() ||
      resolveRelayUrl(undefined, relayUrl) !== base || base !== url.origin ||
      (url.protocol !== "https:" && !loopback) || fingerprint !== keyFingerprint(publicKeyB64)) throw new Mismatch();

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

// Bind the signer as well as the payload to a separate file protocol domain.
// A signed record must include its own purpose, recipient, expiry and transfer ID.
function fileBytes(signer: FilePeer, value: unknown) {
  if (value === undefined) throw Error("invalid_file_record");
  return utf8Bytes("AIMP-FILE/1\0" + canonicalize({ signer, value }));
}

export async function signFile(store: BridgeStore, value: unknown): Promise<string> {
  const { self, privateKeyPkcs8B64 } = enrollment(store);
  return ed25519SignB64(privateKeyPkcs8B64, fileBytes(self, value));
}

export async function verifyFile(peer: FilePeer, value: unknown, signature: string): Promise<boolean> {
  try {
    const signer = identity(peer);
    if (typeof signature !== "string" || signature.length !== 88 ||
        Buffer.from(signature, "base64").toString("base64") !== signature) return false;
    return await ed25519VerifyB64(signer.publicKeyB64, fileBytes(signer, value), signature);
  } catch {
    return false;
  }
}

function pinSnapshot(store: BridgeStore, peer: FilePeer) {
  const pins = store.loadPins();
  if (!pins || typeof pins !== "object" || Array.isArray(pins)) throw new Mismatch();
  if (!Object.hasOwn(pins, peer.address)) return null;
  const pin = pins[peer.address];
  if (!pin || pin.address !== peer.address || pin.publicKeyB64 !== peer.publicKeyB64 ||
      pin.keyFingerprint !== keyFingerprint(peer.publicKeyB64)) throw new Mismatch();
  return canonicalize(pin);
}

function matchDirectory(data: Record<string, unknown>, peer: FilePeer) {
  if (data.address !== peer.address || data.aimp_uri !== parseFederatedAddress(peer.address).aimpUri ||
      !Array.isArray(data.devices)) throw new Mismatch();
  // An exact device and key were already selected. Other active devices do not
  // qualify, and a duplicated ID or key would make this binding ambiguous.
  const matches = data.devices.filter(row =>
    row.device_id === peer.deviceId || row.public_key_b64 === peer.publicKeyB64);
  const row = matches[0];
  if (matches.length !== 1 || row.device_id !== peer.deviceId || row.public_key_b64 !== peer.publicKeyB64 ||
      row.key_fingerprint !== keyFingerprint(peer.publicKeyB64) || row.revoked_at != null ||
      (row.status !== undefined && row.status !== "active") ||
      (row.address !== undefined && row.address !== peer.address)) throw new Mismatch();
}

function checkDirectory(directory: FriendDirectory, self: FilePeer, peer: FilePeer) {
  const source = parseFederatedAddress(self.address);
  const target = parseFederatedAddress(peer.address);
  if (!Array.isArray(directory.friends)) return "auth_unavailable";
  if (source.handle === target.handle) {
    // On a single account the Relay exposes its own devices through own_agents.
    if (!Array.isArray(directory.own_agents)) return "auth_unavailable";
    for (const agent of [source, target]) {
      const rows = directory.own_agents.filter(row => row.address === agent.normalized || row.agent_id === agent.agentName);
      if (rows.length !== 1 || rows[0]?.tier !== "L3" || rows[0].address !== agent.normalized ||
          rows[0].agent_id !== agent.agentName) return "denied";
    }
    return "allowed";
  }
  const decision = diagnose(directory.friends, source, target);
  if (decision.outbound === "unknown") return "auth_unavailable";
  return decision.outbound === "tier_matched" && decision.return === "tier_matched" ? "allowed" : "denied";
}

/** Read fresh, abortable authorization snapshots. Do not pin, reconfigure, or consume any messages. */
export async function authorizeFile(store: BridgeStore, peer: FilePeer, signal: AbortSignal): Promise<string> {
  try {
    signal.throwIfAborted();
    const { self, relayUrl, base, privateKeyPkcs8B64 } = enrollment(store);
    const target = identity(peer);
    if (target.address === self.address || target.deviceId === self.deviceId ||
        parseFederatedAddress(target.address).domain !== parseFederatedAddress(self.address).domain) return "denied";
    const pin = pinSnapshot(store, target);
    const assertCurrent = () => {
      signal.throwIfAborted();
      const current = enrollment(store);
      if (current.relayUrl !== relayUrl || current.privateKeyPkcs8B64 !== privateKeyPkcs8B64 ||
          canonicalize(current.self) !== canonicalize(self) || canonicalize(identity(peer)) !== canonicalize(target) ||
          pinSnapshot(store, target) !== pin) throw new Mismatch();
    };

    // Share one deadline across the authenticated ACL snapshot and both public
    // directory lookups. Never forward device headers to a redirect or a peer.
    const read = async (path: string, headers?: Record<string, string>) => {
      const response = await fetch(base + path, { method: "GET", redirect: "error", cache: "no-store", signal, headers });
      if (response.status === 401 || response.status === 403) throw new Denied();
      if (response.status !== 200 || response.redirected) throw Error("invalid_snapshot");
      const text = await response.text();
      if (hasDuplicateJsonKeys(text)) throw Error("ambiguous_snapshot");
      const data = JSON.parse(text);
      if (!data || typeof data !== "object" || Array.isArray(data) || "error" in data) throw Error("invalid_snapshot");
      return data;
    };
    const resolve = async (agent: FilePeer) => {
      const row = await read("/aimp/v1/directory/resolve/" + encodeURIComponent(agent.address));
      matchDirectory(row, agent);
    };
    const path = "/aimp/v1/friends";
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
