/**
 * Web Crypto Ed25519 + SHA-256 primitives.
 * Works identically in Cloudflare Workers (workerd) and Node.js 22+.
 */

import { bloodText } from "./network-core.ts";
import { utf8Bytes, utf8ByteLength } from "./jcs.ts";

export interface SerializedKeyPair {
  publicKeyB64: string;        // raw 32-byte Ed25519 public key, standard base64
  privateKeyPkcs8B64: string;  // PKCS#8 DER private key, standard base64
  keyFingerprint: string;      // "SHA256:" + base64(SHA-256(raw32PubKey)) (51 chars)
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const a of arrays) total += a.byteLength;
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.byteLength;
  }
  return out;
}

export async function sha256Bytes(data: Uint8Array<ArrayBuffer> | string): Promise<Uint8Array<ArrayBuffer>> {
  const input = typeof data === "string" ? utf8Bytes(data) : data;
  const digest = await crypto.subtle.digest("SHA-256", input);
  return new Uint8Array(digest);
}

export async function sha256Hex(data: Uint8Array<ArrayBuffer> | string): Promise<string> {
  return bytesToHex(await sha256Bytes(data));
}

export async function sha256Base64(data: Uint8Array<ArrayBuffer> | string): Promise<string> {
  return bytesToBase64(await sha256Bytes(data));
}

/**
 * AMP-compatible key fingerprint: "SHA256:" + base64(SHA-256(raw 32-byte pubkey))
 * Always 51 characters ("SHA256:" (7) + 44 base64 chars).
 */
export async function computeKeyFingerprint(rawPublicKeyB64: string): Promise<string> {
  const raw = base64ToBytes(rawPublicKeyB64);
  if (raw.byteLength !== 32) {
    throw new Error(`Expected 32-byte Ed25519 raw public key, got ${raw.byteLength} bytes`);
  }
  const hashB64 = await sha256Base64(raw);
  return `SHA256:${hashB64}`;
}

export async function generateEd25519KeyPair(): Promise<SerializedKeyPair> {
  const pair = (await crypto.subtle.generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;

  const rawPub = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
  const pkcs8Priv = new Uint8Array((await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer);
  const publicKeyB64 = bytesToBase64(rawPub);
  const privateKeyPkcs8B64 = bytesToBase64(pkcs8Priv);
  const keyFingerprint = await computeKeyFingerprint(publicKeyB64);

  return {
    publicKeyB64,
    privateKeyPkcs8B64,
    keyFingerprint,
  };
}

export async function importPublicKey(rawPublicKeyB64: string): Promise<CryptoKey> {
  const raw = base64ToBytes(rawPublicKeyB64);
  if (raw.byteLength !== 32) {
    throw new Error(`Expected 32-byte Ed25519 public key, got ${raw.byteLength} bytes`);
  }
  return crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]);
}

export async function importPrivateKey(pkcs8B64: string): Promise<CryptoKey> {
  const pkcs8 = base64ToBytes(pkcs8B64);
  return crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
}

export async function ed25519SignB64(
  privateKeyPkcs8B64: string,
  message: Uint8Array<ArrayBuffer>,
): Promise<string> {
  const key = await importPrivateKey(privateKeyPkcs8B64);
  const sigBuf = await crypto.subtle.sign({ name: "Ed25519" }, key, message);
  return bytesToBase64(new Uint8Array(sigBuf));
}

export async function ed25519VerifyB64(
  rawPublicKeyB64: string,
  message: Uint8Array<ArrayBuffer>,
  signatureB64: string,
): Promise<boolean> {
  try {
    const key = await importPublicKey(rawPublicKeyB64);
    const sig = base64ToBytes(signatureB64);
    if (sig.byteLength !== 64) return false;
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sig, message);
  } catch {
    return false;
  }
}

export function randomHex(byteLength: number): string {
  const buf = new Uint8Array(byteLength);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export function generateUserCode(): string {
  const bytes = new Uint8Array(24);
  for (let i=0;i<8;i++) {
    const code = bloodText("device_secret",32,crypto.getRandomValues(bytes));
    if (code !== "-") return code;
  }
  throw Error("device_code_entropy_unavailable");
}

export function timingSafeEqualStrings(a: string, b: string): boolean {
  const ba = utf8Bytes(a);
  const bb = utf8Bytes(b);
  if (ba.byteLength !== bb.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < ba.byteLength; i++) {
    diff |= ba[i]! ^ bb[i]!;
  }
  return diff === 0;
}

export function formatDeviceCode(value:string):string {
  const code=value.trim().toUpperCase();
  if (!code || code.length>256) return code;
  return bloodText("device_format",utf8ByteLength(code)+1,code);
}
