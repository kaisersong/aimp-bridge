import {
  createCipheriv, createDecipheriv, createPrivateKey, randomBytes, X509Certificate, type KeyObject,
} from "node:crypto";
import { CompactEncrypt, compactDecrypt } from "jose";
import { canonicalize } from "@aimp-relay/protocol";

const objectDomain = Buffer.from("AIMP-FILE-OBJECT/1");
const maxStored = 40 * 1024 * 1024;
const nonceBytes = 12;
const tagBytes = 16;
const maxOffer = 32 * 1024;
const header = { alg: "RSA-OAEP-256", enc: "A256GCM", typ: "aimp-file-offer+jwe" };

function invalid(): never { throw Error("integrity_failed"); }

// One encrypted object per immutable batch. Only the per-recipient JWE carries
// the content key and the limited storage grants. Layout: nonce | bytes | tag.
export function encryptObject(bytes: Buffer): { ciphertext: Buffer; key: Buffer } {
  if (!Buffer.isBuffer(bytes) || bytes.length + nonceBytes + tagBytes > maxStored) invalid();
  const key = randomBytes(32);
  const nonce = randomBytes(nonceBytes);
  const cipher = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: tagBytes });
  cipher.setAAD(objectDomain);
  const ciphertext = Buffer.concat([nonce, cipher.update(bytes), cipher.final(), cipher.getAuthTag()]);
  return { ciphertext, key };
}

export function decryptObject(ciphertext: Buffer, key: Buffer): Buffer {
  try {
    if (!Buffer.isBuffer(key) || key.length !== 32 || !Buffer.isBuffer(ciphertext) ||
        ciphertext.length < nonceBytes + tagBytes || ciphertext.length > maxStored) invalid();
    const decipher = createDecipheriv("aes-256-gcm", key, ciphertext.subarray(0, nonceBytes), { authTagLength: tagBytes });
    decipher.setAAD(objectDomain);
    decipher.setAuthTag(ciphertext.subarray(-tagBytes));
    const data = decipher.update(ciphertext.subarray(nonceBytes, -tagBytes));
    decipher.final();
    return data;
  } catch { return invalid(); }
}

function rsa(key: KeyObject): KeyObject {
  const size = key.asymmetricKeyDetails?.modulusLength;
  if (key.asymmetricKeyType !== "rsa" || (size !== 2048 && size !== 3072)) invalid();
  return key;
}

function validate(value: unknown, depth = 0): void {
  if (depth > 12 || (!depth && (!value || typeof value !== "object" || Array.isArray(value)))) invalid();
  if (value === null || typeof value !== "object") return;
  if (!Array.isArray(value) && Object.getPrototypeOf(value) !== Object.prototype) invalid();
  for (const [name, child] of Object.entries(value)) {
    if (["__proto__", "constructor", "prototype"].includes(name)) invalid();
    validate(child, depth + 1);
  }
}

// Callers bind the certificate to the intended device and verify the sender's
// signature on the offer. Encryption alone establishes neither of those facts.
export async function sealOffer(certPem: string, value: unknown): Promise<string> {
  try {
    if (typeof certPem !== "string" || certPem.length > 16_384) invalid();
    const cert = new X509Certificate(certPem);
    if (!(Date.parse(cert.validFrom) <= Date.now() && Date.now() < Date.parse(cert.validTo))) invalid();
    validate(value);
    const plaintext = Buffer.from(canonicalize(value));
    if (plaintext.length > maxOffer) invalid();
    return await new CompactEncrypt(plaintext).setProtectedHeader(header).encrypt(rsa(cert.publicKey));
  } catch { return invalid(); }
}

export async function openOffer(privateKeyPem: string, token: string): Promise<unknown> {
  try {
    if (typeof privateKeyPem !== "string" || privateKeyPem.length > 16_384 ||
        typeof token !== "string" || token.length > 45 * 1024) invalid();
    const parts = token.split(".");
    if (parts.length !== 5 || parts.some(p => !p || Buffer.from(p, "base64url").toString("base64url") !== p) ||
        parts[0] !== Buffer.from(JSON.stringify(header)).toString("base64url")) invalid();
    const { plaintext } = await compactDecrypt(token, rsa(createPrivateKey(privateKeyPem)), {
      keyManagementAlgorithms: [header.alg], contentEncryptionAlgorithms: [header.enc],
    });
    if (plaintext.length > maxOffer) invalid();
    const json = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(plaintext);
    const value: unknown = JSON.parse(json);
    validate(value);
    if (canonicalize(value) !== json) invalid();
    return value;
  } catch { return invalid(); }
}
