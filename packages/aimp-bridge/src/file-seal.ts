import {
  createCipheriv, createDecipheriv, createPrivateKey, randomBytes, X509Certificate, type KeyObject,
} from "node:crypto";
import { CompactEncrypt, compactDecrypt } from "jose";
import { bloodNumber, bloodReal, canonicalize, fileProfile as profile } from "@aimp-relay/protocol";

const objectDomain=Buffer.from(profile.domain);
const {nonce:nonceBytes,tag:tagBytes,offer:maxOffer,header}=profile;
const reserved=new Set<string>(profile.reserved);

function invalid(): never { throw Error("integrity_failed"); }

// One encrypted object per immutable batch. Only the per-recipient JWE carries
// the content key and the limited storage grants. Layout: nonce | bytes | tag.
export function encryptObject(bytes: Buffer): { ciphertext: Buffer; key: Buffer } {
  if (!Buffer.isBuffer(bytes) || bloodNumber("sealed_object",0,bloodReal(bytes.length),0)!==1) invalid();
  const key = randomBytes(profile.key);
  const nonce = randomBytes(nonceBytes);
  const cipher = createCipheriv(profile.cipher, key, nonce, { authTagLength: tagBytes });
  cipher.setAAD(objectDomain);
  const ciphertext = Buffer.concat([nonce, cipher.update(bytes), cipher.final(), cipher.getAuthTag()]);
  return { ciphertext, key };
}

export function decryptObject(ciphertext: Buffer, key: Buffer): Buffer {
  try {
    if (!Buffer.isBuffer(key) || !Buffer.isBuffer(ciphertext) ||
        bloodNumber("sealed_object",1,bloodReal(ciphertext.length),key.length)!==1) invalid();
    const decipher = createDecipheriv(profile.cipher, key, ciphertext.subarray(0, nonceBytes), { authTagLength: tagBytes });
    decipher.setAAD(objectDomain);
    decipher.setAuthTag(ciphertext.subarray(-tagBytes));
    const data = decipher.update(ciphertext.subarray(nonceBytes, -tagBytes));
    decipher.final();
    return data;
  } catch { return invalid(); }
}

function rsa(key:KeyObject,cert?:X509Certificate) {
  if(bloodNumber("offer_key",Number(!cert),Number(key.asymmetricKeyType==="rsa"),
    key.asymmetricKeyDetails?.modulusLength??0,bloodReal(cert?Date.parse(cert.validFrom):0),
    bloodReal(cert?Date.parse(cert.validTo):0),bloodReal(Date.now()))!==1)invalid();
  return key;
}

// Inspect native descriptors, never user-defined getters. Copy each own field
// once, then use this same plain snapshot both for JCS and for encryption.
function offerData(value:unknown,depth=0):unknown {
  if(depth>profile.depth || (!depth && (!value || typeof value!=="object" || Array.isArray(value))))invalid();
  if(value===null || typeof value!=="object")return value;
  const field=(name:string)=>{
    const slot=Object.getOwnPropertyDescriptor(value,name);
    if(!slot?.enumerable || !("value" in slot) || reserved.has(name))invalid();
    return offerData(slot.value,depth+1);
  };
  if(Array.isArray(value)){
    if(value.length>maxOffer || Object.keys(value).length!==value.length)invalid();
    return Array.from({length:value.length},(_,index)=>field(String(index)));
  }
  if(Object.getPrototypeOf(value)!==Object.prototype)invalid();
  const data:Record<string,unknown>={};
  for(const name of Object.keys(value))data[name]=field(name);
  return data;
}

// Callers bind the certificate to the intended device and verify the sender's
// signature on the offer. Encryption alone establishes neither of those facts.
export async function sealOffer(certPem: string, value: unknown): Promise<string> {
  try {
    if (typeof certPem !== "string" || certPem.length > profile.pem) invalid();
    const cert = new X509Certificate(certPem);
    const key=rsa(cert.publicKey,cert);
    const plaintext=Buffer.from(canonicalize(offerData(value)));
    try {
      if (plaintext.length > maxOffer) invalid();
      return await new CompactEncrypt(plaintext).setProtectedHeader(header).encrypt(key);
    } finally { plaintext.fill(0); }
  } catch { return invalid(); }
}

export async function openOffer(privateKeyPem: string, token: string): Promise<unknown> {
  try {
    if (typeof privateKeyPem !== "string" || privateKeyPem.length > profile.pem ||
        typeof token !== "string" || token.length > profile.token) invalid();
    const parts = token.split(".");
    if (parts.length !== profile.parts || parts.some(p => !p || Buffer.from(p, "base64url").toString("base64url") !== p) ||
        parts[0] !== Buffer.from(JSON.stringify(header)).toString("base64url")) invalid();
    const { plaintext } = await compactDecrypt(token, rsa(createPrivateKey(privateKeyPem)), {
      keyManagementAlgorithms: [header.alg], contentEncryptionAlgorithms: [header.enc],
    });
    try {
      if(plaintext.length>maxOffer)invalid();
      const json=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(plaintext);
      const value=offerData(JSON.parse(json));
      if(canonicalize(value)!==json)invalid();
      return value;
    }finally{ plaintext.fill(0); }
  } catch { return invalid(); }
}
