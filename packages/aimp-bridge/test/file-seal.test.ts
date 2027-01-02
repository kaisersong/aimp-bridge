import { execFileSync } from "node:child_process";
import { createPrivateKey, randomBytes, X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CompactEncrypt } from "jose";
import { beforeAll, expect, it } from "vitest";
import { decryptObject, encryptObject, openOffer, sealOffer } from "../src/file-seal.ts";

function fixture(bits: number) {
  const dir = mkdtempSync(join(tmpdir(), "aimp-file-seal-"));
  try {
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:" + bits, "-days", "1", "-nodes",
      "-subj", "/CN=aimp-test", "-keyout", "key.pem", "-out", "cert.pem"], { cwd: dir, stdio: "pipe" });
    return { cert: readFileSync(join(dir, "cert.pem"), "utf8"), key: readFileSync(join(dir, "key.pem"), "utf8") };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

let first: ReturnType<typeof fixture>, second: ReturnType<typeof fixture>;
beforeAll(() => {
  first = fixture(2048);
  second = fixture(3072);
}, 30_000);

it("encrypts one binary object and seals independently for each recipient", async () => {
  const file = randomBytes(410_000);
  const { ciphertext, key } = encryptObject(file);
  expect(ciphertext.length).toBe(file.length + 28);
  expect(ciphertext.equals(file)).toBe(false);
  expect(encryptObject(file).key.equals(key)).toBe(false);
  const record = { name: "样本.png", key: key.toString("base64"), grant: "https://example.invalid/private" };
  const a = await sealOffer(first.cert, record);
  const b = await sealOffer(second.cert, record);
  expect(a).not.toEqual(b);
  expect(a).not.toContain(record.grant);
  expect(a).not.toContain(record.key);
  expect(await openOffer(first.key, a)).toEqual(record);
  const pkcs1 = createPrivateKey(second.key).export({ format: "pem", type: "pkcs1" }).toString();
  const opened = await openOffer(pkcs1, b) as typeof record;
  expect(opened).toEqual(record);
  expect(decryptObject(ciphertext, Buffer.from(opened.key, "base64")).equals(file)).toBe(true);
  await expect(openOffer(first.key, b)).rejects.toThrow(/^integrity_failed$/);
  await expect(openOffer(second.key, a)).rejects.toThrow(/^integrity_failed$/);
});

it("authenticates the nonce, object bytes and tag before returning plaintext", () => {
  const { ciphertext, key } = encryptObject(Buffer.from("payload"));
  for (const offset of [0, 12, ciphertext.length - 1]) {
    const changed = Buffer.from(ciphertext);
    changed[offset] = changed[offset]! ^ 1;
    expect(() => decryptObject(changed, key)).toThrow(/^integrity_failed$/);
  }
  for (const wrongKey of [randomBytes(32), randomBytes(31)]) {
    expect(() => decryptObject(ciphertext, wrongKey)).toThrow(/^integrity_failed$/);
  }
  expect(() => decryptObject(ciphertext.subarray(0, 27), key)).toThrow(/^integrity_failed$/);
  expect(() => encryptObject(Buffer.alloc(40 * 1024 * 1024))).toThrow(/^integrity_failed$/);
});

it("rejects a tampered or oversize JWE and redacts key import failures", async () => {
  const token = await sealOffer(first.cert, { marker: "private" });
  const parts = token.split(".");
  for (let index = 0; index < parts.length; index++) {
    const changed = [...parts];
    const part = changed[index]!;
    changed[index] = (part[0] === "A" ? "B" : "A") + part.slice(1);
    await expect(openOffer(first.key, changed.join("."))).rejects.toThrow(/^integrity_failed$/);
  }
  for (const invalid of ["secret", token + "=", token + ".tail", "x".repeat(50_000)]) {
    await expect(openOffer(first.key, invalid)).rejects.toThrow(/^integrity_failed$/);
  }
  await expect(openOffer("private key text", token)).rejects.toThrow(/^integrity_failed$/);
  await expect(sealOffer("private certificate text", {})).rejects.toThrow(/^integrity_failed$/);
});

it("requires a bounded, unambiguous JSON object even when the peer encrypted a malformed value", async () => {
  const deep = Array.from({ length: 14 }).reduce<unknown>(v => ({ v }), "x");
  for (const value of [deep, null, [], "private", { grant: "a".repeat(32_768) }]) {
    await expect(sealOffer(first.cert, value)).rejects.toThrow(/^integrity_failed$/);
  }
  const header = { alg: "RSA-OAEP-256", enc: "A256GCM", typ: "aimp-file-offer+jwe" };
  for (const raw of ['{"x":1,"x":2}', '{"__proto__":1}', '["invalid"]']) {
    const token = await new CompactEncrypt(Buffer.from(raw)).setProtectedHeader(header)
      .encrypt(new X509Certificate(first.cert).publicKey);
    await expect(openOffer(first.key, token)).rejects.toThrow(/^integrity_failed$/);
  }
});

it("uses one plain data snapshot for a sealed offer and never invokes accessors",async()=>{
  let reads=0;
  const accessor={get nested(){reads++;return reads===1?{value:"ok"}:JSON.parse('{"constructor":"hidden"}')}};
  await expect(sealOffer(first.cert,accessor)).rejects.toThrow(/^integrity_failed$/);
  expect(reads).toBe(0);
  const slots=["safe"];
  Object.defineProperty(slots,"0",{get(){reads++;return "different"},enumerable:true});
  await expect(sealOffer(first.cert,{slots})).rejects.toThrow(/^integrity_failed$/);
  expect(reads).toBe(0);
  const value={name:"说明",entries:[null,true,2,{label:"ok"}]};
  expect(await openOffer(first.key,await sealOffer(first.cert,value))).toEqual(value);
});

it("enforces the same 12-level and 32 KiB wire bounds in both offer directions",async()=>{
  const nest=(n:number)=>Array.from({length:n}).reduce<unknown>(inner=>({inner}),"value");
  const boundary={x:"x".repeat(32768-8)};
  for(const value of [nest(12),boundary]){
    const token=await sealOffer(first.cert,value);
    expect(await openOffer(first.key,token)).toEqual(value);
  }
  for(const invalid of [nest(13),{x:boundary.x+"x"}])
    await expect(sealOffer(first.cert,invalid)).rejects.toThrow(/^integrity_failed$/);
});
