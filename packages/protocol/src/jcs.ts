/**
 * RFC 8785 JSON Canonicalization Scheme (JCS) + duplicate-key detection.
 * Portable across Cloudflare Workers and Node.js.
 */

const textEncoder = new TextEncoder();

export function utf8Bytes(str: string): Uint8Array<ArrayBuffer> {
  const encoded = textEncoder.encode(str);
  const copy = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  copy.set(encoded);
  return copy;
}

export function utf8ByteLength(str: string): number {
  return textEncoder.encode(str).byteLength;
}

/**
 * UTF-16 code unit lexicographical comparison per RFC 8785 §3.2.3.
 */
function compareUtf16(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) return ca - cb;
  }
  return a.length - b.length;
}

/**
 * RFC 8785 JCS canonicalization.
 * Rejects NaN, Infinity, -Infinity, and undefined values in arrays/top-level.
 * Omits object properties whose value is undefined (matching JSON.stringify).
 */
export function canonicalize(value: unknown): string {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "string") return JSON.stringify(value);
  if (t === "number") {
    if (!Number.isFinite(value as number)) {
      throw new Error("JCS cannot serialize non-finite number");
    }
    // RFC 8785 §3.2.2.3: -0 serializes as "0"; ECMAScript Number.prototype.toString matches ES6/JCS
    return Object.is(value, -0) ? "0" : String(value);
  }
  if (t !== "object") {
    throw new Error(`JCS cannot serialize value of type ${t}`);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => {
      if (item === undefined) {
        throw new Error("JCS array cannot contain undefined");
      }
      return canonicalize(item);
    });
    return "[" + items.join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort(compareUtf16);
  const parts = keys.map((k) => JSON.stringify(k) + ":" + canonicalize(obj[k]));
  return "{" + parts.join(",") + "}";
}

/**
 * Lightweight strict JSON scanner to detect duplicate object keys at any nesting level.
 * Used by Relay to reject ambiguous JSON envelopes before parsing.
 */
export function hasDuplicateJsonKeys(raw: string): boolean {
  let i = 0;
  const n = raw.length;

  function skipWs(): void {
    while (i < n) {
      const c = raw.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  }

  function parseString(): string {
    const start = i;
    i++; // skip opening "
    while (i < n) {
      const c = raw.charCodeAt(i);
      if (c === 0x5c) {
        // backslash escape
        i += 2;
      } else if (c === 0x22) {
        i++;
        return JSON.parse(raw.slice(start, i)) as string;
      } else {
        i++;
      }
    }
    throw new SyntaxError("Unterminated JSON string");
  }

  function parseValue(): boolean {
    skipWs();
    if (i >= n) throw new SyntaxError("Unexpected end of JSON");
    const c = raw[i];
    if (c === "{") {
      i++;
      skipWs();
      const seen = new Set<string>();
      if (raw[i] === "}") {
        i++;
        return false;
      }
      while (i < n) {
        skipWs();
        if (raw[i] !== '"') throw new SyntaxError("Expected string key");
        const key = parseString();
        if (seen.has(key)) return true;
        seen.add(key);
        skipWs();
        if (raw[i] !== ":") throw new SyntaxError("Expected :");
        i++;
        if (parseValue()) return true;
        skipWs();
        if (raw[i] === ",") {
          i++;
          continue;
        }
        if (raw[i] === "}") {
          i++;
          return false;
        }
        throw new SyntaxError("Expected , or }");
      }
      throw new SyntaxError("Unterminated object");
    }
    if (c === "[") {
      i++;
      skipWs();
      if (raw[i] === "]") {
        i++;
        return false;
      }
      while (i < n) {
        if (parseValue()) return true;
        skipWs();
        if (raw[i] === ",") {
          i++;
          continue;
        }
        if (raw[i] === "]") {
          i++;
          return false;
        }
        throw new SyntaxError("Expected , or ]");
      }
      throw new SyntaxError("Unterminated array");
    }
    if (c === '"') {
      parseString();
      return false;
    }
    // primitive (number, true, false, null)
    while (i < n && !/[\s,\]\}]/.test(raw[i]!)) {
      i++;
    }
    return false;
  }

  return parseValue();
}
