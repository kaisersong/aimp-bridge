/**
 * 入站附件文件名清洗：对端提供的文件名一律视为不可信数据。
 * 只输出单个安全的 basename，杜绝路径穿越、绝对路径、空字节、控制字符、
 * 目录分隔符、Windows 保留设备名与超长文件名。
 */
export const INBOUND_FILENAME_FALLBACK = "attachment";
export const INBOUND_FILENAME_MAX_BYTES = 255;

const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[1-9\u00b9\u00b2\u00b3]|lpt[1-9\u00b9\u00b2\u00b3])$/i;
// C0/C1 控制字符、DEL、Unicode 双向控制符、零宽与行/段分隔符
const UNSAFE_CHARS = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]/gu;
const WINDOWS_FORBIDDEN = /[<>:"|?*]/g;

function utf8Length(value: string): number {
  return Buffer.byteLength(value, "utf8");
}

function truncateUtf8(value: string, maxBytes: number): string {
  if (maxBytes <= 0) return "";
  let out = "";
  let used = 0;
  for (const ch of value) {
    const size = utf8Length(ch);
    if (used + size > maxBytes) break;
    out += ch;
    used += size;
  }
  return out;
}

function splitExtension(name: string): { stem: string; ext: string } {
  const dot = name.lastIndexOf(".");
  // 扩展名过长或为空时不视为扩展名，避免截断后只剩扩展名
  if (dot <= 0 || dot === name.length - 1) return { stem: name, ext: "" };
  const ext = name.slice(dot);
  if (utf8Length(ext) > 32) return { stem: name, ext: "" };
  return { stem: name.slice(0, dot), ext };
}

export function sanitizeInboundAttachmentFilename(input: unknown, fallback = INBOUND_FILENAME_FALLBACK): string {
  if (typeof input !== "string") return fallback;
  let name = input.normalize("NFC").replace(UNSAFE_CHARS, "");
  // 统一分隔符后只取最后一段（basename），同时覆盖 ../、..\\、绝对路径与 UNC 路径
  const segments = name.split(/[\\/]+/).map((s) => s.trim()).filter((s) => s.length > 0);
  name = segments.length > 0 ? segments[segments.length - 1]! : "";
  name = name.replace(WINDOWS_FORBIDDEN, "_");
  // 去掉首尾的点与空白（"."、".."、"... "、Windows 尾随点/空格）
  name = name.replace(/^[.\s]+/, "").replace(/[.\s]+$/, "");
  if (!name || /^\.+$/.test(name)) return fallback;

  const firstSegment = (name.split(".")[0] ?? "").trim();
  if (WINDOWS_RESERVED.test(firstSegment) || WINDOWS_RESERVED.test(name)) {
    name = "_" + name;
  }

  if (utf8Length(name) > INBOUND_FILENAME_MAX_BYTES) {
    const parts = splitExtension(name);
    const budget = INBOUND_FILENAME_MAX_BYTES - utf8Length(parts.ext);
    let truncatedStem = truncateUtf8(parts.stem, budget).replace(/[.\s]+$/, "");
    if (!truncatedStem) truncatedStem = truncateUtf8(fallback, budget) || "a";
    name = truncatedStem + parts.ext;
  }
  return name || fallback;
}

export interface InboundAttachmentNameView {
  name: string;
  safe_name: string;
  name_sanitized: boolean;
  media_type?: string;
  byte_length?: number;
  sha256?: string;
}

/** 入站内联附件的只读视图：保留原始名用于审计，同时给出可安全落盘的 safe_name。 */
export function describeInboundAttachments(raw: unknown): InboundAttachmentNameView[] {
  if (!Array.isArray(raw)) return [];
  const views: InboundAttachmentNameView[] = [];
  for (const item of raw) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    const original = typeof obj.name === "string" ? obj.name : "";
    const safe = sanitizeInboundAttachmentFilename(obj.name);
    views.push({
      name: original,
      safe_name: safe,
      name_sanitized: safe !== original,
      ...(typeof obj.media_type === "string" ? { media_type: obj.media_type } : {}),
      ...(typeof obj.byte_length === "number" ? { byte_length: obj.byte_length } : {}),
      ...(typeof obj.sha256 === "string" && /^[a-f0-9]{64}$/i.test(obj.sha256) ? { sha256: obj.sha256.toLowerCase() } : {}),
    });
  }
  return views;
}
