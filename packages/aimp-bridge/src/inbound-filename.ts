/**
 * 入站附件文件名清洗：对端提供的文件名一律视为不可信数据。
 * 只输出单个安全的 basename，杜绝路径穿越、绝对路径、空字节、控制字符、
 * 目录分隔符、Windows 保留设备名与超长文件名。
 */
import { bloodNumber, bloodText } from "@aimp-relay/protocol";

export const INBOUND_FILENAME_FALLBACK = "attachment";
export const INBOUND_FILENAME_MAX_BYTES = 255;

// Node supplies Unicode normalization. Each input fits a full wire envelope.
// The fallback is untrusted too, even when the caller supplies it explicitly.
function normalized(input: unknown): string {
  if (typeof input !== "string" || input.length > 262144) return "";
  const nfc = input.normalize("NFC");
  return Buffer.byteLength(nfc) <= 262144 ? nfc : "";
}

export function sanitizeInboundAttachmentFilename(input: unknown, fallback = INBOUND_FILENAME_FALLBACK): string {
  return bloodText("inbound_name", INBOUND_FILENAME_MAX_BYTES, normalized(input), normalized(fallback));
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
      ...(typeof obj.sha256 === "string" && obj.sha256.length === 64 && bloodNumber("file_hash", obj.sha256) ? { sha256: obj.sha256.toLowerCase() } : {}),
    });
  }
  return views;
}
