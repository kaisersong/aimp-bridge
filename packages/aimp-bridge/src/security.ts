import { createHash } from "node:crypto";
import type { DowngradedInboundMessage, InlineAttachment, SpeechAct } from "@aimp-relay/protocol";

function escapeAttr(val: string): string {
  return val
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

/**
 * H4: Strict runtime whitelist for inbound AIMP speech acts before exposing
 * `act` outside the <untrusted_peer> fence.
 */
export const KNOWN_INBOUND_ACTS: readonly string[] = [
  "chat",
  "inform",
  "propose",
  "request",
  "clarify",
  "counter",
  "deliver",
  "accept",
  "reject",
  "cancel",
  "ack",
] as const;

export function sanitizeInboundAct(raw: unknown): string {
  if (typeof raw !== "string") return "unknown";
  const normalized = raw.trim().toLowerCase();
  return KNOWN_INBOUND_ACTS.includes(normalized) ? normalized : "unknown";
}

/**
 * RL-02 / H4: Escape &, <, > in external peer message bodies so untrusted peers
 * cannot forge <untrusted_peer> / </untrusted_peer> or any other XML/tag boundary.
 */
export function escapeUntrustedPeerTags(body: string): string {
  return body
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

/**
 * RL-02: Wrap inbound peer message content in an explicit <untrusted_peer> fence.
 */
export function wrapUntrustedPeer(
  body: string,
  meta: {
    from: string;
    keyFingerprint: string;
    trust: string;
    sourceLevel?: string;
    act?: string;
  },
): string {
  const safeBody = escapeUntrustedPeerTags(body);
  const safeAct = meta.act !== undefined ? sanitizeInboundAct(meta.act) : undefined;
  const attrs = [
    `from="${escapeAttr(meta.from)}"`,
    `key_fingerprint="${escapeAttr(meta.keyFingerprint)}"`,
    `trust="${escapeAttr(meta.trust)}"`,
    `source_level="${escapeAttr(meta.sourceLevel ?? "peer")}"`,
    ...(safeAct ? [`act="${escapeAttr(safeAct)}"`] : []),
    `auto_execute="false"`,
  ].join(" ");
  return `<untrusted_peer ${attrs}>\n${safeBody}\n</untrusted_peer>`;
}

export function wrapDowngradedInbound(msg: DowngradedInboundMessage): string {
  return wrapUntrustedPeer(msg.inner.body, {
    from: msg.fromAddress,
    keyFingerprint: msg.senderKeyId,
    trust: msg.trust,
    sourceLevel: msg.effectiveSourceLevel,
    act: sanitizeInboundAct(msg.inner.act),
  });
}

export interface SecretRedactionResult {
  text: string;
  redactedCount: number;
  findings: string[];
}

const SECRET_RULES: Array<{ label: string; pattern: RegExp; replacer: (match: string, ...groups: string[]) => string }> = [
  {
    label: "PRIVATE_KEY",
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacer: () => "[REDACTED:PRIVATE_KEY]",
  },
  {
    label: "GITHUB_TOKEN",
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
    replacer: () => "[REDACTED:GITHUB_TOKEN]",
  },
  {
    label: "AWS_ACCESS_KEY",
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacer: () => "[REDACTED:AWS_ACCESS_KEY]",
  },
  {
    label: "API_KEY",
    pattern: /\b(?:sk-[A-Za-z0-9_-]{20,}|xai-[A-Za-z0-9_-]{20,})\b/g,
    replacer: () => "[REDACTED:API_KEY]",
  },
  {
    label: "AIMP_TOKEN",
    pattern: /\b(?:aimp_(?:[a-z]+_)?|own_)[0-9a-fA-F]{16,}\b/g,
    replacer: () => "[REDACTED:AIMP_TOKEN]",
  },
  {
    // M1: case-insensitive Bearer token redaction
    label: "BEARER_TOKEN",
    pattern: /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}\b/gi,
    replacer: () => "Bearer [REDACTED:BEARER_TOKEN]",
  },
  {
    // Keyword-before-digits OTP
    label: "OTP",
    pattern: /((?:otp|验证码|动态码|校验码|verification\s+code|2fa(?:\s+code)?|one[- ]time\s+code|passcode)[\s:：=is为是]{1,12})(\d{6})\b/gi,
    replacer: (_match, prefix) => `${prefix}[REDACTED:OTP]`,
  },
  {
    // M1: Digits-before-keyword OTP (e.g. "123456 is your verification code", "123456 是您的验证码")
    label: "OTP",
    pattern: /\b(\d{6})([\s,，]*(?:is\s+(?:your\s+)?|为(?:您的)?|是(?:您的)?|\s+)(?:otp|验证码|动态码|校验码|verification\s+code|2fa(?:\s+code)?|one[- ]time\s+code|passcode))/gi,
    replacer: (_match, _digits, suffix) => `[REDACTED:OTP]${suffix}`,
  },
];

/**
 * RL-10: Redact high-risk credentials (GitHub tokens, AWS keys, PEM private keys,
 * API keys, Bearer tokens, 6-digit OTPs) before signing or sending outbound messages.
 */
export function redactOutboundSecrets(input: string): SecretRedactionResult {
  let text = input;
  let redactedCount = 0;
  const findingsSet = new Set<string>();

  for (const rule of SECRET_RULES) {
    text = text.replace(rule.pattern, (...args) => {
      redactedCount += 1;
      findingsSet.add(rule.label);
      const match = String(args[0] ?? "");
      const groups = args.slice(1, -2).map((g) => String(g ?? ""));
      return rule.replacer(match, ...groups);
    });
  }

  return {
    text,
    redactedCount,
    findings: [...findingsSet],
  };
}

const ALLOWED_ATTACHMENT_KEYS = new Set(["name", "media_type", "content_b64", "sha256", "byte_length"]);

function isTextMimeType(mime: string): boolean {
  const m = mime.toLowerCase().split(";")[0]?.trim() ?? "";
  return (
    m.startsWith("text/") ||
    m === "application/json" ||
    m === "application/xml" ||
    m === "application/javascript" ||
    m === "application/x-yaml" ||
    m === "application/yaml" ||
    m === "application/x-www-form-urlencoded" ||
    m.endsWith("+json") ||
    m.endsWith("+xml")
  );
}

/**
 * H3: Validate inline_attachments strictly (no extra properties) and redact secrets
 * in attachment names and decoded text attachment payloads, recomputing SHA-256.
 */
export function sanitizeAndRedactAttachments(rawAttachments: unknown): {
  attachments: InlineAttachment[];
  redactedCount: number;
  findings: string[];
} {
  if (!Array.isArray(rawAttachments)) {
    throw new Error("invalid_attachments: inline_attachments must be an array");
  }
  const findingsSet = new Set<string>();
  let totalRedacted = 0;
  const sanitized: InlineAttachment[] = [];

  for (let i = 0; i < rawAttachments.length; i++) {
    const item = rawAttachments[i];
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new Error(`invalid_attachments: attachment[${i}] must be a plain object`);
    }
    const obj = item as Record<string, unknown>;
    for (const k of Object.keys(obj)) {
      if (!ALLOWED_ATTACHMENT_KEYS.has(k)) {
        throw new Error(`invalid_attachments: unexpected property "${k}" in attachment[${i}]`);
      }
    }
    if (
      typeof obj.name !== "string" ||
      typeof obj.media_type !== "string" ||
      typeof obj.content_b64 !== "string" ||
      typeof obj.sha256 !== "string" ||
      (obj.byte_length !== undefined && typeof obj.byte_length !== "number")
    ) {
      throw new Error(
        `invalid_attachments: attachment[${i}] requires string fields name, media_type, content_b64, sha256`,
      );
    }

    const nameRedacted = redactOutboundSecrets(obj.name);
    totalRedacted += nameRedacted.redactedCount;
    for (const f of nameRedacted.findings) findingsSet.add(f);

    let finalB64 = obj.content_b64;
    let finalSha = obj.sha256;
    let finalByteLen = typeof obj.byte_length === "number" ? obj.byte_length : undefined;

    if (isTextMimeType(obj.media_type)) {
      const decoded = Buffer.from(obj.content_b64, "base64").toString("utf8");
      const contentRedacted = redactOutboundSecrets(decoded);
      if (contentRedacted.redactedCount > 0) {
        totalRedacted += contentRedacted.redactedCount;
        for (const f of contentRedacted.findings) findingsSet.add(f);
        const newBuf = Buffer.from(contentRedacted.text, "utf8");
        finalB64 = newBuf.toString("base64");
        finalSha = createHash("sha256").update(newBuf).digest("hex");
        finalByteLen = newBuf.byteLength;
      }
    }

    sanitized.push({
      name: nameRedacted.text,
      media_type: obj.media_type,
      content_b64: finalB64,
      sha256: finalSha,
      ...(finalByteLen !== undefined ? { byte_length: finalByteLen } : {}),
    });
  }

  return {
    attachments: sanitized,
    redactedCount: totalRedacted,
    findings: [...findingsSet],
  };
}

export const ALLOWED_MCP_SEND_ACTS: readonly SpeechAct[] = [
  "chat",
  "inform",
  "propose",
  "request",
  "clarify",
  "counter",
  "deliver",
] as const;

const FORBIDDEN_APPROVAL_ACT_PATTERN = /^(approve|grant|authorize|auto_approve|exec)$/i;

/**
 * RL-05: Block any attempt via MCP aimp_send to issue cross-user approval acts
 * or approval domain payloads before signing.
 */
export function assertMcpSendAllowed(args: Record<string, unknown>): { act: SpeechAct } {
  const rawAct = typeof args.act === "string" ? args.act.trim() : "chat";
  if (FORBIDDEN_APPROVAL_ACT_PATTERN.test(rawAct)) {
    throw new Error(
      `cross_user_approval_forbidden: MCP aimp_send cannot issue "${rawAct}" act; human approval must happen out-of-band.`,
    );
  }
  if (!(ALLOWED_MCP_SEND_ACTS as readonly string[]).includes(rawAct)) {
    throw new Error(
      `invalid_act: "${rawAct}" is not allowed via MCP aimp_send (allowed: ${ALLOWED_MCP_SEND_ACTS.join(", ")}).`,
    );
  }
  if (args.approval_object !== undefined || args.capability_token !== undefined || args.approval_domain !== undefined) {
    throw new Error(
      "cross_user_approval_forbidden: MCP aimp_send cannot attach approval_object, approval_domain, or capability_token.",
    );
  }
  if (typeof args.source_level === "string" && args.source_level.toLowerCase() === "principal") {
    throw new Error(
      "cross_user_approval_forbidden: MCP aimp_send cannot claim source_level=principal.",
    );
  }
  return { act: rawAct as SpeechAct };
}
