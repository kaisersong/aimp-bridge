import { bloodNumber, displayActs, displayPeerAct, outboundActs, peerDisplay, quotePeerBody, readInlineAttachment } from "@aimp-relay/protocol";
import { scrub } from "./redaction.ts";
import { createHash } from "node:crypto";
import type { DowngradedInboundMessage, InlineAttachment, SpeechAct } from "@aimp-relay/protocol";

export const KNOWN_INBOUND_ACTS: readonly string[] = displayActs;
export const sanitizeInboundAct = displayPeerAct;
export const escapeUntrustedPeerTags = quotePeerBody;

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
  return peerDisplay(meta.act === undefined ? 0 : 3, body, meta);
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

/** RL-10. The private guest selects exact replacement spans and labels. */
export function redactOutboundSecrets(input: string): SecretRedactionResult {
  return scrub(input);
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

  let totalBytes = 0;
  for (let i = 0; i < rawAttachments.length; i++) {
    const input = readInlineAttachment(rawAttachments[i], i, totalBytes);
    if (!input.ok) throw new Error("invalid_attachments: " + input.reason);
    totalBytes += input.decoded.byteLength;
    const obj = input.attachment;
    const nameRedacted = redactOutboundSecrets(obj.name);
    totalRedacted += nameRedacted.redactedCount;
    for (const f of nameRedacted.findings) findingsSet.add(f);

    let finalB64 = obj.content_b64;
    let finalSha = obj.sha256;
    let finalByteLen = typeof obj.byte_length === "number" ? obj.byte_length : undefined;

    if (input.text) {
      let decoded: string;
      try {
        decoded = new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(input.decoded);
      } catch {
        throw Error(`invalid_attachments: attachment[${i}] has invalid UTF-8 text`);
      }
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

export const ALLOWED_MCP_SEND_ACTS: readonly SpeechAct[] = outboundActs;

/**
 * RL-05: Block any attempt via MCP aimp_send to issue cross-user approval acts
 * or approval domain payloads before signing.
 */
export function assertMcpSendAllowed(args: Record<string, unknown>): { act: SpeechAct } {
  const rawAct = typeof args.act === "string" ? args.act.trim() : "chat";
  const gate=bloodNumber("mcp_act",rawAct.slice(0,64),
    Number(args.approval_object !== undefined || args.capability_token !== undefined || args.approval_domain !== undefined),
    Number(typeof args.source_level === "string" && args.source_level.toLowerCase() === "principal"));
  if (gate === 1) {
    throw new Error(
      `cross_user_approval_forbidden: MCP aimp_send cannot issue "${rawAct}" act; human approval must happen out-of-band.`,
    );
  }
  if (gate === 2) {
    throw new Error(
      `invalid_act: "${rawAct}" is not allowed via MCP aimp_send (allowed: ${ALLOWED_MCP_SEND_ACTS.join(", ")}).`,
    );
  }
  if (gate === 3) {
    throw new Error(
      "cross_user_approval_forbidden: MCP aimp_send cannot attach approval_object, approval_domain, or capability_token.",
    );
  }
  if (gate !== 5) {
    throw new Error(
      "cross_user_approval_forbidden: MCP aimp_send cannot claim source_level=principal.",
    );
  }
  return { act: rawAct as SpeechAct };
}
