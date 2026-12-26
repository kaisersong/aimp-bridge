import type { FederatedAddress } from "./types.ts";

const AGENT_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const RESERVED_NAMES = new Set([
  "admin",
  "relay",
  "system",
  "support",
  "abuse",
  "postmaster",
  "security",
  "www",
  "api",
]);

/**
 * Parse and normalize a federated address:
 *   <agent-name>@<handle>.<domain>
 * Example:
 *   mac-a@kai.kteam.cloud  <->  agent://kai.kteam.cloud/mac-a
 */
export function parseFederatedAddress(input: string): FederatedAddress {
  const trimmed = input.trim();
  if (trimmed.length === 0 || trimmed.length > 254) {
    throw new Error(`Invalid federated address length: "${input}"`);
  }
  const lowered = trimmed.toLowerCase();
  const atIdx = lowered.indexOf("@");
  if (atIdx <= 0 || atIdx !== lowered.lastIndexOf("@")) {
    throw new Error(`Invalid federated address syntax: "${input}"`);
  }
  const agentName = lowered.slice(0, atIdx);
  const hostPart = lowered.slice(atIdx + 1);

  if (!AGENT_NAME_RE.test(agentName)) {
    throw new Error(`Invalid agent-name "${agentName}" in address "${input}"`);
  }
  if (RESERVED_NAMES.has(agentName)) {
    throw new Error(`Reserved agent-name "${agentName}" is not allowed`);
  }

  const hostLabels = hostPart.split(".");
  if (hostLabels.length < 3) {
    throw new Error(`Federated address host must be <handle>.<domain> (at least 3 labels): "${input}"`);
  }
  for (const label of hostLabels) {
    if (!LABEL_RE.test(label)) {
      throw new Error(`Invalid host label "${label}" in address "${input}"`);
    }
  }
  const handle = hostLabels[0]!;
  if (RESERVED_NAMES.has(handle)) {
    throw new Error(`Reserved handle "${handle}" is not allowed`);
  }
  const domain = hostLabels.slice(1).join(".");
  const normalized = `${agentName}@${handle}.${domain}`;
  const aimpUri = `agent://${handle}.${domain}/${agentName}`;

  return {
    raw: input,
    normalized,
    agentName,
    handle,
    domain,
    aimpUri,
  };
}

export function normalizeFederatedAddress(input: string): string {
  return parseFederatedAddress(input).normalized;
}

export function toAimpAgentUri(federatedAddress: string): string {
  return parseFederatedAddress(federatedAddress).aimpUri;
}

/**
 * Convert AIMP URI (agent://<handle>.<domain>/<agent-name>) to federated address.
 */
export function fromAimpAgentUri(uri: string): FederatedAddress {
  const trimmed = uri.trim();
  const prefix = "agent://";
  if (!trimmed.toLowerCase().startsWith(prefix)) {
    throw new Error(`Invalid AIMP agent URI: "${uri}"`);
  }
  const rest = trimmed.slice(prefix.length);
  const slashIdx = rest.indexOf("/");
  if (slashIdx <= 0 || slashIdx !== rest.lastIndexOf("/")) {
    throw new Error(`Invalid AIMP agent URI structure: "${uri}"`);
  }
  const host = rest.slice(0, slashIdx);
  const agentName = rest.slice(slashIdx + 1);
  return parseFederatedAddress(`${agentName}@${host}`);
}

export function isSameOwner(addrA: string, addrB: string): boolean {
  const a = parseFederatedAddress(addrA);
  const b = parseFederatedAddress(addrB);
  return a.handle === b.handle && a.domain === b.domain;
}
