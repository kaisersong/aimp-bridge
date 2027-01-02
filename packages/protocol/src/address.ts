import { bloodNumber } from "./network-core.ts";
import type { FederatedAddress } from "./types.ts";

/**
 * Parse and normalize a federated address:
 *   <agent-name>@<handle>.<domain>
 * Example:
 *   mac-a@kai.kteam.cloud  <->  agent://kai.kteam.cloud/mac-a
 */
export function parseFederatedAddress(input: string): FederatedAddress {
  const trimmed = input.trim();
  const lowered=trimmed.length>254?"":trimmed.toLowerCase();
  const parts=bloodNumber("address_parts",lowered,trimmed.length);
  if ((parts & 255)===1) {
    const at=(parts>>>8)&255, dot=parts>>>16;
    const agentName=lowered.slice(0,at);
    return {
      raw:input, normalized:lowered, agentName,
      handle:lowered.slice(at+1,dot), domain:lowered.slice(dot+1),
      aimpUri:"agent://"+lowered.slice(at+1)+"/"+agentName,
    };
  }
  const status=parts&255;
  const [agentName,host=""]=lowered.split("@");
  const hostLabels=host.split(".");
  const handle=hostLabels[0]!;
  switch (status) {
    case 7: throw new Error(`Invalid federated address length: "${input}"`);
    case 2: throw new Error(`Invalid federated address syntax: "${input}"`);
    case 3: throw new Error(`Invalid agent-name "${agentName}" in address "${input}"`);
    case 4: throw new Error(`Reserved agent-name "${agentName}" is not allowed`);
    case 5: throw new Error(`Federated address host must be <handle>.<domain> (at least 3 labels): "${input}"`);
    case 6: throw new Error(`Reserved handle "${handle}" is not allowed`);
    default:
      if (status>=16 && status-16<hostLabels.length)
        throw new Error(`Invalid host label "${hostLabels[status-16]}" in address "${input}"`);
      throw Error("blood_invalid_address");
  }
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
  const slash=bloodNumber("address_uri",trimmed);
  if (slash===1) throw new Error(`Invalid AIMP agent URI: "${uri}"`);
  if (slash<=2) throw new Error(`Invalid AIMP agent URI structure: "${uri}"`);
  const host=trimmed.slice(8,slash);
  const agentName=trimmed.slice(slash+1);
  return parseFederatedAddress(`${agentName}@${host}`);
}

export function isSameOwner(addrA: string, addrB: string): boolean {
  const a = parseFederatedAddress(addrA);
  const b = parseFederatedAddress(addrB);
  return bloodNumber("same_owner",a.normalized,b.normalized)===1;
}
