import {
  computeApprovalObjectHash,
  randomHex,
  validateApprovalObject,
  verifyApprovalObjectHash,
  type ApprovalObject,
} from "@aimp-relay/protocol";
import type { BridgeStore, StoredApprovalCard } from "./store.ts";

export class NonInteractiveTtyError extends Error {
  constructor(message = "approve command requires an interactive TTY; non-interactive execution is forbidden") {
    super(message);
    this.name = "NonInteractiveTtyError";
  }
}

export interface DraftApprovalInput {
  approvalObject: ApprovalObject;
  triggerSource?: StoredApprovalCard["triggerSource"];
  ttlSeconds?: number;
}

export async function draftApprovalCard(
  store: BridgeStore,
  input: DraftApprovalInput,
): Promise<StoredApprovalCard> {
  const checked = validateApprovalObject(input.approvalObject);
  if (!checked.ok) {
    throw new Error(`Invalid 9-field ApprovalObject: ${checked.errors.join("; ")}`);
  }

  const objectHash = await computeApprovalObjectHash(checked.value);
  const nowMs = Date.now();
  const ttlMs = (input.ttlSeconds ?? 300) * 1000;

  const card: StoredApprovalCard = {
    id: `apr_${randomHex(8)}`,
    approvalObject: structuredClone(checked.value),
    objectHash,
    triggerSource: input.triggerSource ?? {},
    status: "pending",
    createdAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(nowMs + ttlMs).toISOString(),
  };

  const cards = store.loadApprovals();
  cards.push(card);
  store.saveApprovals(cards);
  return card;
}

export interface ExecuteApprovalOptions {
  isInteractiveTty: boolean;
  confirmedByHuman: boolean;
  nowMs?: number;
}

export interface ExecuteApprovalResult {
  ok: true;
  id: string;
  objectHash: string;
  consumedAt: string;
}

/**
 * Local human-only approval consumption:
 * 1. Rejects non-interactive TTY unconditionally.
 * 2. Enforces single-use atomic consumption (rejects already consumed/expired cards).
 * 3. Recomputes SHA-256("AIMP/1/approval" || 0x00 || JCS(A)) before approving.
 */
export async function consumeApprovalCard(
  store: BridgeStore,
  approvalId: string,
  opts: ExecuteApprovalOptions,
): Promise<ExecuteApprovalResult> {
  if (!opts.isInteractiveTty) {
    throw new NonInteractiveTtyError();
  }
  if (!opts.confirmedByHuman) {
    throw new Error("Approval not confirmed by human operator");
  }

  const cards = store.loadApprovals();
  const idx = cards.findIndex((c) => c.id === approvalId);
  if (idx < 0) {
    throw new Error(`Approval card not found: ${approvalId}`);
  }
  const card = cards[idx]!;
  if (card.status !== "pending") {
    throw new Error(`Approval card ${approvalId} is not pending (status=${card.status}); single-use consumption enforced`);
  }

  const nowMs = opts.nowMs ?? Date.now();
  if (nowMs > Date.parse(card.expiresAt)) {
    throw new Error(`Approval card ${approvalId} has expired`);
  }

  // Recompute 9-field hash before execution
  const hashMatches = await verifyApprovalObjectHash(card.approvalObject, card.objectHash);
  if (!hashMatches) {
    throw new Error(`Approval object hash mismatch for ${approvalId}; possible tampering detected`);
  }

  const consumedAt = new Date(nowMs).toISOString();
  cards[idx] = {
    ...card,
    status: "approved",
    consumedAt,
  };
  store.saveApprovals(cards);

  return {
    ok: true,
    id: card.id,
    objectHash: card.objectHash,
    consumedAt,
  };
}
