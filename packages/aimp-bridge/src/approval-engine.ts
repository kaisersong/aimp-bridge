import {
  approvalSchema, bloodNumber, bloodReal,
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

  const approvalObject = checked.value;
  const triggerSource = structuredClone(input.triggerSource ?? {});
  const {ttlSeconds=approvalSchema.defaultSeconds}=input;
  const ttlMs=typeof ttlSeconds==="number"?ttlSeconds*1000:NaN;
  const objectHash = await computeApprovalObjectHash(approvalObject);
  const nowMs = Date.now();
  if(!bloodNumber("approval_lifetime",bloodReal(nowMs),bloodReal(ttlMs)))throw Error("invalid_approval_lifetime");

  const card: StoredApprovalCard = {
    id: `apr_${randomHex(8)}`,
    approvalObject,
    objectHash,
    triggerSource,
    status: "pending",
    createdAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(nowMs + ttlMs).toISOString(),
  };

  return store.updateApprovals(cards => {
    cards.push(card);
    return card;
  });
}

export interface ExecuteApprovalOptions {
  isInteractiveTty: boolean;
  confirmedByHuman: boolean;
  /** Exact local record displayed for this confirmation, when the TTY is separate. */
  displayedCard?: StoredApprovalCard;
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
  const operator = bloodNumber("approval_operator",
    Number(opts.isInteractiveTty === true), Number(opts.confirmedByHuman === true));
  if (operator === 1) throw new NonInteractiveTtyError();
  if (operator !== 0) throw Error("Approval not confirmed by human operator");
  const { nowMs, displayedCard } = opts;
  function check(cards: StoredApprovalCard[], expected: string | undefined, verified?: boolean) {
    const matches = cards.filter(c => c.id === approvalId);
    const card = matches[0];
    const at = nowMs ?? Date.now();
    const decision = bloodNumber("approval_use", matches.length,
      typeof card?.status === "string" ? card.status : "", Number(card?.consumedAt === undefined),
      bloodReal(Date.parse(card?.createdAt ?? "")), bloodReal(Date.parse(card?.expiresAt ?? "")),
      bloodReal(at), Number(expected === undefined || expected === JSON.stringify(card)),
      Number(verified !== undefined), Number(verified === true));
    if (decision === 3) throw Error("Approval card not found: " + approvalId);
    if (decision === 4) throw Error("Approval card " + approvalId + " is not uniquely pending; single-use consumption enforced");
    if (decision === 5) throw Error("Approval card " + approvalId + " has expired or has an invalid lifetime");
    if (decision === 6) throw Error("Approval card " + approvalId + " changed after confirmation");
    if (!card || decision !== (verified === undefined ? 1 : 2)) {
      throw Error("Approval object hash mismatch for " + approvalId + "; possible tampering detected");
    }
    return { card, at };
  }

  const { card } = check(store.loadApprovals(), JSON.stringify(displayedCard));
  const snapshot = JSON.stringify(card);
  const verified = await verifyApprovalObjectHash(card.approvalObject, card.objectHash);
  // No database or file lock spans an await. Re-read the whole list to
  // preserve other decisions made while the digest was being verified.
  const approved = store.updateApprovals(cards => {
    const current = check(cards, snapshot, verified);
    current.card.status = "approved";
    current.card.consumedAt = new Date(current.at).toISOString();
    return current.card;
  });
  return { ok:true, id:approved.id, objectHash:approved.objectHash, consumedAt:approved.consumedAt! };
}
