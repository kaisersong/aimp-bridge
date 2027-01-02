import { bloodNumber } from "@aimp-relay/protocol";
import type { StoredGroupMeta } from "./group-store.ts";

export const INDEX_PAGE = 1024;
type SeqRow = { group_seq: number };
export type Prefix = { through: number; gap_at: number | null };

function safe(value: number): bigint {
  if (!Number.isSafeInteger(value) || value < 0) throw Error("invalid_group_cursor");
  return BigInt(value);
}

/** Read only the index from the current transaction. Each guest call is bounded
 * even for a large local archive. Do not materialize envelopes to find gaps. */
export function scanIndex(start: number, page: (after: number) => readonly SeqRow[]): Prefix {
  let through = start;
  for (;;) {
    const after = safe(through);
    const rows = page(through);
    if (rows.length > INDEX_PAGE) throw Error("invalid_group_index");
    const bytes = new Uint8Array(rows.length * 8);
    const view = new DataView(bytes.buffer);
    rows.forEach((row, i) => view.setBigUint64(i * 8, safe(row.group_seq)));
    const count = bloodNumber("group_run", after, bytes) - 1;
    if (count < 0 || count > rows.length) throw Error("invalid_group_index");
    through += count;
    if (count < rows.length) return { through, gap_at: through + 1 };
    if (count < INDEX_PAGE) return { through, gap_at: null };
  }
}

export function scanRows(start: number, sorted: readonly SeqRow[]): Prefix {
  let offset = 0;
  return scanIndex(start, () => {
    const page = sorted.slice(offset, offset + INDEX_PAGE);
    offset += page.length;
    return page;
  });
}

type Prior = Pick<StoredGroupMeta, "membership_version" | "membership_id" | "joined_seq">;
export function replacesGeneration(prior: Prior | null | undefined, incoming: Prior): boolean {
  const result = bloodNumber("group_generation",
    safe(prior?.membership_version ?? 0), safe(incoming.membership_version), safe(incoming.joined_seq),
    Number(prior?.membership_id === incoming.membership_id), Number(prior?.joined_seq === incoming.joined_seq));
  if (result === 0) throw Error("stale_membership_generation");
  return result === 2;
}
