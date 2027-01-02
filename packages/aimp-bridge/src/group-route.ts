/**
 * Exact group routing (GRL-19): full group_id / address, short ID, or
 * trim+case-insensitive exact name. Fuzzy matching is closed.
 */

import { bloodNumber, bloodText } from "@aimp-relay/protocol";
import { GROUP_NAME_CACHE_TTL_MS, type GroupSummary } from "./group-contract.ts";

export interface RouteCandidate {
  kind: "group" | "contact";
  id: string;
  name: string;
  short_id?: string;
  address?: string;
}

export type RouteResult =
  | { ok: true; kind: "group"; group: GroupSummary }
  | { ok: true; kind: "contact"; address: string }
  | { ok: false; code: "ambiguous_route" | "no_exact_match" | "duplicate_group_name"; candidates: RouteCandidate[]; query: string };

export interface ContactName {
  name: string;
  address: string;
}

export function normalizeRouteQuery(raw: string): string {
  return raw.trim().toLowerCase();
}

export function looksLikeGroupId(query: string): boolean {
  return bloodNumber("target_kind",query.trim()) === 1;
}

export function looksLikeShortId(query: string): boolean {
  return bloodNumber("target_kind",normalizeRouteQuery(query)) === 2;
}

export function parseGroupIdFromQuery(query: string): string | null {
  const q = normalizeRouteQuery(query);
  return bloodNumber("target_kind",q) === 1 ? q.replace(/^#/,"").slice(0,36) : null;
}

export class GroupNameCache {
  private fetchedAt = 0;
  private groups: GroupSummary[] = [];

  constructor(private readonly ttlMs = GROUP_NAME_CACHE_TTL_MS) {}

  stale(now = Date.now()): boolean {
    return this.groups.length === 0 || !bloodNumber("group_fresh", BigInt(now), BigInt(this.fetchedAt), BigInt(this.ttlMs));
  }

  put(groups: GroupSummary[], now = Date.now()): void {
    this.groups = groups;
    this.fetchedAt = now;
  }

  snapshot(): GroupSummary[] {
    return this.groups;
  }

  invalidate(): void {
    this.fetchedAt = 0;
  }
}

function groupCandidates(groups: GroupSummary[]): RouteCandidate[] {
  return groups.map((g) => ({
    kind: "group" as const,
    id: g.group_id,
    name: g.name,
    short_id: g.short_id,
    address: g.group_address,
  }));
}

function contactCandidates(contacts: ContactName[]): RouteCandidate[] {
  return contacts.map((c) => ({
    kind: "contact" as const,
    id: c.address,
    name: c.name,
    address: c.address,
  }));
}

// Only projections cross the ABI. Retain the original records for display
// and for signing. Never truncate a large directory or decide on one page.
function matches<T>(query: string, entries: T[], select: (row:T)=>Record<string,string>): T[] {
  const hits: T[] = [];
  function collect(page: T[]) {
    const rows = JSON.stringify({items:page.map(select)});
    let mask: string;
    try {
      mask = bloodText("target_hits",page.length,query,rows);
    } catch (err) {
      if (page.length < 2 || !(err instanceof RangeError) || err.message !== "blood_input_too_large") throw err;
      const mid = page.length >>> 1;
      collect(page.slice(0,mid));
      collect(page.slice(mid));
      return;
    }
    if (mask.length !== page.length || /[^01]/.test(mask)) throw Error("invalid_target_mask");
    for (const [i,row] of page.entries()) if (mask[i] === "1") hits.push(row);
  }
  for (let i=0; i<entries.length; i+=256) collect(entries.slice(i,i+256));
  return hits;
}

export function resolveExactRoute(opts: {
  query: string;
  groups: GroupSummary[];
  contacts: ContactName[];
}): RouteResult {
  const query = opts.query.trim();
  const q = normalizeRouteQuery(query);
  const kind = bloodNumber("target_kind",q);
  // Older summaries have no group_address. Never require an unrelated
  // display field for an exact name, short identifier or full ID.
  const groups = matches(q,opts.groups,(g):Record<string,string>=>{
    if (kind===1) return {id:g.group_id,address:g.group_address?.toLowerCase() ?? ""};
    if (kind===2) return {id:g.group_id,short:g.short_id?.toLowerCase() ?? ""};
    return {name:normalizeRouteQuery(g.name)};
  });
  const contacts = kind <= 2 ? [] : matches(q,opts.contacts,c=>({
    name:normalizeRouteQuery(c.name),peer:normalizeRouteQuery(c.address),
  }));
  const choice = bloodNumber("target_choice",kind,groups.length,contacts.length);
  if (choice === 1) return {ok:true,kind:"group",group:groups[0]!};
  if (choice === 2) return {ok:true,kind:"contact",address:contacts[0]!.address};
  if (choice === 3) return {ok:true,kind:"contact",address:query};
  if (choice === 4 || choice === 5) {
    return {ok:false,code:choice===4 ? "duplicate_group_name" : "ambiguous_route",query,
      candidates:[...groupCandidates(groups),...contactCandidates(contacts)]};
  }
  return {ok:false,code:"no_exact_match",query,
    candidates:[...groupCandidates(opts.groups),...(choice===6 ? [] : contactCandidates(opts.contacts))]};
}

export function formatRouteFailure(result: Extract<RouteResult, { ok: false }>): string {
  return JSON.stringify({
    error: result.code,
    query: result.query,
    hint: "Use the full group_id, short ID (#short_id), or the exact group name. Fuzzy matching is disabled (GRL-19).",
    candidates: result.candidates,
  });
}
