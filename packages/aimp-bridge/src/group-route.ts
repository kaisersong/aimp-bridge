/**
 * Exact group routing (GRL-19): full group_id / address, short ID, or
 * trim+case-insensitive exact name. Fuzzy matching is closed.
 */

import {
  deriveShortGroupId,
  validateGroupId,
  validateShortGroupId,
} from "@aimp-relay/protocol";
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
  const q = query.trim();
  const bare = q.startsWith("#") ? q.slice(1) : q;
  if (validateGroupId(bare)) return true;
  const at = bare.toLowerCase().indexOf("@groups.");
  if (at > 0 && validateGroupId(bare.slice(0, at))) return true;
  return false;
}

export function looksLikeShortId(query: string): boolean {
  const bare = (query.trim().startsWith("#") ? query.trim().slice(1) : query.trim()).toLowerCase();
  if (validateShortGroupId(bare)) return true;
  // Spec display form: grp_xxxx (prefix of the 128-bit id, not a full group_id)
  if (/^grp_[0-9a-f]{4,31}$/.test(bare)) return true;
  return false;
}

export function parseGroupIdFromQuery(query: string): string | null {
  const bare = (query.trim().startsWith("#") ? query.trim().slice(1) : query.trim()).toLowerCase();
  if (validateGroupId(bare)) return bare;
  const at = bare.indexOf("@groups.");
  if (at > 0 && validateGroupId(bare.slice(0, at))) return bare.slice(0, at);
  return null;
}

export class GroupNameCache {
  private fetchedAt = 0;
  private groups: GroupSummary[] = [];

  constructor(private readonly ttlMs = GROUP_NAME_CACHE_TTL_MS) {}

  stale(now = Date.now()): boolean {
    return this.groups.length === 0 || now - this.fetchedAt > this.ttlMs;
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

function shortIdMatches(group: GroupSummary, queryBare: string): boolean {
  const short = group.short_id.toLowerCase();
  if (short === queryBare) return true;
  if (`#${short}` === `#${queryBare}`) return true;
  try {
    if (deriveShortGroupId(group.group_id) === queryBare) return true;
  } catch { /* ignore invalid ids in cache */ }
  if (queryBare.startsWith("grp_") && group.group_id.startsWith(queryBare) && queryBare.length < group.group_id.length) {
    return true;
  }
  return false;
}

export function resolveExactRoute(opts: {
  query: string;
  groups: GroupSummary[];
  contacts: ContactName[];
}): RouteResult {
  const raw = opts.query.trim();
  const norm = normalizeRouteQuery(raw);
  const bare = norm.startsWith("#") ? norm.slice(1) : norm;

  const fullId = parseGroupIdFromQuery(raw);
  if (fullId) {
    const hit = opts.groups.find((g) => g.group_id === fullId || g.group_address.toLowerCase() === norm);
    if (hit) return { ok: true, kind: "group", group: hit };
    return { ok: false, code: "no_exact_match", candidates: groupCandidates(opts.groups), query: raw };
  }

  if (looksLikeShortId(raw)) {
    const hits = opts.groups.filter((g) => shortIdMatches(g, bare));
    if (hits.length === 1) return { ok: true, kind: "group", group: hits[0]! };
    if (hits.length > 1) {
      return { ok: false, code: "ambiguous_route", candidates: groupCandidates(hits), query: raw };
    }
    return { ok: false, code: "no_exact_match", candidates: groupCandidates(opts.groups), query: raw };
  }

  const nameHits = opts.groups.filter((g) => normalizeRouteQuery(g.name) === norm);
  const contactHits = opts.contacts.filter((c) =>
    normalizeRouteQuery(c.name) === norm || normalizeRouteQuery(c.address) === norm,
  );

  if (nameHits.length > 1) {
    return {
      ok: false,
      code: "duplicate_group_name",
      candidates: [...groupCandidates(nameHits), ...contactCandidates(contactHits)],
      query: raw,
    };
  }
  if (nameHits.length === 1 && contactHits.length > 0) {
    return {
      ok: false,
      code: "ambiguous_route",
      candidates: [...groupCandidates(nameHits), ...contactCandidates(contactHits)],
      query: raw,
    };
  }
  if (nameHits.length === 1) return { ok: true, kind: "group", group: nameHits[0]! };
  if (contactHits.length === 1) return { ok: true, kind: "contact", address: contactHits[0]!.address };
  if (contactHits.length > 1) {
    return { ok: false, code: "ambiguous_route", candidates: contactCandidates(contactHits), query: raw };
  }

  // Federated 1:1 address with no group-name collision stays on the existing peer path.
  if (raw.includes("@") && !raw.toLowerCase().includes("@groups.")) {
    return { ok: true, kind: "contact", address: raw };
  }

  return {
    ok: false,
    code: "no_exact_match",
    candidates: [...groupCandidates(opts.groups), ...contactCandidates(opts.contacts)],
    query: raw,
  };
}

export function formatRouteFailure(result: Extract<RouteResult, { ok: false }>): string {
  return JSON.stringify({
    error: result.code,
    query: result.query,
    hint: "Use the full group_id, short ID (#short_id), or the exact group name. Fuzzy matching is disabled (GRL-19).",
    candidates: result.candidates,
  });
}
