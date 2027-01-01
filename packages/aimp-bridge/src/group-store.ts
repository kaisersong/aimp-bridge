/**
 * Per-group durable store (GRL-04 / GRL-08 / GRL-12 / GRL-16).
 * Independent of inbox.json. Prefers node:sqlite; falls back to per-group shards.
 */

import { createRequire } from "node:module";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import type { GroupEnvelope, GroupReceipt, GroupRoster } from "@aimp-relay/protocol";
import type {
  GroupBrakeReason,
  GroupStatus,
  GroupSummary,
  GroupWakeBudgetState,
  GroupWakeMode,
} from "./group-contract.ts";

type Sqlite = typeof import("node:sqlite");
const sqlite = (() => {
  try {
    return (createRequire(import.meta.url)("node:sqlite") as Sqlite).DatabaseSync;
  } catch {
    return undefined;
  }
})();

export interface StoredGroupMessage {
  group_id: string;
  group_seq: number;
  membership_id: string;
  sender_membership_id: string;
  sender_agent: string;
  mentions: string[];
  body: string;
  envelope: GroupEnvelope;
  receipt: GroupReceipt;
  received_at: string;
}

export interface StoredGroupMeta {
  group_id: string;
  membership_id: string;
  short_id: string;
  name: string;
  group_address: string;
  joined_seq: number;
  membership_version: number;
  wake_mode: GroupWakeMode;
  brake_paused: boolean;
  status: GroupStatus;
  member_count: number;
  wake_budget_state: GroupWakeBudgetState;
  last_seq: number;
  roster_json: string | null;
}

export interface GroupDiagnostic {
  at: string;
  group_id: string | null;
  reason: GroupBrakeReason | string;
  detail: Record<string, unknown>;
}

export interface PurgedMembership {
  group_id: string;
  membership_id: string;
  reason: string;
  purged_at: string;
}

interface ShardFile {
  meta: StoredGroupMeta | null;
  messages: StoredGroupMessage[];
  acked_seq: number;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS group_meta (
  group_id TEXT PRIMARY KEY,
  membership_id TEXT NOT NULL,
  short_id TEXT NOT NULL,
  name TEXT NOT NULL,
  group_address TEXT NOT NULL,
  joined_seq INTEGER NOT NULL,
  membership_version INTEGER NOT NULL,
  wake_mode TEXT NOT NULL,
  brake_paused INTEGER NOT NULL,
  status TEXT NOT NULL,
  member_count INTEGER NOT NULL,
  wake_budget_state TEXT NOT NULL,
  last_seq INTEGER NOT NULL,
  roster_json TEXT
);
CREATE TABLE IF NOT EXISTS group_messages (
  group_id TEXT NOT NULL,
  group_seq INTEGER NOT NULL,
  membership_id TEXT NOT NULL,
  sender_membership_id TEXT NOT NULL,
  sender_agent TEXT NOT NULL,
  mentions_json TEXT NOT NULL,
  body TEXT NOT NULL,
  envelope_json TEXT NOT NULL,
  receipt_json TEXT NOT NULL,
  received_at TEXT NOT NULL,
  PRIMARY KEY (group_id, group_seq)
);
CREATE TABLE IF NOT EXISTS group_cursors (
  group_id TEXT NOT NULL,
  membership_id TEXT NOT NULL,
  acked_seq INTEGER NOT NULL,
  PRIMARY KEY (group_id, membership_id)
);
CREATE TABLE IF NOT EXISTS group_purged (
  group_id TEXT NOT NULL,
  membership_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  purged_at TEXT NOT NULL,
  PRIMARY KEY (group_id, membership_id)
);
CREATE TABLE IF NOT EXISTS group_wake_local (
  group_id TEXT NOT NULL,
  group_seq INTEGER NOT NULL,
  membership_id TEXT NOT NULL,
  granted INTEGER NOT NULL,
  consumed INTEGER NOT NULL DEFAULT 0,
  reason TEXT,
  at_ms INTEGER NOT NULL,
  PRIMARY KEY (group_id, group_seq, membership_id)
);
CREATE TABLE IF NOT EXISTS group_diagnostics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  group_id TEXT,
  reason TEXT NOT NULL,
  detail_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS group_send_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  group_id TEXT NOT NULL,
  at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS group_roster_pins (
  group_id TEXT NOT NULL,
  membership_id TEXT NOT NULL,
  agent_address TEXT NOT NULL,
  key_fingerprint TEXT NOT NULL,
  membership_version INTEGER NOT NULL,
  PRIMARY KEY (group_id, membership_id)
);
`;

function atomicWrite(filePath: string, data: unknown): void {
  const temp = filePath + ".tmp";
  writeFileSync(temp, JSON.stringify(data, null, 2) + "\n", { mode: 0o600 });
  renameSync(temp, filePath);
}

export class GroupStore {
  readonly dataDir: string;
  readonly groupsDir: string;
  private readonly dbFile: string;

  constructor(dataDir: string) {
    this.dataDir = dataDir;
    this.groupsDir = join(dataDir, "groups");
    this.dbFile = join(dataDir, "groups.sqlite");
  }

  private ensureDir(): void {
    if (!existsSync(this.groupsDir)) mkdirSync(this.groupsDir, { recursive: true, mode: 0o700 });
  }

  get sqliteAvailable(): boolean {
    return Boolean(sqlite);
  }

  private withDb<T>(work: (db: DatabaseSync) => T): T {
    if (!sqlite) throw new Error("group_sqlite_unavailable");
    this.ensureDir();
    if (!existsSync(this.dbFile)) {
      writeFileSync(this.dbFile, "", { mode: 0o600 });
    }
    if (process.platform !== "win32") chmodSync(this.dbFile, 0o600);
    const db = new sqlite(this.dbFile);
    try {
      db.exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;");
      db.exec(SCHEMA);
      db.exec("BEGIN IMMEDIATE");
      try {
        const result = work(db);
        db.exec("COMMIT");
        return result;
      } catch (error) {
        try { db.exec("ROLLBACK"); } catch { /* close anyway */ }
        throw error;
      }
    } finally {
      db.close();
    }
  }

  private shardPath(groupId: string): string {
    return join(this.groupsDir, `${groupId}.json`);
  }

  private readShard(groupId: string): ShardFile {
    const path = this.shardPath(groupId);
    if (!existsSync(path)) return { meta: null, messages: [], acked_seq: 0 };
    return JSON.parse(readFileSync(path, "utf8")) as ShardFile;
  }

  private writeShard(groupId: string, shard: ShardFile): void {
    this.ensureDir();
    atomicWrite(this.shardPath(groupId), shard);
  }

  private purgedPath(): string {
    return join(this.groupsDir, "purged.json");
  }

  private diagPath(): string {
    return join(this.groupsDir, "diagnostics.json");
  }

  upsertMeta(meta: StoredGroupMeta): void {
    if (sqlite) {
      this.withDb((db) => {
        if (db.prepare("SELECT 1 FROM group_purged WHERE group_id=? AND membership_id=?")
          .get(meta.group_id, meta.membership_id)) throw new Error("group_purged_generation");
        const previous = db.prepare("SELECT membership_id, membership_version FROM group_meta WHERE group_id=?")
          .get(meta.group_id);
        if (previous && Number(previous.membership_version) > meta.membership_version) {
          throw new Error("stale_membership_generation");
        }
        if (previous && previous.membership_id !== meta.membership_id) {
          this.deleteGeneration(db, meta.group_id, String(previous.membership_id), "rejoined", new Date().toISOString());
        }
        db.prepare(`INSERT INTO group_meta (
          group_id, membership_id, short_id, name, group_address, joined_seq, membership_version,
          wake_mode, brake_paused, status, member_count, wake_budget_state, last_seq, roster_json
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(group_id) DO UPDATE SET
          membership_id=excluded.membership_id, short_id=excluded.short_id, name=excluded.name,
          group_address=excluded.group_address, joined_seq=excluded.joined_seq,
          membership_version=excluded.membership_version, wake_mode=excluded.wake_mode,
          brake_paused=excluded.brake_paused, status=excluded.status, member_count=excluded.member_count,
          wake_budget_state=excluded.wake_budget_state, last_seq=excluded.last_seq,
          roster_json=excluded.roster_json`).run(
          meta.group_id, meta.membership_id, meta.short_id, meta.name, meta.group_address,
          meta.joined_seq, meta.membership_version, meta.wake_mode, meta.brake_paused ? 1 : 0,
          meta.status, meta.member_count, meta.wake_budget_state, meta.last_seq, meta.roster_json,
        );
        const cursor = db.prepare("SELECT acked_seq FROM group_cursors WHERE group_id=? AND membership_id=?")
          .get(meta.group_id, meta.membership_id) as { acked_seq: number } | undefined;
        if (!cursor) {
          db.prepare("INSERT INTO group_cursors (group_id, membership_id, acked_seq) VALUES (?,?,?)")
            .run(meta.group_id, meta.membership_id, meta.joined_seq);
        }
      });
      return;
    }
    let shard = this.readShard(meta.group_id);
    if (this.isPurged(meta.group_id, meta.membership_id)) throw new Error("group_purged_generation");
    if (shard.meta && shard.meta.membership_version > meta.membership_version) throw new Error("stale_membership_generation");
    if (shard.meta && shard.meta.membership_id !== meta.membership_id) {
      this.purge(meta.group_id, shard.meta.membership_id, "rejoined");
      shard = this.readShard(meta.group_id);
    }
    shard.meta = meta;
    if (!shard.acked_seq) shard.acked_seq = meta.joined_seq;
    this.writeShard(meta.group_id, shard);
  }

  loadMeta(groupId: string): StoredGroupMeta | null {
    if (sqlite) {
      return this.withDb((db) => {
        const row = db.prepare("SELECT * FROM group_meta WHERE group_id=?").get(groupId) as Record<string, unknown> | undefined;
        return row ? rowToMeta(row) : null;
      });
    }
    return this.readShard(groupId).meta;
  }

  listMeta(): StoredGroupMeta[] {
    if (sqlite) {
      return this.withDb((db) => {
        const rows = db.prepare("SELECT * FROM group_meta").all() as Record<string, unknown>[];
        return rows.map(rowToMeta);
      });
    }
    if (!existsSync(this.groupsDir)) return [];
    return readdirSync(this.groupsDir)
      .filter((f) => f.startsWith("grp_") && f.endsWith(".json"))
      .map((f) => this.readShard(f.slice(0, -5)).meta)
      .filter((m): m is StoredGroupMeta => Boolean(m));
  }

  /**
   * Insert a verified message. Returns true if newly stored, false if duplicate.
   * Duplicate (group_id, group_seq) is a no-op (GRL-08).
   */
  insertMessage(msg: StoredGroupMessage): boolean {
    if (this.isPurged(msg.group_id, msg.membership_id)) {
      throw new Error("group_purged_generation");
    }
    if (sqlite) {
      return this.withDb((db) => {
        this.checkGeneration(db, msg.group_id, msg.membership_id);
        const existing = db.prepare("SELECT group_seq FROM group_messages WHERE group_id=? AND group_seq=?")
          .get(msg.group_id, msg.group_seq);
        if (existing) return false;
        db.prepare(`INSERT INTO group_messages (
          group_id, group_seq, membership_id, sender_membership_id, sender_agent,
          mentions_json, body, envelope_json, receipt_json, received_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?)`).run(
          msg.group_id, msg.group_seq, msg.membership_id, msg.sender_membership_id, msg.sender_agent,
          JSON.stringify(msg.mentions), msg.body, JSON.stringify(msg.envelope), JSON.stringify(msg.receipt),
          msg.received_at,
        );
        return true;
      });
    }
    const shard = this.readShard(msg.group_id);
    if (shard.meta && shard.meta.membership_id !== msg.membership_id) throw new Error("stale_membership_generation");
    if (shard.messages.some((m) => m.group_seq === msg.group_seq)) return false;
    shard.messages.push(msg);
    shard.messages.sort((a, b) => a.group_seq - b.group_seq);
    this.writeShard(msg.group_id, shard);
    return true;
  }

  /** Called only after verifying both signatures and the current roster.
   * No fast path if a crash left an unresolved gap or an old generation. */
  fullyIndexed(groupId: string, membership: string, seq: number, envelope: GroupEnvelope, receipt: GroupReceipt): boolean {
    if (!sqlite) return false;
    return this.withDb(db => {
      const row = db.prepare(`SELECT m.envelope_json, m.receipt_json FROM group_messages m
        JOIN group_meta g ON g.group_id=m.group_id AND g.membership_id=m.membership_id
        JOIN group_cursors c ON c.group_id=m.group_id AND c.membership_id=m.membership_id
        WHERE m.group_id=? AND m.membership_id=? AND m.group_seq=?
          AND c.acked_seq >= g.last_seq AND c.acked_seq >= m.group_seq`).get(groupId, membership, seq);
      return row?.envelope_json === JSON.stringify(envelope) && row.receipt_json === JSON.stringify(receipt);
    });
  }

  countMessages(groupId: string): number {
    if (sqlite) {
      return this.withDb((db) => {
        const row = db.prepare("SELECT COUNT(*) AS n FROM group_messages WHERE group_id=?").get(groupId) as { n: number };
        return Number(row.n);
      });
    }
    return this.readShard(groupId).messages.length;
  }

  loadMessages(groupId: string): StoredGroupMessage[] {
    if (sqlite) {
      return this.withDb((db) => {
        const rows = db.prepare("SELECT * FROM group_messages WHERE group_id=? ORDER BY group_seq ASC")
          .all(groupId) as Record<string, unknown>[];
        return rows.map(rowToMessage);
      });
    }
    return [...this.readShard(groupId).messages].sort((a, b) => a.group_seq - b.group_seq);
  }

  hasSeq(groupId: string, seq: number): boolean {
    if (sqlite) {
      return this.withDb((db) => Boolean(
        db.prepare("SELECT 1 AS ok FROM group_messages WHERE group_id=? AND group_seq=?").get(groupId, seq),
      ));
    }
    return this.readShard(groupId).messages.some((m) => m.group_seq === seq);
  }

  maxSeq(groupId: string): number {
    if (sqlite) {
      return this.withDb((db) => {
        const row = db.prepare("SELECT MAX(group_seq) AS n FROM group_messages WHERE group_id=?").get(groupId) as { n: number | null };
        return Number(row.n ?? 0);
      });
    }
    const msgs = this.readShard(groupId).messages;
    return msgs.reduce((m, x) => Math.max(m, x.group_seq), 0);
  }

  /**
   * Advance the contiguous cursor only through unbroken seqs (GRL-10).
   * Never skips a hole.
   */
  advanceContiguousCursor(groupId: string, membershipId: string, joinedSeq: number): number {
    const start = this.loadAckedSeq(groupId, membershipId, joinedSeq);
    let next = start;
    while (this.hasSeq(groupId, next + 1)) next += 1;
    if (next !== start) this.saveAckedSeq(groupId, membershipId, next);
    return next;
  }

  loadAckedSeq(groupId: string, membershipId: string, joinedSeq: number): number {
    if (sqlite) {
      return this.withDb((db) => {
        const row = db.prepare("SELECT acked_seq FROM group_cursors WHERE group_id=? AND membership_id=?")
          .get(groupId, membershipId) as { acked_seq: number } | undefined;
        return row ? Number(row.acked_seq) : joinedSeq;
      });
    }
    const shard = this.readShard(groupId);
    return shard.acked_seq || joinedSeq;
  }

  saveAckedSeq(groupId: string, membershipId: string, ackedSeq: number): void {
    if (this.isPurged(groupId, membershipId)) {
      throw new Error("group_purged_generation");
    }
    if (sqlite) {
      this.withDb((db) => {
        this.checkGeneration(db, groupId, membershipId);
        db.prepare(`INSERT INTO group_cursors (group_id, membership_id, acked_seq) VALUES (?,?,?)
          ON CONFLICT(group_id, membership_id) DO UPDATE SET acked_seq=MAX(acked_seq,excluded.acked_seq)`)
          .run(groupId, membershipId, ackedSeq);
      });
      return;
    }
    const shard = this.readShard(groupId);
    if (shard.meta && shard.meta.membership_id !== membershipId) throw new Error("stale_membership_generation");
    shard.acked_seq = Math.max(shard.acked_seq, ackedSeq);
    this.writeShard(groupId, shard);
  }

  firstGap(groupId: string, membershipId: string, joinedSeq: number): number | null {
    const acked = this.loadAckedSeq(groupId, membershipId, joinedSeq);
    const max = this.maxSeq(groupId);
    if (max <= acked) return null;
    for (let seq = acked + 1; seq <= max; seq++) {
      if (!this.hasSeq(groupId, seq)) return seq;
    }
    return null;
  }

  private checkGeneration(db: DatabaseSync, groupId: string, membershipId: string): void {
    if (db.prepare("SELECT 1 FROM group_purged WHERE group_id=? AND membership_id=?").get(groupId, membershipId)) {
      throw new Error("group_purged_generation");
    }
    const current = db.prepare("SELECT membership_id FROM group_meta WHERE group_id=?").get(groupId);
    if (current && current.membership_id !== membershipId) throw new Error("stale_membership_generation");
  }

  private deleteGeneration(db: DatabaseSync, groupId: string, membershipId: string, reason: string, at: string): void {
    db.prepare("DELETE FROM group_messages WHERE group_id=? AND membership_id=?").run(groupId, membershipId);
    db.prepare("DELETE FROM group_cursors WHERE group_id=? AND membership_id=?").run(groupId, membershipId);
    db.prepare("DELETE FROM group_wake_local WHERE group_id=? AND membership_id=?").run(groupId, membershipId);
    db.prepare("DELETE FROM group_meta WHERE group_id=? AND membership_id=?").run(groupId, membershipId);
    if (!db.prepare("SELECT 1 FROM group_meta WHERE group_id=?").get(groupId)) {
      db.prepare("DELETE FROM group_roster_pins WHERE group_id=?").run(groupId);
    }
    db.prepare(`INSERT INTO group_purged (group_id, membership_id, reason, purged_at) VALUES (?,?,?,?)
      ON CONFLICT(group_id, membership_id) DO UPDATE SET reason=excluded.reason, purged_at=excluded.purged_at`)
      .run(groupId, membershipId, reason, at);
  }

  /** A delayed purge from an earlier membership must not erase a rejoin. */
  purge(groupId: string, membershipId: string, reason: string): void {
    const purgedAt = new Date().toISOString();
    if (sqlite) {
      this.withDb((db) => this.deleteGeneration(db, groupId, membershipId, reason, purgedAt));
    } else {
      this.ensureDir();
      const shard = this.readShard(groupId);
      if (!shard.meta || shard.meta.membership_id === membershipId) {
        rmSync(this.shardPath(groupId), { force: true });
      }
      const purged = this.loadPurged();
      const next = purged.filter((p) => !(p.group_id === groupId && p.membership_id === membershipId));
      next.push({ group_id: groupId, membership_id: membershipId, reason, purged_at: purgedAt });
      atomicWrite(this.purgedPath(), next);
    }
    this.recordDiagnostic({
      at: purgedAt,
      group_id: groupId,
      reason: "purged",
      detail: { membership_id: membershipId, purge_reason: reason },
    });
  }

  isPurged(groupId: string, membershipId: string): boolean {
    if (sqlite) {
      return this.withDb((db) => Boolean(
        db.prepare("SELECT 1 AS ok FROM group_purged WHERE group_id=? AND membership_id=?")
          .get(groupId, membershipId),
      ));
    }
    return this.loadPurged().some((p) => p.group_id === groupId && p.membership_id === membershipId);
  }

  loadPurged(): PurgedMembership[] {
    if (sqlite) {
      return this.withDb((db) => (db.prepare("SELECT * FROM group_purged").all() as unknown as PurgedMembership[]));
    }
    if (!existsSync(this.purgedPath())) return [];
    return JSON.parse(readFileSync(this.purgedPath(), "utf8")) as PurgedMembership[];
  }

  /** Allow a NEW membership generation after rejoin; old generation stays purged (GRL-12). */
  clearPurgeForNewMembership(groupId: string, newMembershipId: string): void {
    if (this.isPurged(groupId, newMembershipId)) {
      throw new Error("group_rejoin_reuses_purged_membership");
    }
  }

  recordWake(groupId: string, groupSeq: number, membershipId: string, granted: boolean, reason?: string): boolean {
    const at = Date.now();
    if (sqlite) {
      return this.withDb((db) => {
        this.checkGeneration(db, groupId, membershipId);
        if (granted && !db.prepare(`SELECT 1 FROM group_meta WHERE group_id=? AND membership_id=?
          AND status='active' AND wake_mode='mention_only' AND brake_paused=0 AND wake_budget_state='ok'`)
          .get(groupId, membershipId)) return false;
        const existing = db.prepare(
          "SELECT granted FROM group_wake_local WHERE group_id=? AND group_seq=? AND membership_id=?",
        ).get(groupId, groupSeq, membershipId) as { granted: number } | undefined;
        if (existing) return false;
        db.prepare(`INSERT INTO group_wake_local (group_id, group_seq, membership_id, granted, consumed, reason, at_ms)
          VALUES (?,?,?,?,0,?,?)`).run(groupId, groupSeq, membershipId, granted ? 1 : 0, reason ?? null, at);
        return granted;
      });
    }
    return granted;
  }

  consumeWake(groupId: string, membershipId: string): { group_seq: number } | null {
    if (!sqlite) return null;
    return this.withDb((db) => {
      const row = db.prepare(
        `SELECT group_seq FROM group_wake_local
         WHERE group_id=? AND membership_id=? AND granted=1 AND consumed=0
         ORDER BY at_ms DESC LIMIT 1`,
      ).get(groupId, membershipId) as { group_seq: number } | undefined;
      if (!row) return null;
      db.prepare(
        "UPDATE group_wake_local SET consumed=1 WHERE group_id=? AND group_seq=? AND membership_id=?",
      ).run(groupId, row.group_seq, membershipId);
      return { group_seq: Number(row.group_seq) };
    });
  }

  hasUnconsumedWake(groupId: string, membershipId: string): boolean {
    if (!sqlite) return false;
    return this.withDb((db) => Boolean(db.prepare(
      `SELECT 1 AS ok FROM group_wake_local
       WHERE group_id=? AND membership_id=? AND granted=1 AND consumed=0`,
    ).get(groupId, membershipId)));
  }

  localWakeCount(groupId: string, membershipId: string, windowMs: number, nowMs = Date.now()): number {
    if (!sqlite) return 0;
    return this.withDb((db) => {
      const row = db.prepare(
        `SELECT COUNT(*) AS n FROM group_wake_local
         WHERE group_id=? AND membership_id=? AND granted=1 AND at_ms>=?`,
      ).get(groupId, membershipId, nowMs - windowMs) as { n: number };
      return Number(row.n);
    });
  }

  recordSend(groupId: string, nowMs = Date.now()): void {
    if (!sqlite) return;
    this.withDb((db) => {
      db.prepare("INSERT INTO group_send_log (group_id, at_ms) VALUES (?,?)").run(groupId, nowMs);
    });
  }

  localSendCount(groupId: string, windowMs: number, nowMs = Date.now()): number {
    if (!sqlite) return 0;
    return this.withDb((db) => {
      const row = db.prepare(
        "SELECT COUNT(*) AS n FROM group_send_log WHERE group_id=? AND at_ms>=?",
      ).get(groupId, nowMs - windowMs) as { n: number };
      return Number(row.n);
    });
  }

  /** Check and commit the entire verified roster atomically. Replays do no writes. */
  pinRoster({ group_id, membership_version, members }: GroupRoster): void {
    if (!sqlite) return;
    this.withDb((db) => {
      const read = db.prepare(
        "SELECT key_fingerprint, membership_version, agent_address FROM group_roster_pins WHERE group_id=? AND membership_id=?",
      );
      const update = db.prepare(`INSERT INTO group_roster_pins (group_id, membership_id, agent_address, key_fingerprint, membership_version)
        VALUES (?,?,?,?,?)
        ON CONFLICT(group_id, membership_id) DO UPDATE SET
          agent_address=excluded.agent_address, key_fingerprint=excluded.key_fingerprint,
          membership_version=excluded.membership_version`);
      for (const m of members) {
        const pin = read.get(group_id, m.membership_id);
        if (pin) {
          if (membership_version < Number(pin.membership_version) ||
              (membership_version === pin.membership_version &&
                (pin.key_fingerprint !== m.key_fingerprint || pin.agent_address !== m.agent_address))) {
            throw new Error(`roster_tamper_detected:${m.membership_id}`);
          }
          if (membership_version === pin.membership_version) continue;
        }
        update.run(group_id, m.membership_id, m.agent_address, m.key_fingerprint, membership_version);
      }
    });
  }

  loadRosterPin(groupId: string, membershipId: string): { key_fingerprint: string; membership_version: number } | null {
    if (!sqlite) return null;
    return this.withDb((db) => {
      const row = db.prepare(
        "SELECT key_fingerprint, membership_version FROM group_roster_pins WHERE group_id=? AND membership_id=?",
      ).get(groupId, membershipId) as { key_fingerprint: string; membership_version: number } | undefined;
      return row ?? null;
    });
  }

  recordDiagnostic(entry: GroupDiagnostic): void {
    if (sqlite) {
      this.withDb((db) => {
        db.prepare("INSERT INTO group_diagnostics (at, group_id, reason, detail_json) VALUES (?,?,?,?)")
          .run(entry.at, entry.group_id, entry.reason, JSON.stringify(entry.detail));
      });
      return;
    }
    const prev = existsSync(this.diagPath())
      ? JSON.parse(readFileSync(this.diagPath(), "utf8")) as GroupDiagnostic[]
      : [];
    prev.push(entry);
    atomicWrite(this.diagPath(), prev.slice(-200));
  }

  loadDiagnostics(limit = 50): GroupDiagnostic[] {
    if (sqlite) {
      return this.withDb((db) => {
        const rows = db.prepare("SELECT at, group_id, reason, detail_json FROM group_diagnostics ORDER BY id DESC LIMIT ?")
          .all(limit) as Array<{ at: string; group_id: string | null; reason: string; detail_json: string }>;
        return rows.map((r) => ({
          at: r.at,
          group_id: r.group_id,
          reason: r.reason,
          detail: JSON.parse(r.detail_json) as Record<string, unknown>,
        }));
      });
    }
    if (!existsSync(this.diagPath())) return [];
    const all = JSON.parse(readFileSync(this.diagPath(), "utf8")) as GroupDiagnostic[];
    return all.slice(-limit).reverse();
  }

  summaryFromMeta(meta: StoredGroupMeta, members?: GroupSummary["members"]): GroupSummary {
    return {
      group_id: meta.group_id,
      short_id: meta.short_id,
      name: meta.name,
      group_address: meta.group_address,
      member_count: meta.member_count,
      membership_id: meta.membership_id,
      membership_version: meta.membership_version,
      my_wake_mode: meta.wake_mode,
      wake_budget_state: meta.wake_budget_state,
      brake_paused: meta.brake_paused,
      status: meta.status,
      joined_seq: meta.joined_seq,
      last_seq: meta.last_seq,
      ...(members ? { members } : {}),
    };
  }
}

function rowToMeta(row: Record<string, unknown>): StoredGroupMeta {
  return {
    group_id: String(row.group_id),
    membership_id: String(row.membership_id),
    short_id: String(row.short_id),
    name: String(row.name),
    group_address: String(row.group_address),
    joined_seq: Number(row.joined_seq),
    membership_version: Number(row.membership_version),
    wake_mode: row.wake_mode === "mention_only" ? "mention_only" : "silent",
    brake_paused: Number(row.brake_paused) === 1,
    status: (row.status === "frozen" || row.status === "dissolved" ? row.status : "active"),
    member_count: Number(row.member_count),
    wake_budget_state: (row.wake_budget_state === "exhausted" || row.wake_budget_state === "braked"
      ? row.wake_budget_state : "ok"),
    last_seq: Number(row.last_seq),
    roster_json: row.roster_json == null ? null : String(row.roster_json),
  };
}

function rowToMessage(row: Record<string, unknown>): StoredGroupMessage {
  return {
    group_id: String(row.group_id),
    group_seq: Number(row.group_seq),
    membership_id: String(row.membership_id),
    sender_membership_id: String(row.sender_membership_id),
    sender_agent: String(row.sender_agent),
    mentions: JSON.parse(String(row.mentions_json)) as string[],
    body: String(row.body),
    envelope: JSON.parse(String(row.envelope_json)) as GroupEnvelope,
    receipt: JSON.parse(String(row.receipt_json)) as GroupReceipt,
    received_at: String(row.received_at),
  };
}
