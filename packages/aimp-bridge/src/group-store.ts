/**
 * Per-group durable store (GRL-04 / GRL-08 / GRL-12 / GRL-16).
 * Independent of inbox.json. Prefers node:sqlite; falls back to per-group shards.
 */

import { BridgeStore } from "./store.ts";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { chmodSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { INDEX_PAGE, replacesGeneration, scanIndex, scanRows, type Prefix } from "./group-cursor.ts";
import { bloodNumber, bloodReal, groupEnvelopeFields, groupWireRepresentation } from "@aimp-relay/protocol";
import type { GroupEnvelope, GroupReceipt, GroupRoster } from "@aimp-relay/protocol";
import { groupDecision, type BrakeDecision } from "./group-brake.ts";
import { GROUP_AGENT_SEND_WINDOW_MS, GROUP_AGENT_WAKE_WINDOW_MS, GROUP_AUTO_WAKE_TTL_MS,
  GROUP_HISTORY_RETENTION_MS, type GroupSendOrigin } from "./group-contract.ts";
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
  envelope_json?:string;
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
CREATE INDEX IF NOT EXISTS group_send_recent ON group_send_log(group_id, at_ms);
CREATE INDEX IF NOT EXISTS group_grants_recent ON group_wake_local(group_id, membership_id, granted, consumed, at_ms);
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

interface DeliveryConnection {
  db: DatabaseSync;
  dev: bigint;
  ino: bigint;
  users: number;
  discard?: boolean;
}

export class GroupStore {
  readonly dataDir: string;
  readonly groupsDir: string;
  private readonly dbFile: string;

  constructor(root:string|BridgeStore,override?:string,current?:()=>void) {
    const store=typeof root==="string"?new BridgeStore(root,{create:false}):root;
    this.dataDir=store.groupDirectory(override,current);
    this.groupsDir=join(this.dataDir,"groups");
    this.dbFile=join(this.dataDir,"groups.sqlite");
  }

  private ensureDir(): void {
    if (!existsSync(this.groupsDir)) mkdirSync(this.groupsDir, { recursive: true, mode: 0o700 });
  }

  get sqliteAvailable(): boolean {
    return Boolean(sqlite);
  }

  private activeDelivery?: DeliveryConnection;

  private checkFile(connection: Pick<DeliveryConnection, "dev" | "ino">): void {
    const file = lstatSync(this.dbFile, { bigint: true, throwIfNoEntry: false });
    if (!file?.isFile() || file.dev !== connection.dev || file.ino !== connection.ino ||
        (process.platform !== "win32" && (file.mode & 0o077n) !== 0n)) {
      throw new Error("group_store_replaced");
    }
  }

  private openDb(): DeliveryConnection {
    if (!sqlite) throw new Error("group_sqlite_unavailable");
    this.ensureDir();
    if (!existsSync(this.dbFile)) {
      try {
        writeFileSync(this.dbFile, "", { mode: 0o600, flag: "wx" });
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      }
    }
    const file = lstatSync(this.dbFile, { bigint: true });
    if (!file.isFile()) throw new Error("group_store_replaced");
    if (process.platform !== "win32" && (file.mode & 0o777n) !== 0o600n) chmodSync(this.dbFile, 0o600);
    const db = new sqlite(this.dbFile);
    try {
      this.checkFile(file);
      db.exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;");
      db.exec(SCHEMA);
      return { db, dev: file.dev, ino: file.ino, users: 0 };
    } catch (error) {
      db.close();
      throw error;
    }
  }

  // Only the same store may reuse a successful connection. An immediate
  // runs after the current microtask burst, so sequential deliveries need
  // no open/schema/checkpoint cycle per message. No transaction spans an
  // await. Windows releases the file immediately to allow directory removal.
  private idleDelivery?: {connection:DeliveryConnection; close:NodeJS.Immediate};

  private acquireDelivery():DeliveryConnection {
    const idle=this.idleDelivery;
    if(!idle)return this.openDb();
    this.idleDelivery=undefined;
    clearImmediate(idle.close);
    try{
      this.checkFile(idle.connection);
      return idle.connection;
    }catch(error){
      idle.connection.db.close();
      throw error;
    }
  }

  private releaseDelivery(connection:DeliveryConnection):void {
    this.activeDelivery=undefined;
    if(connection.discard||process.platform==="win32"){
      connection.db.close();
      return;
    }
    const close=setImmediate(()=>{
      if(this.idleDelivery?.connection!==connection)return;
      this.idleDelivery=undefined;
      connection.db.close();
    });
    this.idleDelivery={connection,close};
  }

  async withDelivery<T>(work: () => Promise<T>): Promise<T> {
    if (!sqlite) return work();
    const connection = this.activeDelivery ??= this.acquireDelivery();
    connection.users++;
    try {
      return await work();
    } catch(error) {
      connection.discard=true;
      throw error;
    } finally {
      if (--connection.users === 0) this.releaseDelivery(connection);
    }
  }

  private withDb<T>(work: (db: DatabaseSync) => T): T {
    const shared = this.activeDelivery;
    if (shared) this.checkFile(shared);
    const { db } = shared ?? this.openDb();
    try {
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
      if (!shared) db.close();
    }
  }

  private shardPath(groupId: string): string {
    if (!bloodNumber("group_id", groupId, 0)) throw Error("invalid_group_id");
    return join(this.groupsDir, `${groupId}.json`);
  }

  private readShard(groupId: string): ShardFile {
    const path = this.shardPath(groupId);
    if (!existsSync(path)) return { meta: null, messages: [], acked_seq: 0 };
    const data=JSON.parse(readFileSync(path,"utf8")) as ShardFile;
    if(data.meta)data.meta=rowToMeta({...data.meta});
    return data;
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
    meta=rowToMeta({...meta});
    if (sqlite) {
      this.withDb((db) => {
        if (db.prepare("SELECT 1 FROM group_purged WHERE group_id=? AND membership_id=?")
          .get(meta.group_id, meta.membership_id)) throw new Error("group_purged_generation");
        const previous = db.prepare("SELECT membership_id, membership_version, joined_seq FROM group_meta WHERE group_id=?")
          .get(meta.group_id) as Pick<StoredGroupMeta, "membership_id" | "membership_version" | "joined_seq"> | undefined;
        if (replacesGeneration(previous, meta) && previous) {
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
          wake_budget_state=excluded.wake_budget_state, last_seq=MAX(group_meta.last_seq,excluded.last_seq),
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
    if (replacesGeneration(shard.meta, meta) && shard.meta) {
      this.purge(meta.group_id, shard.meta.membership_id, "rejoined");
      shard = this.readShard(meta.group_id);
    }
    shard.meta = {...meta,last_seq:Math.max(meta.last_seq,shard.meta?.last_seq??0)};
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
    return this.insertPage([msg]) === 1;
  }

  /** All signatures are checked before this transaction starts. Only an
   * identical replay may occupy a sequence already in the local index. */
  insertPage(messages: readonly StoredGroupMessage[], epoch?: number): number {
    const first = messages[0];
    if (!first) return 0;
    const { group_id: id, membership_id: member } = first;
    let high=0;
    for(const row of messages){
      checkedRow(row,id,member);
      high=Math.max(high,row.group_seq);
    }
    function replay(m: StoredGroupMessage, oldMember: string, envelope: string, receipt: GroupReceipt) {
      if (!bloodNumber("group_replay",Number(member===oldMember),
          Number(envelope===(m.envelope_json??JSON.stringify(m.envelope))),
          Number(receipt.sig===m.receipt.sig),Number(receipt.msg_sha256===m.receipt.msg_sha256))) {
        throw Error("group_sequence_conflict");
      }
    }
    function checkEpoch(indexed:boolean,current:unknown,roster?:unknown){
      if(epoch!==undefined && !bloodNumber("group_epoch",Number(indexed),bloodReal(Number(current)),
          bloodReal(Number(roster)),bloodReal(epoch)))throw Error("stale_membership_generation");
    }
    if (sqlite) {
      return this.withDb(db => {
        this.checkGeneration(db, id, member);
        if (epoch !== undefined) {
          const version = db.prepare(`SELECT g.membership_version, r.membership_version AS roster
            FROM group_meta g JOIN group_roster_pins r ON r.group_id=g.group_id AND r.membership_id=g.membership_id
            WHERE g.group_id=? AND g.membership_id=?`).get(id, member);
          checkEpoch(true,version?.membership_version,version?.roster);
        }
        const find = db.prepare(`SELECT membership_id,envelope_json,receipt_json
          FROM group_messages WHERE group_id=? AND group_seq=?`);
        const insert = db.prepare(`INSERT INTO group_messages (
          group_id, group_seq, membership_id, sender_membership_id, sender_agent,
          mentions_json, body, envelope_json, receipt_json, received_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?)`);
        let written = 0;
        for (const m of messages) {
          const hit = find.get(id, m.group_seq);
          if (hit) {
            replay(m,String(hit.membership_id),String(hit.envelope_json),JSON.parse(String(hit.receipt_json)));
            continue;
          }
          insert.run(id, m.group_seq, member, m.sender_membership_id, m.sender_agent,
            JSON.stringify(m.mentions), m.body, m.envelope_json ?? JSON.stringify(m.envelope),
            JSON.stringify(m.receipt), m.received_at);
          written++;
        }
        db.prepare("UPDATE group_meta SET last_seq=? WHERE group_id=? AND membership_id=? AND last_seq<?")
          .run(high,id,member,high);
        return written;
      });
    }
    const shard = this.checkedShard(id, member);
    checkEpoch(false,shard.meta?.membership_version);
    const index = new Map(shard.messages.map(m => [m.group_seq, m]));
    let written = 0;
    for (const m of messages) {
      const hit = index.get(m.group_seq);
      if (hit) {
        replay(m,hit.membership_id,hit.envelope_json ?? JSON.stringify(hit.envelope),hit.receipt);
        continue;
      }
      index.set(m.group_seq, m);
      written++;
    }
    if (written) {
      shard.messages = [...index.values()].sort((a, b) => a.group_seq - b.group_seq);
      if (shard.meta) shard.meta.last_seq = Math.max(shard.meta.last_seq, high);
      this.writeShard(id, shard);
    }
    return written;
  }

  /** Called only after verifying both signatures and the current roster.
   * No fast path if a crash left an unresolved gap or an old generation. */
  fullyIndexed(groupId: string, membership: string, seq: number, envelope: GroupEnvelope, receipt: GroupReceipt, raw?:string): boolean {
    if (!sqlite) return false;
    return this.withDb(db => {
      const row = db.prepare(`SELECT m.envelope_json, m.receipt_json FROM group_messages m
        JOIN group_meta g ON g.group_id=m.group_id AND g.membership_id=m.membership_id
        JOIN group_cursors c ON c.group_id=m.group_id AND c.membership_id=m.membership_id
        WHERE m.group_id=? AND m.membership_id=? AND m.group_seq=?
          AND c.acked_seq >= g.last_seq AND c.acked_seq >= m.group_seq`).get(groupId, membership, seq);
      return row?.envelope_json === (raw??JSON.stringify(envelope)) && row.receipt_json === JSON.stringify(receipt);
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
        return rows.map(rowToMessage).map(row=>checkedRow(row,groupId,row.membership_id));
      });
    }
    return this.readShard(groupId).messages.map(row=>checkedRow(row,groupId,row.membership_id)).sort((a, b) => a.group_seq - b.group_seq);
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
    return this.prefix(groupId, membershipId, joinedSeq, true).through;
  }

  firstGap(groupId: string, membershipId: string, joinedSeq: number): number | null {
    return this.prefix(groupId, membershipId, joinedSeq, false).gap_at;
  }

  /** Read membership, ack and index and optionally advance in a single transaction.
   * A new membership cannot interleave a purge while the prefix is being counted. */
  private prefix(groupId: string, membershipId: string, joined: number, advance: boolean, requested?: number): Prefix {
    const target = (start: number, prefix: Prefix) => {
      switch(bloodNumber("group_advance",bloodReal(start),bloodReal(prefix.through),
        Number(requested!==undefined),bloodReal(requested??NaN))){
        case 1:return prefix.through;
        case 2:return start;
        case 3:return requested!;
        default:throw Error("invalid_group_cursor");
      }
    };
    if (sqlite) {
      return this.withDb(db => {
        this.checkGeneration(db, groupId, membershipId);
        const stored = db.prepare("SELECT acked_seq FROM group_cursors WHERE group_id=? AND membership_id=?")
          .get(groupId, membershipId);
        const start = stored ? Number(stored.acked_seq) : joined;
        const rows = db.prepare(`SELECT group_seq FROM group_messages
          WHERE group_id=? AND membership_id=? AND group_seq>? ORDER BY group_seq LIMIT ?`);
        const prefix = scanIndex(start, after =>
          rows.all(groupId, membershipId, after, INDEX_PAGE) as Array<{ group_seq: number }>);
        if (advance) {
          const next = target(start, prefix);
          if (next > start) db.prepare(`INSERT INTO group_cursors (group_id, membership_id, acked_seq) VALUES (?,?,?)
            ON CONFLICT(group_id, membership_id) DO UPDATE SET acked_seq=MAX(acked_seq,excluded.acked_seq)`)
            .run(groupId, membershipId, next);
        }
        return prefix;
      });
    }
    const shard = this.checkedShard(groupId, membershipId);
    const start = shard.meta ? shard.acked_seq : (shard.acked_seq || joined);
    const rows = shard.messages.filter(m => m.membership_id === membershipId && m.group_seq > start)
      .sort((a, b) => a.group_seq - b.group_seq);
    const prefix = scanRows(start, rows);
    if (advance) {
      const next = target(start, prefix);
      if (next > start) {
        shard.acked_seq = next;
        this.writeShard(groupId, shard);
      }
    }
    return prefix;
  }

  private checkedShard(groupId: string, membershipId: string): ShardFile {
    if (this.isPurged(groupId, membershipId)) throw Error("group_purged_generation");
    const shard = this.readShard(groupId);
    if (shard.meta) checkMember(shard.meta,groupId,membershipId);
    return shard;
  }

  loadAckedSeq(groupId: string, membershipId: string, joinedSeq: number): number {
    if (sqlite) {
      return this.withDb(db => {
        this.checkGeneration(db, groupId, membershipId);
        const row = db.prepare("SELECT acked_seq FROM group_cursors WHERE group_id=? AND membership_id=?")
          .get(groupId, membershipId);
        return row ? Number(row.acked_seq) : joinedSeq;
      });
    }
    const shard = this.checkedShard(groupId, membershipId);
    return shard.meta ? shard.acked_seq : (shard.acked_seq || joinedSeq);
  }

  saveAckedSeq(groupId: string, membershipId: string, ackedSeq: number): void {
    this.prefix(groupId, membershipId, 0, true, ackedSeq);
  }

  /** Read just the confirmed window. Do not decode bodies beyond an unresolved gap. */
  loadWindow(groupId: string, membershipId: string, through: number, limit: number): StoredGroupMessage[] {
    const count = bloodNumber("inbox_limit", bloodReal(limit));
    if (sqlite) {
      return this.withDb(db => {
        this.checkGeneration(db, groupId, membershipId);
        const rows = db.prepare(`SELECT m.* FROM group_messages m
          JOIN group_meta g ON g.group_id=m.group_id AND g.membership_id=m.membership_id
          JOIN group_cursors c ON c.group_id=m.group_id AND c.membership_id=m.membership_id
          WHERE m.group_id=? AND m.membership_id=? AND m.group_seq>g.joined_seq
            AND m.group_seq<=MIN(c.acked_seq,?) ORDER BY m.group_seq DESC LIMIT ?`)
          .all(groupId, membershipId, through, count);
        return rows.reverse().map(rowToMessage).map(row=>checkedRow(row,groupId,membershipId));
      });
    }
    const shard = this.checkedShard(groupId, membershipId);
    const end = Math.min(through, shard.acked_seq);
    const start = shard.meta?.joined_seq ?? end;
    return shard.messages.filter(m => m.membership_id === membershipId && m.group_seq > start && m.group_seq <= end)
      .sort((a, b) => a.group_seq - b.group_seq).slice(-count).map(row=>checkedRow(row,groupId,membershipId));
  }

  private checkGeneration(db: DatabaseSync, groupId: string, membershipId: string) {
    if (db.prepare("SELECT 1 FROM group_purged WHERE group_id=? AND membership_id=?").get(groupId, membershipId)) {
      throw new Error("group_purged_generation");
    }
    const row = db.prepare("SELECT * FROM group_meta WHERE group_id=?").get(groupId);
    return row && checkMember(rowToMeta(row),groupId,membershipId);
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
        const meta = this.checkGeneration(db, groupId, membershipId);
        if (!meta) return false;
        if (granted) {
          const wakes = db.prepare(`SELECT COUNT(*) AS n FROM group_wake_local
            WHERE group_id=? AND membership_id=? AND granted=1 AND at_ms>=?`)
            .get(groupId, membershipId, at - GROUP_AGENT_WAKE_WINDOW_MS);
          if (!groupDecision(meta, "wake", Number(wakes?.n), at, 0, true).allow) return false;
        }
        db.prepare("DELETE FROM group_wake_local WHERE group_id=? AND at_ms<?").run(groupId, at - GROUP_HISTORY_RETENTION_MS);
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

  private pendingWake(db: DatabaseSync, id: string, member: string) {
    return db.prepare(`SELECT group_seq, at_ms FROM group_wake_local
      WHERE group_id=? AND membership_id=? AND granted=1 AND consumed=0
      ORDER BY at_ms DESC, group_seq DESC LIMIT 1`)
      .get(id, member) as { group_seq: number; at_ms: number } | undefined;
  }

  pendingWakeAt(id: string, member: string): number {
    if (!sqlite) return 0;
    return this.withDb(db => this.pendingWake(db, id, member)?.at_ms ?? 0);
  }

  hasUnconsumedWake(id: string, member: string): boolean {
    const at = this.pendingWakeAt(id, member);
    return !!bloodNumber("group_fresh", BigInt(Date.now()), BigInt(at), BigInt(GROUP_AUTO_WAKE_TTL_MS));
  }

  private claim(db: DatabaseSync, id: string, member: string, seq: number): boolean {
    return db.prepare(`UPDATE group_wake_local SET consumed=1
      WHERE group_id=? AND group_seq=? AND membership_id=? AND granted=1 AND consumed=0`)
      .run(id, seq, member).changes === 1;
  }

  consumeWake(id: string, member: string): { group_seq: number } | null {
    if (!sqlite) return null;
    return this.withDb(db => {
      this.checkGeneration(db, id, member);
      const grant = this.pendingWake(db, id, member);
      if (!grant || !bloodNumber("group_fresh", BigInt(Date.now()), BigInt(grant.at_ms), BigInt(GROUP_AUTO_WAKE_TTL_MS))) return null;
      if (!this.claim(db, id, member, grant.group_seq)) return null;
      return { group_seq: grant.group_seq };
    });
  }

  /** One irreversible reservation before calling the transport. An ambiguous
   * transport failure cannot safely release the same automatic reply again. */
  reserveSend(expected: StoredGroupMeta, origin: GroupSendOrigin): BrakeDecision {
    const { group_id: id, membership_id: member } = expected;
    if (!sqlite) {
      const { meta } = this.checkedShard(id, member);
      if (!meta || meta.group_address !== expected.group_address) throw Error("stale_membership_generation");
      return groupDecision(meta, origin, 0, Date.now());
    }
    return this.withDb(db => {
      const meta = this.checkGeneration(db, id, member);
      if (!meta || meta.group_address !== expected.group_address) throw Error("stale_membership_generation");
      const now = Date.now();
      const grant = origin === "auto_wake" ? this.pendingWake(db, id, member) : undefined;
      db.prepare("DELETE FROM group_send_log WHERE group_id=? AND at_ms<?").run(id, now - GROUP_AGENT_SEND_WINDOW_MS);
      const sends = db.prepare("SELECT COUNT(*) AS n FROM group_send_log WHERE group_id=?").get(id);
      const decision = groupDecision(meta, origin, Number(sends?.n), now, grant?.at_ms);
      if (!decision.allow) return decision;
      if (grant && !this.claim(db, id, member, grant.group_seq)) return { allow:false, reason:"no_wake_grant" };
      db.prepare("INSERT INTO group_send_log (group_id, at_ms) VALUES (?,?)").run(id, now);
      return decision;
    });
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
        const action = bloodNumber("roster_pin", BigInt(Number(pin?.membership_version ?? 0)),
          BigInt(membership_version), Number(pin?.key_fingerprint === m.key_fingerprint),
          Number(pin?.agent_address === m.agent_address));
        if (action === 0) throw new Error(`roster_tamper_detected:${m.membership_id}`);
        if (action === 1) continue;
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

function checkMember(meta:StoredGroupMeta,id:string,membership:string) {
  const match=bloodNumber("group_membership",1,1,1,Number(meta.group_id===id && meta.membership_id===membership),0);
  if(match!==2)throw Error("stale_membership_generation");
  return meta;
}

function rowToMeta(row: Record<string, unknown>): StoredGroupMeta {
  const {group_id,short_id,joined_seq,membership_version,wake_mode,brake_paused,status,member_count,
    wake_budget_state,last_seq,group_address,membership_id,name}=row;
  const profile=bloodNumber("group_cached",JSON.stringify({
    group_id,short_id,joined_seq,membership_version,wake_mode,brake_paused,status,member_count,
    wake_budget_state,last_seq,group_address,membership_id,name,
  }));
  if(!profile)throw Error("invalid_group_meta");
  return {
    group_id: String(row.group_id),
    membership_id: String(row.membership_id),
    short_id: String(row.short_id),
    name: String(row.name),
    group_address: String(row.group_address),
    joined_seq: Number(row.joined_seq),
    membership_version: Number(row.membership_version),
    wake_mode:wake_mode as GroupWakeMode,
    brake_paused:profile===2,
    status:status as GroupStatus,
    member_count:Number(member_count),
    wake_budget_state:wake_budget_state as GroupWakeBudgetState,
    last_seq: Number(row.last_seq),
    roster_json: row.roster_json == null ? null : String(row.roster_json),
  };
}

// The independent index columns are for lookup only. Bind every field
// used in the inbox to the original receipt, including on SQLite rereads.
function checkedRow(row:StoredGroupMessage,id:string,member:string){
  const envelope=row.envelope;
  const original=envelope?groupWireRepresentation(envelope,row.envelope_json):null;
  const digest=original?createHash("sha256").update(original).digest("hex"):null;
  const result=bloodNumber("group_index",bloodReal(row.group_seq),Number(row.group_id===id),
    Number(row.membership_id===member),Number(envelope?.group_id===id),Number(row.receipt?.group_id===id),
    Number(row.receipt?.group_seq===row.group_seq),
    Number(row.sender_agent===envelope?.sender_agent && row.sender_membership_id===envelope?.sender_membership_id),
    Number(typeof row.body==="string" && row.body===envelope?.body),
    Number(Array.isArray(row.mentions) && JSON.stringify(row.mentions)===JSON.stringify(envelope?.mentions)),
    Number(digest!==null && digest===row.receipt?.msg_sha256));
  if(result===2)throw Error("stale_membership_generation");
  if(result!==1)throw Error("invalid_group_index");
  return row;
}

function rowToMessage(row:Record<string,unknown>):StoredGroupMessage{
  try{return decodeGroupRow(row);}
  catch{throw Error("invalid_group_index");}
}

function decodeGroupRow(row: Record<string, unknown>): StoredGroupMessage {
  return {
    group_id: String(row.group_id),
    group_seq: Number(row.group_seq),
    membership_id: String(row.membership_id),
    sender_membership_id: String(row.sender_membership_id),
    sender_agent: String(row.sender_agent),
    mentions: JSON.parse(String(row.mentions_json)) as string[],
    body: String(row.body),
    ...groupEnvelopeFields(String(row.envelope_json)),
    receipt: JSON.parse(String(row.receipt_json)) as GroupReceipt,
    received_at: String(row.received_at),
  };
}
