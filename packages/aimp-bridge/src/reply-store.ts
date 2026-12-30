import { createHash } from "node:crypto";
import { chmodSync, closeSync, existsSync, openSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import type { DeliveryStatus } from "@aimp-relay/protocol";
import type { QuestionAct } from "./reply-wire.ts";
import type { TaskFailure } from "./task-failure.ts";

type Sqlite = typeof import("node:sqlite");
// node:sqlite must not prevent older Node installations from opening the ordinary CLI.
const sqlite = (() => {
  try { return (createRequire(import.meta.url)("node:sqlite") as Sqlite).DatabaseSync; }
  catch { return undefined; }
})();
export const trackingAvailable = !!sqlite;
export const digest = (value: unknown) => createHash("sha256").update(JSON.stringify(value)).digest("hex");

// Inspect an existing host reservation without creating a tracking store,
// taking its writer lock, migrating it, or changing the file permissions.
export function wakeReservations(file:string,events:[string,string]){
  if(!sqlite)throw Error("host_sqlite_required");
  const db=new sqlite(file,{readOnly:true});
  try{
    const query=db.prepare("SELECT message,at FROM wake_log WHERE event=?");
    return events.map(event=>query.get(event));
  }finally{db.close();}
}

export type WaitRecord = {
  scope: string; wait: string; request: string; thread: string; act: QuestionAct;
  self: string; peer: string; pin: string; grant: string; input: string;
  pid: number; created: number; expires: number;
  submission: "submitting" | "accepted" | "rejected" | "uncertain";
  id?: string; status?: DeliveryStatus; delivery?: DeliveryStatus; observed?: number;
  state: "pending" | "replied" | "closed" | "blocked";
  reason?: string;
  failure?: TaskFailure;
  desktopScope?: string;
  nextCheck?: number;
  match?: { sig: string; hash: string; envelope: string };
};

export function locked<T>(dir: string, work: (db: DatabaseSync) => T): T {
  if (!sqlite) throw Error("reply_tracking_unavailable");
  const file = join(dir, "reply-index.sqlite");
  if (!existsSync(file)) closeSync(openSync(file, "a", 0o600));
  if (process.platform !== "win32") chmodSync(file, 0o600);
  const db = new sqlite(file);
  try {
    db.exec("PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; BEGIN IMMEDIATE");
    const version = db.prepare("PRAGMA user_version").get()!.user_version;
    if (version === 0) {
      db.exec(`CREATE TABLE waits (
        scope TEXT NOT NULL, wait TEXT NOT NULL, request TEXT NOT NULL, expires INTEGER NOT NULL,
        data TEXT NOT NULL, PRIMARY KEY(scope, wait), UNIQUE(scope,request)
      );
      CREATE TABLE events (identity TEXT PRIMARY KEY, seq INTEGER NOT NULL UNIQUE);
      PRAGMA user_version=1;`);
    } else if (version !== 1) throw Error("unsupported_reply_index");
    const result = work(db);
    db.exec("COMMIT");
    return result;
  } finally {
    // An exception rolls back the transaction on close. No I/O awaits under the lock.
    db.close();
  }
}

function parse(row: Record<string, unknown> | undefined) {
  return row && JSON.parse(String(row.data)) as WaitRecord;
}

function write(db: DatabaseSync, record: WaitRecord) {
  db.prepare("UPDATE waits SET data=? WHERE scope=? AND wait=?")
    .run(JSON.stringify(record), record.scope, record.wait);
}

function refresh(r: WaitRecord) {
  if (r.submission === "submitting" && r.pid !== process.pid) {
    try { process.kill(r.pid, 0); }
    catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ESRCH") r.submission = "uncertain";
    }
  }
  if (r.state === "pending" && r.expires <= Date.now()) {
    r.state = "closed";
    r.reason = "expired";
  }
}

export class ReplyStore {
  constructor(readonly dir: string, readonly scope: string) {}

  // A receiver may persist a signed reply after the caller stopped waiting.
  // A short lease bounds traffic across processes and rotates unavailable receipts.
  dueMatch() {
    if (!sqlite || !existsSync(join(this.dir,"reply-index.sqlite"))) return;
    return locked(this.dir, db => {
      const now=Date.now();
      const r=parse(db.prepare(`SELECT data FROM waits WHERE scope=? AND expires>?
        AND json_extract(data,'$.match.envelope') IS NOT NULL
        AND COALESCE(json_extract(data,'$.nextCheck'),0)<=?
        AND (json_extract(data,'$.state')='pending' OR
          (json_extract(data,'$.state')='replied' AND json_extract(data,'$.id') IS NOT NULL AND
           COALESCE(json_extract(data,'$.delivery'),'waiting') IN ('waiting','held_for_review')))
        ORDER BY COALESCE(json_extract(data,'$.nextCheck'),0),expires LIMIT 1`).get(this.scope,now,now));
      if (!r || r.scope!==this.scope) return;
      r.nextCheck=now+30_000;
      write(db,r);
      return r.wait;
    });
  }

  byRequest(request: string) {
    return locked(this.dir, db => parse(db.prepare("SELECT data FROM waits WHERE scope=? AND request=?")
      .get(this.scope, request)));
  }

  // Called inside the inbox writer's BEGIN IMMEDIATE. Never open a second connection here.
  rememberFirst(db: DatabaseSync, request: string, pick: (r: WaitRecord) => WaitRecord["match"]) {
    const row = db.prepare("SELECT data FROM waits WHERE scope=? AND request=?").get(this.scope, request);
    const record = parse(row);
    if (!record || record.state !== "pending" || record.match || record.expires <= Date.now()) return;
    const match = pick(record);
    if (match) {
      record.match = match;
      write(db, record);
    }
  }

  // The sole winner owns the right to submit. A crashed sender can only be queried.
  claim(r: WaitRecord): boolean | string {
    return locked(this.dir, db => {
      if (r.desktopScope) {
        // An MCP host can reconnect with a different RPC ID. Reuse the same
        // accepted (or possibly accepted) submission, even across processes.
        const prior=parse(db.prepare(`SELECT data FROM waits WHERE scope=? AND expires>?
          AND json_extract(data,'$.desktopScope')=? AND json_extract(data,'$.input')=?
          AND (json_extract(data,'$.state')='pending' OR json_extract(data,'$.created')>?)
          ORDER BY expires DESC LIMIT 1`).get(this.scope,Date.now(),r.desktopScope,r.input,Date.now()-300_000));
        if (prior) return prior.wait;
      }
      const old = parse(db.prepare("SELECT data FROM waits WHERE scope=? AND wait=?").get(this.scope, r.wait));
      if (old) {
        if (old.input !== r.input) throw Error("wait_conflict");
        return false;
      }
      db.prepare("DELETE FROM waits WHERE expires < ?").run(Date.now() - 7 * 86400_000);
      const count = db.prepare(`SELECT count(*) AS n FROM waits
        WHERE scope=? AND expires>? AND json_extract(data, '$.state')='pending'`).get(this.scope,Date.now());
      if (Number(count?.n) >= 128) throw Error("wait_limit");
      db.prepare("INSERT INTO waits VALUES(?,?,?,?,?)")
        .run(r.scope, r.wait, r.request, r.expires, JSON.stringify(r));
      return true;
    });
  }

  read(wait: string, change?: (r: WaitRecord) => void) {
    return locked(this.dir, db => {
      const row = db.prepare("SELECT data FROM waits WHERE scope=? AND wait=?").get(this.scope, wait);
      const r = parse(row);
      if (!r || r.scope !== this.scope || r.wait !== wait || r.expires + 7 * 86400_000 <= Date.now())
        throw Error("wait_not_found");
      refresh(r);
      change?.(r);
      if (row!.data !== JSON.stringify(r)) write(db, r);
      return r;
    });
  }

  find(wait: string) {
    try { return this.read(wait); }
    catch (err) {
      if (err instanceof Error && err.message === "wait_not_found") return undefined;
      throw err;
    }
  }
}
