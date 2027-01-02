import { createHash } from "node:crypto";
import { lstatSync, chmodSync, closeSync, existsSync, openSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import {privateRecord} from "./private-record.ts";
import { bloodNumber,bloodReal,wireId,waitLimits,type DeliveryStatus } from "@aimp-relay/protocol";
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

const mismatch="wait_index_mismatch";
function parse(row:Record<string,unknown>|undefined) {
  if(!row)return;
  const r=privateRecord<WaitRecord>(String(row.data),mismatch);
  const text=(value:unknown)=>typeof value==="string" && value.length<=32?value:"";
  if(!r || bloodNumber("wait_index",Number(row.scope===r.scope),Number(row.wait===r.wait),
    Number(row.request===r.request),Number(row.expires===r.expires),
    Number(wireId("wait",r.wait) && wireId("request",r.request) && wireId("field",r.thread) &&
      Number.isSafeInteger(r.created) && Number.isSafeInteger(r.expires) && Number.isSafeInteger(r.pid) &&
      (r.id===undefined || wireId("field",r.id)) && (r.delivery===undefined || !!text(r.delivery)) &&
      (r.status===undefined || typeof r.status==="string" && r.status.length<=32)),
    bloodReal(r.created),bloodReal(r.expires),bloodReal(r.pid),text(r.act),text(r.submission),text(r.state),
    text(r.delivery??r.status),Number(!!r.match),Number(r.id!==undefined))!==1)throw Error(mismatch);
  return r;
}

function write(db:DatabaseSync,record:WaitRecord) {
  const result=db.prepare("UPDATE waits SET expires=?,data=? WHERE scope=? AND wait=? AND request=?")
    .run(record.expires,JSON.stringify(record),record.scope,record.wait,record.request);
  if(result.changes!==1)throw Error(mismatch);
}

// Local comparisons only. The guest needs equality, never a grant or
// correlated address, fingerprint, signature, wait key or message ID.
function binding(r:WaitRecord){
  return JSON.stringify([r.scope,r.wait,r.request,r.self,r.peer,r.act,r.input,r.thread,r.grant,
    r.pin,r.created,r.expires,r.desktopScope]);
}
function answer(r:WaitRecord){
  return r.match && JSON.stringify([r.match.envelope,r.match.hash,r.match.sig]);
}

function refresh(r: WaitRecord) {
  const observe=(gone:boolean)=>bloodNumber("wait_refresh",r.submission,r.state,Number(r.pid===process.pid),
    Number(gone),bloodReal(r.expires),bloodReal(Date.now()));
  let effect=observe(false);
  if (effect&1) {
    try { process.kill(r.pid,0); }
    catch (e) { effect=observe((e as NodeJS.ErrnoException).code==="ESRCH"); }
  }
  if (effect&2) r.submission="uncertain";
  if (effect&4) {
    r.state = "closed";
    r.reason = "expired";
  }
}

export function canMatch(r:WaitRecord,stage:0|1|2|3,observed:number,sig?:string) {
  return bloodNumber("wait_match",stage,r.state,Number(!!r.match),Number(!!r.match && r.match.sig===sig),
    bloodReal(r.created),bloodReal(r.expires),bloodReal(observed))===1;
}

export class ReplyStore {
  constructor(readonly dir: string, readonly scope: string) {}

  // A receiver may persist a signed reply after the caller stopped waiting.
  // A short lease bounds traffic across processes and rotates unavailable receipts.
  dueMatch() {
    if (!sqlite || !existsSync(join(this.dir,"reply-index.sqlite"))) return;
    return locked(this.dir, db => {
      const now=Date.now();
      const r=parse(db.prepare(`SELECT scope,wait,request,expires,data FROM waits WHERE scope=? AND expires>?
        AND json_extract(data,'$.match.envelope') IS NOT NULL
        AND COALESCE(json_extract(data,'$.nextCheck'),0)<=?
        AND (json_extract(data,'$.state')='pending' OR
          (json_extract(data,'$.state')='replied' AND json_extract(data,'$.id') IS NOT NULL AND
           COALESCE(json_extract(data,'$.delivery'),'waiting') IN ('waiting','held_for_review')))
        ORDER BY COALESCE(json_extract(data,'$.nextCheck'),0),expires LIMIT 1`).get(this.scope,now,now));
      if (!r || r.scope!==this.scope) return;
      r.nextCheck=now+waitLimits.lease;
      write(db,r);
      return r.wait;
    });
  }

  byRequest(request: string) {
    return locked(this.dir, db => parse(db.prepare("SELECT scope,wait,request,expires,data FROM waits WHERE scope=? AND request=?")
      .get(this.scope, request)));
  }

  // Called inside the inbox writer's BEGIN IMMEDIATE. Never open a second connection here.
  rememberFirst(db: DatabaseSync, request: string, pick: (r: WaitRecord) => WaitRecord["match"]) {
    const row = db.prepare("SELECT scope,wait,request,expires,data FROM waits WHERE scope=? AND request=?").get(this.scope, request);
    const record = parse(row);
    if (!record || !canMatch(record,0,Date.now())) return;
    const match = pick(record);
    if (match) {
      record.match = match;
      write(db, record);
    }
  }

  // The sole winner owns the right to submit. A crashed sender can only be queried.
  claim(r: WaitRecord): boolean | string {
    return locked(this.dir, db => {
      const now=Date.now();
      let prior:WaitRecord|undefined;
      if (r.desktopScope) {
        // An MCP host can reconnect with a different RPC ID. Reuse the same
        // accepted (or possibly accepted) submission, even across processes.
        prior=parse(db.prepare(`SELECT scope,wait,request,expires,data FROM waits WHERE scope=? AND expires>?
          AND json_extract(data,'$.desktopScope')=? AND json_extract(data,'$.input')=?
          AND (json_extract(data,'$.state')='pending' OR json_extract(data,'$.created')>?)
          ORDER BY expires DESC LIMIT 1`).get(this.scope,now,r.desktopScope,r.input,now-waitLimits.reuse));
      }
      const old=prior??parse(db.prepare("SELECT scope,wait,request,expires,data FROM waits WHERE scope=? AND wait=?").get(this.scope,r.wait));
      const count=old?0:Number(db.prepare(`SELECT count(*) AS n FROM waits
        WHERE scope=? AND expires>? AND json_extract(data,'$.state')='pending'`).get(this.scope,now)?.n);
      const plan=bloodNumber("wait_claim",Number(!!prior),Number(!!old),Number(old?.input===r.input),count);
      if (plan===5 && prior) return prior.wait;
      if (plan===2) return false;
      if (plan===3) throw Error("wait_conflict");
      if (plan!==1) throw Error("wait_limit");
      db.prepare("DELETE FROM waits WHERE expires < ?").run(now-waitLimits.retain);
      db.prepare("INSERT INTO waits VALUES(?,?,?,?,?)")
        .run(r.scope, r.wait, r.request, r.expires, JSON.stringify(r));
      return true;
    });
  }

  read(wait: string, change?: (r: WaitRecord) => void) {
    return locked(this.dir, db => {
      const row = db.prepare("SELECT scope,wait,request,expires,data FROM waits WHERE scope=? AND wait=?").get(this.scope, wait);
      const r = parse(row);
      if (!r || r.scope !== this.scope || r.wait !== wait || r.expires + waitLimits.retain <= Date.now())
        throw Error("wait_not_found");
      refresh(r);
      change?.(r);
      if (row!.data !== JSON.stringify(r)) write(db, r);
      return r;
    });
  }

  // A session lasts for one send or one status observation, including all
  // of its asynchronous inbox, permission and receipt lookups.
  watch(wait:string,expected?:WaitRecord){
    let identity=expected && binding(expected),receipt=expected?.id,match=expected && answer(expected);
    const check=(r:WaitRecord)=>{
      const key=binding(r),hit=answer(r);
      if(bloodNumber("wait_binding",Number(identity===undefined || key===identity),
        Number(receipt!==undefined),Number(receipt===r.id),Number(match!==undefined),Number(hit===match))!==1)
        throw Error(mismatch);
      identity=key;
      receipt=r.id;
      match=hit;
    };
    return (change?:(r:WaitRecord)=>void)=>this.read(wait,r=>{
      check(r);
      if(change){change(r);check(r);}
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

// One OS-backed writer per bound window profile. A crash releases the lock.
// Keep the empty lock file separate from the inbox and reservation database.
export async function withWakeWindow<T>(dir:string,work:()=>Promise<T>):Promise<T>{
  return withProfileControl(dir,"host-window",work);
}

// Keep slow external calls off SQLite inbox and permission transactions.
export async function withProfileControl<T>(dir:string,scope:"host-window"|"service-admin",work:()=>Promise<T>):Promise<T>{
  if(!sqlite){
    if(scope==="service-admin")return work();
    throw Error("host_sqlite_required");
  }
  const file=join(dir,scope+".lock");
  try{closeSync(openSync(file,"wx",0o600));}
  catch(error){if((error as NodeJS.ErrnoException).code!=="EEXIST")throw error;}
  const st=lstatSync(file);
  if(!st.isFile() || st.nlink!==1 || (process.platform!=="win32" && (st.uid!==process.getuid?.() || (st.mode&0o077)!==0)))
    throw Error("host_private_directory_required");
  const latch=new sqlite(file);
  try{
    try{latch.exec("PRAGMA busy_timeout=0; BEGIN IMMEDIATE");}
    catch{throw Error(scope==="host-window"?"host_console_busy":"service policy busy");}
    return await work();
  }finally{latch.close();}
}
