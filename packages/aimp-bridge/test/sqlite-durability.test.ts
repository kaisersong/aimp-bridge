import type { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { GroupStore } from "../src/group-store.ts";
import { locked, trackingAvailable } from "../src/reply-store.ts";

const tracked = it.runIf(trackingAvailable);
function temporary() {
  return mkdtempSync(join(tmpdir(),"aimp-durability-"));
}

// PRAGMAs such as synchronous and busy_timeout are connection settings.
// Reopening the file in an inspection connection would test SQLite defaults.
function actual(db:DatabaseSync) {
  expect(db.prepare("PRAGMA synchronous").get()?.synchronous).toBe(2);
  expect(db.prepare("PRAGMA busy_timeout").get()?.timeout).toBe(5000);
  expect(db.prepare("PRAGMA foreign_keys").get()?.foreign_keys).toBe(1);
  expect(db.prepare("PRAGMA quick_check").get()?.quick_check).toBe("ok");
  return db.prepare("PRAGMA journal_mode").get()?.journal_mode;
}

tracked("checks the live group and receipt writers, including reopen after an aborted write",()=>{
  const dir=temporary();
  try {
    for(let visit=0;visit<2;visit++) {
      const group=new GroupStore(dir) as unknown as {withDb<T>(work:(db:DatabaseSync)=>T):T};
      expect(group.withDb(actual)).toBe("wal");
      // The index uses its own transaction. Do not switch its journal as
      // a side effect of testing the group store.
      locked(dir,db=>{
        expect(["delete","persist","truncate","wal"]).toContain(actual(db));
        expect(db.prepare("PRAGMA user_version").get()?.user_version).toBe(1);
        expect(db.prepare("SELECT count(*) n FROM events").get()?.n).toBe(0);
      });
      expect(()=>locked(dir,db=>{
        db.exec("INSERT INTO events VALUES ('uncommitted',1)");
        throw Error("abort_index");
      })).toThrow("abort_index");
    }
  } finally {rmSync(dir,{recursive:true,force:true});}
});

tracked("leaves a newer receipt store untouched and does not invoke the writer",async()=>{
  const {DatabaseSync}=await import("node:sqlite");
  const dir=temporary();
  try {
    const file=join(dir,"reply-index.sqlite");
    const db=new DatabaseSync(file);
    try {
      db.exec("PRAGMA user_version=42; CREATE TABLE future (n INTEGER); INSERT INTO future VALUES(7)");
    } finally {db.close();}
    let entered=false;
    expect(()=>locked(dir,()=>{entered=true;})).toThrow("unsupported_reply_index");
    expect(entered).toBe(false);
    const reader=new DatabaseSync(file,{readOnly:true});
    try {
      expect(reader.prepare("PRAGMA user_version").get()?.user_version).toBe(42);
      expect(reader.prepare("SELECT n FROM future").get()?.n).toBe(7);
      expect(reader.prepare("SELECT count(*) n FROM sqlite_schema WHERE type='table'").get()?.n).toBe(1);
    } finally {reader.close();}
  } finally {rmSync(dir,{recursive:true,force:true});}
});
