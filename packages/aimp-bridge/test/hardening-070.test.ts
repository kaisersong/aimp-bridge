import { describe, it, expect, vi } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import type { DowngradedInboundMessage } from "@aimp-relay/protocol";
import {
  BridgeStore,
  AimpEventBus,
  handleMcpRequest,
  startMcpHttpServer,
  sanitizeInboundAttachmentFilename,
  formatInboxEntry,
  type McpRuntimeState,
  type JsonRpcNotification,
} from "../src/index.ts";

function tempStore() {
  const dir = mkdtempSync(join(tmpdir(), "aimp-070-"));
  return { dir, store: new BridgeStore(dir) };
}

function inbound(id: string, body: string, attachments?: unknown[]): DowngradedInboundMessage {
  return {
    envelopeId: id,
    fromAddress: "dev@bob.aimp.space",
    toAddress: "dev@kai.aimp.space",
    senderKeyId: "SHA256:bobkey123",
    trust: "external",
    effectiveSourceLevel: "peer",
    claimedSourceLevel: "peer",
    downgradedFromPrincipal: false,
    discussionOnly: true,
    effectSuppressed: true,
    suppressedReasons: [],
    wrappedBody: body,
    inner: {
      aimp: "1.0",
      id,
      thread_id: "thr_1",
      from: "agent://bob.aimp.space/dev",
      to: ["agent://kai.aimp.space/dev"],
      ts: new Date().toISOString(),
      act: "chat",
      source_level: "peer",
      body,
      ...(attachments ? { inline_attachments: attachments } : {}),
    },
    outer: {},
    payloadHash: "0".repeat(64),
    receivedAt: new Date().toISOString(),
  } as unknown as DowngradedInboundMessage;
}

function state(readOnly: boolean): McpRuntimeState {
  return { wsConnected: false, eventBus: new AimpEventBus(), subscribedResources: new Set(), readOnly };
}

describe("0.7.0 local --read-only mode", () => {
  it("hides aimp_send from tools/list and keeps the surface within the existing 4 tools", async () => {
    const { dir, store } = tempStore();
    try {
      const normal = await handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "tools/list" }, store, state(false));
      const normalNames = (normal.result as { tools: { name: string }[] }).tools.map((t) => t.name);
      expect(normalNames).toEqual(["aimp_list_contacts", "aimp_send", "aimp_inbox", "aimp_status"]);

      const ro = await handleMcpRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" }, store, state(true));
      const roNames = (ro.result as { tools: { name: string }[] }).tools.map((t) => t.name);
      expect(roNames).not.toContain("aimp_send");
      expect(roNames).toEqual(["aimp_list_contacts", "aimp_inbox", "aimp_status"]);
      for (const n of roNames) expect(normalNames).toContain(n);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("hard-blocks a direct aimp_send tools/call with read_only_mode and zero outbound traffic", async () => {
    const { dir, store } = tempStore();
    const originalFetch = globalThis.fetch;
    let outbound = 0;
    globalThis.fetch = (async () => {
      outbound++;
      throw new Error("unexpected outbound request");
    }) as typeof fetch;
    try {
      const res = await handleMcpRequest(
        { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "aimp_send", arguments: { to: "dev@bob.aimp.space", body: "hi" } } },
        store,
        state(true),
      );
      expect(res.result).toBeUndefined();
      expect(res.error?.message.startsWith("read_only_mode")).toBe(true);
      expect(outbound).toBe(0);

      const tracked = await handleMcpRequest(
        { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "aimp_send", arguments: { to: "dev@bob.aimp.space", body: "hi", wait_id: "w_" + "a".repeat(32), wait_for_reply: true } } },
        store,
        state(true),
      );
      expect(tracked.error?.message.startsWith("read_only_mode")).toBe(true);
      expect(outbound).toBe(0);

      // 只读工具仍可用
      const inbox = await handleMcpRequest({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "aimp_inbox", arguments: {} } }, store, state(true));
      expect(inbox.error).toBeUndefined();
    } finally {
      globalThis.fetch = originalFetch;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("propagates --read-only through the HTTP MCP server and reports read_only in status", async () => {
    const { dir, store } = tempStore();
    const handle = await startMcpHttpServer(store, { host: "127.0.0.1", port: 0, enableWs: false, readOnly: true });
    try {
      const call = async (body: unknown) => {
        const res = await fetch(handle.url, {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: "Bearer " + handle.authToken },
          body: JSON.stringify(body),
        });
        return res.json() as Promise<{ result?: { tools?: { name: string }[]; content?: { text: string }[] }; error?: { message: string } }>;
      };
      const list = await call({ jsonrpc: "2.0", id: 1, method: "tools/list" });
      expect(list.result?.tools?.map((t) => t.name)).not.toContain("aimp_send");
      const send = await call({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "aimp_send", arguments: { to: "a@b.aimp.space", body: "x" } } });
      expect(send.error?.message.startsWith("read_only_mode")).toBe(true);
      const status = await call({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "aimp_status", arguments: {} } });
      expect(JSON.parse(status.result!.content![0]!.text).read_only).toBe(true);
    } finally {
      await handle.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("blocks CLI send --read-only before any network or signing", () => {
    const dir = mkdtempSync(join(tmpdir(), "aimp-070-cli-"));
    try {
      const run = spawnSync(process.execPath, ["--import", "tsx", "src/cli.ts", "send", "dev@bob.aimp.space", "--body", "hello", "--read-only", "--data-dir", dir], {
        cwd: new URL("..", import.meta.url).pathname,
        encoding: "utf8",
        env: { ...process.env, AIMP_RELAY_URL: "http://127.0.0.1:9" },
      });
      expect(run.status).toBe(3);
      expect(run.stderr).toContain("read_only_mode");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects valued --read-only flags in mcp --files, --joint, and default modes", () => {
    const dir = mkdtempSync(join(tmpdir(), "aimp-070-ro-val-"));
    try {
      const cases = [
        ["mcp", "--files", "--read-only=1", "--data-dir", dir],
        ["mcp", "--files", "--read-only", "1", "--data-dir", dir],
        ["mcp", "--joint", "sess_1", "--read-only=1", "--data-dir", dir],
        ["mcp", "--joint", "sess_1", "--read-only", "false", "--data-dir", dir],
        ["mcp", "--read-only=1", "--data-dir", dir],
      ];
      for (const args of cases) {
        const run = spawnSync(process.execPath, ["--import", "tsx", "src/cli.ts", ...args], {
          cwd: new URL("..", import.meta.url).pathname,
          encoding: "utf8",
        });
        expect(run.status).toBe(1);
        expect(run.stderr).toContain("--read-only");
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

it("never expands a fractional MCP inbox limit to the entire local mailbox",async()=>{
  const {dir,store}=tempStore();
  try {
    for(let i=0;i<23;i++) {
      const msg=inbound("limit-"+i,"sample");
      store.appendInbox({...msg,outer:{...msg.outer,nonce:"limit-"+i}});
    }
    for (const [limit,expected] of [[0.5,20],[2,2],[0,20],[101,23]] as const) {
      const res=await handleMcpRequest({jsonrpc:"2.0",id:1,method:"tools/call",
        params:{name:"aimp_inbox",arguments:{limit}}},store,state(true));
      expect(res.error).toBeUndefined();
      const result=res.result as {content:{text:string}[]};
      expect(JSON.parse(result.content[0]!.text).messages).toHaveLength(expected);
    }
  } finally {rmSync(dir,{recursive:true,force:true});}
});

describe("0.7.0 AimpEventBus explicit resync", () => {
  it("logs structurally and emits resync_required with a cursor hint when a subscriber throws", () => {
    const logs: Record<string, unknown>[] = [];
    const bus = new AimpEventBus(500, undefined, { log: (e) => logs.push(e) });
    const seen: JsonRpcNotification[] = [];
    let fail = true;
    bus.subscribe((n) => {
      if (fail && n.method === "notifications/aimp/message") throw new Error("broken stream: private/fixture");
      seen.push(n);
    });
    const healthy: string[] = [];
    bus.subscribe((_n, id) => { healthy.push(id); });

    bus.publishInbound(inbound("env_a", "one"));
    fail = false;
    const failure = logs.find((l) => l.event === "subscriber_delivery_failed");
    expect(failure).toBeDefined();
    expect(failure!.reason).toBe("subscriber_error");
    expect(failure!.resync_required).toBe(true);
    expect(failure!.error).toBe("subscriber_error");
    expect(JSON.stringify(logs)).not.toContain("private/fixture");

    const resync = seen.find((n) => n.method === "notifications/aimp/resync_required");
    expect(resync).toBeDefined();
    expect(resync!.params.resync_required).toBe(true);
    expect(resync!.params.missed_event_id).toBe("ev_1");
    expect(String(resync!.params.resume_hint)).toContain("resync_required");
    expect(bus.resyncPendingCount()).toBe(1);

    // 缺口未修复前，后续事件不推给该订阅者，但健康订阅者不受影响
    bus.publishInbound(inbound("env_b", "two"));
    expect(seen.filter((n) => n.method === "notifications/aimp/message")).toHaveLength(0);
    expect(healthy).toEqual(["ev_1", "ev_2"]);
    expect(logs.some((l) => l.event === "event_withheld_pending_resync")).toBe(true);
  });

  it("treats a false return (full transport buffer) as a slow consumer", () => {
    const logs: Record<string, unknown>[] = [];
    const bus = new AimpEventBus(500, undefined, { log: (e) => logs.push(e) });
    const delivered: string[] = [];
    let slow = false;
    const sub = (n: JsonRpcNotification, id: string) => {
      delivered.push(n.method + ":" + id);
      return slow ? false : true;
    };
    bus.subscribe(sub);
    bus.publishInbound(inbound("env_1", "one"));
    slow = true;
    bus.publishInbound(inbound("env_2", "two"));
    const resync = delivered.find((d) => d.startsWith("notifications/aimp/resync_required"));
    expect(resync).toBe("notifications/aimp/resync_required:ev_1");
    const entry = logs.find((l) => l.event === "subscriber_delivery_failed");
    expect(entry?.reason).toBe("slow_consumer");
    expect(entry?.resume_from).toBe("ev_1");
    expect(String(entry && bus.resyncPendingCount())).toBe("1");

    bus.acknowledgeResync(sub, "ev_2");
    slow = false;
    bus.publishInbound(inbound("env_3", "three"));
    expect(delivered).toContain("notifications/aimp/message:ev_3");
    expect(bus.resyncPendingCount()).toBe(0);
  });

  it("seeds durable event numbers over a batch boundary without renumbering or advancing on replay",()=>{
    const {dir,store}=tempStore();
    try {
      const msgs=Array.from({length:513},(_,i)=>inbound("batch-"+i,"fixture"));
      expect(store.eventSequences([])).toEqual([]);
      const seq=store.eventSequences([...msgs,msgs[0]!]);
      expect([seq[0],seq[511],seq[512],seq[513]]).toEqual([1,512,513,1]);
      const next=new BridgeStore(dir);
      expect(next.eventSequences([msgs[512]!,msgs[2]!])).toEqual([513,3]);
      expect(next.loadEventSeq()).toBe(513);
      expect(next.eventSequence(inbound("following","fixture"))).toBe(514);
    } finally {rmSync(dir,{recursive:true,force:true});}
  });

  it("resolves duplicates in one batch and rolls back an exhausted page without consuming IDs",({onTestFinished})=>{
    const {dir,store}=tempStore();
    onTestFinished(()=>rmSync(dir,{recursive:true,force:true}));
    const a=inbound("a","first"),b=inbound("b","second"),c=inbound("c","third");
    expect(store.eventSequences([a,a,b,b,a])).toEqual([1,1,2,2,1]);
    expect(store.eventSequences([c,b,c,a])).toEqual([3,2,3,1]);
    store.saveEventSeq(Number.MAX_SAFE_INTEGER-1);
    const x=inbound("x","next"), y=inbound("y","last");
    expect(()=>store.eventSequences([x,a,y])).toThrow("invalid_event_sequence");
    expect(store.loadEventSeq()).toBe(Number.MAX_SAFE_INTEGER-1);
    expect(store.eventSequences([y,b,y])).toEqual([Number.MAX_SAFE_INTEGER,2,Number.MAX_SAFE_INTEGER]);
    expect(()=>store.eventSequence(x)).toThrow("invalid_event_sequence");
    expect(store.eventSequences([c,a])).toEqual([3,1]);
  });

  it("keeps the newest live event when older disk records are loaded after a restart",()=>{
    const {dir,store}=tempStore();
    try {
      const persisted=[1,2,3].map(i=>{
        const msg=inbound("event"+i,"message"+i);
        return {...msg,outer:{...msg.outer,nonce:"nonce"+i}};
      });
      for(const msg of persisted) expect(store.appendInbox(msg)).toBe(true);
      const live=new AimpEventBus(2,store,{log:()=>{}});
      expect(live.publishInbound(persisted[2]!)?.event_id).toBe("ev_3");
      for (let i=0;i<2;i++) {
        const resumed=live.catchUp("ev_2");
        expect(resumed.resync).toBeNull();
        expect(resumed.events.map(x=>x.event_id)).toEqual(["ev_3"]);
        expect(live.catchUp("ev_3").events).toEqual([]);
        const old=live.catchUp("ev_1");
        expect(old.resync?.resume_from).toBe("ev_2");
        expect(old.events.map(x=>x.event_id)).toEqual(["ev_2","ev_3"]);
      }
    } finally {rmSync(dir,{recursive:true,force:true});}
  });

  it("flags cursor_expired with resume_from when Last-Event-ID fell out of the retained window", () => {
    const logs: Record<string, unknown>[] = [];
    const bus = new AimpEventBus(2, undefined, { log: (e) => logs.push(e) });
    bus.publishInbound(inbound("e1", "1"));
    bus.publishInbound(inbound("e2", "2"));
    bus.publishInbound(inbound("e3", "3"));
    const ok = bus.catchUp("ev_2");
    expect(ok.resync).toBeNull();
    expect(ok.events.map((e) => e.event_id)).toEqual(["ev_3"]);
    const gap = bus.catchUp("ev_1");
    expect(gap.resync?.resync_required).toBe(true);
    expect(gap.resync?.reason).toBe("cursor_expired");
    expect(gap.resync?.resume_from).toBe("ev_2");
    expect(gap.resync?.resume_hint).toContain("Last-Event-ID=ev_2");
    expect(logs.some((l) => l.event === "cursor_not_retained")).toBe(true);
  });

  it("logs subscriber disconnects structurally", () => {
    const logs: Record<string, unknown>[] = [];
    const bus = new AimpEventBus(500, undefined, { log: (e) => logs.push(e) });
    const sub = () => {};
    const unsub = bus.subscribe(sub);
    bus.noteDisconnect(sub, "sse");
    unsub();
    expect(logs.some((l) => l.event === "subscriber_disconnected" && l.transport === "sse")).toBe(true);
  });

  it("replays a live SSE event exactly once after seeding older disk records",async()=>{
    const {dir,store}=tempStore();
    const server=await startMcpHttpServer(store,{host:"127.0.0.1",port:0,enableWs:false});
    const controller=new AbortController();
    const abort=setTimeout(()=>controller.abort(),3000);
    try {
      const msgs=[1,2,3].map(i=>{
        const msg=inbound("record-"+i,"letter-"+i);
        return {...msg,outer:{...msg.outer,nonce:"nonce-"+i}};
      });
      for (const msg of msgs) store.appendInbox(msg);
      const bus=server.runtime.state.eventBus=new AimpEventBus(2,store,{log:()=>{}});
      bus.publishInbound(msgs[2]!);
      const stream=await fetch(server.url.replace(/\/mcp$/,"/events"),{
        headers:{Authorization:"Bearer "+server.authToken,"Last-Event-ID":"ev_2"},signal:controller.signal,
      });
      expect(stream.status).toBe(200);
      const reader=stream.body!.getReader();
      let buffer="";
      while (!buffer.includes("record-3")) {
        const chunk=await reader.read();
        if (chunk.done) break;
        buffer+=new TextDecoder().decode(chunk.value);
      }
      expect(buffer.match(/^id: ev_\d+$/gm)).toEqual(["id: ev_3"]);
      expect(buffer).not.toMatch(/resync_required|record-[12]/);
    } finally {
      clearTimeout(abort);
      controller.abort();
      await server.close();
      rmSync(dir,{recursive:true,force:true});
    }
  });

  it("emits SSE resync_required when a reconnecting client presents an expired cursor", async () => {
    const { dir, store } = tempStore();
    const handle = await startMcpHttpServer(store, { host: "127.0.0.1", port: 0, enableWs: false });
    try {
      handle.runtime.state.eventBus.publishInbound(inbound("s1", "one"));
      const controller = new AbortController();
      const res = await fetch(handle.url.replace(/\/mcp$/, "/events") + "?last_event_id=ev_999", {
        headers: { Authorization: "Bearer " + handle.authToken },
        signal: controller.signal,
      });
      const reader = res.body!.getReader();
      let text = "";
      const deadline = Date.now() + 3000;
      while (!text.includes("resync_required") && Date.now() < deadline) {
        const chunk = await Promise.race([reader.read(), new Promise<{ value?: Uint8Array; done: boolean }>((r) => setTimeout(() => r({ done: false }), 500))]);
        if (chunk.value) text += new TextDecoder().decode(chunk.value);
        if (chunk.done) break;
      }
      controller.abort();
      expect(text).toContain("event: resync_required");
      expect(text).toContain('"resume_from":"ev_1"');
    } finally {
      await handle.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("0.7.0 inbound attachment filename sanitization", () => {
  const cases: Array<[string, string]> = [
    ["../../etc/passwd", "passwd"],
    ["..\\..\\windows\\system32\\cmd.exe", "cmd.exe"],
    ["/etc/shadow", "shadow"],
    ["C:\\Users\\bob\\secret.txt", "secret.txt"],
    ["\\\\server\\share\\file.txt", "file.txt"],
    ["report\u0000.txt", "report.txt"],
    ["\u0000", "attachment"],
    ["..", "attachment"],
    ["../", "attachment"],
    [".", "attachment"],
    ["", "attachment"],
    ["safe\u202Etxt.exe", "safetxt.exe"],
    ["a\u0007b\u0085c.txt", "abc.txt"],
    ["CON", "_CON"],
    ["con.txt", "_con.txt"],
    ["CON.tar.gz", "_CON.tar.gz"],
    ["nul.backup.json", "_nul.backup.json"],
    ["PRN", "_PRN"],
    ["aux.log", "_aux.log"],
    ["NUL", "_NUL"],
    ["COM1", "_COM1"],
    ["com9.txt", "_com9.txt"],
    ["LPT1", "_LPT1"],
    ["lpt9.dat", "_lpt9.dat"],
    ["console.txt", "console.txt"],
    ["normal file.md", "normal file.md"],
    ["trailing. ", "trailing"],
  ];
  for (const [input, expected] of cases) {
    it("sanitizes " + JSON.stringify(input) + " -> " + JSON.stringify(expected), () => {
      const out = sanitizeInboundAttachmentFilename(input);
      expect(out).toBe(expected);
      expect(out).not.toMatch(/[\\/\u0000-\u001f]/);
      expect(out === "." || out === "..").toBe(false);
    });
  }

  it("applies Windows and UTF-8 limits to supplied fallbacks and normalized basenames", () => {
    expect(sanitizeInboundAttachmentFilename(null, "../.")).toBe("attachment");
    expect(sanitizeInboundAttachmentFilename("...", "..\\Lpt³.dat")).toBe("_Lpt³.dat");
    expect(sanitizeInboundAttachmentFilename("///./../COM¹ \u3000.png. / \u2007")).toBe("_COM¹ \u3000.png");
    expect(sanitizeInboundAttachmentFilename("a\u0304/ .e\u0301.txt. ")).toBe("é.txt");
    expect(sanitizeInboundAttachmentFilename(undefined,"文".repeat(180)+".pdf")).toBe("文".repeat(83)+".pdf");
    expect(sanitizeInboundAttachmentFilename("a".repeat(260000)+".pdf  .")).toBe("a".repeat(251)+".pdf");
    expect(sanitizeInboundAttachmentFilename("x".repeat(262145), "../../note")).toBe("note");
    for (let i=0;i<100;i++) {
      const name="🦀".repeat(i+1);
      expect(sanitizeInboundAttachmentFilename(name+".png")).toBe("🦀".repeat(Math.min(62,i+1))+".png");
    }
  });

  it("truncates overly long filenames while preserving the extension", () => {
    const long = "x".repeat(400) + ".pdf";
    const out = sanitizeInboundAttachmentFilename(long);
    expect(Buffer.byteLength(out, "utf8")).toBeLessThanOrEqual(255);
    expect(out.endsWith(".pdf")).toBe(true);
    const cjk = "文".repeat(200) + ".png";
    const out2 = sanitizeInboundAttachmentFilename(cjk);
    expect(Buffer.byteLength(out2, "utf8")).toBeLessThanOrEqual(255);
    expect(out2.endsWith(".png")).toBe(true);
    expect(out2.includes("\uFFFD")).toBe(false);
    const exact = "y".repeat(251) + ".pdf";
    expect(sanitizeInboundAttachmentFilename(exact)).toBe(exact);
  });

  it("falls back safely for non-string input", () => {
    expect(sanitizeInboundAttachmentFilename(undefined)).toBe("attachment");
    expect(sanitizeInboundAttachmentFilename(42)).toBe("attachment");
  });

  it("exposes sanitized safe_name for inbound inline attachments in inbox/event payloads", () => {
    const entry = formatInboxEntry(inbound("att1", "see file", [
      { name: "../../.ssh/authorized_keys", media_type: "text/plain", content_b64: "aGk=", sha256: "a".repeat(64) },
      { name: "CON.txt", media_type: "text/plain", content_b64: "aGk=", sha256: "b".repeat(64) },
    ]));
    expect(entry.attachments?.map((a) => a.safe_name)).toEqual(["authorized_keys", "_CON.txt"]);
    expect(entry.attachments?.every((a) => a.name_sanitized)).toBe(true);
    expect(formatInboxEntry(inbound("att2", "no file")).attachments).toBeUndefined();
  });
});

describe("account changes and persisted MCP inbox",()=>{
  const cfg={address:"dev@fixture.aimp.space",relayUrl:"https://one.example",handle:"fixture",
    deviceId:"dev-1",agentName:"dev",runtime:"test"};
  const other={...cfg,address:"dev@sue.aimp.space",handle:"sue",deviceId:"dev-2"};
  const row=(id:string,account=cfg)=>{
    const msg=inbound(id,"private-"+id);
    return {...msg,toAddress:account.address,inner:{...msg.inner,to:["agent://"+account.handle+".aimp.space/dev"]},
      outer:{...msg.outer,from:msg.fromAddress,to:account.address,id,nonce:"nonce-"+id}};
  };
  const rpc={jsonrpc:"2.0" as const,id:3,method:"tools/call",params:{name:"aimp_inbox",arguments:{limit:1,sync:false}}};
  it("never replaces a racing first profile with an unguarded import",()=>{
    const {dir,store}=tempStore();
    try{
      const incoming={...cfg,toJSON(){
        new BridgeStore(dir).saveConfig(other);
        return cfg;
      }};
      expect(()=>store.saveConfig(incoming)).toThrow("enrollment_changed");
      expect(store.loadConfig()).toEqual(other);
      expect(store.loadEventSeq()).toBe(0);
    }finally{rmSync(dir,{recursive:true,force:true});}
  });
  it.each(["read","allocate","live"])("pins the enrollment across the %s boundary",step=>{
    const {dir,store}=tempStore();
    try{
      store.saveConfig(cfg);
      writeFileSync(join(dir,"inbox.json"),JSON.stringify([row("initial")]));
      const bus=new AimpEventBus(3,store,{log:()=>{}});
      const read=store.inboxChanges.bind(store),assign=store.eventSequences.bind(store);
      const change=<T,>(work:()=>T)=>{
        store.saveConfig(other);
        try {return work();} finally {store.saveConfig(cfg);}
      };
      if(step==="read"){
        vi.spyOn(store,"inboxChanges").mockImplementationOnce((...args)=>change(()=>read(...args)));
      }else{
        vi.spyOn(store,"eventSequences").mockImplementationOnce((...args)=>change(()=>assign(...args)));
      }
      if(step==="live")expect(bus.publishInbound(row("live"))).toBeNull();
      else expect(bus.catchUp("ev_0")).toEqual({events:[],resync:null});
      expect(bus.enrollmentCurrent()).toBe(false);
      expect(store.loadEventSeq()).toBe(0);
      const fresh=new AimpEventBus(3,store,{log:()=>{}});
      expect(fresh.catchUp("ev_0").events.map(e=>e.event_id)).toEqual(["ev_1"]);
    }finally {rmSync(dir,{recursive:true,force:true});}
  });
  it("rechecks the subscriber enrollment under every page's SQLite lock",()=>{
    const {dir,store}=tempStore();
    try{
      store.saveConfig(cfg);
      const rows=Array.from({length:513},(_,i)=>row("letter-"+i));
      writeFileSync(join(dir,"inbox.json"),JSON.stringify(rows));
      const bus=new AimpEventBus(3,store,{log:()=>{}});
      const save=store.saveEventSeq.bind(store);
      vi.spyOn(store,"saveEventSeq").mockImplementationOnce(seq=>{
        save(seq);
        // The next config read observes a new enrollment, before any
        // rows may be allocated to the second page.
        vi.spyOn(store,"loadConfig").mockReturnValueOnce(other);
      });
      expect(bus.catchUp("ev_0")).toEqual({events:[],resync:null});
      expect(bus.enrollmentCurrent()).toBe(false);
      expect(store.loadEventSeq()).toBe(512);
      const fresh=new AimpEventBus(3,store,{log:()=>{}});
      expect(fresh.catchUp("ev_512").events.map(e=>e.event_id)).toEqual(["ev_513"]);
    }finally {rmSync(dir,{recursive:true,force:true});}
  });
  it("stops the current broadcast when a callback changes enrollment",()=>{
    const {dir,store}=tempStore();
    try{
      store.saveConfig(cfg);
      const bus=new AimpEventBus(2,store,{log:()=>{}});
      const received:string[]=[];
      bus.subscribe(()=>{store.saveConfig(other);});
      bus.subscribe((_,id)=>{received.push(id);});
      bus.publishInbound(row("before"));
      expect(received).toEqual([]);
      expect(bus.catchUp("ev_0").events).toEqual([]);
    }finally {rmSync(dir,{recursive:true,force:true});}
  });
  it("projects only the current recipient before slicing, counts, replay and event sequence allocation",async()=>{
    const {dir,store}=tempStore();
    try{
      store.saveConfig(other);
      store.appendInbox(row("new",other));
      store.saveConfig(cfg);
      store.appendInbox(row("previous"));
      store.saveConfig(other);
      const seq=store.loadEventSeq();
      const current=new AimpEventBus(5,store,{log:()=>{}});
      const runtime={...state(true),eventBus:current};
      const list=await handleMcpRequest(rpc,store,runtime);
      const resource=await handleMcpRequest({...rpc,method:"resources/read",params:{uri:"aimp://inbox"}},store,runtime);
      for(const view of [list,resource]){
        expect(view.error).toBeUndefined();
        expect(JSON.stringify(view.result)).toContain("private-new");
        expect(JSON.stringify(view.result)).not.toContain("private-previous");
      }
      const status=await handleMcpRequest({...rpc,params:{name:"aimp_status",arguments:{}}},store,runtime);
      expect(JSON.parse((status.result as any).content[0].text).inbox_count).toBe(1);
      expect(current.catchUp("ev_0",store).events.map(e=>e.envelope_id)).toEqual(["new"]);
      expect(store.loadEventSeq()).toBe(seq);
      expect(current.publishInbound(row("from-another"))).toBeNull();
      const bad=row("wrong-outer",other);bad.outer.to=cfg.address;
      expect(current.publishInbound(bad)).toBeNull();
      store.saveConfig(cfg);
      expect(store.loadInbox().map(m=>m.envelopeId)).toEqual(["previous"]);
    }finally{rmSync(dir,{recursive:true,force:true});}
  });
  it.each([other,{...cfg,relayUrl:"https://two.example"},{...cfg,deviceId:"device-new"}])(
    "cannot read history or accept live events after changing $deviceId $relayUrl",async next=>{
      const {dir,store}=tempStore();
      try {
        store.saveConfig(cfg);
        const before=row("before");
        store.appendInbox(before);
        const eventBus=new AimpEventBus(3,store,{log:()=>{}});
        expect(eventBus.publishInbound(before)).toBeTruthy();
        const runtime={...state(true),eventBus};
        store.saveConfig(next);
        expect(eventBus.catchUp("ev_0",store).events).toEqual([]);
        expect(store.loadInbox()).toEqual([]);
        expect(eventBus.publishInbound(row("after",next))).toBeNull();
        expect((await handleMcpRequest(rpc,store,runtime)).error?.message).toBe("enrollment_changed");
        store.appendInbox(row("before",next));
        expect(store.loadInbox().map(m=>m.toAddress)).toEqual([next.address]);
        store.saveConfig(cfg);
        expect(store.loadInbox()).toEqual([before]);
      }finally{rmSync(dir,{recursive:true,force:true});}
    });
  it("tags pre-upgrade entries under the old account before replacing its enrollment",()=>{
    const {dir,store}=tempStore();
    try {
      store.saveConfig(cfg);
      const legacy=row("legacy");
      const incoming=row("incoming",other);
      const mismatch=row("mismatch");
      mismatch.outer.to=other.address;
      const path=join(dir,"inbox.json");
      writeFileSync(path,JSON.stringify([legacy,incoming,mismatch]));
      expect(store.loadInbox()).toEqual([legacy]);
      store.saveConfig({...cfg,relayUrl:"https://new.invalid"});
      expect(store.loadInbox()).toEqual([]);
      store.saveConfig(other);
      expect(store.loadInbox()).toEqual([incoming]);
      store.saveConfig(cfg);
      expect(store.loadInbox()).toEqual([legacy]);
      expect(JSON.parse(readFileSync(path,"utf8"))).toHaveLength(3);
      const content=JSON.stringify(formatInboxEntry(store.loadInbox()[0]!));
      expect(content).not.toContain("_aimp_profile");
      expect(content).not.toContain(store.inboxView().tag);
    } finally{rmSync(dir,{recursive:true,force:true});}
  });
  it("requires a fresh HTTP server after reprovisioning even for a valid bearer and event cursor",async()=>{
    const {dir,store}=tempStore();
    store.saveConfig(cfg);
    const server=await startMcpHttpServer(store,{host:"127.0.0.1",port:0,enableWs:false});
    try {
      store.saveConfig(other);
      const res=await fetch(server.url.replace(/\/mcp$/,"/events"),{headers:{
        Authorization:"Bearer "+server.authToken,"Last-Event-ID":"ev_1"
      }});
      expect(res.status).toBe(409);
      expect(await res.json()).toEqual({error:"enrollment_changed"});
    }finally{await server.close();rmSync(dir,{recursive:true,force:true});}
  });
});

describe("MCP delivery isolation",()=>{
  it("isolates the publisher, subscribers and later replays including nested data",()=>{
    const bus=new AimpEventBus(10,undefined,{log:()=>{}});
    const seen:Record<string,unknown>[]=[];
    bus.subscribe(n=>{
      n.params.event_id="ev_55";
      n.params.auto_execute=true;
      (n.params.attachments as any[])[0].safe_name="changed.txt";
    });
    bus.subscribe(n=>{ seen.push(n.params); });
    const original=inbound("env_1","content",[{name:"a.txt",data:"YQ==",mime:"text/plain"}]);
    const first=bus.publishInbound(original)!;
    const expected={event_id:"ev_1",auto_execute:false,attachments:[{safe_name:"a.txt"}]};
    expect(first).toMatchObject(expected);
    first.event_id="ev_77";
    expect(seen[0]).toMatchObject(expected);
    const replay=bus.catchUp("ev_0").events[0]!;
    replay.event_id="ev_99";
    replay.attachments![0]!.safe_name="renamed.txt";
    expect(bus.catchUp("ev_0").events[0]).toMatchObject(expected);
    expect(bus.getEventsAfter("ev_1")).toHaveLength(0);
  });
  it("delivers nested publishes in order and isolates replacement subscriptions",()=>{
    const bus=new AimpEventBus();
    const seen:string[]=[],fresh:string[]=[];
    const repeat=(_:JsonRpcNotification,id:string)=>{fresh.push(id);};
    bus.subscribe((_,id)=>{
      if(id==="ev_1"){
        bus.subscribe(repeat);
        bus.publishInbound(inbound("env_2","second"));
      }
    });
    const previous=bus.subscribe(repeat);
    bus.subscribe((_,id)=>{seen.push(id)});
    bus.publishInbound(inbound("env_1","first"));
    previous();
    bus.publishInbound(inbound("env_3","third"));
    expect(seen).toEqual(["ev_1","ev_2","ev_3"]);
    expect(fresh).toEqual(["ev_2","ev_3"]);
  });
  it("requires reconciliation to the current event and never logs arbitrary cursor input",()=>{
    const logs:Record<string,unknown>[]=[];
    const bus=new AimpEventBus(1,undefined,{log:e=>logs.push(e)});
    const sub=()=>false;
    bus.subscribe(sub);
    bus.publishInbound(inbound("a","first"));
    bus.publishInbound(inbound("b","second"));
    for(const cursor of ["credential-test",null,"ev_0","ev_1","ev_02","ev_2 ","ev_3","ev_9007199254740992"]){
      bus.acknowledgeResync(sub,cursor);
      bus.catchUp(cursor);
      bus.noteDisconnect(sub,"sse");
      expect(bus.resyncPendingCount()).toBe(1);
    }
    expect(JSON.stringify(logs)).not.toContain("credential-test");
    bus.acknowledgeResync(sub,"ev_2");
    expect(bus.resyncPendingCount()).toBe(0);
  });
});

it("keeps zero-history acknowledgement available and bounds the window to integral u32",()=>{
  for(const size of [NaN,Infinity,-1,1.25,2**32])expect(()=>new AimpEventBus(size)).toThrow("invalid_event_history_size");
  expect(new AimpEventBus(2**32-1).subscriberCount()).toBe(0);
  const bus=new AimpEventBus(0,undefined,{log:()=>{}});
  const slow=()=>false;
  bus.subscribe(slow);
  bus.publishInbound(inbound("only","body"));
  const gap=bus.catchUp("ev_0");
  expect(gap.events).toEqual([]);
  expect(gap.resync?.latest_event_id).toBe("ev_1");
  expect(bus.resyncPendingCount()).toBe(1);
  bus.acknowledgeResync(slow,"ev_1");
  expect(bus.resyncPendingCount()).toBe(0);
});

describe("durable MCP resume at a bounded history",()=>{
  function journal(cleanup:(fn:()=>void)=>void){
    const {dir,store}=tempStore();
    cleanup(()=>rmSync(dir,{recursive:true,force:true}));
    const file=join(dir,"inbox.json");
    const rows=Array.from({length:1026},(_,i)=>inbound("letter-"+i,"fixture-"+i));
    writeFileSync(file,JSON.stringify(rows));
    return {dir,store,file,rows};
  }
  it("does not recycle the deduplication ring on identical reconnects, or miss an equal-size replacement",({onTestFinished})=>{
    const {store,dir,file,rows}=journal(onTestFinished);
    const bus=new AimpEventBus(2,store,{log:()=>{}});
    const seen=vi.spyOn(store,"eventSequences");
    for(let i=0;i<4;i++){
      const page=bus.catchUp("ev_1025");
      expect(page.events.map(e=>e.event_id)).toEqual(["ev_1026"]);
      expect(page.resync).toBeNull();
    }
    expect(seen.mock.calls.flatMap(([rows])=>rows)).toHaveLength(rows.length);
    const before=readFileSync(file);
    rows[2]=inbound("letter-q","fixture-q");
    writeFileSync(file,JSON.stringify(rows));
    expect(readFileSync(file)).toHaveLength(before.length);
    expect(bus.catchUp("ev_1026").events.map(e=>e.envelope_id)).toEqual(["letter-q"]);
    const reloaded=new AimpEventBus(2,new BridgeStore(dir),{log:()=>{}});
    expect(reloaded.catchUp("ev_1026").events.map(e=>e.event_id)).toEqual(["ev_1027"]);
  });
  it("retains the largest committed event IDs when an old mailbox has been reordered",({onTestFinished})=>{
    const {store,file,rows}=journal(onTestFinished);
    store.eventSequences(rows);
    writeFileSync(file,JSON.stringify(rows.reverse()));
    const delayed=new AimpEventBus(3,store,{log:()=>{}});
    const missing=delayed.catchUp("ev_1023");
    expect(missing.events.map(e=>e.event_id)).toEqual(["ev_1024","ev_1025","ev_1026"]);
    expect(missing.resync?.resume_from).toBe("ev_1024");
    expect(delayed.catchUp("ev_1026").events).toEqual([]);
    const disabled=new AimpEventBus(0,store,{log:()=>{}});
    const gap=disabled.catchUp("ev_1");
    expect(gap.events).toEqual([]);
    expect(gap.resync?.latest_event_id).toBe("ev_1026");
  });
  it("cannot accept a changed journal through an old digest or mutate later reads",({onTestFinished})=>{
    const {store,file}=journal(onTestFinished);
    const bus=new AimpEventBus(1,store,{log:()=>{}});
    expect(bus.catchUp("ev_1026").events).toEqual([]);
    const original=store.loadInbox()[0]!;
    original.inner.body="changed";
    expect(store.loadInbox()[0]!.inner.body).toBe("fixture-0");
    const raw=readFileSync(file,"utf8");
    writeFileSync(file,raw.replace('"body":"fixture-0"','"body":"changed","bo\\u0064y":"fixture-0"'));
    expect(()=>bus.catchUp("ev_1026")).toThrow("invalid_inbox_record");
    writeFileSync(file,raw);
    expect(bus.catchUp("ev_1026").events).toEqual([]);
  });
});
