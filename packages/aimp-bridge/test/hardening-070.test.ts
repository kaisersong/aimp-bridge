import { describe, it, expect } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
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

describe("0.7.0 AimpEventBus explicit resync", () => {
  it("logs structurally and emits resync_required with a cursor hint when a subscriber throws", () => {
    const logs: Record<string, unknown>[] = [];
    const bus = new AimpEventBus(500, undefined, { log: (e) => logs.push(e) });
    const seen: JsonRpcNotification[] = [];
    let fail = true;
    bus.subscribe((n) => {
      if (fail && n.method === "notifications/aimp/message") throw new Error("broken stream");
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
    expect(failure!.error).toBe("broken stream");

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
