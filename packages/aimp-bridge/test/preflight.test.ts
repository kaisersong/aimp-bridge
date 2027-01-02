import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { generateEd25519KeyPair, verifyHttpRequest } from "@aimp-relay/protocol";
import { formatPreflight, runPreflight, taskGate } from "../src/preflight.ts";
import { handleMcpRequest } from "../src/mcp-server.ts";
import { permissions } from "../src/permissions.ts";
import { AimpBridgeClient } from "../src/client.ts";
import { BridgeStore } from "../src/store.ts";

const cfg = {
  address: "desk@alice.aimp.example", handle: "alice", agentName: "desk",
  deviceId: "private-device", relayUrl: "https://relay.aimp.example", runtime: "test",
};
const target = "reviewer@bob.aimp.example";
const tiers = [null, "L1", "L2", "L3"] as const;
type Tier = typeof tiers[number];

function friend(out: Tier = "L2", back: Tier = "L2") {
  return {
    handle: "bob", status: "active", since: "2026-01-01T00:00:00Z",
    granted_tier: "L3", peer_granted_tier: "L3",
    permission_requests: [{ id: "private-id", reason: "private-reason" }],
    // Neither the account default nor another agent's L3 grant is a fallback.
    peer_exposed_agents: [
      { agent_id: "private-agent", address: "private-agent@bob.aimp.example", tier: "L3", owner_handle: "bob" },
      ...(out ? [{ agent_id: "reviewer", address: target, tier: out, owner_handle: "bob" }] : []),
    ],
    my_exposed_agents: [
      { agent_id: "private-agent", address: "private-agent@alice.aimp.example", tier: "L3" },
      ...(back ? [{ agent_id: "desk", address: cfg.address, tier: back }] : []),
    ],
  };
}

let store: BridgeStore;
const request = vi.fn<typeof fetch>();
beforeEach(async () => {
  vi.stubEnv("AIMP_RELAY_URL", undefined);
  vi.stubGlobal("fetch", request);
  store = new BridgeStore(mkdtempSync(join(tmpdir(), "aimp-preflight-")));
  store.saveConfig(cfg);
  store.saveKeyPair(await generateEd25519KeyPair());
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  request.mockReset();
  rmSync(store.dataDir, { recursive: true, force: true });
});

async function check(address = target, flow = "proposal-return") {
  const result = await runPreflight([address, "--flow", flow, "--data-dir", store.dataDir, "--json"]);
  const text = formatPreflight(result);
  expect(result).toMatchObject({ device: "unchecked", acceptance: "unknown" });
  expect(result.warning).toContain("已排队或已送达的消息可能仍可见");
  expect(text).toContain(result.warning);
  expect(text + JSON.stringify(result)).not.toMatch(/private-|permission_requests|Error:|\n\s+at /);
  return result;
}

it("signs one contacts read, normalizes the target and leaves the local store untouched", async () => {
  request.mockResolvedValueOnce(Response.json({ friends: [friend("L2", "L1")] }));
  const result = await check(target.toUpperCase());
  expect(result).toMatchObject({
    flow: "proposal-return", outbound: "tier_matched", return: "tier_insufficient",
    next: "peer_requests_access_to_my_agent",
  });
  expect(Date.parse(result.observed_from!)).toBeLessThanOrEqual(Date.parse(result.observed_until!));
  expect(request).toHaveBeenCalledTimes(1);
  const [url, options] = request.mock.calls[0]!;
  expect(url).toBe(cfg.relayUrl + "/aimp/v1/friends");
  expect(options?.method).toBe("GET");
  expect(["manual", "error"]).toContain(options?.redirect);
  expect(options?.body).toBeUndefined();
  expect(options?.signal).toBeInstanceOf(AbortSignal);
  const headers = new Headers(options?.headers);
  expect(headers.get("X-AIMP-Device-Id")).toBe(cfg.deviceId);
  expect(await verifyHttpRequest(store.requireKeyPair().publicKeyB64, "GET", "/aimp/v1/friends",
    Number(headers.get("X-AIMP-Timestamp")), headers.get("X-AIMP-Nonce")!, "",
    headers.get("X-AIMP-Signature")!)).toBe(true);
  expect(readdirSync(store.dataDir).sort()).toEqual(["config.json", "keys"]);
  expect(readdirSync(store.keysDir)).toEqual(["device.key.json"]);
  expect(store.requireConfig()).toEqual(cfg);
});

it("checks each direction independently for all 16 active grant combinations", async () => {
  const verdict = (tier: Tier) => tier === "L1" ? "tier_insufficient" : "tier_matched";
  for (const out of tiers) for (const back of tiers) {
    request.mockResolvedValueOnce(Response.json({ friends: [friend(out, back)] }));
    const result = await check();
    expect(result.outbound).toBe(out ? verdict(out) : "unavailable");
    if (out) expect(result.return).toBe(back ? verdict(back) : "return_not_shared");
    else expect(result.return ?? "").not.toMatch(/tier_|return_not_shared/);
  }
  expect(request).toHaveBeenCalledTimes(16);
});

it("uses the approved address when the owner renamed the Agent during enrollment", async () => {
  store.saveConfig({ ...cfg, agentName: "private-agent" });
  request.mockResolvedValueOnce(Response.json({ friends: [friend("L2", "L1")] }));
  expect(await check()).toMatchObject({ outbound: "tier_matched", return: "tier_insufficient" });
});

it("explains who requests each missing grant and never promises automatic acceptance", async () => {
  request.mockResolvedValueOnce(Response.json({ friends: [friend("L1", "L1")] }))
    .mockResolvedValueOnce(Response.json({ friends: [friend("L2", null)] }))
    .mockResolvedValueOnce(Response.json({ friends: [friend("L3", "L2")] }));
  const both = formatPreflight(await check());
  expect(both).toContain("由你申请");
  expect(both).toContain("由对方申请");
  expect(formatPreflight(await check())).toContain("先决定是否向对方账号开放");
  expect(formatPreflight(await check())).toContain("不代表对方已接单");
});

it("does not reveal reverse grants for missing, pending or unexposed targets", async () => {
  for (const friends of [[], [{ ...friend(), status: "pending_inviter_confirm" }], [friend(null)]]) {
    request.mockResolvedValueOnce(Response.json({ friends }));
    const result = await check();
    expect(result.outbound).toBe("unavailable");
    expect(JSON.stringify(result)).not.toMatch(/tier_matched|tier_insufficient|return_not_shared/);
  }
});

it("rejects another domain, self and unsupported flows before any network call", async () => {
  expect((await check("invalid")).outbound).toBe("unsupported");
  expect((await check("reviewer@bob.other.example")).outbound).toBe("unsupported");
  expect((await check(cfg.address)).outbound).toBe("unsupported");
  expect((await check(target, "delegate")).outbound).toBe("unsupported");
  for (const extra of [["--relay", cfg.relayUrl], ["--flow", "proposal-return"], ["--body", "private-data"]]) {
    const result = await runPreflight([target, "--flow", "proposal-return", "--data-dir", store.dataDir, ...extra]);
    expect(result.outbound).toBe("unsupported");
  }
  expect(request).not.toHaveBeenCalled();
});

it("does not initialize missing directories or send unsigned requests", async () => {
  const missing = join(store.dataDir, "not-enrolled");
  const result = await runPreflight([target, "--flow", "proposal-return", "--data-dir", missing]);
  expect(result.outbound).toBe("unknown");
  expect(existsSync(missing)).toBe(false);
  rmSync(store.keyPath());
  expect((await check()).outbound).toBe("unknown");
  expect(request).not.toHaveBeenCalled();
});

it("fails closed on missing, conflicting and malformed list data", async () => {
  const f = friend();
  const peer = f.peer_exposed_agents[1]!;
  const snapshots = [
    { friends: [f], error: "private-failure" },
    {}, { friends: [f, f] }, { friends: [{ ...f, my_exposed_agents: undefined }] },
    { friends: [{ ...f, peer_exposed_agents: [peer, peer] }] },
    { friends: [{ ...f, my_exposed_agents: [...f.my_exposed_agents, ...f.my_exposed_agents] }] },
    ...[{ tier: "L4" }, { agent_id: "other" }, { owner_handle: "other" }, { owner_handle: undefined },
        { address: "reviewer@bob.other.example" }].map(change =>
      ({ friends: [{ ...f, peer_exposed_agents: [{ ...peer, ...change }] }] })),
  ];
  for (const data of snapshots) {
    request.mockResolvedValueOnce(Response.json(data));
    expect((await check()).outbound).toBe("unknown");
  }
  expect(request).toHaveBeenCalledTimes(snapshots.length);
});

it("does not send signed headers to a different Relay on override or a switch before signing", async () => {
  const other = "https://other.aimp.example";
  vi.stubEnv("AIMP_RELAY_URL", other);
  expect((await check()).outbound).toBe("unknown");
  vi.stubEnv("AIMP_RELAY_URL", undefined);
  vi.spyOn(BridgeStore.prototype, "requireConfig")
    .mockReturnValueOnce(cfg)
    .mockReturnValueOnce({ ...cfg, relayUrl: other, deviceId: "private-new" });
  expect((await check()).outbound).toBe("unknown");
  expect(request).not.toHaveBeenCalled();
});

it("never retries, leaks response bodies or assumes a timeout is a missing grant", async () => {
  request.mockResolvedValueOnce(Response.json({ error: "private-failure" }, { status: 401 }))
    .mockResolvedValueOnce(Response.json({ error: "private-failure" }, { status: 403 }))
    .mockResolvedValueOnce(Response.json({ friends: [friend()] }, { status: 206 }))
    .mockResolvedValueOnce(new Response("private-non-json"))
    .mockRejectedValueOnce(new DOMException("private-failure", "TimeoutError"));
  for (let i = 0; i < 5; i++) expect((await check()).outbound).toBe("unknown");
  expect(request).toHaveBeenCalledTimes(5);
});

it("discards an in-flight snapshot if the account, device or relay changes", async () => {
  for (const change of [
    { address: "desk@other.aimp.example", handle: "other" },
    { deviceId: "private-switched" }, { relayUrl: "https://other.aimp.example" },
  ]) {
    store.saveConfig(cfg);
    request.mockImplementationOnce(async () => {
      store.saveConfig({ ...cfg, ...change });
      return Response.json({ friends: [friend()] });
    });
    expect((await check()).outbound).toBe("unknown");
  }
  expect(request).toHaveBeenCalledTimes(3);
});

it("discards a response after key rotation", async () => {
  request.mockImplementationOnce(async () => {
    store.saveKeyPair(await generateEd25519KeyPair());
    return Response.json({ friends: [friend()] });
  });
  expect((await check()).outbound).toBe("unknown");
  expect(request).toHaveBeenCalledTimes(1);
});

it("checks two distinct devices of the same account from its enrolled directory",async()=>{
  const address="other@alice.aimp.example";
  request.mockResolvedValueOnce(Response.json({friends:[],own_agents:[
    {agent_id:"desk",address:cfg.address,tier:"L3"},{agent_id:"other",address,tier:"L3"},
  ]})).mockResolvedValueOnce(Response.json({friends:[],own_agents:[]}));
  expect(await check(address)).toMatchObject({outbound_tier:"L3",return_tier:"L3",proposal_round_trip:true});
  expect((await check(address)).proposal_round_trip).toBe(false);
});

const call=(name:string, args:Record<string,unknown>)=>handleMcpRequest({
  jsonrpc:"2.0",id:1,method:"tools/call",params:{name,arguments:args}
},store);
function json(reply: Awaited<ReturnType<typeof call>>) {
  expect(reply.error).toBeUndefined();
  return JSON.parse((reply.result as {content:{text:string}[]}).content[0]!.text);
}
it("MCP distinguishes L3/L1, previews a bilateral upgrade without sending or authorizing", async()=>{
  const snapshot={bilateral_v1:true,friends:[friend("L3","L1")]};
  request.mockImplementation(async()=>Response.json(snapshot));
  const args={preflight:"proposal-return",recipient:target,request_tier:"L2"};
  const out=json(await call("aimp_status",args));
  expect(out).toMatchObject({outbound_tier:"L3",return_tier:"L1",proposal_round_trip:false,
    automation:"unknown",acceptance:"unknown",bilateral:{applied:false,status:"local_confirmation_required",
    outbound:{from:"alice",to:target,current:"L3",after:"L3"},return:{from:"bob",to:cfg.address,current:"L1",after:"L2"},
    owner_action:["permissions","request-both","bob","reviewer","L2"]}});
  expect(JSON.stringify(out)).not.toContain("private-");
  const list=json(await call("aimp_list_contacts",{}));
  expect(JSON.stringify(list)).not.toContain("private-reason");
  expect(list.routes.find((r:{address:string})=>r.address===target)).toMatchObject({
    outbound:"L3",inbound:"L1",proposal_round_trip:false,preflight:"request_bilateral"});
  for(const payload of [{action:"accept_both"},{body:"draft"},{request_tier:"L4"},{message_id:"x"},{wait_id:"x"}])
    expect((await call("aimp_status",{...args,...payload})).error?.code).toBe(-32602);
  const denied=await call("aimp_send",{act:"propose",to:target,body:"Review"});
  expect(denied.error?.message).toContain("proposal_return_unavailable");
  expect(request.mock.calls.filter(([url])=>String(url).endsWith("/friends")).length).toBe(3);
  expect(request.mock.calls.every(([url,o])=>o?.method==="GET"&&(String(url).endsWith("/friends")||String(url).includes("/groups")))).toBe(true);
  expect(store.loadInbox()).toEqual([]);
});

it("previews no change for a new owner link, no exposure or an existing pending request", async()=>{
  const inspect=async (data:unknown)=>{
    request.mockResolvedValueOnce(Response.json(data));
    return json(await call("aimp_status",{preflight:"proposal-return",recipient:target,request_tier:"L3"}));
  };
  expect((await inspect({friends:[friend("L3","L1")]})).bilateral.status).toBe("not_supported");
  expect((await inspect({bilateral_v1:true,friends:[friend("L3",null)]})).bilateral.status).toBe("return_not_shared");
  expect((await inspect({bilateral_v1:true,friends:[{...friend("L3","L1"),bilateral_requests:[{
    requester_handle:"bob",recipient_handle:"alice",recipient_agent:"desk",requester_agent:"reviewer",status:"pending",expires_at:Date.now()+9000,
  }]}]})).bilateral.status).toBe("pending");
  const owner={status:"active",id:"e".repeat(32),requester:"alice"};
  expect(await inspect({bilateral_v1:true,friends:[{...friend("L3","L3"),owner_link:owner}]}))
    .toMatchObject({relationship:"linked_owner",proposal_round_trip:true,bilateral:{status:"already_sufficient"}});
  expect((await inspect({friends:[{...friend("L3","L1"),owner_link:owner}]})).proposal_round_trip).toBe(false);
});

it("the local requester confirms the exact two addresses and keeps the higher prior level",async()=>{
  const client=new AimpBridgeClient(store);
  const args=["request-both","bob","reviewer","L2"];
  const data={bilateral_v1:true,friends:[friend("L3","L1")]};
  const shown=vi.fn(async()=> "");
  vi.spyOn(console,"log").mockImplementation(()=>{});
  request.mockResolvedValueOnce(Response.json(data)).mockResolvedValueOnce(Response.json({status:"pending",id:"2".repeat(32)}));
  await permissions(client,"alice",args,"review",shown);
  expect(shown).toHaveBeenCalledExactlyOnceWith("request-both",expect.stringContaining("L3 → L3"));
  expect(JSON.stringify(shown.mock.calls)).toContain("desk@alice.aimp.example");
  expect(JSON.stringify(shown.mock.calls)).toContain("L1 → L2");
  const [,options]=request.mock.calls[1]!;
  expect(options?.method).toBe("POST");
  expect(JSON.parse(String(options?.body))).toEqual({action:"request_both",agent:"reviewer",peer:"bob",return_agent:"desk",
    tier:"L2",outbound_tier:"L3",return_tier:"L1",reason:"review"});
  request.mockResolvedValueOnce(Response.json(data));
  await expect(permissions(client,"alice",args,"review",async()=>{store.saveConfig({...cfg,deviceId:"switched"});return "";}))
    .rejects.toThrow("enrollment_changed");
  expect(request).toHaveBeenCalledTimes(3);
});

it("pins the effective Relay even when an explicit URL masks another environment", async()=>{
  const client=new AimpBridgeClient(store);
  vi.stubEnv("AIMP_RELAY_URL","https://other.aimp.example");
  expect(()=>taskGate(client,target,cfg.relayUrl)).toThrow("invalid_enrollment");
  vi.stubEnv("AIMP_RELAY_URL",undefined);
  const gate=taskGate(client,target,cfg.relayUrl);
  vi.stubEnv("AIMP_RELAY_URL","https://other.aimp.example");
  expect(()=>gate.current()).toThrow("enrollment_changed");
  await expect(gate.inspect()).rejects.toThrow("enrollment_changed");
  expect(request).not.toHaveBeenCalled();
});

it("never reuses an old successful projection when the default relay changes mid-read", async()=>{
  const client=new AimpBridgeClient(store);
  request.mockImplementationOnce(async()=>{
    vi.stubEnv("AIMP_RELAY_URL","https://other.aimp.example");
    return Response.json({friends:[friend("L2","L2")]});
  });
  await expect(taskGate(client,target,cfg.relayUrl).inspect()).rejects.toThrow("enrollment_changed");
  expect(request).toHaveBeenCalledTimes(1);
});

it("checks the selected permission again after local confirmation",async()=>{
  const client=new AimpBridgeClient(store);
  const now=Date.now(),id="b".repeat(32);
  const data=friend("L1","L1");
  const pending={id,friend_handle:"bob",owner_handle:"alice",agent_id:"desk",tier:"L2",reason:"review",status:"pending",expires_at:now+30000};
  request.mockResolvedValueOnce(Response.json({friends:[{...data,permission_requests:[pending]}]}))
    .mockResolvedValueOnce(Response.json({id,status:"accepted"}));
  const clock=vi.spyOn(Date,"now").mockReturnValue(now);
  const confirm=vi.fn(async()=>{clock.mockReturnValue(now+30000);return "";});
  try{
    await expect(permissions(client,"alice",["accept",id],undefined,confirm)).rejects.toThrow(/无此待处理申请/);
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(request).toHaveBeenCalledTimes(1);
  }finally{clock.mockRestore();}
});
