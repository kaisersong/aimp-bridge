import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import {
  canonicalize, ed25519SignB64, generateEd25519KeyPair, parseFederatedAddress,
  utf8Bytes, verifyHttpRequest, type SerializedKeyPair,
} from "@aimp-relay/protocol";
import { authorizeFile, selfIdentity, signFile, verifyFile, type FilePeer } from "../src/file-identity.ts";
import { BridgeStore } from "../src/store.ts";

const config = {
  relayUrl: "https://relay.aimp.example", address: "desk@alice.aimp.example",
  handle: "alice", deviceId: "dev_self", agentName: "old-name", runtime: "test",
};
const address = "review@bob.aimp.example";
let store: BridgeStore;
let self: FilePeer;
let peer: FilePeer;
let keys: SerializedKeyPair;
let other: SerializedKeyPair;
const fetchSpy = vi.fn<typeof fetch>();

function acl(out = "L2", back = "L3") {
  return {
    handle: "bob", status: "active", granted_tier: "L3", peer_granted_tier: "L3",
    my_exposed_agents: [{ address: self.address, agent_id: "desk", tier: back }],
    peer_exposed_agents: [{ address, agent_id: "review", owner_handle: "bob", tier: out }],
  };
}
function directory(agent: FilePeer, signer: SerializedKeyPair) {
  return {
    address: agent.address, aimp_uri: parseFederatedAddress(agent.address).aimpUri, online: false,
    devices: [{ device_id: agent.deviceId, public_key_b64: agent.publicKeyB64, key_fingerprint: signer.keyFingerprint }],
  };
}
type Snapshot = { contacts: unknown; local: unknown; remote: unknown };
function serve(overrides: Partial<Snapshot> = {}, onRead?: (kind: keyof Snapshot) => void) {
  const snapshots = {
    contacts: { friends: [acl()] }, local: directory(self, keys), remote: directory(peer, other), ...overrides,
  };
  const paths = new Map<string, keyof Snapshot>([
    ["/aimp/v1/friends", "contacts"],
    ["/aimp/v1/directory/resolve/" + encodeURIComponent(self.address), "local"],
    ["/aimp/v1/directory/resolve/" + encodeURIComponent(peer.address), "remote"],
  ]);
  fetchSpy.mockImplementation(async url => {
    const kind = paths.get(new URL(String(url)).pathname);
    if (!kind) throw Error("unexpected endpoint");
    onRead?.(kind);
    const result = snapshots[kind];
    return result instanceof Response ? result : Response.json(result);
  });
}

beforeEach(async () => {
  vi.stubGlobal("fetch", fetchSpy);
  vi.stubEnv("AIMP_RELAY_URL", undefined);
  [keys, other] = await Promise.all([generateEd25519KeyPair(), generateEd25519KeyPair()]);
  store = new BridgeStore(mkdtempSync(join(tmpdir(), "aimp-file-auth-")));
  store.saveConfig(config);
  store.saveKeyPair(keys);
  self = selfIdentity(store);
  peer = { address, deviceId: "dev_peer", publicKeyB64: other.publicKeyB64 };
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  fetchSpy.mockReset();
  rmSync(store.dataDir, { recursive: true, force: true });
});
const check = (signal = new AbortController().signal) => authorizeFile(store, peer, signal);

it("binds the signature to normalized signer and file protocol domain, with canonical JSON", async () => {
  const value = { purpose: "receipt", version: 1, recipient: address };
  const signature = await signFile(store, value);
  expect(self).toEqual({ address: config.address, deviceId: config.deviceId, publicKeyB64: keys.publicKeyB64 });
  expect(await verifyFile(self, { recipient: address, version: 1, purpose: "receipt" }, signature)).toBe(true);
  expect(await verifyFile(self, { ...value, version: 2 }, signature)).toBe(false);
  for (const change of [{ address }, { deviceId: "other" }, { publicKeyB64: other.publicKeyB64 }]) {
    expect(await verifyFile({ ...self, ...change }, value, signature)).toBe(false);
  }
  const bare = await ed25519SignB64(keys.privateKeyPkcs8B64, utf8Bytes(canonicalize({ signer: self, value })));
  for (const invalid of [bare, "", "bogus", signature + "\n"]) {
    expect(await verifyFile(self, value, invalid)).toBe(false);
  }
  expect(await verifyFile(self, { version: NaN }, signature)).toBe(false);
  expect(fetchSpy).not.toHaveBeenCalled();
});

it("verifies both device bindings and a signed read without touching pins, messages or permissions", async () => {
  serve();
  const { signal } = new AbortController();
  expect(await check(signal)).toBe("allowed");
  expect(fetchSpy).toHaveBeenCalledTimes(3);
  for (const [url, init] of fetchSpy.mock.calls) {
    expect(init?.method).toBe("GET");
    expect(init?.signal).toBe(signal);
    expect(init?.body).toBeUndefined();
    expect(init?.redirect).toBe("error");
    expect(init?.cache).toBe("no-store");
    expect(new URL(String(url)).origin).toBe(config.relayUrl);
    const path = new URL(String(url)).pathname;
    const headers = new Headers(init?.headers);
    if (path === "/aimp/v1/friends") {
      expect(headers.get("X-AIMP-Device-Id")).toBe(self.deviceId);
      expect(await verifyHttpRequest(keys.publicKeyB64, "GET", path,
        Number(headers.get("X-AIMP-Timestamp")), headers.get("X-AIMP-Nonce")!, "",
        headers.get("X-AIMP-Signature")!)).toBe(true);
    } else {
      expect(path).toContain("/aimp/v1/directory/resolve/");
      expect(init?.headers).toBeUndefined();
    }
  }
  expect(readdirSync(store.dataDir).sort()).toEqual(["config.json", "keys"]);
  expect(readdirSync(store.keysDir)).toEqual(["device.key.json"]);
});

it("requires active, unambiguous L2+ grants in each direction and never substitutes an account-wide tier", async () => {
  for (const out of ["L1", "L2", "L3"]) for (const back of ["L1", "L2", "L3"]) {
    serve({ contacts: { friends: [acl(out, back)] } });
    expect(await check()).toBe(out === "L1" || back === "L1" ? "denied" : "allowed");
  }
  for (const friends of [[], [{ ...acl(), status: "removed" }], [{ ...acl(), my_exposed_agents: [] }],
    [{ ...acl(), peer_exposed_agents: [] }]]) {
    serve({ contacts: { friends } });
    expect(await check()).toBe("denied");
  }
  for (const friends of [[acl(), acl()], [{ ...acl(), peer_exposed_agents: undefined }],
    [{ ...acl(), my_exposed_agents: [...acl().my_exposed_agents, ...acl().my_exposed_agents] }]]) {
    serve({ contacts: { friends } });
    expect(await check()).toBe("auth_unavailable");
  }
});

it("requires an exact own_agents snapshot for a same-account transfer", async () => {
  peer.address = "review@alice.aimp.example";
  const source = { address: self.address, agent_id: "desk", tier: "L3" };
  const target = { address: peer.address, agent_id: "review", tier: "L3" };
  serve({ contacts: { friends: [], own_agents: [source, target] } });
  expect(await check()).toBe("allowed");
  for (const own_agents of [[source], [target], [source, target, target], [source, { ...target, tier: "L1" }]]) {
    serve({ contacts: { friends: [], own_agents } });
    expect(await check()).toBe("denied");
  }
});

it("rejects mismatched addresses, revoked devices, ambiguous identity and conflicting peer pins", async () => {
  const remote = directory(peer, other);
  const [device] = remote.devices;
  for (const change of [
    { address: self.address }, { aimp_uri: "agent://bob.aimp.example/someone" }, { devices: [] },
    { devices: [device, device] }, { devices: [{ ...device, status: "revoked" }] },
    { devices: [{ ...device, device_id: "unapproved" }] },
    { devices: [{ ...device, public_key_b64: keys.publicKeyB64 }] },
    { devices: [{ ...device, key_fingerprint: keys.keyFingerprint }] },
  ]) {
    serve({ remote: { ...remote, ...change } });
    expect(await check()).toBe("identity_mismatch");
  }
  serve({ local: { ...directory(self, keys), devices: [] } });
  expect(await check()).toBe("identity_mismatch");
  store.pinPeer({ address, keyFingerprint: keys.keyFingerprint, publicKeyB64: keys.publicKeyB64, pinnedAt: "test" });
  fetchSpy.mockClear();
  expect(await check()).toBe("identity_mismatch");
  expect(fetchSpy).not.toHaveBeenCalled();
});

it("does not accept a snapshot after a local identity, pin, peer or Relay switch", async () => {
  const changes = [
    () => store.saveConfig({ ...config, deviceId: "other" }),
    () => store.saveKeyPair(other),
    () => store.saveConfig({ ...config, relayUrl: "https://relay2.aimp.example" }),
    () => { peer.deviceId = "changed"; },
    () => store.pinPeer({ address, keyFingerprint: other.keyFingerprint, publicKeyB64: peer.publicKeyB64, pinnedAt: "test" }),
  ];
  for (const change of changes) {
    store.saveKeyPair(keys);
    store.saveConfig(config);
    peer.deviceId = "dev_peer";
    serve({}, kind => { if (kind === "remote") change(); });
    expect(await check()).toBe("identity_mismatch");
  }
});

it("rejects redirects, ambiguous JSON, error bodies and aborted checks", async () => {
  for (const kind of ["contacts", "remote", "local"]) {
    for (const bad of [new Response(null, { status: 302 }), new Response('{"friends":[],"friends":[]}'),
      Response.json({ error: "oops" })]) {
      serve({ [kind]: bad });
      expect(await check()).toBe("auth_unavailable");
    }
  }
  serve({ contacts: new Response(null, { status: 403 }) });
  expect(await check()).toBe("denied");
  const cancel = new AbortController();
  serve({}, () => cancel.abort());
  expect(await check(cancel.signal)).toBe("auth_unavailable");
  fetchSpy.mockClear();
  expect(await check(cancel.signal)).toBe("auth_unavailable");
  expect(fetchSpy).not.toHaveBeenCalled();
});

it("blocks cross-domain peers, invalid enrollment and overridden Relay before sending any request", async () => {
  peer.address = "review@bob.other.example";
  expect(await check()).toBe("denied");
  peer.address = address;
  store.saveKeyPair({ ...keys, privateKeyPkcs8B64: other.privateKeyPkcs8B64 });
  expect(await check()).toBe("identity_mismatch");
  store.saveKeyPair(keys);
  vi.stubEnv("AIMP_RELAY_URL", "https://different.aimp.example");
  expect(await check()).toBe("identity_mismatch");
  expect(fetchSpy).not.toHaveBeenCalled();
});

it.each(["value","signer"])("does not verify a different %s after WebCrypto yields",async(kind)=>{
  const peer={...self};
  const payload={purpose:"stored",data:{id:"original"}};
  const signature=await signFile(store,payload);
  const verification=verifyFile(peer,payload,signature);
  if(kind==="value")payload.data.id="other";
  else peer.deviceId="replaced";
  expect(await verification).toBe(false);
});
it.each(["value","device","relay"])("does not return a stale file signature after a %s change",async(kind)=>{
  const payload={type:"transfer",id:"original"};
  const operation=signFile(store,payload);
  if(kind==="value")payload.id="changed";
  if(kind==="device")store.saveConfig({...config,deviceId:"rotated"});
  if(kind==="relay")store.saveConfig({...config,relayUrl:"https://moved.example"});
  await expect(operation).rejects.toThrow(/identity_mismatch|integrity_failed/);
});

it("binds file authorization to the signed account echo and the original UTF-8 response",async()=>{
  const book={friends:[acl()]};
  for(const actor of ["alice","bob",""]){
    serve({contacts:Response.json(book,{headers:{"X-AIMP-Account":actor}})});
    expect(await check()).toBe(actor==="alice"?"allowed":"auth_unavailable");
  }
});
it.each(["contacts","local","remote"] as const)("refuses a broken byte in a %s snapshot",async kind=>{
  const original=kind==="contacts"?{friends:[acl()]}:kind==="remote"?directory(peer,other):directory(self,keys);
  const prefix=Buffer.from(JSON.stringify(original).slice(0,-1)+',"display":"');
  const raw=Buffer.concat([prefix,Buffer.from([0xff]),Buffer.from('"}')]);
  serve({[kind]:new Response(raw)});
  expect(await check()).toBe("auth_unavailable");
});
