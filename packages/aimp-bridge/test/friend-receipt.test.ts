
import { it,expect,vi,afterEach } from "vitest";
import { mkdtempSync,rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateEd25519KeyPair, toAimpAgentUri } from "@aimp-relay/protocol";
import { AimpBridgeClient } from "../src/client.ts";
import { BridgeStore } from "../src/store.ts";

const self="desk@alice.example.net";
const address="mobile@bob.example.net";
const root:string[]=[];
const profile={agentName:"desk",address:self,handle:"alice",relayUrl:"https://relay.example.net",runtime:"e2e",deviceId:"device-a"};
async function setup(){
  const dir=mkdtempSync(join(tmpdir(),"friend-evidence-"));
  root.push(dir);
  const store=new BridgeStore(dir);
  store.saveConfig(profile);
  const client=new AimpBridgeClient(store);
  const local=await client.initKeyPair();
  const peer=await generateEd25519KeyPair();
  const send=vi.spyOn(client,"signedFetch");
  const directory=vi.spyOn(client,"resolveAddress");
  const accepted={status:"pending_inviter_confirm",inviter_handle:"bob",inviter_address:address,
    inviter_fingerprint:peer.keyFingerprint,acceptor_handle:"alice",acceptor_address:self,allowed_agents:[]};
  const card={address,aimp_uri:toAimpAgentUri(address),online:false,devices:[{device_id:"peer",runtime:"test",
    public_key_b64:peer.publicKeyB64,key_fingerprint:peer.keyFingerprint}]};
  return {store,client,peer,local,send,directory,accepted,card};
}
afterEach(()=>{for(const dir of root.splice(0)) rmSync(dir,{recursive:true,force:true});});

it("will not pin a mismatched invitation, directory, device key or local profile",async()=>{
  const {client,store,send,local,directory,accepted,card,peer}=await setup();
  const accept=()=>client.acceptFriendInvite("one-shot");
  for(const change of [{inviter_handle:"eve"},{acceptor_address:address},{status:"active"},
    {inviter_address:"mobile@bob.other.net"},{acceptor_handle:"eve"},{allowed_agents:[{agent_id:"secret",tier:"L1"}]}]){
    send.mockResolvedValueOnce(Response.json({...accepted,...change}));
    await expect(accept()).rejects.toThrow("invalid_friend_receipt");
  }
  expect(directory).not.toHaveBeenCalled();
  for (const devices of [[],[...card.devices,...card.devices],[{...card.devices[0]!,public_key_b64:local.publicKeyB64}],
    [{...card.devices[0]!,status:"revoked"}]]){
    send.mockResolvedValueOnce(Response.json(accepted));
    directory.mockResolvedValueOnce({...card,devices});
    await expect(accept()).rejects.toThrow("inviter_identity_unverified");
    expect(store.loadPins()).toEqual({});
  }
  send.mockResolvedValueOnce(Response.json(accepted));
  directory.mockImplementationOnce(async()=>{store.saveConfig({...profile,deviceId:"other"});return card;});
  await expect(accept()).rejects.toThrow("enrollment_changed");
  expect(store.loadPins()).toEqual({});
  store.saveConfig(profile);
  send.mockResolvedValueOnce(Response.json(accepted));
  directory.mockResolvedValueOnce(card);
  expect(await accept()).toMatchObject({inviter_address:address});
  expect(store.loadPins()[address]).toMatchObject({keyFingerprint:peer.keyFingerprint,publicKeyB64:peer.publicKeyB64});
});

it("requires exactly the requested IDs, preserving existing grants only for the selected peer",async()=>{
  const {client,send}=await setup();
  const update=()=>client.setFriendExposedAgents("bob",["desk","desk"]);
  const entry={agent_id:"desk",tier:"L2"};
  const result={status:"updated",friend_handle:"bob",allowed_agents:[entry]};
  for(const change of [{friend_handle:"other"},{allowed_agents:[]},{allowed_agents:[entry,entry]},
    {allowed_agents:[{...entry,tier:"other"}]},{allowed_agents:[{...entry,agent_id:"mobile"}]}]){
    send.mockResolvedValueOnce(Response.json({...result,...change}));
    await expect(update()).rejects.toThrow("invalid_friend_receipt");
  }
  send.mockResolvedValueOnce(Response.json(result));
  expect(await update()).toMatchObject(result);
  send.mockResolvedValueOnce(Response.json({status:"updated",friend_handle:"bob",granted_tier:"L2"}));
  await expect(client.setFriendPermissionTier("bob","L1")).rejects.toThrow("invalid_friend_receipt");
  send.mockResolvedValueOnce(Response.json({status:"removed",handle:"bob",queues_purged:false,disconnected_ws:2}));
  await expect(client.revokeFriend("bob")).rejects.toThrow("invalid_friend_receipt");
  send.mockResolvedValueOnce(new Response('{"friends":[],"frie\\u006eds":[]}'));
  await expect(client.listFriends()).rejects.toThrow("invalid_friend_snapshot");
});
