import assert from "node:assert/strict";
import { execFile, spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync } from "node:crypto";
import { createServer } from "node:http";
import { promisify } from "node:util";
import { appendFileSync, chmodSync, copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";

const dist = resolve(process.argv[2] ?? join(dirname(fileURLToPath(import.meta.url)), "../../dist"));
const native = join(dist,"aimp-bridge-blood");
const temp = mkdtempSync(join(tmpdir(),"aimp-blood-acceptance-"));
const args = ["mcp","--data-dir",temp,"--no-ws"];
const request = (id,method,params={}) => JSON.stringify({jsonrpc:"2.0",id,method,params}) + "\n";
const packets = request(1,"initialize") + request(undefined,"notifications/initialized") +
  request("测试","tools/list") + request(3,"resources/list") + request(4,"ping");
const tool = (id,name,params={}) => request(id,"tools/call",{name,arguments:params});
const execute = (path,argv,input="",standalone=false) => spawnSync(path,argv,{
  cwd:temp,input,encoding:"utf8",timeout:10_000,maxBuffer:32*1024*1024,
  env:{PATH:standalone ? "" : process.env.PATH, HOME:temp, AIMP_RELAY_URL:"http://127.0.0.1:1"},
});
function replies(result) {
  assert.equal(result.status,0, result.error?.message ?? result.stderr);
  return result.stdout.trim().split("\n").map(line=>JSON.parse(line));
}

// Existing machines can have owner-controlled 0644 metadata. No fixture
// relies on an enrolled device, a real Relay or an existing user profile.
async function checkProfile() {
  const {publicKey,privateKey}=generateKeyPairSync("ed25519");
  const pub=publicKey.export({format:"der",type:"spki"}).subarray(-32);
  const key={privateKeyPkcs8B64:privateKey.export({format:"der",type:"pkcs8"}).toString("base64"),
    publicKeyB64:pub.toString("base64"),keyFingerprint:"SHA256:"+createHash("sha256").update(pub).digest("base64")};
  const address="desk@sender.aimp.example", peer="desk@reader.aimp.example";
  const profile=join(temp,"fixture"), config=join(profile,"config.json"), secret=join(profile,"keys/device.key.json");
  mkdirSync(join(profile,"keys"),{recursive:true,mode:0o700});
  let requests=0;
  const server=createServer((req,res)=>{
    requests++;
    assert.equal(req.method,"GET");
    assert.equal(req.url,"/aimp/v1/messages/msg_01/status?recipient=desk%40reader.aimp.example");
    assert.ok(req.headers["x-aimp-signature"]);
    res.end(JSON.stringify({id:"msg_01",sender_address:address,status:"delivered"}));
  });
  await new Promise((ok,fail)=>server.once("error",fail).listen(0,"127.0.0.1",ok));
  try {
    const relayUrl="http://127.0.0.1:"+server.address().port;
    writeFileSync(config,JSON.stringify({address,handle:"sender",deviceId:"fixture",relayUrl}),{mode:0o600});
    writeFileSync(secret,JSON.stringify(key),{mode:0o600});
    const receipt=()=>promisify(execFile)(native,["receipt","msg_01","--recipient",peer,"--data-dir",profile],
      {cwd:temp,timeout:10000,env:{HOME:temp,PATH:""}});
    for(const permission of [0o600,0o640,0o644]){
      chmodSync(config,permission);
      assert.equal(JSON.parse((await receipt()).stdout).delivery_status,"delivered");
    }
    for(const [metadata,privateMode] of [[0o664,0o600],[0o646,0o600],[0o644,0o640],[0o600,0o604]]){
      chmodSync(config,metadata);
      chmodSync(secret,privateMode);
      await assert.rejects(receipt(), /unsafe_profile_permissions/);
    }
    chmodSync(secret,0o600);
    copyFileSync(config,config+".copy");
    rmSync(config);
    symlinkSync(config+".copy",config);
    await assert.rejects(receipt(), /native_operation_failed/);
    assert.equal(requests,3);
  } finally {
    await new Promise(ok=>server.close(ok));
  }
}

try {
  await checkProfile();
  for(const flags of [[],["--read-only"]]) {
    const expected = replies(execute(process.execPath,[join(dist,"cli.js"),...args,...flags],packets));
    const actual = replies(execute(native,[...args,...flags],packets,true));
    assert.deepEqual(actual,expected);
    // Cross the 4096-byte handoff boundary inside a UTF-8 frame or between
    // frames. The original ID and all following IDs must survive exactly once.
    for (const n of [0,1,3930,4095,4096,4097,32768,1050000]) {
      const body = "值".repeat(Math.floor(n/3))+"x".repeat(n%3);
      const batch = request(1,"ping")+tool(2,"aimp_status",{padding:body})+request(3,"ping");
      const results = replies(execute(native,[...args,...flags],batch));
      assert.deepEqual(results.map(r=>r.id).sort(),[1,2,3]);
      assert.ok(results.find(r=>r.id===2).result);
    }
  }
  const ro = [...args,"--read-only"];
  const blocked = replies(execute(native,ro,tool(1,"aimp_send")+tool(2,"aimp_file_send")+
    tool(3,"aimp_status",{preflight:"other"})+tool(4,"aimp_status",{relay_url:"http://127.0.0.1:1"}),true));
  assert.deepEqual(blocked.map(r=>r.error.code),[-32001,-32001,-32602,-32602]);
  const duplicate = replies(execute(native,ro,'{"id":1,"method":"ping","method":"tools/call"}\n',true));
  assert.equal(duplicate[0].error.code,-32700);
  const burst = replies(execute(native,ro,Array.from({length:1000},(_,i)=>request(i,"ping")).join(""),true));
  assert.deepEqual(burst.map(r=>r.id),Array.from({length:1000},(_,i)=>i));
  const switched = replies(execute(native,ro,tool(1,"aimp_status")+tool(2,"aimp_send")));
  assert.equal(switched.find(r=>r.id===2).error.code,-32001);
  for (const name of ["aimp-bridge-blood","cli.js","blood-host.mjs"]) {
    copyFileSync(join(dist,name),join(temp,name));
  }
  appendFileSync(join(temp,"cli.js"),"\n// changed\n");
  const stale = execute(join(temp,"aimp-bridge-blood"),ro,tool(5,"aimp_status"));
  assert.notEqual(stale.status,0);
  assert.equal(stale.stdout,"");
  console.log("Native catalog, Unicode framing, pipe handoff, read-only gates, 1000 pings and integrity passed");
} finally {
  rmSync(temp,{recursive:true,force:true});
}
