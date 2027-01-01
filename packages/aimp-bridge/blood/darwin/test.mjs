import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { appendFileSync, copyFileSync, mkdtempSync, rmSync } from "node:fs";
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

try {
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
