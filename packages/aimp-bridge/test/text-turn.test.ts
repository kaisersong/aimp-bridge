import {test,expect} from 'vitest';
import {build} from 'esbuild';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,symlinkSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFile} from 'node:child_process';

// This is an isolated fixture CLI. No installed model, user profile or keychain.
test.skipIf(process.platform==='win32')('desktop text-turn uses the CLI Node runtime and sends only IPC task data',async({onTestFinished})=>{
  const home=mkdtempSync(join(tmpdir(),'aimp-runtime-'));
  onTestFinished(()=>rmSync(home,{force:true,recursive:true}));
  const bin=join(home,'bin'),dist=join(home,'lib/node_modules/xiaokcode/dist');
  mkdirSync(bin);
  for(const sub of ['utils','ai/tools'])mkdirSync(join(dist,sub),{recursive:true});
  const write=(file:string,text:string)=>writeFileSync(join(dist,file),text);
  write('../package.json',JSON.stringify({name:'xiaokcode',type:'module'}));
  write('index.js','throw Error("must not run interactive CLI")');
  symlinkSync(join(dist,'index.js'),join(bin,'xiaok'));
  writeFileSync(join(bin,'node'),'#!/bin/sh\nexport FIXTURE_NATIVE=1\nexec "$TEST_NODE" "$@"\n',{mode:0o700});
  write('ai/tools/index.js','export class ToolRegistry {getToolDefinitions(){return []}}');
  write('utils/config.js',`export function loadConfig(){
    if(!process.env.FIXTURE_NATIVE || process.env.ELECTRON_RUN_AS_NODE || process.env.NODE_PATH)
      throw Error('incompatible runtime');
  }`);
  write('ai/models.js','export function createAdapter(){}');
  write('ai/agent.js',`export class Agent {
    async runTurn(body,send){
      if(process.argv.some(x=>x.includes(body))||Object.values(process.env).includes(body)) throw Error('unsafe input');
      if(body==='oversized')send({type:'text',delta:'x'.repeat(4097)});
      if(body==='bad-delta')send({type:'text',delta:55});
      if(body==='tool')send({type:'tool_use'});
      if(body==='control')send({type:'text',delta:String.fromCharCode(27)});
      if(body==='after-done')send({type:'done'});
      send({type:'text',delta:'received '+body});
    }
    dispose(){}
  }`);
  symlinkSync(join(process.cwd(),'node_modules'),join(home,'node_modules'),'dir');
  const cli=join(home,'cli.mjs');
  await build({entryPoints:['src/cli.ts'],outfile:cli,bundle:true,format:'esm',platform:'node',external:['ws']});
  const proposal='test-only-87 text --debug';
  const run=(input:string)=>new Promise<string>((resolve,reject)=>{
    const env={HOME:home,PATH:bin,ELECTRON_RUN_AS_NODE:'1',NODE_PATH:join(process.cwd(),'node_modules'),TEST_NODE:process.execPath};
    const child=execFile(process.execPath,[cli,'text-turn'],{cwd:home,env,timeout:8000},
      (err,out)=>err?reject(err):resolve(out));
    child.stdin!.end(input);
  });
  for(const input of ['invalid\0body','control','after-done','bad-delta','oversized','tool'])
    await expect(run(input)).rejects.toThrow();
  const stdout=await run(proposal);
  expect(JSON.parse(stdout)).toEqual({target:'xiaok',answer:'received '+proposal});
},12000);
