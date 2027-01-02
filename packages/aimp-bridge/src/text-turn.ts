import {bloodNumber,turnLimits} from "@aimp-relay/protocol";
import {accessSync,constants,realpathSync,readFileSync} from 'node:fs';
import {join,dirname,delimiter,isAbsolute} from 'node:path';
import {homedir} from 'node:os';
import {runTextTurn,xiaokTurn} from './xiaok-turn.ts';
import {redactOutboundSecrets} from './security.ts';

// Standalone text adapter for a local client. No AIMP credentials, sessions,
// runtime paths or permission flags are accepted from the input stream.
export function installedRuntime():string {
  const paths=[...(process.env.PATH??'').split(delimiter),join(homedir(),'.local/node/bin'),'/opt/homebrew/bin','/usr/local/bin'];
  for(const base of paths){
    if(!isAbsolute(base))continue;
    try{
      const entry=process.platform==='win32'?join(base,'node_modules/xiaokcode/dist/index.js'):join(base,'xiaok');
      const dist=dirname(realpathSync(entry));
      if(JSON.parse(readFileSync(join(dist,'../package.json'),'utf8')).name==='xiaokcode')return dist;
    }catch{/* Try the next standard CLI installation. */}
  }
  throw Error('xiaok_not_installed');
}

// Launch a protected CLI under its native Node ABI. Electron can import the JS
// modules but cannot use the CLI's native credential backend. Never resolve a
// runtime from a proposal, the temporary working directory, or a shell.
export function siblingNode(dist:string):string {
  const candidates=process.platform==='win32'
    ? [join(dist,'../../../node.exe'),join(process.env.ProgramFiles??'','nodejs/node.exe')]
    : [join(dist,'../../../../bin/node'),'/opt/homebrew/bin/node','/usr/local/bin/node','/usr/bin/node'];
  for(const candidate of candidates){
    if(!isAbsolute(candidate))continue;
    try{
      const node=realpathSync(candidate);
      accessSync(node,constants.X_OK);
      if(node!==process.execPath)return node;
    }catch{/* Only standard, installed Node runtimes are eligible. */}
  }
  throw Error('xiaok_node_not_installed');
}

export async function textTurn(){
  if(process.stdin.isTTY||process.argv.length!==3)throw Error('text_turn_stdin_required');
  let content='';
  process.stdin.setEncoding('utf8');
  for await(const part of process.stdin){
    content+=part;
    if(content.length>turnLimits.body)throw Error('invalid_text_turn');
  }
  if(bloodNumber('turn_target','xiaok',1,content)!==3)throw Error('invalid_text_turn');
  try{
    const dist=installedRuntime();
    const text=process.env.ELECTRON_RUN_AS_NODE==='1'
      ? await xiaokTurn(dist,content,siblingNode(dist))
      : await runTextTurn(dist,content);
    const answer=redactOutboundSecrets(text).text.trim();
    if(bloodNumber('turn_target','xiaok',1,answer)!==3) throw Error();
    process.stdout.write(JSON.stringify({target:'xiaok',answer})+'\n');
  }catch{throw Error('xiaok_text_turn_failed');}
}
