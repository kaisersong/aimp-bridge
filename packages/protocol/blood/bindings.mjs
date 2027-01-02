// Collect the exact production calls from each host. Do not discover
// operations from tests, comments or method names embedded in templates.
import ts from "typescript";
import assert from "node:assert/strict";
import {existsSync,readFileSync,readdirSync} from "node:fs";
import {join} from "node:path";

const direct=new Set(["bloodNumber","bloodText"]);
function calls(dir, optional=false) {
  const operations=new Set();
  for(const name of readdirSync(dir,{recursive:true}).sort()){
    if(!name.endsWith(".ts") || name.endsWith(".d.ts") || name.endsWith(".generated.ts"))continue;
    const file=join(dir,name);
    const tree=ts.createSourceFile(file,readFileSync(file,"utf8"),ts.ScriptTarget.Latest,true);
    function visit(node){
      if(ts.isImportSpecifier(node) && node.propertyName && direct.has(node.propertyName.text)){
        assert.fail("Blood entry points must be imported by name in "+file);
      }
      if(ts.isCallExpression(node)){
        const exp=node.expression;
        const symbol=ts.isIdentifier(exp)?exp.text:ts.isPropertyAccessExpression(exp)?exp.name.text:"";
        const key=node.arguments[0];
        if(direct.has(symbol)){
          if(key && ts.isStringLiteralLike(key))operations.add(key.text);
          else {
            // Bridge directory projection is the sole dynamic call. Its
            // production surface is declared as a closed TS string union.
            assert(name==="blood-engine.ts" && key?.getText(tree)==="operation","unbounded Blood call in "+file);
            const modes=tree.statements.find(s=>ts.isTypeAliasDeclaration(s)&&s.name.text==="Operation");
            assert(modes && ts.isUnionTypeNode(modes.type),"missing directory operation list");
            for(const entry of modes.type.types){
              assert(ts.isLiteralTypeNode(entry)&&ts.isStringLiteral(entry.literal));
              operations.add(entry.literal.text);
            }
          }
        }
        if(name==="network-core.ts" && ["invoke","networkModule"].includes(symbol)){
          if(key && ts.isStringLiteralLike(key))operations.add(key.text);
          else assert.equal(key?.getText(tree),"name");
        }
      }
      ts.forEachChild(node,visit);
    }
    visit(tree);
  }
  assert(optional || operations.size>0,dir);
  return [...operations].sort();
}

export function bindings(dir,all) {
  const source=area=>join(dir,"../..",area,"src");
  const common=calls(source("protocol"));
  const bridge=calls(source("aimp-bridge"));
  // The standalone Bridge workspace ships the checked Relay+Web imports
  // alongside the same protocol tree so it can reproduce all three guests.
  const filename=join(dir,"relay.imports.json");
  const includes=existsSync(source("relay"));
  assert.equal(includes,existsSync(source("web")),"incomplete Relay + Web workspace");
  // A checkout with zero direct network calls in both hosts uses the same
  // locked export list as standalone Bridge. Reject partially migrated hosts.
  const deployed=includes ? {relay:calls(source("relay"),true),web:calls(source("web"),true)} : null;
  const server=deployed && (deployed.relay.length || deployed.web.length) ?
    deployed : JSON.parse(readFileSync(filename,"utf8"));
  assert(server.relay.length && server.web.length,"missing Relay or Web bindings");
  const required=names=>{
    const set=new Set(names);
    for(const key of set)assert(all.has(key),"missing Blood export: "+key);
    return set;
  };
  const shared=["abi",...common];
  const client=required([...shared,...bridge]);
  const network=required([...shared,...server.web,...server.relay]);
  // Keep the full development ABI without shipping table generators,
  // browser policy compilers or standalone conformance probes at runtime.
  const catalog=required(["abi","jcs_order","tier","speech","group_limit","mail_limit","turn_limit",
    "agent_page","enrollment_limit","invite_format",...[...all].filter(k=>!network.has(k)&&!client.has(k))]);
  return {client,network,catalog,manifest:[filename,JSON.stringify(server,null,2)+"\n"]};
}
