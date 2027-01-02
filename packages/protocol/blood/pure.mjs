import assert from "node:assert/strict";

// Omission is permissive in the pinned compiler. Do not allow dependency
// grants or extra manifest fields in a build of a messaging module.
export function purePackage(symbols) {
  assert(Array.isArray(symbols) && symbols.length && new Set(symbols).size===symbols.length);
  for(const name of symbols)assert(typeof name==="string" && /^aimp_[a-z0-9_]+$/.test(name));
  return 'Package {\n    name: "aimp"\n    caps: []\n    ffi: Ffi { symbols: '+JSON.stringify(symbols)+' }\n}\n';
}

export function pureSymbols(source) {
  const match = /symbols:\s*(\[[^\]]*\])/.exec(source);
  assert(match,"missing pure Blood exports");
  const symbols=JSON.parse(match[1]);
  // The static manifests use the same grammar, with wrapped lists.
  assert.equal(source.replace(/\s/g,""),purePackage(symbols).replace(/\s/g,""),
    "expected an explicit zero-capability Blood package with only its declared exports");
  return symbols;
}
