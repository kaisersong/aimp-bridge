import { expect, it } from "vitest";
import { hasDuplicateJsonKeys, jsonStructure } from "../src/jcs.ts";

it("detects duplicate decoded keys in every object without folding or conflating siblings",()=>{
  for(const raw of [
    '{"\\u0061":1,"a":2}', '[{"a":[{"k":false,"\\u006b":true}]}]',
    '{"😀":1,"\\ud83d\\ude00":2}', '{"":0,"":1}', '{"__proto__":1,"__proto__":null}',
  ]) expect(jsonStructure(raw)).toBe("duplicate_json_keys");
  for (const raw of ['[{"a":1},{"a":2}]','{"a":0,"A":1}', '{"é":1,"e\\u0301":2}', 'null',
    '"😀"', '{"payload":"contains \\"key\\":1, \\"key\\":2"}']) expect(jsonStructure(raw)).toBeNull();
});

it("rejects corrupt or excessive input before creating a decoded object",()=>{
  for (const raw of ["{", "[]x", "notJson", "{}{}", '["\\ud800"]','"\ud800"', '{"k":null,}', "",
    "[".repeat(128)+"0"+"]".repeat(128), '"'+ "a".repeat(1048576)+'"']) {
    expect(jsonStructure(raw)).toBe("invalid_json");
    expect(()=>hasDuplicateJsonKeys(raw)).toThrow(SyntaxError);
  }
  expect(jsonStructure(JSON.stringify({body:"x".repeat(256*1024-16)}))).toBeNull();
});
