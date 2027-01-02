import {expect,it} from "vitest";
import {bloodNumber,bloodText,bloodReal} from "../src/network-core.ts";

it("detects argument substitution even if Wasm parameter counts match",()=>{
  // @ts-expect-error A JavaScript caller could pass a float instead of a permission tier.
  expect(()=>bloodNumber("permission",bloodReal(1.9),0,0,0)).toThrow("blood_signature_mismatch");
  // @ts-expect-error Two integers cannot substitute for one byte slice.
  expect(()=>bloodNumber("locale",0,0,"","")).toThrow("blood_signature_mismatch");
  // @ts-expect-error An input slice cannot stand in for an output buffer.
  expect(()=>bloodNumber("route","GET","/",new Uint8Array(128))).toThrow("blood_signature_mismatch");
  // @ts-expect-error A block of bytes does not define two permission parameters.
  expect(()=>bloodNumber("permission",1,0,"")).toThrow("blood_signature_mismatch");
  // @ts-expect-error One u64 is not one u32.
  expect(()=>bloodNumber("permission",1n,0,0,0)).toThrow("blood_signature_mismatch");
  // @ts-expect-error An integer clock is not an explicit floating-point input.
  expect(()=>bloodNumber("clock",0,0,1,2,3,4)).toThrow("blood_signature_mismatch");
  expect(bloodNumber("permission",1,0,0,0)).toBe(3);
  expect(bloodText("route",64,"GET","/health")).toBe("health");
});
