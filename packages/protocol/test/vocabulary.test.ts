import { expect, it } from "vitest";
import { classifySpeechAct, normalizePermissionTier } from "../src/permissions.ts";
import { bloodNumber } from "../src/network-core.ts";
import vocabulary from "../src/vocabulary.generated.json" with {type:"json"};

it("keeps every specialized alias identical to the guest and the protocol",()=>{
  const tiers=["","L1","L2","L3"];
  const meanings=["","discussion","proposal","execution_intent","forbidden_approval"];
  expect(vocabulary.tier).toEqual({
    l1:1, read_only_qa:1, l2:2, collaborative_proposal:2, l3:3, approval_gated_exec:3,
  });
  expect(vocabulary.speech).toEqual({
    chat:1,inform:1,clarify:1,progress:1,propose:2,counter:2,deliver:2,review:2,approve:4,
  });
  for(const [term,code] of Object.entries(vocabulary.tier)){
    expect(bloodNumber("tier",term)).toBe(code);
    expect(normalizePermissionTier(" "+term.toUpperCase()+" ")).toBe(tiers[code]);
  }
  for(const [term,code] of Object.entries(vocabulary.speech)){
    expect(bloodNumber("speech",term)).toBe(code);
    expect(classifySpeechAct(" "+term.toUpperCase()+" ")).toBe(meanings[code]);
  }
  expect(classifySpeechAct("ａｐｐｒｏｖｅ")).toBe("forbidden_approval");
  expect(normalizePermissionTier("Ｌ３")).toBe("L3");
});

it("does not infer authority from inherited, truncated, empty or unknown words",()=>{
  for(const term of ["","constructor","__proto__","toString","l4","approve\u0000","chat\nprogress","a".repeat(100)]){
    expect(normalizePermissionTier(term)).toBeNull();
    expect(classifySpeechAct(term)).toBe("execution_intent");
    expect(bloodNumber("tier",term)).toBe(0);
    expect(bloodNumber("speech",term)).toBe(3);
  }
});
