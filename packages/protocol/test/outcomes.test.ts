import {expect,it} from "vitest";
import {evaluatePermissionGate} from "../src/permissions.ts";
import {effectOutcomes,permissionOutcomes,trustOutcomes} from "../src/outcomes.generated.ts";

it("materializes all finite outcomes without ever granting cross-user approval",()=>{
  for (const [level,tiers] of permissionOutcomes.entries()) for(const [act,actions] of tiers.entries())
    for(const [same,contexts] of actions.entries()) for(const [forged,record] of contexts.entries()){
      const externalApproval=!same && (act===3||!!forged);
      const allowed=!!same || (!externalApproval && level>=act);
      expect(record.allowed).toBe(allowed);
      expect(record.effectiveTier).toBe(same?"L3":"L"+(level+1));
      expect(record.category==="forbidden_approval").toBe(externalApproval || act===3);
      expect("deliveryStatusOverride" in record).toBe(!same && allowed && act===2);
      expect("requiresLocalReview" in record).toBe(!same && allowed && act===1);
      expect("requiresLocalApproval" in record && record.requiresLocalApproval).toBe(allowed && act===2);
    }
  expect(trustOutcomes.flat(3)).toHaveLength(16);
  for (const [bits,record] of effectOutcomes.entries()) {
    expect(record.suppressedReasons).toHaveLength(bits.toString(2).replace(/0/g,"").length);
    expect(record.discussionOnly).toBe(!(bits&1));
    expect(record.downgradedFromPrincipal).toBe(!!(bits&16));
    expect(record.effectSuppressed).toBe(bits!==0);
  }
});

it("returns isolated results and never treats act display text as a replacement template",()=>{
  const act="$&$1{act}" as "chat";
  const first=evaluatePermissionGate("L2",{act});
  expect(first.reason).toContain(act);
  first.allowed=true;
  expect(evaluatePermissionGate("L2",{act}).allowed).toBe(false);
  expect(()=>evaluatePermissionGate("unknown" as "L1",{act})).toThrow(/invalid_permission_facts/);
});
