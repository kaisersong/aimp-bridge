import { describe, it, expect } from "vitest";
import * as subject from "../src/blood.generated.ts";
import { evaluatePermissionGate } from "../src/permissions.ts";
import type { PermissionTier } from "../src/types.ts";

// Expectations intentionally do not use the generator or the compiler fixture.
describe("portable Blood kernel ABI 1", () => {
  it("exhausts the finite domain and rejects invalid coordinates before indexing", () => {
    expect(subject.BLOOD_ABI).toBe(1);
    let count = 0;
    function check(rule: (...values: number[]) => number, dimensions: number[],
      reference: (...values: number[]) => number) {
      function visit(values: number[]) {
        if (values.length === dimensions.length) {
          expect(rule(...values)).toBe(reference(...values));
          count++;
          return;
        }
        for (let v = 0; v < dimensions[values.length]!; v++) visit([...values, v]);
      }
      visit([]);
      dimensions.forEach((size, n) => {
        for (const bad of [size, -1, 0.5, Infinity, NaN, 2**32]) {
          expect(() => rule(...dimensions.map((_,i) => i === n ? bad : 0))).toThrow(RangeError);
        }
      });
    }
    check(subject.bloodPermission, [4,4,2,2], (tier,kind,same,forged) =>
      !tier ? 0 : same ? 2 : forged ? 1 : [[3,4,6,1],[3,5,7,1],[3,5,8,1]][tier-1]![kind]!);
    check(subject.bloodTrust, [2,2,2,2], (signature,pinned,same,friend) =>
      signature && pinned ? same ? 2 : friend ? 3 : 1 : 1);
    check(subject.bloodDiagnose, [4,4,3], (to,back,link) =>
      !to ? 1 : link && (link !== 1 || to !== 3 || [1,2].includes(back)) ? 0 :
        (to === 1 ? 2 : 5) + Math.min(back,2));
    check(subject.bloodBilateral, [4,4,2,2,2], (to,back,high,enabled,pending) =>
      !to ? 0 : !back ? 1 : Math.min(to,back) >= 2+high ? 2 : !enabled ? 3 : pending ? 4 : 5);
    check(subject.bloodResponse, [5,5], (q,a) => Number([11,12,21,22,34].includes(q*10+a)));
    check(subject.bloodReceipt, [5,5,2,2], (old,next,waiting,proof) =>
      !next || [2,3].includes(old) ? 0 : waiting && !proof && next === 3 ? 2 : 1);
    check(subject.bloodTask, [2,2,2,2], (p,r,e,f) => p*r*e*(1+f));
    check(subject.bloodPath, [5,4], (policy,route) => ([15,7,3,8,0][policy]! >> route) & 1);
    check(subject.bloodRetry, [4,11], (route,code) =>
      Number(code > 5 || [[1],[2],[3,4,5],[]][route]!.includes(code)));
    check(subject.bloodBrake, [3,3,2,2,2,2], (op,status,silent,paused,empty,proof) =>
      status ? 4-status : op === 2 ? 1 : silent ? 4 : paused ? 5 : empty ? 6 : proof ? 1 : 7+op);
    check(subject.bloodLanguage, [8,8,8], (query,cookie,header) => query || cookie || header || 1);
    check(subject.bloodPin, [3,3,2], (a,b,o) =>
      a===2||b===2 ? 0 : !a||!b ? 1 : o ? 2 : 0);
    check(subject.bloodPresence, [3,3], (a,b) => Math.min(a,b));
    check(subject.bloodPosted,[4,2,2],(r,p,d)=>r===3?0:p||r===1?3:!d&&r===2?2:1);
    expect(count).toBe(1160);
  });

  it("does not make a missing or malformed tier an implicit L3", () => {
    for (const tier of [null,undefined,0,"l3","invalid",false,{}]) {
      expect(() => evaluatePermissionGate(tier as PermissionTier, { act:"request" })).toThrow();
    }
  });
});
