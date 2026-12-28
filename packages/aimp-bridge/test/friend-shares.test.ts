import {it, expect} from "vitest";
import {friendShares} from "../src/friend-shares.ts";
it("does not share any other identities by default",()=>expect(friendShares(["alice"])).toBeUndefined());
it("keeps previous --share syntax",()=>expect(friendShares(["alice","--share","desk"])).toEqual(["desk"]));
it("shares exactly the two selected agents at friendship confirmation",()=>{
  expect(friendShares(["alice","--share","desk","--data-dir","dir","--share","Writer"])).toEqual(["desk","writer"]);
});
it("rejects duplicates and invalid shares before sending any request",()=>{
  for (const bad of [["--share","desk","--share","Desk"],["--share","--relay"],["--share"],["--share","desk,bot"],["--share","alice@elsewhere"],["--share=*"]])
    expect(()=>friendShares(bad)).toThrow();
});
