export class Rejected extends Error {}
export function check(ok:unknown,code="invalid_attachment"):asserts ok{if(!ok)throw new Rejected(code)}
