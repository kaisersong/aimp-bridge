// Only the first unhandled request and any bytes already read after it arrive
// on this anonymous pipe. The original stdin, PID, and cwd are inherited.
import { closeSync, fstatSync, readSync } from "node:fs";
import { fileURLToPath } from "node:url";
const fd = Number(process.argv.splice(2,1)[0]);
if (!Number.isSafeInteger(fd) || fd < 3 || !fstatSync(fd).isFIFO() || process.argv[2] !== "mcp") {
  throw Error("invalid_stdio_handoff");
}
const data = Buffer.alloc(4097);
let n = 0;
try {
  for (;;) {
    const k = readSync(fd,data,n,data.length-n,null);
    if (!k) break;
    n += k;
    if (n > 4096) throw Error("invalid_stdio_handoff");
  }
} finally {
  closeSync(fd);
}
if (!n) throw Error("empty_stdio_handoff");
process.argv[1] = fileURLToPath(new URL("./cli.js",import.meta.url));
process.stdin.unshift(data.subarray(0,n));
await import("./cli.js");
