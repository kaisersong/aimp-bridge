import {promptMode} from "./cli-options.ts";
import { createInterface } from "node:readline";
import { Writable } from "node:stream";

// Keep pairing codes and signing secrets out of process arguments and terminal
// history. SSH hosts without a TTY must opt in to explicit line-based input.
export type Confirm = (action: string, summary: string, prompt?: string) => Promise<string>;
export function confirmLocal(flags: Record<string,string>): Confirm {
  return async (action, summary, prompt) => {
    const terminal = Boolean(process.stdin.isTTY && process.stderr.isTTY);
    if (!promptMode("confirm",terminal,flags["confirm-stdin"]==="true")) throw Error("需要交互式终端确认");
    const sink = new Writable({write(_chunk, _encoding, done) { done(); }});
    const input = createInterface({input:process.stdin, output:sink, terminal, historySize:0});
    input.once("SIGINT", () => input.close());
    const lines = input[Symbol.asyncIterator]();
    const ask = async (text: string) => {
      process.stderr.write(text);
      const line = await lines.next();
      process.stderr.write("\n");
      if (line.done || line.value.length > 256) throw Error("输入取消或过长");
      return line.value;
    };
    try {
      process.stderr.write(summary + "\n");
      const value = prompt ? await ask(prompt+"（输入不显示）> ") : "";
      if (await ask("输入 "+action+" 确认，其他输入取消 > ") !== action) throw Error("已取消");
      return value;
    } finally {
      input.close();
      sink.end();
    }
  };
}
