import { afterEach, expect, it, vi } from "vitest";
import { fileCli } from "../src/file-cli.ts";
import { BridgeStore } from "../src/store.ts";

const previous = process.exitCode;
afterEach(() => {
  process.exitCode = previous;
  vi.restoreAllMocks();
});

it.each([
  ["send", "--policy", "lan-only", "--policy", "auto"],
  ["send", "--policy", "auto", "--only", "lan"],
  ["send", "--file", "a.txt", "--file", "b.txt", "--policy", "private-only"],
  ["send", "--file", "a.txt", "--card", "peer.json"],
  ["prepare", "--card", "a.json", "--file", "a.txt"],
  ["prepare", "--card", "a.json", "--file", "a.txt", "--policy", "auto", "--cloud", "-"],
  ["prepare-fetch", "--card", "a.json", "--key", "key.pem", "--file", "a.txt"],
  ["preflight", "--file", "a.txt", "--policy", "invalid"],
  ["fetch", "--card", "a.json", "--key", "key.pem", "--cloud", "-"],
  ["card", "--from", "a.json", "--out", "b.json", "--cert", "c.crt"],
])("rejects ambiguous or missing policy flags before reading credentials (%s)", async (...args) => {
  const key = vi.spyOn(BridgeStore.prototype, "requireKeyPair");
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  await fileCli(args);
  expect(process.exitCode).toBe(2);
  expect(key).not.toHaveBeenCalled();
  expect(JSON.parse(log.mock.calls[0]![0])).toMatchObject({status:"blocked", reason:"usage"});
});
