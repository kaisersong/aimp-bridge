import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import metadata from "../package.json" with { type: "json" };

it("reports the package version without initializing a Bridge profile", ({ onTestFinished }) => {
  const dir = mkdtempSync(join(tmpdir(), "aimp-version-"));
  onTestFinished(() => rmSync(dir, { recursive: true, force: true }));
  const profile = join(dir, "unused");
  for (const flag of ["--version", "-v"]) {
    const version = execFileSync(process.execPath, ["--import", "tsx", "src/cli.ts", flag], {
      env: { ...process.env, HOME: dir, USERPROFILE: dir, AIMP_BRIDGE_DATA_DIR: profile },
      encoding: "utf8",
    });
    expect(version.trim()).toBe(metadata.version);
  }
  expect(existsSync(profile)).toBe(false);
});
