import { describe, it, expect } from "bun:test";
import { mkdtempSync, writeFileSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const script = join(import.meta.dir, "../../scripts/linux-auto-install.sh");
function run(env: string, input: string) {
  const dir = mkdtempSync(join(tmpdir(), "cs-env-"));
  const file = join(dir, ".env");
  writeFileSync(file, env);
  const r = spawnSync("bash", ["-c", `source "${script}"; ensure_runtime_value "${file}" SUPABASE_URL "url: " && ensure_runtime_value "${file}" RUNTIME_SECRET "secret: " secret`], { input, encoding: "utf8" });
  return { r, text: readFileSync(file, "utf8"), mode: statSync(file).mode & 0o777 };
}

describe("guided runtime configuration", () => {
  it("adds the missing RUNTIME_SECRET to a reused configuration and keeps it private", () => {
    const { r, text, mode } = run("SUPABASE_URL=https://example.test\nPOLL_INTERVAL_MS=3000\n", "shared-secret\n");
    expect(r.status).toBe(0);
    expect(text).toContain("RUNTIME_SECRET=shared-secret");
    expect(mode).toBe(0o600);
  });
  it("refuses an empty required secret", () => {
    const { r } = run("SUPABASE_URL=https://example.test\nRUNTIME_SECRET=\n", "\n");
    expect(r.status).not.toBe(0);
  });
});
