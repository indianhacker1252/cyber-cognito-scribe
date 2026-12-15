import { describe, expect, it } from "bun:test";
import { mkdtempSync, copyFileSync, writeFileSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

function runSetup(failure = "", missing = false) {
  const dir = mkdtempSync(join(tmpdir(), "cs-selfhost-"));
  mkdirSync(join(dir, "bin"));
  copyFileSync(new URL("../../deploy/selfhost/setup.sh", import.meta.url), join(dir, "setup.sh"));
  writeFileSync(join(dir, ".env"), `PUBLIC_URL=http://fixture.test\nPOSTGRES_PASSWORD=fixturepassword\nJWT_SECRET=fixturejwt\nANON_KEY=fixtureanon\nSERVICE_ROLE_KEY=fixtureservice\nRUNTIME_SECRET=${missing ? "" : "fixturesecret"}\nGEMINI_API_KEY=fixturegemini\n`);
  writeFileSync(join(dir, "bin/sudo"), '#!/bin/sh\nexec "$@"\n', { mode: 0o755 });
  writeFileSync(join(dir, "bin/docker"), `#!/bin/sh
case "$*" in
  *repair-roles.sh*) [ "$FAILURE" != roles ]; exit $? ;;
  *inspect*) if [ "$FAILURE" = restarting ]; then echo restarting; else echo running; fi ;;
  *"ps -q"*) echo fixture-container ;;
  *psql*) echo 1 ;;
esac
exit 0
`, { mode: 0o755 });
  writeFileSync(join(dir, "bin/curl"), '#!/bin/sh\n[ "$FAILURE" != health ]\n', { mode: 0o755 });
  const result = spawnSync("bash", [join(dir, "setup.sh")], {
    env: { ...process.env, PATH: `${dir}/bin:${process.env.PATH}`, FAILURE: failure, SETUP_WAIT_ATTEMPTS: "1", SETUP_WAIT_SECONDS: "0" },
    encoding: "utf8", timeout: 10000,
  });
  rmSync(dir, { recursive: true, force: true });
  return result;
}
describe("self-hosted startup must not claim success after failure", () => {
  it("rejects an incomplete reused environment before starting containers", () => {
    const result = runSetup("", true);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("Missing RUNTIME_SECRET");
  });
  it("stops after database password repair fails without deleting data", () => {
    const result = runSetup("roles");
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("data has NOT been deleted");
  });
  it("does not report success when the sign-in endpoint is unhealthy", () => {
    const result = runSetup("health");
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("Timed out waiting");
  });
  it("does not report success when a service is restarting", () => {
    const result = runSetup("restarting");
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("installation incomplete");
  });
  it("completes only after role, health, and service-state checks pass", () => {
    const result = runSetup();
    expect(result.status).toBe(0);
  });
});
