import { describe, it, expect } from "bun:test";
import { managedSession } from "../src/session-lifecycle.js";
import { requestSignal, sessionSignal } from "../src/cancellation.js";

function deps(statuses: string[]) {
  const calls: string[] = [];
  let i = 0;
  return {
    calls,
    d: {
      readStatus: async () => statuses[Math.min(i++, statuses.length - 1)],
      fail: async (m: string) => { calls.push(`fail:${m}`); },
      acknowledgeStop: async () => { calls.push("ack"); },
      cleanup: async () => { calls.push("cleanup"); },
      heartbeat: async () => {},
    },
  };
}

describe("agent session lifecycle", () => {
  it("records a missing-provider-key failure and acknowledges cleanup", async () => {
    const { d, calls } = deps(["running"]);
    await managedSession(d, async () => { throw new Error("OPENAI_API_KEY not set"); }, 5);
    expect(calls).toEqual(["fail:OPENAI_API_KEY not set", "cleanup", "ack"]);
  });

  it("aborts in-flight work when the session leaves running, without overwriting it", async () => {
    const { d, calls } = deps(["running", "aborted"]);
    let requestAborted = false;
    await managedSession(d, async () => {
      const signal = requestSignal(60000);
      await new Promise<void>((resolve) => signal.addEventListener("abort", () => { requestAborted = true; resolve(); }));
    }, 5);
    expect(requestAborted).toBe(true);
    expect(calls).toEqual(["cleanup", "ack"]);
  });

  it("does not start work for an already aborted session", async () => {
    const { d, calls } = deps(["aborted"]);
    let started = false;
    await managedSession(d, async () => { started = true; }, 5);
    expect(started).toBe(false);
    expect(calls).toEqual(["cleanup", "ack"]);
  });

  it("exposes the session signal to tools", async () => {
    const { d } = deps(["running"]);
    let seen = false;
    await managedSession(d, async () => { seen = sessionSignal() !== undefined; }, 5);
    expect(seen).toBe(true);
  });
});
