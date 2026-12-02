import { withSessionSignal } from "./cancellation.js";

export interface SessionLifecycle {
  readStatus(): Promise<string>;
  fail(message: string): Promise<void>;
  acknowledgeStop(): Promise<void>;
  cleanup(): Promise<void>;
  heartbeat(): Promise<void>;
}

export async function managedSession(
  deps: SessionLifecycle,
  work: (signal: AbortSignal) => Promise<void>,
  pollMs = 2000,
) {
  const controller = new AbortController();
  let stopping = false;
  let pending: Promise<void> = Promise.resolve();
  const check = async () => {
    const status = await deps.readStatus();
    if (status !== "running") controller.abort(new Error("session_aborted"));
    controller.signal.throwIfAborted();
  };
  let timer: ReturnType<typeof setTimeout> | undefined;
  const poll = () => {
    timer = setTimeout(() => {
      pending = check().catch((error) => {
        controller.abort(error);
      }).finally(() => { if (!stopping && !controller.signal.aborted) poll(); });
    }, pollMs);
  };
  let hb: ReturnType<typeof setInterval> | undefined;
  try {
    await check();
    poll();
    hb = setInterval(() => { void deps.heartbeat().catch(() => {}); }, 15000);
    await withSessionSignal(controller.signal, () => work(controller.signal));
    controller.signal.throwIfAborted();
  } catch (error) {
    const reason = controller.signal.aborted ? controller.signal.reason : error;
    const message = reason instanceof Error ? reason.message : String(reason);
    // fail() uses a conditional running-only update, preserving Abort races.
    if (message !== "session_aborted") await deps.fail(message);
  } finally {
    stopping = true;
    clearTimeout(timer);
    clearInterval(hb);
    await pending;
    // Acknowledge only after resources are closed; replacements must not overlap.
    await deps.cleanup();
    await deps.acknowledgeStop();
  }
}