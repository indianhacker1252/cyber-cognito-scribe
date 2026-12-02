import { AsyncLocalStorage } from "node:async_hooks";

const signals = new AsyncLocalStorage<AbortSignal>();

export function withSessionSignal<T>(signal: AbortSignal, work: () => T): T {
  return signals.run(signal, work);
}

export function sessionSignal() { return signals.getStore(); }
export function checkCancellation() { sessionSignal()?.throwIfAborted(); }

export function requestSignal(timeout: number): AbortSignal {
  checkCancellation();
  const session = sessionSignal();
  const timer = AbortSignal.timeout(timeout);
  return session ? AbortSignal.any([session, timer]) : timer;
}

// Register after launch too: Abort may arrive while Chromium is starting.
export async function closeOnAbort<T extends { close(): Promise<void> }>(resource: T): Promise<T> {
  const signal = sessionSignal();
  if (signal?.aborted) {
    await resource.close();
    signal.throwIfAborted();
  }
  signal?.addEventListener("abort", () => { void resource.close().catch(() => {}); }, { once: true });
  return resource;
}