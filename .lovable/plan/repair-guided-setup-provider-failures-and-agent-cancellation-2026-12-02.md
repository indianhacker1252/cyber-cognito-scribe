# Repair guided setup, provider failures, and agent cancellation

## Confirmed findings

- The installer writes obsolete credentials but omits the shared runtime secret that startup requires. Existing incomplete configuration is reused without validation.
- Missing direct-provider keys throw before session error handling, leaving a claimed scan marked running and blocking another scan for that target.
- The live Abort operation updates pipeline jobs and phases only. The agent does not receive cancellation, and its AI calls, browser tasks, and scanner commands have no shared cancellation lifecycle.

The third fix crosses the hosted database and Oracle runner, so these repairs need a coordinated rollout rather than a button-only change.

## Changes

1. **Make guided setup usable on a fresh VPS.** Request the hosted backend address and shared runtime secret, remove requests for unavailable service credentials, and keep direct-provider keys optional. Validate both new and reused configuration, repair missing required values, hide secret input, restrict file permissions, and check container startup before claiming success.
2. **Release failed scans.** Put provider initialization and all session setup inside a session-wide failure handler. Persist a failed status and useful error before returning to polling, clean up resources, and preserve existing direct-provider choices and model routing. A missing key must allow the next scan to be queued rather than leave the old scan running. Add a worker-level fallback for unexpected session failures.
3. **Connect Abort to the agent.** Extend the existing target Abort operation to mark queued and running agent sessions aborted, retaining the current job/phase behavior and enforcing existing target-access rules. The runner checks cancellation before planning, between steps, and during long-running work. One session cancellation signal stops planner, executor, critic, network requests, browser tasks, and scanner subprocesses; multi-request tools stop before the next request. Ensure completion/error updates cannot overwrite an aborted session.
4. **Report cancellation accurately.** Include agent sessions in the Abort result and refresh their visible state. Apply the same stop behavior to Restart and do not restart after an Abort error. Distinguish cancellation requested from runner cleanup completed; prevent a replacement agent session from overlapping cleanup of the previous one.

## Technical approach

- Retain the shared-secret `runtime-gateway` transport and its table/RPC whitelist; do not introduce VPS service-role or managed AI keys.
- Add a focused session-lifecycle helper for setup failure, cancellation polling, signal propagation, cleanup, and conditional terminal updates. Pass the session signal through existing tools and proof oracles, including subprocess termination and browser cleanup.
- Use a new migration for `abort_target_scan`; do not edit historical migrations. Confirm live target-access policies before adding authorization checks and keep existing authorized use working.
- Keep provider fallback routing, budgets, model selections, evidence requirements, and human-approval rules unchanged.
- Record the lifecycle rule in `AGENTS.md`.

## Verification

- Exercise the installer with isolated command stubs: fresh configuration, reused configuration missing the secret, empty required values, and failed/restarting containers. Check that it never reports success when startup validation fails.
- Test both OpenAI and Gemini with their optional key absent: session becomes failed, error identifies the missing setting, and a subsequent scan is no longer blocked.
- Test Abort for queued and running sessions; abort during planning, tool execution, and critic review; verify no subsequent AI/tool request starts, subprocesses and browsers stop, and aborted status survives completion races.
- Test authorized and unauthorized Abort access, and verify pipeline job/phase cancellation remains intact.
- Run affected runtime tests and check preview diagnostics. Verify the authenticated start/fail/retry and start/abort/readback flows against a controlled target, not an external production scan.
- Verify on the Oracle runner after rebuilding it. If VPS access or credits prevent live verification, report the precise unverified step and leave the affected monitoring finding unresolved rather than claiming an end-to-end fix.

## Delivery

Resolve each monitoring finding only after its change is verified. Save the changes without publishing. The installed Oracle runner must be updated and rebuilt separately; hosted changes alone cannot stop an old runner.