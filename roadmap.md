# Runner startup repair

## Monitoring repairs

- [x] Repair fresh and reused guided runtime configuration.
- [x] Persist provider setup failures so subsequent scans are not blocked.
- [x] Connect target Abort to agent cancellation and resource cleanup.
- [x] Run tests and resolve the three monitoring findings.
- [ ] Rebuild the Oracle runner with the new package and check a controlled start/abort scan (needs VPS access and AI credits).

- [x] Route runtime Lovable AI requests through the shared-secret cloud gateway.
- [x] Restore the missing metrics table with admin-only reads.
- [x] Test authentication and error handling; prepare an updated runner package.
- [ ] Verify successful live inference and an Oracle scan after AI credits are restored and the VPS source is updated.

# Deprecated Gateway model migration

- [x] Replace deprecated Flash and Flash Lite selections in application source.
- [x] Run routing regressions and transport tests (29 passed; preview build OK).
- [ ] Verify representative live inference (Gateway returned 402 insufficient credits; stopped further calls).
- [ ] Verify live session defaults and an authenticated affected flow (Cloud database currently unavailable).
- [ ] Update Oracle runner installation (requires user rebuilding the VPS container).- Self-hosted VPS bundle (deploy/selfhost, cyberscope-selfhost.tar.gz) built; untested on the real VPS — user to run setup.sh.

# Self-hosted installation and advanced-tool repairs
- [x] Repair password initialization, read-only mount nesting, and low-memory dashboard build configuration.
- [x] Register advanced tools, persist graphs through existing storage, and enforce proof/approval safeguards.
- [x] Verify 53 regression tests, self-hosted role logins in an isolated database, controlled two-account sweep, and persisted graph readback.
- [x] Resolve tool-registration and transient-network monitoring findings; leave VPS sign-in finding open until real sign-up is verified.
- [ ] Verify real VPS sign-up and controlled scan start/abort (requires access to the user's VPS).

# Parallel AI watcher
- [x] Add bounded supervision, durable AI feedback and truthful dispatch results.
- [x] Run watcher regressions (69 passed), check the watcher panel with isolated browser data and package a non-destructive VPS update.
- [ ] Verify watcher and scan together on the real VPS (requires user installation).

# Scan stopping on VPS
- [x] Raise self-hosted scanner CPU/memory limits, checkpoint recon endpoints, block duplicate recon, OWASP fallback to live hosts, auto-pick an available Gemini model (77 tests pass).
- [ ] Verify a full scan on the real VPS (requires user installing v4).
