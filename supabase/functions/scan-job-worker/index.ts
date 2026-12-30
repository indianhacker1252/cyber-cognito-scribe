// Job queue worker — replaces the 50s edge timeout cap.
// pg_cron pings this every minute; it picks up to N queued jobs and dispatches
// them to the appropriate edge function (fire-and-forget with attempt tracking).
import { scannerFailure } from "./outcome.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

function db() {
  return createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
}

const FN_BASE = `${Deno.env.get("SUPABASE_URL")}/functions/v1`;
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;

const JOB_ROUTES: Record<string, string> = {
  recon: "recon-engine",
  fuzz: "advanced-fuzzer",
  advanced_fuzz: "advanced-fuzzer",
  oob: "oob-collector",
  browser: "headless-browser",
  browser_exploit: "browser-exploit",
  chain: "exploit-chain-runner",
  drift_canary: "canary-drift-monitor",
  json_fuzz: "json-fuzzer",
  cve: "cve-version-matcher",
  triple_verify: "triple-verify",
  variant_test: "mythos-variant-test",
  debate: "mythos-debate",
  template: "template-runner",
  owasp_template: "template-runner",
  patch_validate: "mythos-patch-validate",
  exploit: "exploit-engine",
  proof: "proof-engine",
  mythos_step: "mythos-orchestrator",
  browser_verify: "browser-exploit",
  chain_exec: "exploit-chain-runner",
  mutate: "request-mutator",
  local_tool: "local-worker-proxy",
  ollama_mutate: "local-worker-proxy",
  llm_attack: "llm-attack-suite",
  chain_exploit: "chain-exploit",
  waf_evasion: "waf-evasion-engine",
  graphql: "graphql-attack",
  jwt_attack: "auth-confusion-suite",
  nvd_sync: "nvd-intel-sync",
  openapi_import: "openapi-importer",
  juicy: "recon-juicy",
  advanced_detect: "advanced-detectors",
  // Gap wiring (1-10)
  differential: "differential-oracle", // Gap #5
  js_deep: "js-deep-expand", // Gap #7
  ssrf_deep: "ssrf-deep", // Gap #8
  cve_exploit: "cve-to-exploit", // Gap #9
  report_rewrite: "report-rewrite", // Gap #10
  matrix_fuzz: "matrix-fuzzer", // Gap #1 (auth-aware fuzz)
  form_attack: "form-attacker",
  // Phase arbiter + AI strategist + watchdog
  hypothesis_test: "hypothesis-test-runner",
  ai_strategist: "ai-strategist",
  exploit_watchdog: "exploit-watchdog",
  phase_arbiter: "phase-arbiter",
  subdomain_enum: "subdomain-enum",
  vuln_scan: "vuln-scanner",
  authz_graph: "authz-grapher",
  auth_replay: "auth-replay",
  ai_intrude: "ai-intruder",
};

// Per-type dispatch timeout (ms). Long-running types return 202 quickly via
// EdgeRuntime.waitUntil OR keep running on the backend — we only need to wait
// for the HTTP ack, not the full work, otherwise the worker's AbortSignal
// kills the connection at 45s and marks the job failed even though the
// function is still doing useful work in the background.
const ACK_TIMEOUT_MS: Record<string, number> = {
  recon: 15000,
  fuzz: 15000,
  advanced_fuzz: 15000,
  waf_evasion: 12000,
  chain_exploit: 15000,
  llm_attack: 15000,
  advanced_detect: 15000,
  juicy: 15000,
  exploit: 20000,
  variant_test: 15000,
  browser: 20000,
  browser_exploit: 20000,
  chain: 20000,
  chain_exec: 20000,
  graphql: 15000,
  jwt_attack: 15000,
  openapi_import: 15000,
  nvd_sync: 20000,
  mythos_step: 15000,
  // Gap wiring
  differential: 15000,
  js_deep: 15000,
  ssrf_deep: 20000,
  cve_exploit: 12000,
  report_rewrite: 20000,
  matrix_fuzz: 20000,
  form_attack: 15000,
  hypothesis_test: 15000,
  ai_strategist: 10000,
  exploit_watchdog: 10000,
  phase_arbiter: 8000,
  ai_intrude: 25000,
};

const DEFAULT_TIMEOUT_MS = 25000;

async function getScanAiProvider(supa: any, targetId: string): Promise<string> {
  const { data } = await supa.from("target_workspaces").select("scan_ai_provider").eq("id", targetId).maybeSingle();
  return data?.scan_ai_provider || "auto";
}

async function runJob(job: any): Promise<{ ok: boolean; result?: any; error?: string }> {
  const route = JOB_ROUTES[job.job_type];
  if (!route) return { ok: false, error: `unknown job_type: ${job.job_type}` };
  // FIX: dedup fuzz jobs per target — prevents 10+ concurrent fuzzers on same target
  if (job.job_type === "fuzz" || job.job_type === "template") {
    const supa = db();
    const { count } = await supa
      .from("scan_jobs")
      .select("id", { count: "exact", head: true })
      .eq("target_id", job.target_id)
      .eq("job_type", job.job_type)
      .eq("status", "running").neq("id", job.id);
    if ((count ?? 0) > 0) {
      // Defer 30s instead of running duplicate
      await supa
        .from("scan_jobs")
        .update({
          status: "queued",
          next_run_at: new Date(Date.now() + 30_000).toISOString(),
        })
        .eq("id", job.id);
      return { ok: true, result: { deferred: true, reason: "duplicate_running" } };
    }
  }
  const timeoutMs = ACK_TIMEOUT_MS[job.job_type] ?? DEFAULT_TIMEOUT_MS;
  try {
    const supa = db();
    const scanAiProvider = job.payload?.scanAiProvider || (await getScanAiProvider(supa, job.target_id));
    const modePayload =
      job.job_type === "ollama_mutate" ? { mode: "ai" } : job.job_type === "local_tool" ? { mode: "tool" } : {};
    const r = await fetch(`${FN_BASE}/${route}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${SERVICE_KEY}` },
      body: JSON.stringify({ targetId: job.target_id, scanAiProvider, ...modePayload, ...job.payload }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    // Parse scanner acknowledgements; transport success alone is not execution success.
    const isAckType = job.job_type in ACK_TIMEOUT_MS;
    if (r.ok) {
      if (isAckType) {
        // Unreadable acknowledgements have unknown execution outcomes.
        const text = await Promise.race([
          r.text(),
          new Promise<string>((resolve) => setTimeout(() => resolve("__unread_ack__"), 2000)),
        ]).catch(() => "__unread_ack__");
        let body: any = text;
        try {
          body = JSON.parse(text);
        } catch {
          /* ignore */
        }
        const failure = scannerFailure(body);
        if (failure) return { ok: false, error: failure, result: body };
        return { ok: true, result: { acked: true, status: r.status, body } };
      }
      const text = await r.text();
      let body: any = text;
      try {
        body = JSON.parse(text);
      } catch {
        /* ignore */
      }
      const failure = scannerFailure(body);
      return failure ? { ok: false, error: failure, result: body } : { ok: true, result: body };
    }
    const text = await r.text().catch(() => "");
    let body: any = text;
    try {
      body = JSON.parse(text);
    } catch {
      /* ignore */
    }
    return { ok: false, error: `HTTP ${r.status}`, result: body };
  } catch (e) {
    const msg = e instanceof Error ? e.message : "err";
    // A timeout may have delivered work. Keep it uncertain, never replay blindly.
    if (/timed out/i.test(msg) && job.job_type in ACK_TIMEOUT_MS) {
      return {
        ok: false, error: "execution_outcome_unknown: dispatch timed out; review before retry",
        result: { acked: false, uncertain: true },
      };
    }
    return { ok: false, error: msg };
  }
}

async function sweepStuck(supa: any) {
  // Stale execution is uncertain: stop for review, never automatically replay.
  const cutoff = new Date(Date.now() - 10 * 60_000).toISOString();
  const { data: stuck } = await supa
    .from("scan_jobs")
    .select("id, attempts, max_attempts, target_id, job_type")
    .eq("status", "running")
    .lt("started_at", cutoff)
    .limit(20);
  for (const j of stuck || []) {
    const isFinal = true; // Stale execution has an unknown outcome; do not replay.
    await supa
      .from("scan_jobs")
      .update({
        status: isFinal ? "failed" : "queued",
        error_message: "stuck >10min — auto-recovered",
        next_run_at: new Date().toISOString(),
        completed_at: isFinal ? new Date().toISOString() : null,
      })
      .eq("id", j.id);
    await supa.from("scan_logs").insert({
      target_id: j.target_id,
      log_type: "warn",
      message: `⏱️ Job ${j.job_type} stuck >10min, ${isFinal ? "failed" : "requeued"}`,
      metadata: { kind: "stuck_job_sweep", job_id: j.id },
    });
  }
}

function detectCreditExhaustion(result: any, error?: string): boolean {
  const blob = JSON.stringify(result || {}) + " " + (error || "");
  return /402|credits.{0,20}exhaust|insufficient.{0,20}credit|bllmerror|AI credits/i.test(blob);
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  try {
    const supa = db();
    const runtimeSecret = Deno.env.get("RUNTIME_SECRET");
    const bearer = req.headers.get("Authorization")?.replace(/^Bearer\s+/i, "");
    let authorized = (!!runtimeSecret && req.headers.get("x-runtime-secret") === runtimeSecret)
      || (!!SERVICE_KEY && bearer === SERVICE_KEY);
    if (!authorized && bearer) {
      const { data: { user } } = await supa.auth.getUser(bearer);
      if (user) {
        const { data } = await supa.rpc("has_role", { _user_id: user.id, _role: "admin" });
        authorized = data === true;
      }
    }
    if (!authorized) return new Response(JSON.stringify({ error: "unauthorized" }), { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } });
    const requestBody = await req.json().catch(() => ({}));
    if (!requestBody || typeof requestBody !== "object" || Array.isArray(requestBody) || Object.keys(requestBody).length) {
      return new Response(JSON.stringify({ error: "expected empty object" }), { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } });
    }
    await sweepStuck(supa).catch(() => {});

    // 🛑 Defensive gate: drop mythos_step jobs whose run is not 'running'.
    // Stops legacy orchestrator code from cascading against dead/paused/failed runs.
    {
      const { data: queuedSteps } = await supa
        .from("scan_jobs")
        .select("id, payload")
        .eq("status", "queued")
        .eq("job_type", "mythos_step")
        .limit(2000);
      const runIds = [...new Set((queuedSteps || []).map((j: any) => j.payload?.runId).filter(Boolean))];
      if (runIds.length) {
        const { data: liveRuns } = await supa.from("mythos_runs").select("id").in("id", runIds).eq("status", "running");
        const liveSet = new Set((liveRuns || []).map((r: any) => r.id));
        const deadIds = (queuedSteps || []).filter((j: any) => !liveSet.has(j.payload?.runId)).map((j: any) => j.id);
        if (deadIds.length) {
          await supa.from("scan_jobs").delete().in("id", deadIds);
          console.log(`gate: dropped ${deadIds.length} mythos_step jobs for non-running runs`);
        }
      }
    }

    // 🛑 Circuit breaker: if mythos_step queue depth is still pathological, nuke it.
    const { count: mythosQueued } = await supa
      .from("scan_jobs")
      .select("id", { count: "exact", head: true })
      .eq("status", "queued")
      .eq("job_type", "mythos_step");
    if ((mythosQueued ?? 0) > 1000) {
      await supa.from("scan_jobs").delete().eq("status", "queued").eq("job_type", "mythos_step");
      console.log(`circuit_breaker tripped: deleted ${mythosQueued} mythos_step jobs`);
    }

    const limit = 1;
    const { data: jobs } = await supa
      .from("scan_jobs")
      .select("*")
      .eq("status", "queued")
      .lte("next_run_at", new Date().toISOString())
      .order("priority", { ascending: false })
      .order("created_at")
      .limit(limit);

    if (!jobs || jobs.length === 0) {
      return new Response(JSON.stringify({ picked: 0, message: "no queued jobs" }), {
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // Targets recently flagged as AI-exhausted → skip AI-heavy job types for 5min.
    const aiHeavy = new Set(["mythos_step", "debate", "variant_test", "ollama_mutate", "patch_validate"]);
    const recentExhausted = new Set<string>();
    const targetIds = [...new Set(jobs.map((j: any) => j.target_id).filter(Boolean))];
    if (targetIds.length) {
      const since = new Date(Date.now() - 5 * 60_000).toISOString();
      const { data: sentinels } = await supa
        .from("scan_logs")
        .select("target_id, metadata")
        .in("target_id", targetIds)
        .eq("log_type", "error")
        .gte("created_at", since);
      for (const s of sentinels || []) {
        if ((s.metadata as any)?.kind === "ai_credits_exhausted") recentExhausted.add(s.target_id);
      }
    }

    const results: any[] = [];
    for (const job of jobs) {
      if (recentExhausted.has(job.target_id) && aiHeavy.has(job.job_type)) {
        // After 3 deferrals, fail permanently — otherwise mythos_step
        // ping-pongs forever between "deferred" and "AI exhausted"
        // (52+ cycles observed in prod logs).
        const deferred = (job.attempts ?? 0) + 1;
        const shouldFail = deferred >= 3;
        await supa
          .from("scan_jobs")
          .update({
            status: shouldFail ? "failed" : "queued",
            error_message: shouldFail
              ? "abandoned: AI credits exhausted for 3+ tries — configure OPENAI_API_KEY / GEMINI_API_KEY to resume"
              : "deferred: AI credits exhausted",
            attempts: deferred,
            next_run_at: shouldFail ? null : new Date(Date.now() + 30 * 60_000).toISOString(),
            completed_at: shouldFail ? new Date().toISOString() : null,
          })
          .eq("id", job.id);
        results.push({ id: job.id, type: job.job_type, deferred: !shouldFail, failed: shouldFail });
        continue;
      }

      // Atomic claim: check status=queued in the UPDATE's own WHERE
      // clause and inspect what was actually updated. If a concurrent
      // worker invocation already claimed this job (flipped it to
      // "running") between our SELECT above and this UPDATE, this call
      // affects zero rows and we skip processing — instead of both
      // workers racing to run the same job simultaneously, which doubled
      // AI credit consumption and network load against the target on
      // every scan, and produced inconsistent results (e.g. the same
      // recon run reporting 6 endpoints in one invocation and 301 in a
      // concurrently-racing one for the same target).
      const { data: claimed } = await supa
        .from("scan_jobs")
        .update({
          status: "running",
          started_at: new Date().toISOString(),
          attempts: job.attempts + 1,
        })
        .eq("id", job.id)
        .eq("status", "queued")
        .select("id");

      if (!claimed || claimed.length === 0) {
        // Another worker instance already claimed this job — skip it.
        results.push({ id: job.id, type: job.job_type, skipped: true, reason: "already_claimed_by_concurrent_worker" });
        continue;
      }

      const out = await runJob(job);
      if (out.result?.deferred) {
        results.push({ id: job.id, deferred: true });
        continue;
      }

      // Hard-stop on AI credit exhaustion — write sentinel so other jobs/UI react.
      if (detectCreditExhaustion(out.result, out.error)) {
        await supa.from("scan_logs").insert({
          target_id: job.target_id,
          log_type: "error",
          message: `🪫 AI credits exhausted during ${job.job_type} — scan paused.`,
          metadata: {
            kind: "ai_credits_exhausted",
            phase: job.job_type,
            job_id: job.id,
            until: new Date(Date.now() + 5 * 60_000).toISOString(),
          },
        });
      }

      if (out.ok) {
        await supa
          .from("scan_jobs")
          .update({
            status: "done",
            completed_at: new Date().toISOString(),
            result: out.result || {},
          })
          .eq("id", job.id).eq("status", "running");

        // 🔖 Universal OWASP checklist progress: every completed job marks the
        // checks belonging to its scanner module as "attempted" (unless already
        // upgraded to "evidence" by findings-writer). Fixes the "only 1-2 checks
        // ever move off pending" bug.
        try {
          const JOB_TO_MODULES: Record<string, string[]> = {
            fuzz: ["advanced-fuzzer"],
            matrix_fuzz: ["matrix-fuzzer"],
            form_attack: ["form-attacker"],
            juicy: ["recon-juicy"],
            recon: ["recon-engine", "recon-deep"],
            ssrf_deep: ["ssrf-deep"],
            js_deep: ["js-deep-expand"],
            cve_exploit: ["cve-to-exploit"],
            cve: ["cve-version-matcher"],
            nvd_sync: ["nvd-intel-sync"],
            subdomain_enum: ["subdomain-enum"],
            jwt_attack: ["auth-confusion-suite"],
            advanced_detect: ["auth-deep", "bac-tester", "advanced-fuzzer", "differential-oracle"],
            auth_replay: ["auth-replay"],
            graphql: ["graphql-attack"],
            differential: ["differential-oracle"],
            vuln_scan: [
              "vuln-scanner",
              "business-logic-fuzzer",
              "cache-attack",
              "desync-smuggling-v2",
              "dom-fuzz",
              "prototype-pollution-gadgets",
              "race-runner",
            ],
            waf_evasion: ["waf-evasion-engine"],
            llm_attack: ["llm-attack-suite"],
          };
          const mods = JOB_TO_MODULES[job.job_type];
          if (mods && mods.length) {
            const { data: rows } = await supa
              .from("owasp_checklist")
              .select("id,status")
              .eq("target_id", job.target_id)
              .in("check_module", mods);
            // Determine if this job's result indicates real findings, so we can
            // upgrade straight to 'evidence' instead of only ever 'attempted'.
            const res = out.result || {};
            const jobFoundEvidence = !!(
              (Array.isArray(res.findings) && res.findings.length > 0) ||
              (typeof res.findingsCount === "number" && res.findingsCount > 0) ||
              (typeof res.confirmed === "number" && res.confirmed > 0) ||
              (typeof res.count === "number" && res.count > 0) ||
              (Array.isArray(res.matches) && res.matches.length > 0) ||
              (typeof res.issues === "number" && res.issues > 0)
            );
            const toBump = (rows || []).filter((r: any) => !["evidence", "passed", "complete"].includes(r.status));
            if (toBump.length) {
              await supa
                .from("owasp_checklist")
                .update({ status: jobFoundEvidence ? "evidence" : "attempted", last_run_at: new Date().toISOString() })
                .in(
                  "id",
                  toBump.map((r: any) => r.id),
                );
            }
          }
        } catch {
          /* ignore */
        }

        // A skipped duplicate recon is not a finished recon: the running one advances the pipeline.
        const reconSkipped = job.job_type === "recon" && !!out.result?.body?.skipped;
        // Mark recon phase complete so the arbiter can advance the pipeline.
        if (job.job_type === "recon" && !reconSkipped) {
          await supa
            .from("scan_phase_state")
            .upsert(
              {
                target_id: job.target_id,
                phase: "recon",
                status: "complete",
                completed_at: new Date().toISOString(),
                last_heartbeat: new Date().toISOString(),
              },
              { onConflict: "target_id,phase" },
            )
            .then(
              () => {},
              () => {},
            );
          await supa.rpc("seed_owasp_checklist", { _target_id: job.target_id }).then(
            () => {},
            () => {},
          );
        }

        // ── Post-phase fan-out: ensure the chain keeps moving even if a
        // module forgets to enqueue the next stage. Idempotent: scan_jobs
        // unique index + per-type "running" check prevents duplicates.
        if (job.job_type === "recon" && !reconSkipped) {
          try {
            const { data: tgt } = await supa
              .from("target_workspaces")
              .select("api_schema_url")
              .eq("id", job.target_id)
              .maybeSingle();
            const nowIso = new Date().toISOString();
            const followups: any[] = [
              {
                target_id: job.target_id,
                job_type: "subdomain_enum",
                status: "queued",
                priority: 9,
                payload: {},
                next_run_at: nowIso,
              },
              {
                target_id: job.target_id,
                job_type: "juicy",
                status: "queued",
                priority: 7,
                payload: {},
                next_run_at: nowIso,
              },
              {
                target_id: job.target_id,
                job_type: "advanced_detect",
                status: "queued",
                priority: 7,
                payload: {},
                next_run_at: nowIso,
              },
              {
                target_id: job.target_id,
                job_type: "fuzz",
                status: "queued",
                priority: 6,
                payload: {},
                next_run_at: nowIso,
              },
              {
                target_id: job.target_id,
                job_type: "llm_attack",
                status: "queued",
                priority: 6,
                payload: {},
                next_run_at: nowIso,
              },
              {
                target_id: job.target_id,
                job_type: "chain",
                status: "queued",
                priority: 5,
                payload: {},
                next_run_at: nowIso,
              },
              {
                target_id: job.target_id,
                job_type: "nvd_sync",
                status: "queued",
                priority: 4,
                payload: { action: "relevance-check", targetId: job.target_id },
                next_run_at: nowIso,
              },
              {
                target_id: job.target_id,
                job_type: "graphql",
                status: "queued",
                priority: 6,
                payload: {},
                next_run_at: nowIso,
              },
              {
                target_id: job.target_id,
                job_type: "jwt_attack",
                status: "queued",
                priority: 6,
                payload: {},
                next_run_at: nowIso,
              },
              {
                target_id: job.target_id,
                job_type: "waf_evasion",
                status: "queued",
                priority: 9,
                payload: {},
                next_run_at: nowIso,
              },
              {
                target_id: job.target_id,
                job_type: "chain_exploit",
                status: "queued",
                priority: 5,
                payload: {},
                next_run_at: new Date(Date.now() + 120_000).toISOString(),
              },
              // Gap wiring fan-out (1-10):
              {
                target_id: job.target_id,
                job_type: "js_deep",
                status: "queued",
                priority: 8,
                payload: {},
                next_run_at: nowIso,
              }, // Gap #7
              {
                target_id: job.target_id,
                job_type: "matrix_fuzz",
                status: "queued",
                priority: 7,
                payload: {},
                next_run_at: new Date(Date.now() + 30_000).toISOString(),
              }, // Gap #1 (auth-aware)
              {
                target_id: job.target_id,
                job_type: "form_attack",
                status: "queued",
                priority: 7,
                payload: {},
                next_run_at: new Date(Date.now() + 45_000).toISOString(),
              },
              {
                target_id: job.target_id,
                job_type: "differential",
                status: "queued",
                priority: 6,
                payload: {},
                next_run_at: new Date(Date.now() + 60_000).toISOString(),
              }, // Gap #5
              {
                target_id: job.target_id,
                job_type: "ssrf_deep",
                status: "queued",
                priority: 6,
                payload: {},
                next_run_at: new Date(Date.now() + 60_000).toISOString(),
              }, // Gap #8
              {
                target_id: job.target_id,
                job_type: "cve_exploit",
                status: "queued",
                priority: 7,
                payload: {},
                next_run_at: new Date(Date.now() + 30_000).toISOString(),
              }, // Gap #9
              {
                target_id: job.target_id,
                job_type: "report_rewrite",
                status: "queued",
                priority: 2,
                payload: {},
                next_run_at: new Date(Date.now() + 300_000).toISOString(),
              }, // Gap #10 (runs late)
              // Phase-arbiter wiring
              {
                target_id: job.target_id,
                job_type: "ai_strategist",
                status: "queued",
                priority: 7,
                payload: { round: 1 },
                next_run_at: new Date(Date.now() + 90_000).toISOString(),
              },
              {
                target_id: job.target_id,
                job_type: "exploit_watchdog",
                status: "queued",
                priority: 6,
                payload: {},
                next_run_at: new Date(Date.now() + 180_000).toISOString(),
              },
              // vuln-scanner — OWASP suite + zeroday-engine (SSTI/NoSQLi/proto-pollution/JWT/XXE),
              // race-runner, bac-tester, cache-attack, smuggler, dom-fuzz, param-bruteforce-xss
              {
                target_id: job.target_id,
                job_type: "vuln_scan",
                status: "queued",
                priority: 8,
                payload: {},
                next_run_at: new Date(Date.now() + 20_000).toISOString(),
              },
              // json-fuzzer — JSON-body param mutation for REST/GraphQL POST
              // endpoints. Had a job route defined but was never queued anywhere.
              {
                target_id: job.target_id,
                job_type: "json_fuzz",
                status: "queued",
                priority: 6,
                payload: {},
                next_run_at: new Date(Date.now() + 60_000).toISOString(),
              },
            ];

            if (tgt?.api_schema_url) {
              followups.push({
                target_id: job.target_id,
                job_type: "openapi_import",
                status: "queued",
                priority: 8,
                payload: { autoAttack: true },
                next_run_at: nowIso,
              });
            }

            // IDOR/BOLA detection — only fire when two test-user auth profiles exist;
            // testing access control across two identities is meaningless with just one.
            const { data: authProfiles } = await supa
              .from("auth_profiles")
              .select("profile_name")
              .eq("target_id", job.target_id)
              .eq("is_valid", true);
            const hasUserA = (authProfiles || []).some((p: any) => p.profile_name === "user_a");
            const hasUserB = (authProfiles || []).some((p: any) => p.profile_name === "user_b");
            if (hasUserA && hasUserB) {
              followups.push({
                target_id: job.target_id,
                job_type: "authz_graph",
                status: "queued",
                priority: 9,
                payload: {},
                next_run_at: new Date(Date.now() + 30_000).toISOString(),
              });
            }

            // Dedupe via idempotency helper — prevents 100+ dup jobs when
            // recon completes multiple times.
            const { enqueueJobs: _enq } = await import("../_shared/enqueue.ts");
            await _enq(
              supa,
              followups.map((f: any) => ({
                target_id: f.target_id,
                job_type: f.job_type,
                priority: f.priority,
                payload: f.payload,
                next_run_at: f.next_run_at,
                dedupWindowMs: 60 * 60_000, // 1h window: recon-followups are hot
              })),
            );
            await supa.from("scan_logs").insert({
              target_id: job.target_id,
              log_type: "info",
              message: `🔗 recon done → fanned out ${followups.length} follow-up phases`,
              metadata: { kind: "phase_fanout", types: followups.map((f: any) => f.job_type) },
            });
          } catch (e) {
            /* dedup index may reject duplicates — fine */
          }
        }
      } else {
        const isFinal = job.attempts + 1 >= job.max_attempts || !/^pre_execution:(429|503)\b/.test(out.error || "");
        await supa
          .from("scan_jobs")
          .update({
            status: isFinal ? "failed" : "queued",
            error_message: out.error,
            next_run_at: new Date(Date.now() + 60_000 * Math.pow(2, job.attempts)).toISOString(),
            completed_at: isFinal ? new Date().toISOString() : null,
          })
          .eq("id", job.id).eq("status", "running");
        await supa
          .from("scan_logs")
          .insert({
            target_id: job.target_id,
            log_type: "error",
            message: `❌ ${job.job_type} failed: ${String(out.error).slice(0, 200)}`,
            metadata: { kind: "job_failure", job_id: job.id, attempts: job.attempts + 1, final: isFinal },
          })
          .catch(() => {});
      }
      results.push({ id: job.id, type: job.job_type, ok: out.ok, error: out.error });
    }

    // Ping the phase arbiter for active targets so the pipeline keeps moving.
    const activeTargets = [...new Set(jobs.map((j: any) => j.target_id).filter(Boolean))];
    for (const t of activeTargets) {
      const { count: activeCount } = await supa
        .from("scan_jobs")
        .select("id", { count: "exact", head: true })
        .eq("target_id", t)
        .in("status", ["queued", "running"]);
      if ((activeCount ?? 0) === 0) {
        await supa.rpc("enqueue_missing_owasp_modules", { _target_id: t, _force: false }).then(
          () => {},
          () => {},
        );
      }
      fetch(`${FN_BASE}/phase-arbiter`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${SERVICE_KEY}` },
        body: JSON.stringify({ targetId: t }),
        signal: AbortSignal.timeout(3000),
      }).catch(() => {});
    }

    return new Response(JSON.stringify({ picked: jobs.length, results }), {
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  } catch (e) {
    return new Response(JSON.stringify({ ok: false, error: e instanceof Error ? e.message : "err" }), {
      status: 200,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }
});
