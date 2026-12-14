// Automated Dual-Context IDOR/BOLA Sweep
// Replays every catalogued endpoint under context B that was discovered under context A.
// Reports suspect findings where B accesses A's resources.
import { z } from "zod";
import { tool } from "ai";
import { request } from "undici";
import { db, emit, metric, recordExperience } from "../db.js";
import { getContext, loadContexts, cookieHeaderFor } from "../authctx.js";
import { requestSignal, checkCancellation } from "../cancellation.js";

export const idorSweepInputSchema = z.object({
  context_a: z.string().describe("Auth context name for the resource owner (e.g. 'userA')"),
  context_b: z.string().describe("Auth context name for the attacker (e.g. 'userB')"),
  methods: z.array(z.enum(["GET", "HEAD"])).default(["GET"]),
  url_contains: z.string().optional().describe("Filter endpoints by URL substring"),
  max_endpoints: z.number().int().min(1).max(500).default(100),
  timeout_ms: z.number().int().min(1000).max(30000).default(8000),
});

type SweepResult = {
  url: string;
  method: string;
  status_a: number;
  status_b: number;
  len_a: number;
  len_b: number;
  suspect: boolean;
  reason: string;
};

async function sendRequest(
  url: string,
  method: string,
  targetId: string,
  contextName: string,
  timeoutMs: number,
) {
  const ctx = getContext(targetId, contextName);
  const headers: Record<string, string> = { ...(ctx.headers ?? {}) };
  const cookie = cookieHeaderFor(ctx.jar, url);
  if (cookie) headers["cookie"] = cookie;
  const signal = requestSignal(timeoutMs);
  try {
    const res = await request(url, {
      method: method as any,
      headers,
      signal,
      maxRedirections: 0,
    });
    const body = await res.body.text();
    return { status: res.statusCode, body, len: body.length };
  } catch (e: any) {
    return { status: 0, body: "", len: 0, error: String(e?.message ?? e) };
  }
}

export function buildIdorSweepTool(sessionId: string, targetId: string) {
  return tool({
    description:
      "Automated IDOR/BOLA sweep: replays every catalogued endpoint under context_b that was originally accessible under context_a. " +
      "Reports endpoints where context_b can access context_a's resources (read-only GET/HEAD requests; similar responses are candidates, never proof). " +
      "Call auth.login_form or auth.set_bearer for both contexts first.",
    inputSchema: idorSweepInputSchema,
    execute: async (args) => {
      checkCancellation();
      const contexts = await loadContexts(targetId);
      if (args.context_a === args.context_b || !contexts.has(args.context_a) || !contexts.has(args.context_b)) {
        return { ok: false, error: "Two distinct saved authentication contexts are required" };
      }
      const a = contexts.get(args.context_a);
      const b = contexts.get(args.context_b);
      if (!a || !b || JSON.stringify([a.headers, a.jar]) === JSON.stringify([b.headers, b.jar])) {
        return { ok: false, error: "Contexts must contain different credentials" };
      }

      // Fetch endpoints from catalog
      let q = db.from("endpoint_catalog")
        .select("url,method")
        .eq("target_id", targetId);
      if (args.url_contains) q = q.ilike("url", `%${args.url_contains}%`);

      const { data: endpoints, error } = await q
        .order("last_seen_at", { ascending: false })
        .limit(args.max_endpoints);

      if (error || !endpoints?.length) {
        return { ok: false, error: error?.message ?? "no endpoints catalogued — run recon first" };
      }

      // Filter by method
      const methodSet = new Set(args.methods.map(m => m.toUpperCase()));
      const filtered = endpoints.filter((e: any) => methodSet.has(e.method));

      const results: SweepResult[] = [];
      let suspects = 0;

      // Process in batches of 5 for concurrency control
      const BATCH = 5;
      for (let i = 0; i < filtered.length; i += BATCH) {
        checkCancellation();
        const batch = filtered.slice(i, i + BATCH);
        const batchResults = await Promise.all(
          batch.map(async (ep: any) => {
            const [resA, resB] = await Promise.all([
              sendRequest(ep.url, ep.method, targetId, args.context_a, args.timeout_ms),
              sendRequest(ep.url, ep.method, targetId, args.context_b, args.timeout_ms),
            ]);

            let suspect = false;
            let reason = "no_issue";

            // Both 200 with similar content = suspect IDOR
            if (resA.status === 200 && resB.status === 200) {
              const lenDelta = Math.abs(resA.len - resB.len);
              const relativeDelta = resA.len > 0 ? lenDelta / resA.len : 0;
              if (resA.body === resB.body && resA.len > 200) {
                suspect = true;
                reason = "identical_private_response";
              } else if (relativeDelta < 0.1 && resA.len > 200) {
                suspect = true;
                reason = "near_identical_response";
              }
            }
            // A gets 200 but B should get 403/401 — if B also gets 200, broken access
            if (resA.status === 200 && resB.status === 200 && resA.len > 100) {
              // Check if the endpoint looks user-scoped (contains id-like patterns)
              if (/\/[0-9a-f-]{36}|\/\d{2,}|\/me\b|\/profile|\/account|\/user/i.test(ep.url)) {
                suspect = true;
                reason = "user_scoped_endpoint_accessible_cross_context";
              }
            }

            return {
              url: ep.url,
              method: ep.method,
              status_a: resA.status,
              status_b: resB.status,
              len_a: resA.len,
              len_b: resB.len,
              suspect,
              reason,
            };
          }),
        );
        for (const r of batchResults) {
          results.push(r);
          if (r.suspect) suspects++;
        }
      }

      await metric(sessionId, targetId, "idor_sweep_endpoints", filtered.length);
      await metric(sessionId, targetId, "idor_sweep_suspects", suspects);
      await emit(sessionId, targetId, "observe", {
        tool: "idor.sweep",
        summary: `Swept ${filtered.length} endpoints, ${suspects} suspects`,
      });

      // Auto-record experiences for suspects
      for (const r of results.filter(r => r.suspect)) {
        await recordExperience({
          target_id: targetId,
          session_id: sessionId,
          vuln_class: "idor",
          technique: "dual_context_sweep",
          endpoint_pattern: r.url,
          outcome: "partial",
          confidence: 0.6,
          notes: `${r.reason}: ${r.method} ${r.url} (A=${r.status_a}/${r.len_a}B, B=${r.status_b}/${r.len_b}B)`,
        });
      }

      return {
        ok: true,
        total: filtered.length,
        suspects,
        results: results.filter(r => r.suspect).slice(0, 50),
        clean_count: results.filter(r => !r.suspect).length,
      };
    },
  });
}
