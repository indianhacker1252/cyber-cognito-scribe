import { describe, expect, it, beforeAll, afterAll } from "bun:test";

// Isolated gateway fixture: never contact the user's backend or targets.
const originalFetch = globalThis.fetch;
process.env.SUPABASE_URL = "http://gateway.test";
process.env.RUNTIME_SECRET = "fixture-only-secret";
const writes: any[] = [];
let approval: "pending" | "approved" = "pending";
let digest: string | undefined;
let persistFails = false;
let tools: any;
let worldModel: any = {};
let contexts: any[] = [];
let endpoints: any[] = [];
beforeAll(async () => {
  globalThis.fetch = (async (_url: unknown, init: RequestInit) => {
    const body = JSON.parse(String(init.body));
    writes.push(body);
    if (body.table === "pending_approvals" && body.op === "query") return Response.json({ data: digest ? [{ id: "approval-1", status: approval, evidence: { request_digest: digest }, reviewed_at: new Date().toISOString() }] : [] });
    if (body.table === "pending_approvals" && body.op === "insert") { digest = body.rows.evidence.request_digest; return Response.json({ data: { id: "approval-1" } }); }
    if (body.table === "agent_auth_contexts") return Response.json({ data: contexts });
    if (body.table === "endpoint_catalog") return Response.json({ data: endpoints });
    if (body.table === "target_world_model") return Response.json({ data: { model: worldModel } });
    if (body.op === "rpc" && persistFails) return Response.json({ error: "storage unavailable" });
    if (body.fn === "merge_world_model") Object.assign(worldModel, body.args._patch);
    return Response.json({ data: [] });
  }) as typeof fetch;
  const { buildTools } = await import("../src/tools/index.js");
  tools = buildTools({ sessionId: "session-1", targetId: "target-1" });
});
afterAll(() => { globalThis.fetch = originalFetch; });

describe("advanced tools available to the actual operator bundle", () => {
  it("includes the read-only cross-context sweep and rejects missing contexts", async () => {
    const result = await tools["idor.sweep"].execute({ context_a: "missingA", context_b: "missingB" });
    expect(result.ok).toBe(false);
    expect(result.error).toContain("distinct saved");
  });
  it("rejects write methods for the automatic sweep", async () => {
    const { idorSweepInputSchema } = await import("../src/tools/idor-sweep.js");
    expect(idorSweepInputSchema.safeParse({ context_a: "A", context_b: "B", methods: ["DELETE"] }).success).toBe(false);
    expect(idorSweepInputSchema.parse({ context_a: "A", context_b: "B" }).methods).toEqual(["GET"]);
  });
  it("queues browser proof for human review before launching any browser", async () => {
    const result = await tools["browser.proof"].execute({ proof_type: "xss", url: "http://controlled.test/" });
    expect(result.approval_required).toBe(true);
    expect(result.approval_id).toBe("approval-1");
  });
  it("requires exact-request approval rather than trusting another approved request", async () => {
    const { requireToolApproval } = await import("../src/tools/approval.js");
    approval = "approved";
    expect(await requireToolApproval("target-1", "browser.proof", { proof_type: "xss", url: "http://controlled.test/" })).toBe(null);
    expect((await requireToolApproval("target-1", "browser.proof", { proof_type: "xss", url: "http://other.test/" }))?.approval_required).toBe(true);
    approval = "pending";
  });
  it("persists graph hypotheses through the existing world-model gateway and never accepts self-certified proof", async () => {
    await tools["graph.add_node"].execute({ id: "a", type: "endpoint", label: "test", severity: "low", data: {}, proven: true });
    const result = await tools["graph.analyze"].execute({});
    expect(result.node_count).toBe(1);
    expect(result.proven_nodes).toEqual([]);
    const saved = writes.find(row => row.fn === "merge_world_model");
    expect(saved.args._patch["attack_graph:session-1"].graph.nodes[0].id).toBe("a");
  });
  it("reads a persisted session graph back through a fresh operator tool bundle", async () => {
    const { buildTools } = await import("../src/tools/index.js");
    const fresh = buildTools({ sessionId: "session-1", targetId: "target-1" });
    const result = await fresh["graph.analyze"].execute?.({} as any, {} as any) as any;
    expect(result.node_count).toBe(1);
    expect(result.unproven_nodes).toEqual(["a"]);
  });
  it("sweeps a controlled two-account endpoint and records candidates, not confirmed findings", async () => {
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(request) {
      if (new URL(request.url).pathname === "/protected" && request.headers.get("authorization") !== "Bearer fixtureA") return new Response("denied", { status: 403 });
      return new Response("private-resource-".repeat(30));
    } });
    try {
      contexts = [{ name: "A", headers: { authorization: "Bearer fixtureA" } }, { name: "B", headers: { authorization: "Bearer fixtureB" } }];
      endpoints = [{ url: `${server.url}account/123`, method: "GET" }, { url: `${server.url}protected`, method: "GET" }];
      const { idorSweepInputSchema } = await import("../src/tools/idor-sweep.js");
      const input = idorSweepInputSchema.parse({ context_a: "A", context_b: "B" });
      const result = await tools["idor.sweep"].execute(input);
      expect(result.total).toBe(2);
      expect(result.suspects).toBe(1);
      expect(result.clean_count).toBe(1);
      const experiences = writes.filter(row => row.table === "agent_experiences" && row.rows.technique === "dual_context_sweep");
      expect(experiences[0].rows.outcome).toBe("partial");
      expect(writes.filter(row => row.table === "vulnerability_findings" && row.op === "insert")).toHaveLength(0);
    } finally { server.stop(true); endpoints = []; contexts = []; }
  });
  it("reports graph persistence failures instead of claiming success", async () => {
    persistFails = true;
    await expect(tools["graph.analyze"].execute({})).rejects.toThrow("storage unavailable");
    persistFails = false;
  });
  it("does not run graph chains without a matching human review", async () => {
    expect((await tools["graph.execute_chain"].execute({ chain_node_ids: ["a", "b"], as: "anon", captures: {} })).approval_required).toBe(true);
  });
});
