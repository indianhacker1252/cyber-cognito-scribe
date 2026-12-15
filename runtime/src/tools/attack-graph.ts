// Attack Graph Engine — builds and executes multi-step exploit dependency graphs.
// Nodes = discovered facts (info leaks, tokens, credentials, endpoints).
// Edges = exploit steps that derive one fact from another.
// The graph auto-elevates severity when chains connect info→critical paths.
import { z } from "zod";
import { tool } from "ai";
import { request } from "undici";
import { db, emit, metric, recordExperience } from "../db.js";
import { getContext, loadContexts, cookieHeaderFor } from "../authctx.js";
import { requireToolApproval } from "./approval.js";
import { checkCancellation, requestSignal } from "../cancellation.js";

// ---- Types ----
interface GraphNode {
  id: string;
  type: "info_leak" | "credential" | "token" | "endpoint" | "privilege" | "rce" | "data_access";
  label: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  data: Record<string, unknown>;
  proven: boolean;
}

interface GraphEdge {
  id: string;
  from: string; // node id
  to: string;   // node id
  exploit_step: string; // description of the exploit
  method?: string;
  url?: string;
  payload?: string;
  status?: "pending" | "success" | "failed";
}

interface AttackGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

const SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"] as const;

function maxSeverity(a: string, b: string): string {
  const ia = SEVERITY_ORDER.indexOf(a as any);
  const ib = SEVERITY_ORDER.indexOf(b as any);
  return SEVERITY_ORDER[Math.max(ia, ib)] ?? "info";
}

// Compute chain severity: a chain of info→medium→high elevates to critical
function computeChainSeverity(graph: AttackGraph, nodeId: string, visited = new Set<string>()): string {
  if (visited.has(nodeId)) return "info";
  visited.add(nodeId);
  const node = graph.nodes.find(n => n.id === nodeId);
  if (!node) return "info";
  // Find all predecessor nodes
  const incoming = graph.edges.filter(e => e.to === nodeId);
  if (incoming.length === 0) return node.severity;
  let chainSev = node.severity;
  for (const edge of incoming) {
    const predSev = computeChainSeverity(graph, edge.from, new Set(visited));
    // If we can chain from a proven predecessor, severity compounds
    const predNode = graph.nodes.find(n => n.id === edge.from);
    if (predNode?.proven && edge.status === "success") {
      const combined = maxSeverity(chainSev, predSev);
      // Elevation: info→token + token→data_access = escalate
      if (node.type === "data_access" || node.type === "rce" || node.type === "privilege") {
        chainSev = maxSeverity(combined, "high");
      } else {
        chainSev = combined;
      }
    }
  }
  return chainSev;
}

function findChains(graph: AttackGraph): string[][] {
  const chains: string[][] = [];
  // Find leaf nodes (no outgoing edges)
  const hasOutgoing = new Set(graph.edges.map(e => e.from));
  const leaves = graph.nodes.filter(n => !hasOutgoing.has(n.id));

  function walk(nodeId: string, path: string[]) {
    const incoming = graph.edges.filter(e => e.to === nodeId);
    if (incoming.length === 0) {
      chains.push([...path].reverse());
      return;
    }
    for (const edge of incoming) {
      if (!path.includes(edge.from)) {
        walk(edge.from, [...path, edge.from]);
      }
    }
  }

  for (const leaf of leaves) {
    walk(leaf.id, [leaf.id]);
  }
  return chains.filter(c => c.length >= 2);
}

// ---- Tools ----

export function buildAttackGraphTools(sessionId: string, targetId: string) {
  // In-memory graph for the session, persisted to DB
  let currentGraph: AttackGraph = { nodes: [], edges: [] };
  let graphId: string | null = null;
  let loaded = false;

  async function loadGraph() {
    if (loaded) return;
    const { data, error } = await db.from("target_world_model").select("model").eq("target_id", targetId).maybeSingle();
    if (error) throw new Error(`attack graph load failed: ${error.message}`);
    const saved = data?.model?.[`attack_graph:${sessionId}`]?.graph;
    if (saved && Array.isArray(saved.nodes) && Array.isArray(saved.edges)) currentGraph = saved;
    loaded = true;
  }

  async function persistGraph(status = "building") {
    const chains = findChains(currentGraph);
    let maxSev = "info";
    for (const node of currentGraph.nodes) {
      maxSev = maxSeverity(maxSev, computeChainSeverity(currentGraph, node.id));
    }

    // Existing world-model storage is already gateway-authorized and migrated.
    // Per-session keys avoid replacing graphs produced by another session.
    const { error } = await db.rpc("merge_world_model", {
      _target_id: targetId,
      _patch: { [`attack_graph:${sessionId}`]: { graph: currentGraph, status, max_severity: maxSev, chain_count: chains.length } },
    });
    if (error) throw new Error(`attack graph persistence failed: ${error.message}`);
    graphId = sessionId;
    return { graphId, maxSev, chainCount: chains.length };
  }

  return {
    "graph.add_node": tool({
      description:
        "Add a discovered fact to the attack graph. Types: info_leak (exposed .env, stack trace), " +
        "credential (DB password, API key), token (JWT, session), endpoint (admin panel, internal API), " +
        "privilege (role escalation), rce (command execution), data_access (unauthorized data read). " +
        "Nodes remain hypotheses; findings.record independently verifies vulnerability proof.",
      inputSchema: z.object({
        id: z.string().describe("Unique node identifier (e.g. 'env_file', 'db_creds', 'admin_jwt')"),
        type: z.enum(["info_leak", "credential", "token", "endpoint", "privilege", "rce", "data_access"]),
        label: z.string().describe("Human-readable description"),
        severity: z.enum(["info", "low", "medium", "high", "critical"]),
        data: z.record(z.string(), z.any()).default({}).describe("Evidence data (URL, snippet, etc.)"),
        proven: z.boolean().default(false),
      }),
      execute: async (args) => {
        checkCancellation();
        await loadGraph();
        // Dedup by id
        currentGraph.nodes = currentGraph.nodes.filter(n => n.id !== args.id);
        currentGraph.nodes.push({
          id: args.id,
          type: args.type,
          label: args.label,
          severity: args.severity,
          data: args.data,
          proven: false, // Agent assertions are hypotheses, not independent proof.
        });
        const info = await persistGraph();
        await emit(sessionId, targetId, "observe", {
          tool: "graph.add_node",
          summary: `Node added: ${args.id} (${args.type}, ${args.severity})`,
        });
        return { ok: true, ...info, node_count: currentGraph.nodes.length };
      },
    }),

    "graph.add_edge": tool({
      description:
        "Add an exploit step connecting two nodes. The edge says: 'from node X, exploit step Y yields node Z'. " +
        "Example: from 'env_file' (info_leak of .env) → edge 'extract DB password' → to 'db_creds' (credential). " +
        "Chain severity auto-escalates when proven edges connect info to critical outcomes.",
      inputSchema: z.object({
        from: z.string().describe("Source node id"),
        to: z.string().describe("Target node id"),
        exploit_step: z.string().describe("Description of the exploit technique"),
        method: z.string().optional(),
        url: z.string().optional(),
        payload: z.string().optional(),
      }),
      execute: async (args) => {
        checkCancellation();
        await loadGraph();
        if (!currentGraph.nodes.some(node => node.id === args.from) || !currentGraph.nodes.some(node => node.id === args.to)) {
          return { ok: false, error: "Both edge nodes must exist" };
        }
        const edgeId = `${args.from}->${args.to}`;
        currentGraph.edges = currentGraph.edges.filter(e => e.id !== edgeId);
        currentGraph.edges.push({
          id: edgeId,
          from: args.from,
          to: args.to,
          exploit_step: args.exploit_step,
          method: args.method,
          url: args.url,
          payload: args.payload,
          status: "pending",
        });
        const info = await persistGraph();
        return { ok: true, ...info, edge_count: currentGraph.edges.length };
      },
    }),

    "graph.execute_chain": tool({
      description:
        "Execute a specific chain in the attack graph end-to-end. Each edge is replayed as an HTTP request; " +
        "captured values from one step feed the next via ${var} interpolation. Returns per-step results " +
        "and final chain severity. Only works after nodes and edges are defined.",
      inputSchema: z.object({
        chain_node_ids: z.array(z.string()).min(2).describe("Ordered node IDs forming the chain"),
        as: z.string().default("anon").describe("Auth context"),
        captures: z.record(z.string(), z.object({
          from: z.enum(["body_regex", "header", "status"]),
          expr: z.string().optional(),
          header: z.string().optional(),
        })).default({}).describe("Variables to capture from responses, keyed by var name"),
      }),
      execute: async (args) => {
        checkCancellation();
        await loadGraph();
        const approval = await requireToolApproval(targetId, "graph.execute_chain", { args, graph: currentGraph });
        if (approval) return approval;
        await loadContexts(targetId);
        const ctx = getContext(targetId, args.as);
        const vars: Record<string, string> = {};
        const stepResults: any[] = [];

        for (let i = 0; i < args.chain_node_ids.length - 1; i++) {
          checkCancellation();
          const fromId = args.chain_node_ids[i];
          const toId = args.chain_node_ids[i + 1];
          const edge = currentGraph.edges.find(
            e => e.from === fromId && e.to === toId,
          );
          if (!edge) {
            stepResults.push({ from: fromId, to: toId, error: "no edge defined" });
            break;
          }
          if (!edge.url) {
            edge.status = "pending";
            stepResults.push({ from: fromId, to: toId, error: "logical derivation requires independent proof" });
            break;
          }

          // Interpolate variables in URL and payload
          const url = edge.url.replace(/\$\{(\w+)\}/g, (_, k) => vars[k] ?? "");
          const payload = edge.payload?.replace(/\$\{(\w+)\}/g, (_, k) => vars[k] ?? "");
          const headers: Record<string, string> = { ...(ctx.headers ?? {}) };
          const cookie = cookieHeaderFor(ctx.jar, url);
          if (cookie) headers["cookie"] = cookie;

          try {
            const signal = requestSignal(15000);
            const res = await request(url, {
              method: (edge.method ?? "GET") as any,
              headers,
              body: payload,
              signal,
              maxRedirections: 0,
            });
            const body = await res.body.text();

            // Capture variables
            for (const [varName, cap] of Object.entries(args.captures)) {
              if (cap.from === "body_regex" && cap.expr) {
                const m = new RegExp(cap.expr).exec(body);
                if (m) vars[varName] = m[1] ?? m[0];
              } else if (cap.from === "header" && cap.header) {
                const v = res.headers[cap.header.toLowerCase()];
                if (v) vars[varName] = Array.isArray(v) ? v[0] : String(v);
              } else if (cap.from === "status") {
                vars[varName] = String(res.statusCode);
              }
            }

            const success = res.statusCode >= 200 && res.statusCode < 400;
            edge.status = success ? "success" : "failed";
            // A successful HTTP exchange does not prove a vulnerability.

            stepResults.push({
              from: fromId,
              to: toId,
              status: res.statusCode,
              body_len: body.length,
              body_snippet: body.slice(0, 1000),
              success,
              captured: { ...vars },
            });

            if (!success) break;
          } catch (e: any) {
            edge.status = "failed";
            stepResults.push({ from: fromId, to: toId, error: String(e?.message ?? e) });
            break;
          }
        }

        // Compute chain severity
        const lastNodeId = args.chain_node_ids[args.chain_node_ids.length - 1];
        const chainSev = computeChainSeverity(currentGraph, lastNodeId);
        const info = await persistGraph("executing");
        const allSuccess = stepResults.length === args.chain_node_ids.length - 1 && stepResults.every(s => s.success === true && !s.error);

        await metric(sessionId, targetId, "chain_executions", 1, {
          chain_length: args.chain_node_ids.length,
          success: allSuccess,
          severity: chainSev,
        });

        if (allSuccess) {
          await recordExperience({
            target_id: targetId,
            session_id: sessionId,
            vuln_class: "exploit_chain",
            technique: `chain:${args.chain_node_ids.join("->")}`,
            outcome: "partial",
            confidence: 0.3,
            notes: `Chain severity: ${chainSev}, ${stepResults.length} steps`,
          });
        }

        return {
          ok: allSuccess,
          chain_severity: chainSev,
          steps: stepResults,
          vars,
          ...info,
        };
      },
    }),

    "graph.analyze": tool({
      description:
        "Analyze the current attack graph. Returns all chains (paths from root nodes to leaf nodes), " +
        "per-chain severity (auto-escalated based on node types and proof status), and recommendations " +
        "for the next exploitation step. Use after adding nodes/edges to decide what to attack next.",
      inputSchema: z.object({}),
      execute: async () => {
        checkCancellation();
        await loadGraph();
        const chains = findChains(currentGraph);
        const chainDetails = chains.map(chain => {
          const lastNode = chain[chain.length - 1];
          const sev = computeChainSeverity(currentGraph, lastNode);
          const nodesInChain = chain.map(id => {
            const n = currentGraph.nodes.find(x => x.id === id);
            return n ? { id: n.id, type: n.type, severity: n.severity, proven: n.proven, label: n.label } : { id };
          });
          const edgesInChain = [];
          for (let i = 0; i < chain.length - 1; i++) {
            const e = currentGraph.edges.find(x => x.from === chain[i] && x.to === chain[i + 1]);
            if (e) edgesInChain.push({ from: e.from, to: e.to, exploit: e.exploit_step, status: e.status });
          }
          return { chain, severity: sev, nodes: nodesInChain, edges: edgesInChain };
        });

        // Find unproven nodes that have proven predecessors (next attack targets)
        const recommendations: string[] = [];
        for (const node of currentGraph.nodes) {
          if (node.proven) continue;
          const incoming = currentGraph.edges.filter(e => e.to === node.id);
          const hasProvenPred = incoming.some(e => {
            const pred = currentGraph.nodes.find(n => n.id === e.from);
            return pred?.proven;
          });
          if (hasProvenPred) {
            recommendations.push(`Attack ${node.id} (${node.type}): predecessors are proven, execute chain edge`);
          }
        }

        // Find isolated nodes (no edges)
        const connected = new Set([
          ...currentGraph.edges.map(e => e.from),
          ...currentGraph.edges.map(e => e.to),
        ]);
        const isolated = currentGraph.nodes.filter(n => !connected.has(n.id));
        if (isolated.length) {
          recommendations.push(
            `Connect isolated nodes: ${isolated.map(n => n.id).join(", ")} — look for exploit paths between them`,
          );
        }

        await persistGraph();

        return {
          ok: true,
          node_count: currentGraph.nodes.length,
          edge_count: currentGraph.edges.length,
          chain_count: chainDetails.length,
          chains: chainDetails,
          recommendations,
          proven_nodes: currentGraph.nodes.filter(n => n.proven).map(n => n.id),
          unproven_nodes: currentGraph.nodes.filter(n => !n.proven).map(n => n.id),
        };
      },
    }),
  };
}
